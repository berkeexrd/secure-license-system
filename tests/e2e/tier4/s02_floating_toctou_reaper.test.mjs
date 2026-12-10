import test from 'node:test';
import assert from 'node:assert/strict';

import { getTestEnv, uid, makeFingerprint, makeComponents, sleep } from '../lib/env.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';

function pick(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

function extractMachines(json) {
  const d = json?.data ?? json;
  if (Array.isArray(d)) return d;
  if (Array.isArray(d?.items)) return d.items;
  if (Array.isArray(d?.machines)) return d.machines;
  return [];
}

test('T4-02: 50-parallel floating seat TOCTOU stress, same-machine idempotency & dead-lease crash reaper', async (t) => {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);
  const client = new ClientApi(env.baseUrl);

  const loginRes = await admin.login(env.admin.username, env.admin.password);
  assert.strictEqual(loginRes.status, 200, `admin login failed: ${loginRes.text}`);

  await client.fetchJwks(true);

  const product = await admin.createProduct({
    description: 'Tier 4 Floating Seat TOCTOU & Reaper Stress Product',
    enumeration_protection: 'STANDARD',
  });

  const toctouPolicy = await admin.createPolicy(product.id, {
    name: `Floating-TOCTOU-${uid('pol')}`,
    model: 'FLOATING',
    duration_seconds: 86_400 * 30,
    expiration_basis: 'FROM_CREATION',
    max_machines: 1,
    leasing_strategy: 'PER_MACHINE',
    overage_strategy: 'NO_OVERAGE',
    lease_ttl_seconds: 60,
    heartbeat_interval_seconds: 15,
    cull_strategy: 'DEACTIVATE_DEAD',
    resurrection_strategy: 'NO_REVIVE',
  });

  const toctouLicense = await admin.createLicense({
    product_id: product.id,
    policy_id: toctouPolicy.id,
  });
  const toctouLicenseKey = pick(toctouLicense, 'key', 'licenseKey', 'license_key');
  const toctouLicenseId = pick(toctouLicense, 'id', 'license_id', 'licenseId');
  assert.ok(toctouLicenseKey && toctouLicenseId, 'floating TOCTOU license must return id and one-time key');

  let winnerFp;
  let winnerComponents;

  await t.test('Phase 1: 50 simultaneous distinct-HWID activations yield strictly 1 VALID and 49 TOO_MANY_MACHINES', async () => {
    const candidates = Array.from({ length: 50 }, (_, idx) => {
      const seed = `toctou-${uid('m')}-${idx}`;
      return {
        idx,
        fingerprint: makeFingerprint(seed),
        components: makeComponents(seed),
        machineName: `worker-node-${idx}`,
      };
    });

    const results = await Promise.all(
      candidates.map((c) =>
        client.activate({
          product: product.slug,
          licenseKey: toctouLicenseKey,
          fingerprint: c.fingerprint,
          components: c.components,
          machineName: c.machineName,
          platform: 'linux',
        }).then((res) => ({ candidate: c, res })),
      ),
    );

    assert.strictEqual(results.length, 50);

    // Every single one of the 50 responses must be Ed25519 verified
    for (const { candidate, res } of results) {
      assert.ok(
        res.verified?.kid,
        `response for worker ${candidate.idx} (HTTP ${res.status}) must be Ed25519 verified`,
      );
    }

    const winners = results.filter(
      ({ res }) => res.status === 200 && res.json?.valid === true && res.json?.code === 'VALID',
    );
    const rejected = results.filter(
      ({ res }) => res.status === 409 && res.json?.valid === false && res.json?.code === 'TOO_MANY_MACHINES',
    );

    assert.strictEqual(
      winners.length,
      1,
      `TOCTOU breach! Expected strictly 1 winner, got ${winners.length} (statuses: ${results.map((r) => `${r.res.status}:${r.res.json?.code}`).join(', ')})`,
    );
    assert.strictEqual(
      rejected.length,
      49,
      `Expected strictly 49 TOO_MANY_MACHINES rejections, got ${rejected.length}`,
    );

    winnerFp = winners[0].candidate.fingerprint;
    winnerComponents = winners[0].candidate.components;
    const winnerToken = pick(winners[0].res.json?.data, 'leaseToken', 'lease_token');
    assert.ok(typeof winnerToken === 'string' && winnerToken.length >= 16, 'winner must receive opaque leaseToken');

    const machinesRes = await admin.get('/api/v1/admin/machines', {
      query: { license_id: toctouLicenseId },
    });
    assert.strictEqual(machinesRes.status, 200);
    const activeMachines = extractMachines(machinesRes.json).filter((m) => m.status === 'active');
    assert.strictEqual(activeMachines.length, 1, `expected strictly 1 active machine in DB, got ${activeMachines.length}`);
  });

  await t.test('Phase 2: 10 simultaneous activations with winning HWID are idempotent (all 10 VALID, 1 seat)', async () => {
    const idempotentResults = await Promise.all(
      Array.from({ length: 10 }, () =>
        client.activate({
          product: product.slug,
          licenseKey: toctouLicenseKey,
          fingerprint: winnerFp,
          components: winnerComponents,
          machineName: 'winner-node-idempotent',
          platform: 'linux',
        }),
      ),
    );

    for (let i = 0; i < idempotentResults.length; i += 1) {
      const res = idempotentResults[i];
      assert.strictEqual(res.status, 200, `idempotent activate #${i} failed: ${res.status} ${res.text}`);
      assert.strictEqual(res.json?.valid, true);
      assert.strictEqual(res.json?.code, 'VALID');
      assert.ok(res.verified?.kid, `idempotent activate #${i} must be Ed25519 verified`);
      const tok = pick(res.json?.data, 'leaseToken', 'lease_token');
      assert.ok(typeof tok === 'string' && tok.length >= 16, `idempotent activate #${i} must return opaque leaseToken`);
    }

    const machinesRes = await admin.get('/api/v1/admin/machines', {
      query: { license_id: toctouLicenseId },
    });
    assert.strictEqual(machinesRes.status, 200);
    const activeMachines = extractMachines(machinesRes.json).filter((m) => m.status === 'active');
    assert.strictEqual(activeMachines.length, 1, 'idempotent same-machine activations must consume only 1 seat');
  });

  await t.test('Phase 3: Crash reaper culls dead lease (DEACTIVATE_DEAD), frees seat for fresh HWID & rejects dead token (NO_REVIVE)', async () => {
    const reaperPolicy = await admin.createPolicy(product.id, {
      name: `Floating-Reaper-${uid('pol')}`,
      model: 'FLOATING',
      duration_seconds: 86_400 * 30,
      expiration_basis: 'FROM_CREATION',
      max_machines: 1,
      leasing_strategy: 'PER_MACHINE',
      overage_strategy: 'NO_OVERAGE',
      lease_ttl_seconds: 2,
      heartbeat_interval_seconds: 1,
      cull_strategy: 'DEACTIVATE_DEAD',
      resurrection_strategy: 'NO_REVIVE',
    });

    const reaperLicense = await admin.createLicense({
      product_id: product.id,
      policy_id: reaperPolicy.id,
    });
    const reaperLicenseKey = pick(reaperLicense, 'key', 'licenseKey', 'license_key');
    const reaperLicenseId = pick(reaperLicense, 'id', 'license_id', 'licenseId');
    assert.ok(reaperLicenseKey && reaperLicenseId, 'reaper floating license must return id and one-time key');

    const crashedSeed = `reaper-crashed-${uid('m')}`;
    const crashedFp = makeFingerprint(crashedSeed);
    const crashedComponents = makeComponents(crashedSeed);

    const initialAct = await client.activate({
      product: product.slug,
      licenseKey: reaperLicenseKey,
      fingerprint: crashedFp,
      components: crashedComponents,
      machineName: 'crashed-worker-node',
      platform: 'linux',
    });
    assert.strictEqual(initialAct.status, 200, `initial reaper activation failed: ${initialAct.status} ${initialAct.text}`);
    assert.strictEqual(initialAct.json?.valid, true);
    assert.strictEqual(initialAct.json?.code, 'VALID');
    assert.ok(initialAct.verified?.kid, 'initial reaper activation must be Ed25519 verified');
    const crashedLeaseToken = pick(initialAct.json?.data, 'leaseToken', 'lease_token');
    assert.ok(
      typeof crashedLeaseToken === 'string' && crashedLeaseToken.length >= 16,
      'initial reaper activation must issue opaque leaseToken',
    );

    const replacementSeed = `reaper-replacement-${uid('m')}`;
    const replacementFp = makeFingerprint(replacementSeed);
    const replacementComponents = makeComponents(replacementSeed);

    // Wait past lease_ttl_seconds (2s) without sending any heartbeat for crashedFp
    await sleep(2500);

    // Poll until background dead-lease reaper reaps the expired seat and replacement HWID claims it
    const deadline = Date.now() + 35_000;
    let replacementRes = null;
    while (Date.now() < deadline) {
      const attempt = await client.activate({
        product: product.slug,
        licenseKey: reaperLicenseKey,
        fingerprint: replacementFp,
        components: replacementComponents,
        machineName: 'replacement-node',
        platform: 'linux',
      });
      assert.ok(attempt.verified?.kid, 'polling activate response must be Ed25519 verified');

      if (attempt.status === 200 && attempt.json?.valid === true && attempt.json?.code === 'VALID') {
        replacementRes = attempt;
        break;
      }
      assert.strictEqual(
        attempt.status,
        409,
        `expected 409 TOO_MANY_MACHINES before reaper culls seat, got ${attempt.status} ${attempt.text}`,
      );
      assert.strictEqual(attempt.json?.code, 'TOO_MANY_MACHINES');
      await sleep(500);
    }

    assert.ok(
      replacementRes,
      'dead-lease reaper did not free expired 2s floating seat within 35s timeout',
    );
    const replacementLease = pick(replacementRes.json?.data, 'leaseToken', 'lease_token');
    assert.ok(typeof replacementLease === 'string' && replacementLease.length >= 16);

    // Confirm active seat count is 1 (the replacement machine)
    const machinesAfterRes = await admin.get('/api/v1/admin/machines', {
      query: { license_id: reaperLicenseId },
    });
    assert.strictEqual(machinesAfterRes.status, 200);
    const activeAfter = extractMachines(machinesAfterRes.json).filter((m) => m.status === 'active');
    assert.strictEqual(activeAfter.length, 1, 'exactly 1 active replacement machine should hold the floating seat');

    // Old dead crashedLeaseToken must be rejected under NO_REVIVE
    const deadHbRes = await client.heartbeat({ leaseToken: crashedLeaseToken });
    assert.ok(
      deadHbRes.status === 401 || deadHbRes.status === 403,
      `dead lease heartbeat must be rejected with 401/403, got ${deadHbRes.status} ${deadHbRes.text}`,
    );
    assert.strictEqual(deadHbRes.json?.valid, false);
    if (deadHbRes.status === 403) {
      assert.ok(
        ['HEARTBEAT_DEAD', 'REVOKED', 'EXPIRED'].includes(deadHbRes.json?.code),
        `expected HEARTBEAT_DEAD/REVOKED/EXPIRED on 403 dead lease heartbeat, got ${deadHbRes.json?.code}`,
      );
    }
    assert.ok(deadHbRes.verified?.kid, 'dead lease rejection must be Ed25519 verified');
  });
});
