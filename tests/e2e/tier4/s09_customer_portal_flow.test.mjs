import test from 'node:test';
import assert from 'node:assert/strict';

import { getTestEnv, uid, makeFingerprint, makeComponents } from '../lib/env.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import { verifyAndDecryptOfflineCert } from '../lib/crypto.mjs';

function pick(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

function extractMachines(data) {
  if (Array.isArray(data?.machines)) return data.machines;
  if (Array.isArray(data?.devices)) return data.devices;
  if (Array.isArray(data?.license?.machines)) return data.license.machines;
  return [];
}

function extractPem(res) {
  const d = res.json?.data ?? res.json;
  const fromJson = pick(d, 'certificate', 'cert', 'lic', 'pem', 'offlineCert', 'offline_cert');
  if (typeof fromJson === 'string' && fromJson.includes('-----BEGIN ')) return fromJson;
  if (typeof res.text === 'string' && res.text.trimStart().startsWith('-----BEGIN ')) return res.text.trim();
  return null;
}

function detectPemDomain(pemText) {
  const m = /-----BEGIN (LICENSE|MACHINE|BORROW|REFRESH) (?:CERTIFICATE|FILE)-----/.exec(pemText);
  return m ? m[1].toLowerCase() : 'license';
}

test('T4-09: Customer self-service portal session, redacted summary, self-deactivate cooldown (429), offline .lic & protected (403)', async (t) => {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);
  const client = new ClientApi(env.baseUrl);

  const loginRes = await admin.login(env.admin.username, env.admin.password);
  assert.strictEqual(loginRes.status, 200, `admin login failed: ${loginRes.text}`);

  const jwks = await client.fetchJwks(true);

  const product = await admin.createProduct({
    description: 'Tier 4 Customer Portal E2E Product',
    enumeration_protection: 'STANDARD',
  });

  const selfServicePolicy = await admin.createPolicy(product.id, {
    name: `PortalSelf-${uid('pol')}`,
    model: 'NODE_LOCKED',
    duration_seconds: 86_400 * 30,
    expiration_basis: 'FROM_CREATION',
    max_machines: 2,
    allow_offline: true,
    offline_cert_ttl_seconds: 259_200,
    protected: false,
    max_hwid_resets: 2,
    hwid_reset_cooldown_hours: 24,
  });

  const lic1 = await admin.createLicense({
    product_id: product.id,
    policy_id: selfServicePolicy.id,
  });
  const lic1Key = pick(lic1, 'key', 'licenseKey', 'license_key');
  assert.ok(lic1Key, 'portal test license must return key');

  let portalToken;
  let machine1Id;
  let machine2Id;

  await t.test('1. Activate 2 machines, open portal session & inspect redacted license summary', async () => {
    const fp1 = makeFingerprint(`portal-m1-${uid('f')}`);
    const fp2 = makeFingerprint(`portal-m2-${uid('f')}`);

    const act1 = await client.activate({
      product: product.slug,
      licenseKey: lic1Key,
      fingerprint: fp1,
      components: makeComponents(fp1),
      machineName: 'portal-laptop-1',
      platform: 'linux',
    });
    assert.strictEqual(act1.status, 200, `activate m1 failed: ${act1.status} ${act1.text}`);
    assert.ok(act1.verified?.kid);

    const act2 = await client.activate({
      product: product.slug,
      licenseKey: lic1Key,
      fingerprint: fp2,
      components: makeComponents(fp2),
      machineName: 'portal-desktop-2',
      platform: 'linux',
    });
    assert.strictEqual(act2.status, 200, `activate m2 failed: ${act2.status} ${act2.text}`);
    assert.ok(act2.verified?.kid);

    const sessRes = await client.portalSession({
      licenseKey: lic1Key,
      product: product.slug,
    });
    assert.strictEqual(sessRes.status, 200, `portal/session failed: ${sessRes.status} ${sessRes.text}`);
    const sessData = sessRes.json?.data ?? sessRes.json;
    portalToken = pick(sessData, 'portalToken', 'portal_token', 'token');
    assert.ok(typeof portalToken === 'string' && portalToken.length >= 16, 'portal/session must issue portalToken');

    const licRes = await client.portalGet('license', portalToken);
    assert.strictEqual(licRes.status, 200, `GET /portal/license failed: ${licRes.status} ${licRes.text}`);
    assert.ok(!licRes.text.includes(lic1Key), 'GET /portal/license MUST NOT expose full plaintext license key');

    const summary = licRes.json?.data ?? licRes.json;
    const machines = extractMachines(summary).filter((m) => m.status === 'active' || !m.status);
    assert.strictEqual(machines.length, 2, `expected 2 active machines in portal summary, got ${machines.length}`);

    machine1Id = pick(machines[0], 'id', 'machine_id', 'machineId');
    machine2Id = pick(machines[1], 'id', 'machine_id', 'machineId');
    assert.ok(machine1Id && machine2Id && machine1Id !== machine2Id, 'both machine IDs must be distinct');

    const licObj = summary?.license ?? summary;
    assert.strictEqual(licObj?.key_hash, undefined, 'GET /portal/license MUST NOT expose key_hash property');
    assert.ok(!licRes.text.includes('"key_hash"'), 'GET /portal/license response MUST NOT leak key_hash');
    assert.strictEqual(
      String(pick(licObj, 'status') ?? '').toLowerCase(),
      'active',
      `portal license summary MUST report status === "active", got ${JSON.stringify(licObj)}`,
    );

    const quotaObj = summary?.hwidResetQuota ?? summary?.hwid_reset_quota ?? summary?.quota ?? summary?.policy;
    const maxResets =
      pick(licObj, 'max_hwid_resets', 'maxHwidResets') ??
      pick(quotaObj, 'maxHwidResets', 'max_hwid_resets', 'max');
    const resetsUsed =
      pick(licObj, 'hwid_resets_used', 'hwidResetsUsed') ??
      pick(quotaObj, 'hwidResetsUsed', 'hwid_resets_used', 'used');
    assert.strictEqual(
      Number(maxResets),
      2,
      `portal summary MUST report max_hwid_resets === 2 (got ${JSON.stringify(maxResets)} in ${licRes.text})`,
    );
    assert.strictEqual(
      Number(resetsUsed),
      0,
      `portal summary MUST report initial hwid_resets_used === 0 (got ${JSON.stringify(resetsUsed)} in ${licRes.text})`,
    );
  });

  await t.test('2. First self-deactivate succeeds (200); immediate second hits 429 HWID_RESET_COOLDOWN', async () => {
    const deact1 = await client.portalPost(`machines/${encodeURIComponent(machine1Id)}/deactivate`, portalToken, {});
    assert.strictEqual(deact1.status, 200, `first portal deactivate failed: ${deact1.status} ${deact1.text}`);

    const afterDeact1 = await client.portalGet('license', portalToken);
    assert.strictEqual(afterDeact1.status, 200);
    const summary1 = afterDeact1.json?.data ?? afterDeact1.json;
    const remainingActive = extractMachines(summary1).filter((m) => m.status === 'active' || !m.status);
    assert.strictEqual(remainingActive.length, 1, 'expected 1 active machine remaining after first deactivation');
    const licObj1 = summary1?.license ?? summary1;
    const quotaObj1 = summary1?.hwidResetQuota ?? summary1?.hwid_reset_quota ?? summary1?.quota ?? summary1?.policy;
    const resetsUsedAfter =
      pick(licObj1, 'hwid_resets_used', 'hwidResetsUsed') ??
      pick(quotaObj1, 'hwidResetsUsed', 'hwid_resets_used', 'used');
    assert.strictEqual(
      Number(resetsUsedAfter),
      1,
      `portal summary MUST increment hwid_resets_used to 1 after first self-deactivation (got ${JSON.stringify(resetsUsedAfter)} in ${afterDeact1.text})`,
    );

    // Immediate second self-deactivate within 24h cooldown MUST return 429 HWID_RESET_COOLDOWN
    const deact2 = await client.portalPost(`machines/${encodeURIComponent(machine2Id)}/deactivate`, portalToken, {});
    assert.strictEqual(
      deact2.status,
      429,
      `second deactivation within 24h cooldown MUST return 429, got ${deact2.status} ${deact2.text}`,
    );
    const errCode = deact2.json?.error?.code ?? deact2.json?.code;
    assert.strictEqual(errCode, 'HWID_RESET_COOLDOWN', `expected HWID_RESET_COOLDOWN code, got ${errCode}`);
  });

  await t.test('3. Portal offline-cert downloads valid Ed25519-signed & encrypted .lic', async () => {
    const certRes = await client.portalPost('offline-cert', portalToken, { licenseKey: lic1Key });
    assert.strictEqual(certRes.status, 200, `portal/offline-cert failed: ${certRes.status} ${certRes.text}`);

    const pemText = extractPem(certRes);
    assert.ok(typeof pemText === 'string' && pemText.includes('-----BEGIN '), 'portal/offline-cert must return PEM .lic');

    const payload = verifyAndDecryptOfflineCert({
      pemText,
      domain: detectPemDomain(pemText),
      jwks,
      licenseKey: lic1Key,
    });
    assert.ok(payload && typeof payload === 'object', 'portal offline .lic must verify and decrypt cleanly');
  });

  await t.test('4. Policy/license with protected: true blocks customer self-deactivation with 403', async () => {
    const protectedPolicy = await admin.createPolicy(product.id, {
      name: `PortalProtected-${uid('pol')}`,
      model: 'NODE_LOCKED',
      duration_seconds: 86_400 * 30,
      expiration_basis: 'FROM_CREATION',
      max_machines: 2,
      allow_offline: false,
      protected: true,
      max_hwid_resets: 5,
      hwid_reset_cooldown_hours: 0,
    });
    const protLic = await admin.createLicense({
      product_id: product.id,
      policy_id: protectedPolicy.id,
      protected: true,
    });
    const protKey = pick(protLic, 'key', 'licenseKey', 'license_key');
    assert.ok(protKey);

    const fp3 = makeFingerprint(`portal-m3-prot-${uid('f')}`);
    const act3 = await client.activate({
      product: product.slug,
      licenseKey: protKey,
      fingerprint: fp3,
      components: makeComponents(fp3),
      machineName: 'protected-host-3',
      platform: 'linux',
    });
    assert.strictEqual(act3.status, 200);

    const sess2Res = await client.portalSession({ licenseKey: protKey, product: product.slug });
    assert.strictEqual(sess2Res.status, 200);
    const portalToken2 = pick(sess2Res.json?.data ?? sess2Res.json, 'portalToken', 'portal_token', 'token');
    assert.ok(portalToken2);

    const lic2Res = await client.portalGet('license', portalToken2);
    assert.strictEqual(lic2Res.status, 200);
    const protMachines = extractMachines(lic2Res.json?.data ?? lic2Res.json);
    assert.ok(protMachines.length >= 1, 'protected license must have active machine m3');
    const m3Id = pick(protMachines[0], 'id', 'machine_id', 'machineId');
    assert.ok(m3Id, `protected license active machine must include an id, got ${JSON.stringify(protMachines[0])}`);

    const deniedDeact = await client.portalPost(`machines/${encodeURIComponent(m3Id)}/deactivate`, portalToken2, {});
    assert.strictEqual(
      deniedDeact.status,
      403,
      `protected:true license MUST reject portal self-deactivate with 403, got ${deniedDeact.status} ${deniedDeact.text}`,
    );

    const stillActiveRes = await client.portalGet('license', portalToken2);
    assert.strictEqual(stillActiveRes.status, 200);
    const stillActive = extractMachines(stillActiveRes.json?.data ?? stillActiveRes.json).filter(
      (m) => m.status === 'active' || !m.status,
    );
    assert.strictEqual(stillActive.length, 1, 'protected machine m3 must remain active after rejected deactivation');

    const deniedOffline = await client.portalPost('offline-cert', portalToken2, { licenseKey: protKey });
    assert.strictEqual(
      deniedOffline.status,
      403,
      `policy with allow_offline:false MUST reject portal offline-cert with 403, got ${deniedOffline.status} ${deniedOffline.text}`,
    );
  });
});
