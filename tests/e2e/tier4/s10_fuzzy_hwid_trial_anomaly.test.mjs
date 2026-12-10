import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';

import { uid, makeFingerprint, makeComponents, sleep } from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';

function pick(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

function extractList(json) {
  const d = json?.data ?? json;
  if (Array.isArray(d)) return d;
  if (Array.isArray(d?.items)) return d.items;
  if (Array.isArray(d?.anomalies)) return d.anomalies;
  if (Array.isArray(d?.alerts)) return d.alerts;
  if (Array.isArray(d?.logs)) return d.logs;
  return [];
}

function parseMetadataObj(raw) {
  if (!raw) return null;
  if (typeof raw === 'object') return raw;
  if (typeof raw === 'string') {
    try {
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }
  return null;
}

function isDriftDetectedTrue(obj) {
  if (!obj || typeof obj !== 'object') return false;
  return obj.drift_detected === true || obj.driftDetected === true;
}

function isDriftDetectedExplicitlyFalse(obj) {
  if (!obj || typeof obj !== 'object') return false;
  return obj.drift_detected === false || obj.driftDetected === false;
}

test('T4-10: Multi-component FUZZY_MOST HWID drift, anti-trial-abuse (UNIQUE_PER_POLICY) & velocity anomaly detection/resolution', async (t) => {
  let isolated = null;

  try {
    isolated = await spawnIsolatedServer({
      prefix: 'sls-t4-s10-',
      env: {
        TRUST_PROXY: 'true',
        RATE_LIMIT_GLOBAL_RPM: '100000',
        RATE_LIMIT_VALIDATE_RPM: '100000',
      },
    });

    const admin = new AdminClient(isolated.env.baseUrl);
    const client = new ClientApi(isolated.env.baseUrl);

    const loginRes = await admin.login(isolated.env.admin.username, isolated.env.admin.password);
    assert.strictEqual(loginRes.status, 200, `isolated admin login failed: ${loginRes.text}`);
    await client.fetchJwks(true);

    const product = await admin.createProduct({
      description: 'Tier 4 Fuzzy HWID, Trial & Anomaly Product',
      enumeration_protection: 'STANDARD',
    });

    await t.test('Part A: FUZZY_MOST survives 1/5 component swap (+ drift_detected) & rejects 3/5 swap (403 FINGERPRINT_MISMATCH)', async () => {
      const fuzzyPolicy = await admin.createPolicy(product.id, {
        name: `FuzzyMost-${uid('pol')}`,
        model: 'NODE_LOCKED',
        duration_seconds: 86_400 * 30,
        expiration_basis: 'FROM_CREATION',
        max_machines: 1,
        hwid_matching_strategy: 'FUZZY_MOST',
      });
      const lic = await admin.createLicense({ product_id: product.id, policy_id: fuzzyPolicy.id });
      const licenseKey = pick(lic, 'key', 'licenseKey', 'license_key');
      const licenseId = pick(lic, 'id', 'license_id', 'licenseId');
      assert.ok(licenseKey && licenseId);

      const hwSeed = `fuzzy-workstation-${uid('hw')}`;
      const baseComponents = makeComponents(hwSeed);
      const baseFp = makeFingerprint(`${hwSeed}-v0`);

      const actRes = await client.activate({
        product: product.slug,
        licenseKey,
        fingerprint: baseFp,
        components: baseComponents,
        machineName: 'fuzzy-host-1',
        platform: 'linux',
      });
      assert.strictEqual(actRes.status, 200, `fuzzy activate failed: ${actRes.status} ${actRes.text}`);
      assert.strictEqual(actRes.json?.valid, true);
      assert.strictEqual(actRes.json?.code, 'VALID');
      assert.ok(actRes.verified?.kid);

      // Swap 1 of 5 components (mac replaced -> 4/5 match)
      const swap1Components = makeComponents(hwSeed, { mac: `replacement-nic-${uid('mac')}` });
      const swap1Fp = makeFingerprint(`${hwSeed}-swap1`);
      const valSwap1 = await client.validate({
        product: product.slug,
        licenseKey,
        fingerprint: swap1Fp,
        components: swap1Components,
      });
      assert.strictEqual(
        valSwap1.status,
        200,
        `1/5 component swap under FUZZY_MOST must pass 200 VALID, got ${valSwap1.status} ${valSwap1.text}`,
      );
      assert.strictEqual(valSwap1.json?.valid, true);
      assert.strictEqual(valSwap1.json?.code, 'VALID');
      assert.ok(valSwap1.verified?.kid);

      // Verify drift_detected === true in response OR recorded in audit/validation logs (explicitly rejecting false)
      const valData = valSwap1.json?.data ?? valSwap1.json;
      assert.strictEqual(
        isDriftDetectedExplicitlyFalse(valData) || isDriftDetectedExplicitlyFalse(valSwap1.json),
        false,
        `FUZZY_MOST 4/5 swap MUST NOT report drift_detected: false (${valSwap1.text})`,
      );
      let driftFound = isDriftDetectedTrue(valData) || isDriftDetectedTrue(valSwap1.json);

      if (!driftFound) {
        const auditRes = await admin.get('/api/v1/admin/audit-logs', { query: { limit: 100 } });
        assert.strictEqual(auditRes.status, 200);
        const auditEntries = extractList(auditRes.json);
        driftFound = auditEntries.some((entry) => {
          const action = String(pick(entry, 'action') ?? '').toLowerCase();
          const meta = parseMetadataObj(pick(entry, 'metadata_json', 'metadata'));
          if (isDriftDetectedExplicitlyFalse(meta)) return false;
          return action.includes('drift') || isDriftDetectedTrue(meta);
        });
      }

      if (!driftFound) {
        // Check read-only SQLite audit_logs and validation_logs on isolated DB (wait briefly for async batch flush)
        await sleep(600);
        const db = new DatabaseSync(isolated.env.dbPath, { readOnly: true });
        try {
          db.exec('PRAGMA busy_timeout = 5000;');
          const auditRows = db
            .prepare('SELECT action, metadata_json FROM audit_logs ORDER BY id DESC LIMIT 100')
            .all();
          const auditMatch = auditRows.some((row) => {
            const action = String(row?.action ?? '').toLowerCase();
            const meta = parseMetadataObj(row?.metadata_json);
            if (isDriftDetectedExplicitlyFalse(meta)) return false;
            return action.includes('drift') || isDriftDetectedTrue(meta);
          });
          const valMatch = db
            .prepare(
              "SELECT id FROM validation_logs WHERE license_id = ? AND lower(coalesce(code, '')) LIKE '%drift%' LIMIT 1",
            )
            .get(licenseId);
          if (auditMatch || valMatch) driftFound = true;
        } finally {
          db.close();
        }
      }
      assert.strictEqual(
        driftFound,
        true,
        'FUZZY_MOST 4/5 component swap MUST report/log drift_detected === true in response, audit_logs, or validation_logs',
      );

      // Swap 3 of 5 components (only 2/5 match -> violates FUZZY_MOST -> 403 FINGERPRINT_MISMATCH)
      const swap3Components = makeComponents(hwSeed, {
        cpu_id: `new-cpu-${uid('c')}`,
        motherboard: `new-mb-${uid('m')}`,
        disk: `new-disk-${uid('d')}`,
      });
      const swap3Fp = makeFingerprint(`${hwSeed}-swap3`);
      const valSwap3 = await client.validate({
        product: product.slug,
        licenseKey,
        fingerprint: swap3Fp,
        components: swap3Components,
      });
      assert.strictEqual(
        valSwap3.status,
        403,
        `3/5 component swap under FUZZY_MOST MUST fail 403, got ${valSwap3.status} ${valSwap3.text}`,
      );
      assert.strictEqual(valSwap3.json?.valid, false);
      assert.strictEqual(valSwap3.json?.code, 'FINGERPRINT_MISMATCH');
      assert.ok(valSwap3.verified?.kid);
    });

    await t.test('Part B: Anti-trial-abuse (UNIQUE_PER_POLICY) blocks 2nd trial key after OS reinstall (403 TRIAL_ALREADY_USED)', async () => {
      const trialPolicy = await admin.createPolicy(product.id, {
        name: `TrialUnique-${uid('pol')}`,
        model: 'TRIAL',
        duration_seconds: 604_800,
        expiration_basis: 'FROM_FIRST_ACTIVATION',
        max_machines: 1,
        hwid_matching_strategy: 'FUZZY_MOST',
        hwid_uniqueness_strategy: 'UNIQUE_PER_POLICY',
      });

      const tLic1 = await admin.createLicense({ product_id: product.id, policy_id: trialPolicy.id });
      const tLic2 = await admin.createLicense({ product_id: product.id, policy_id: trialPolicy.id });
      const trialKey1 = pick(tLic1, 'key', 'licenseKey', 'license_key');
      const trialKey2 = pick(tLic2, 'key', 'licenseKey', 'license_key');
      assert.ok(trialKey1 && trialKey2);

      const boxSeed = `trial-machine-${uid('box')}`;
      const compsBeforeReinstall = makeComponents(boxSeed);
      const fpBeforeReinstall = makeFingerprint(`${boxSeed}-os-v1`);

      const actTrial1 = await client.activate({
        product: product.slug,
        licenseKey: trialKey1,
        fingerprint: fpBeforeReinstall,
        components: compsBeforeReinstall,
        machineName: 'trial-box-os1',
        platform: 'linux',
      });
      assert.strictEqual(actTrial1.status, 200, `first trial activation failed: ${actTrial1.status} ${actTrial1.text}`);
      assert.strictEqual(actTrial1.json?.valid, true);
      assert.strictEqual(actTrial1.json?.code, 'VALID');

      // Simulate OS reinstall: mutate os_machine_id & top-level fingerprint while preserving 4 physical hardware hashes
      const compsAfterReinstall = makeComponents(boxSeed, {
        os_machine_id: `reinstalled-os-guid-${uid('os')}`,
      });
      const fpAfterReinstall = makeFingerprint(`${boxSeed}-os-v2-reinstalled`);

      const actTrial2 = await client.activate({
        product: product.slug,
        licenseKey: trialKey2,
        fingerprint: fpAfterReinstall,
        components: compsAfterReinstall,
        machineName: 'trial-box-os2',
        platform: 'linux',
      });
      assert.strictEqual(
        actTrial2.status,
        403,
        `repeat trial after OS reinstall MUST return 403 TRIAL_ALREADY_USED, got ${actTrial2.status} ${actTrial2.text}`,
      );
      assert.strictEqual(actTrial2.json?.valid, false);
      assert.strictEqual(actTrial2.json?.code, 'TRIAL_ALREADY_USED');
      assert.ok(actTrial2.verified?.kid);
    });

    await t.test('Part C: Velocity burst across 15 X-Forwarded-For IPs & HWIDs triggers anomaly alert & admin resolve', async () => {
      const velPolicy = await admin.createPolicy(product.id, {
        name: `VelocityPol-${uid('pol')}`,
        model: 'SUBSCRIPTION',
        duration_seconds: 86_400 * 30,
        expiration_basis: 'FROM_CREATION',
        max_machines: 20,
      });
      const velLic = await admin.createLicense({ product_id: product.id, policy_id: velPolicy.id });
      const velKey = pick(velLic, 'key', 'licenseKey', 'license_key');
      const velLicId = pick(velLic, 'id', 'license_id', 'licenseId');
      assert.ok(velKey && velLicId);

      // Fire 15 rapid requests from 15 distinct client IPs and 15 distinct fingerprints
      for (let i = 1; i <= 15; i += 1) {
        const spoofIp = `198.51.100.${i}`;
        const seed = `vel-client-${uid('v')}-${i}`;
        const res = await client.validate(
          {
            product: product.slug,
            licenseKey: velKey,
            fingerprint: makeFingerprint(seed),
            components: makeComponents(seed),
          },
          {
            headers: { 'x-forwarded-for': spoofIp },
          },
        );
        assert.ok(res.verified?.kid, `velocity request #${i} must be Ed25519 verified`);
      }

      // Poll GET /api/v1/admin/anomalies until IP_HOPPING or KEY_SHARING_SUSPECTED alert appears
      const pollDeadline = Date.now() + 6_000;
      let matchingAlert = null;
      while (Date.now() < pollDeadline) {
        const anomRes = await admin.get('/api/v1/admin/anomalies');
        assert.strictEqual(anomRes.status, 200, `GET /admin/anomalies failed: ${anomRes.status} ${anomRes.text}`);
        const alerts = extractList(anomRes.json);
        matchingAlert = alerts.find((a) => {
          const aLicId = pick(a, 'license_id', 'licenseId');
          const rule = String(pick(a, 'rule') ?? '');
          return (
            String(aLicId) === String(velLicId) &&
            (rule === 'IP_HOPPING' || rule === 'KEY_SHARING_SUSPECTED')
          );
        });
        if (matchingAlert) break;
        await sleep(250);
      }

      assert.ok(
        matchingAlert,
        `expected IP_HOPPING or KEY_SHARING_SUSPECTED anomaly alert for license ${velLicId}`,
      );
      assert.ok(
        ['low', 'medium', 'high', 'critical'].includes(String(matchingAlert.severity).toLowerCase()),
        `unexpected anomaly severity: ${matchingAlert.severity}`,
      );
      const actionTaken = pick(matchingAlert, 'action_taken', 'actionTaken');
      assert.ok(
        ['LOG_ONLY', 'FLAG_ALERT', 'AUTO_SUSPEND', 'AUTO_BAN'].includes(String(actionTaken)),
        `unexpected anomaly action_taken: ${actionTaken}`,
      );

      // Resolve anomaly alert via admin API
      const resolveRes = await admin.post(
        `/api/v1/admin/anomalies/${encodeURIComponent(matchingAlert.id)}/resolve`,
        { note: 'Verified velocity anomaly in E2E T4-10' },
      );
      assert.strictEqual(resolveRes.status, 200, `resolve anomaly failed: ${resolveRes.status} ${resolveRes.text}`);

      const afterResolve = await admin.get('/api/v1/admin/anomalies');
      assert.strictEqual(afterResolve.status, 200);
      const resolvedRow = extractList(afterResolve.json).find((a) => String(a.id) === String(matchingAlert.id));
      assert.ok(resolvedRow, 'resolved anomaly row must still exist');
      assert.ok(
        pick(resolvedRow, 'resolved_at', 'resolvedAt'),
        'resolved anomaly must have non-null resolved_at timestamp',
      );

      const auditAfterResolve = await admin.get('/api/v1/admin/audit-logs', { query: { limit: 100 } });
      assert.strictEqual(auditAfterResolve.status, 200);
      const resolveAuditEntries = extractList(auditAfterResolve.json);
      const targetAlertId = String(matchingAlert.id);
      const resolveEntry = resolveAuditEntries.find((entry) => {
        const action = String(pick(entry, 'action') ?? '').toLowerCase();
        const resourceId = String(pick(entry, 'resource_id', 'resourceId') ?? '');
        const resourceType = String(pick(entry, 'resource_type', 'resourceType') ?? '').toLowerCase();
        const metaText = JSON.stringify(pick(entry, 'metadata_json', 'metadata') ?? '');
        const hasResolve = action.includes('resolve');
        const matchesId = resourceId === targetAlertId || metaText.includes(targetAlertId);
        const matchesAnomaly = action.includes('anomal') || resourceType.includes('anomal');
        return hasResolve && (matchesId || matchesAnomaly);
      });
      assert.ok(
        resolveEntry,
        `anomaly resolution for alert "${targetAlertId}" MUST be recorded in audit_logs (inspected ${resolveAuditEntries.length} rows)`,
      );
    });
  } finally {
    if (isolated) await isolated.stop();
  }
});
