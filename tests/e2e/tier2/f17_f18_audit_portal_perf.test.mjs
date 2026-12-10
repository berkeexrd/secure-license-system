import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, verify as cryptoVerify } from 'node:crypto';
import { readdirSync, existsSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { DatabaseSync } from 'node:sqlite';
import { getTestEnv, uid, makeFingerprint } from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import { AdminClient, ClientApi, rawRequest } from '../lib/http.mjs';
import {
  buildCanonicalSigningString,
  jwkToEd25519PublicKey,
  parseLicenseSignatureHeader,
  randomNonce,
  verifySignedResponse,
} from '../lib/crypto.mjs';

function extractKey(lic) {
  const key = lic?.licenseKey ?? lic?.license_key ?? lic?.key;
  assert.ok(typeof key === 'string' && key.length > 8, `Expected license key string, got: ${JSON.stringify(lic)}`);
  return key;
}

function extractLeaseToken(res) {
  const token =
    res.json?.data?.leaseToken ??
    res.json?.data?.lease_token ??
    res.json?.data?.lease?.token ??
    res.json?.leaseToken;
  assert.ok(typeof token === 'string' && token.length >= 16, `Expected leaseToken, got: ${res.text}`);
  return token;
}

function extractPortalToken(res) {
  const token = res.json?.data?.portalToken ?? res.json?.data?.portal_token ?? res.json?.data?.token ?? res.json?.portalToken;
  assert.ok(typeof token === 'string' && token.length >= 16, `Expected portalToken, got: ${res.text}`);
  return token;
}

function extractMachineId(res) {
  return res.json?.data?.machine?.id ?? res.json?.data?.machineId ?? res.json?.data?.machine_id ?? null;
}

function assertSqliteTriggerAbort(err) {
  assert.ok(err instanceof Error, `Expected Error instance from SQLite trigger abort, got ${typeof err}`);
  assert.strictEqual(
    err.code,
    'ERR_SQLITE_ERROR',
    `Expected ERR_SQLITE_ERROR from SQLite immutability trigger, got code=${err.code} message=${err.message}`,
  );
  assert.strictEqual(
    err.errcode,
    1811,
    `Expected SQLITE_CONSTRAINT_TRIGGER (errcode=1811) from BEFORE UPDATE/DELETE trigger, got errcode=${err.errcode} (${err.errstr}): ${err.message}`,
  );
  return true;
}

function extractSettingKeys(json) {
  const keys = new Set();
  const root = json?.data ?? json;
  const collect = (node) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) {
        if (item && typeof item === 'object') {
          const k = item.setting_key ?? item.settingKey ?? item.key ?? item.name;
          if (typeof k === 'string') keys.add(k.toLowerCase());
        }
      }
      return;
    }
    if (node.settings && typeof node.settings === 'object') {
      collect(node.settings);
    }
    if (Array.isArray(node.items)) {
      collect(node.items);
    }
    for (const k of Object.keys(node)) {
      if (k !== 'settings' && k !== 'items') keys.add(k.toLowerCase());
    }
  };
  collect(root);
  return keys;
}

function parsePrometheusMetric(text, metricName) {
  const re = new RegExp(
    `^${metricName}(?:\\{[^}]*\\})?[ \\t]+([+-]?(?:\\d+(?:\\.\\d*)?|\\.\\d+)(?:[eE][+-]?\\d+)?)(?:[ \\t]+\\d+)?[ \\t\\r]*$`,
    'm',
  );
  const m = re.exec(text);
  if (!m) return null;
  const val = Number(m[1]);
  return Number.isFinite(val) && val > 0 ? val : null;
}

async function readServerMemoryBytes(env, admin, preferredSource = null) {
  // 1. Primary source: GET /metrics with Bearer METRICS_TOKEN (Prometheus text)
  if (!preferredSource || preferredSource.startsWith('metrics:')) {
    const metricsRes = await rawRequest(env.baseUrl, 'GET', '/metrics', {
      headers: { authorization: `Bearer ${env.metricsToken}` },
    });
    if (metricsRes.status === 200 && typeof metricsRes.text === 'string') {
      const rss =
        parsePrometheusMetric(metricsRes.text, 'process_resident_memory_bytes') ??
        parsePrometheusMetric(metricsRes.text, '[a-z0-9_]*(?:resident_memory|memory_rss|rss)_bytes');
      if (rss !== null && (!preferredSource || preferredSource === 'metrics:rss')) {
        return { source: 'metrics:rss', bytes: rss };
      }
      const heap =
        parsePrometheusMetric(metricsRes.text, 'nodejs_heap_size_used_bytes') ??
        parsePrometheusMetric(metricsRes.text, '[a-z0-9_]*heap(?:_size)?_used_bytes');
      if (heap !== null && (!preferredSource || preferredSource === 'metrics:heap')) {
        return { source: 'metrics:heap', bytes: heap };
      }
    }
  }

  // 2. Fallback source: GET /api/v1/admin/dashboard/system-status memory stats
  const statusRes = await admin.get('/api/v1/admin/dashboard/system-status');
  if (statusRes.status === 200 && statusRes.json) {
    const d = statusRes.json?.data ?? statusRes.json;
    const byteCandidates = [
      ['system-status:memory.rss', d?.memory?.rss],
      ['system-status:memory.rssBytes', d?.memory?.rssBytes],
      ['system-status:memory.rss_bytes', d?.memory?.rss_bytes],
      ['system-status:memoryUsage.rss', d?.memoryUsage?.rss],
      ['system-status:process.memory.rss', d?.process?.memory?.rss],
      ['system-status:process.rss', d?.process?.rss],
      ['system-status:ram.rss', d?.ram?.rss],
      ['system-status:memory.heapUsed', d?.memory?.heapUsed],
      ['system-status:memory.heap_used', d?.memory?.heap_used],
      ['system-status:memoryUsage.heapUsed', d?.memoryUsage?.heapUsed],
      ['system-status:memory.usedBytes', d?.memory?.usedBytes],
      ['system-status:memory.used_bytes', d?.memory?.used_bytes],
      ['system-status:ram.usedBytes', d?.ram?.usedBytes],
      ['system-status:ram.used_bytes', d?.ram?.used_bytes],
    ];
    for (const [source, rawVal] of byteCandidates) {
      const num = Number(rawVal);
      if (Number.isFinite(num) && num > 0 && (!preferredSource || preferredSource === source)) {
        return { source, bytes: num };
      }
    }
    const mbCandidates = [
      ['system-status:memory.rssMb', d?.memory?.rssMb],
      ['system-status:memory.rss_mb', d?.memory?.rss_mb],
      ['system-status:memory.heapUsedMb', d?.memory?.heapUsedMb],
      ['system-status:memory.usedMb', d?.memory?.usedMb],
      ['system-status:ram.usedMb', d?.ram?.usedMb],
      ['system-status:ram.used_mb', d?.ram?.used_mb],
    ];
    for (const [source, rawVal] of mbCandidates) {
      const num = Number(rawVal);
      if (Number.isFinite(num) && num > 0 && (!preferredSource || preferredSource === source)) {
        return { source, bytes: num * 1024 * 1024 };
      }
    }
  }
  return null;
}

async function createAuthedClients() {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);
  const loginRes = await admin.login(env.admin.username, env.admin.password);
  assert.strictEqual(loginRes.status, 200, `Admin login failed: ${loginRes.text}`);
  const client = new ClientApi(env.baseUrl);
  return { env, admin, client };
}

test('T2-F17-01: SQLite BEFORE UPDATE and BEFORE DELETE immutability triggers abort direct mutations on audit_logs', async () => {
  const iso = await spawnIsolatedServer({ prefix: 'sls-t2-f17-trig-' });
  try {
    const admin = new AdminClient(iso.env.baseUrl);
    assert.strictEqual((await admin.login(iso.env.admin.username, iso.env.admin.password)).status, 200);
    await admin.createProduct();

    const db = new DatabaseSync(iso.env.dbPath);
    try {
      db.exec('PRAGMA busy_timeout = 5000;');
      const row = db.prepare('SELECT sequence, action FROM audit_logs ORDER BY sequence ASC LIMIT 1').get();
      assert.ok(row && Number(row.sequence) >= 1, 'Expected at least one audit_logs entry');

      assert.throws(
        () => db.prepare("UPDATE audit_logs SET action = 'tampered' WHERE sequence = ?").run(row.sequence),
        assertSqliteTriggerAbort,
        'BEFORE UPDATE trigger must abort direct UPDATE on audit_logs with SQLITE_CONSTRAINT_TRIGGER (1811)',
      );

      assert.throws(
        () => db.prepare('DELETE FROM audit_logs WHERE sequence = ?').run(row.sequence),
        assertSqliteTriggerAbort,
        'BEFORE DELETE trigger must abort direct DELETE on audit_logs with SQLITE_CONSTRAINT_TRIGGER (1811)',
      );

      const intact = db.prepare('SELECT action FROM audit_logs WHERE sequence = ?').get(row.sequence);
      assert.strictEqual(intact.action, row.action, 'audit_logs row must remain untouched after aborted mutation');
    } finally {
      db.close();
    }
  } finally {
    await iso.stop();
  }
});

test('T2-F17-02: Tampered audit hash chain pinpoints exact first_broken_sequence via GET /api/v1/admin/audit-logs/verify', async () => {
  const iso = await spawnIsolatedServer({ prefix: 'sls-t2-f17-chain-' });
  try {
    const admin = new AdminClient(iso.env.baseUrl);
    assert.strictEqual((await admin.login(iso.env.admin.username, iso.env.admin.password)).status, 200);

    // Generate >= 4 distinct audited admin actions so sequence 1..4+ exist.
    const p1 = await admin.createProduct();
    const pol = await admin.createPolicy(p1.id, { model: 'PERPETUAL' });
    const lic = await admin.createLicense({ product_id: p1.id, policy_id: pol.id });
    assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${lic.id}/suspend`, { reason: 'chain check' })).status, 200);

    // Baseline verification passes.
    const verifyBefore = await admin.get('/api/v1/admin/audit-logs/verify');
    assert.strictEqual(verifyBefore.status, 200, `Baseline audit verify failed: ${verifyBefore.text}`);
    const beforeData = verifyBefore.json?.data ?? verifyBefore.json;
    assert.strictEqual(beforeData.valid, true, `Baseline audit chain must verify valid: ${verifyBefore.text}`);

    // Drop BEFORE UPDATE trigger(s) on the isolated DB only and tamper sequence = 2!
    const db = new DatabaseSync(iso.env.dbPath);
    try {
      db.exec('PRAGMA busy_timeout = 5000;');
      const triggers = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_logs' AND UPPER(sql) LIKE '%UPDATE%'")
        .all();
      assert.ok(triggers.length >= 1, 'Expected BEFORE UPDATE trigger on audit_logs');
      for (const t of triggers) {
        const safeName = String(t.name).replace(/"/g, '""');
        db.exec(`DROP TRIGGER "${safeName}"`);
      }

      const row2 = db.prepare('SELECT sequence FROM audit_logs WHERE sequence = 2').get();
      assert.ok(row2, 'Expected audit_logs row with sequence = 2');
      db.prepare("UPDATE audit_logs SET action = 'FORGED_AUDIT_MUTATION' WHERE sequence = 2").run();
    } finally {
      db.close();
    }

    const verifyAfter = await admin.get('/api/v1/admin/audit-logs/verify');
    assert.strictEqual(verifyAfter.status, 200, `Tampered audit verify failed: ${verifyAfter.text}`);
    const afterData = verifyAfter.json?.data ?? verifyAfter.json;
    assert.strictEqual(afterData.valid, false, 'Tampered audit chain MUST report valid: false');
    const brokenSeq = afterData.first_broken_sequence ?? afterData.firstBrokenSequence;
    assert.strictEqual(
      Number(brokenSeq),
      2,
      `Expected exact first_broken_sequence === 2, got ${JSON.stringify(afterData)}`,
    );
  } finally {
    await iso.stop();
  }
});

test('T2-F17-03: PATCH /api/v1/admin/settings rejects secret key names (master_kek, token_secret, key_pepper, private_key)', async () => {
  const { admin } = await createAuthedClients();
  const forbiddenKeys = ['master_kek', 'token_secret', 'key_pepper', 'token_pepper', 'private_key', 'jwt_secret'];
  const marker = `attempt-secret-injection-${uid('sec')}`;

  // Inspect GET /api/v1/admin/settings shape first so we do not submit a bogus "settings" JSON key to a flat-map API.
  const initialSettings = await admin.get('/api/v1/admin/settings');
  assert.strictEqual(
    initialSettings.status,
    200,
    `GET /api/v1/admin/settings failed: ${initialSettings.status} ${initialSettings.text}`,
  );
  const initialData = initialSettings.json?.data;
  const usesNestedSettingsMap = Boolean(
    initialData &&
      typeof initialData === 'object' &&
      !Array.isArray(initialData) &&
      initialData.settings &&
      typeof initialData.settings === 'object' &&
      !Array.isArray(initialData.settings),
  );

  for (const keyName of forbiddenKeys) {
    const flatRes = await admin.patch('/api/v1/admin/settings', { [keyName]: marker });
    assert.ok(
      flatRes.status === 400 || flatRes.status === 403,
      `Expected 400/403 rejecting flat secret setting "${keyName}", got ${flatRes.status}: ${flatRes.text}`,
    );
    assert.strictEqual(flatRes.json?.success, false);

    if (usesNestedSettingsMap) {
      const nestedRes = await admin.patch('/api/v1/admin/settings', { settings: { [keyName]: marker } });
      assert.ok(
        nestedRes.status === 400 || nestedRes.status === 403,
        `Expected 400/403 rejecting nested secret setting "${keyName}", got ${nestedRes.status}: ${nestedRes.text}`,
      );
      assert.strictEqual(nestedRes.json?.success, false);
    }
  }

  const getSettings = await admin.get('/api/v1/admin/settings');
  assert.strictEqual(getSettings.status, 200);
  assert.ok(!getSettings.text.includes(marker), 'Rejected secret settings must never be persisted in system_settings');

  const persistedKeys = extractSettingKeys(getSettings.json);
  for (const keyName of forbiddenKeys) {
    assert.ok(
      !persistedKeys.has(keyName.toLowerCase()),
      `Forbidden secret key "${keyName}" must never appear in GET /api/v1/admin/settings`,
    );
    assert.ok(
      !new RegExp(`"(?:setting_key|settingKey|key)"\\s*:\\s*"${keyName}"|"${keyName}"\\s*:`, 'i').test(getSettings.text),
      `Forbidden secret key "${keyName}" must never be serialized in GET /api/v1/admin/settings`,
    );
  }
});

test('T2-F17-04: GET /api/v1/admin/dashboard/system-status never leaks secrets or internal filesystem paths', async () => {
  const { env, admin } = await createAuthedClients();
  const res = await admin.get('/api/v1/admin/dashboard/system-status');
  assert.strictEqual(res.status, 200, `GET /admin/dashboard/system-status failed: ${res.text}`);

  const forbiddenStrings = [
    env.masterKek,
    env.keyPepper,
    env.tokenPepper,
    env.metricsToken,
    env.admin.password,
    env.dbPath,
    env.keyPath,
    env.tempDir,
    '/home/',
  ];
  for (const secret of forbiddenStrings) {
    assert.ok(
      !res.text.includes(secret),
      `system-status response MUST NOT leak sensitive value/path "${secret.slice(0, 12)}..."`,
    );
  }
});

test('T2-F17-05: Customer Portal machine self-deactivate rejects protected:true (403) and rejects invalid portalToken (401)', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: 86400,
    max_machines: 1,
    protected: true,
    max_hwid_resets: 5,
    hwid_reset_cooldown_hours: 0,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);
  const fp = makeFingerprint(`portal-prot-${uid('f')}`);

  const act = await client.activate({ product: prod.slug, licenseKey: key, fingerprint: fp });
  assert.strictEqual(act.status, 200);
  const machineId = extractMachineId(act);
  assert.ok(machineId, `Expected machineId from activation: ${act.text}`);

  const pSess = await client.portalSession({ product: prod.slug, licenseKey: key });
  assert.strictEqual(pSess.status, 200);
  const pTok = extractPortalToken(pSess);

  // Protected license blocks customer self-deactivation with 403!
  const deactRes = await client.portalPost(`machines/${machineId}/deactivate`, pTok, {});
  assert.strictEqual(deactRes.status, 403, `Expected 403 for protected:true portal deactivate, got ${deactRes.status}: ${deactRes.text}`);

  // Machine MUST remain active.
  const portalLic = await client.portalGet('license', pTok);
  assert.strictEqual(portalLic.status, 200);
  const machines = portalLic.json?.data?.machines ?? [];
  assert.ok(
    machines.some((m) => m.id === machineId && m.status === 'active'),
    `Protected machine ${machineId} must remain active: ${portalLic.text}`,
  );

  // Forged and missing portalToken rejected with 401.
  const badTok = await client.portalGet('license', randomNonce(32));
  assert.strictEqual(badTok.status, 401, `Forged portalToken must return 401, got ${badTok.status}`);
  const noTok = await client.portalGet('license', '');
  assert.strictEqual(noTok.status, 401, `Missing portalToken must return 401, got ${noTok.status}`);
});

test('T2-F17-06: /metrics blocks unauthenticated/wrong-token callers (401/403) and /ready returns 503 when DB/signing keys degraded while /health stays 200', async () => {
  const { env } = await createAuthedClients();

  // 1. /metrics authentication gate on shared server
  const unauthMetrics = await rawRequest(env.baseUrl, 'GET', '/metrics');
  assert.ok([401, 403].includes(unauthMetrics.status), `Unauthenticated /metrics must return 401/403, got ${unauthMetrics.status}`);

  const badBearerMetrics = await rawRequest(env.baseUrl, 'GET', '/metrics', {
    headers: { authorization: 'Bearer wrong-metrics-token-00000' },
  });
  assert.ok([401, 403].includes(badBearerMetrics.status), `Invalid Bearer /metrics must return 401/403, got ${badBearerMetrics.status}`);

  // 2. Degraded readiness check on an isolated server: corrupt/drop signing_keys -> /ready returns 503 while /health stays 200!
  const iso = await spawnIsolatedServer({ prefix: 'sls-t2-f17-ready-' });
  try {
    const healthyReady = await rawRequest(iso.env.baseUrl, 'GET', '/ready');
    assert.strictEqual(healthyReady.status, 200);

    const db = new DatabaseSync(iso.env.dbPath);
    try {
      db.exec('PRAGMA busy_timeout = 5000;');
      db.exec('DROP TABLE signing_keys');
    } finally {
      db.close();
    }

    const degradedReady = await rawRequest(iso.env.baseUrl, 'GET', '/ready');
    assert.strictEqual(
      degradedReady.status,
      503,
      `Expected /ready to return 503 when signing_keys/DB degraded, got ${degradedReady.status}: ${degradedReady.text}`,
    );

    const healthCheck = await rawRequest(iso.env.baseUrl, 'GET', '/health');
    assert.strictEqual(healthCheck.status, 200, '/health (liveness, no DB call) must stay 200 while /ready is 503');
  } finally {
    await iso.stop();
  }
});

test('T2-F18-01: Revoking a hot-cached license invalidates LRU synchronously with zero stale cache window', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  // Warm the hot-path LRU validation cache with 5 consecutive hits.
  for (let i = 0; i < 5; i++) {
    const warm = await client.validate({ product: prod.slug, licenseKey: key });
    assert.strictEqual(warm.status, 200);
    assert.strictEqual(warm.json?.code, 'VALID');
  }

  // Revoke license and IMMEDIATELY validate on the very next tick (no sleep!).
  const revRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/revoke`, { reason: 'instant LRU eviction' });
  assert.strictEqual(revRes.status, 200);

  const immediate = await client.validate({ product: prod.slug, licenseKey: key });
  assert.ok(immediate.verified && immediate.verified.kid);
  assert.strictEqual(immediate.status, 403, `Hot cache must invalidate synchronously on revoke, got ${immediate.status}: ${immediate.text}`);
  assert.strictEqual(immediate.json?.valid, false);
  assert.strictEqual(immediate.json?.code, 'REVOKED');
});

test('T2-F18-02: Bounded pagination rejects or clamps limit > 100 and handles negative/non-numeric params without 500', async () => {
  const { admin } = await createAuthedClients();

  for (const endpoint of ['/api/v1/admin/licenses', '/api/v1/admin/audit-logs']) {
    const huge = await admin.get(endpoint, { query: { limit: 5000 } });
    assert.ok(huge.status === 400 || huge.status === 200, `Expected 400 or clamped 200 for limit=5000 on ${endpoint}, got ${huge.status}`);
    if (huge.status === 200) {
      const items = Array.isArray(huge.json?.data) ? huge.json.data : huge.json?.data?.items ?? [];
      assert.ok(items.length <= 100, `Clamped page items must be <= 100, got ${items.length}`);
      const reportedLimit = huge.json?.meta?.limit ?? huge.json?.data?.limit;
      assert.ok(
        reportedLimit !== undefined &&
          Number.isFinite(Number(reportedLimit)) &&
          Number(reportedLimit) >= 1 &&
          Number(reportedLimit) <= 100,
        `Expected clamped pagination limit (1..100) in meta.limit or data.limit on ${endpoint}, got ${JSON.stringify(reportedLimit)} (body=${huge.text.slice(0, 300)})`,
      );
    }

    const malformed = await admin.get(endpoint, { query: { page: -1, limit: 'abc' } });
    assert.ok(malformed.status === 400 || malformed.status === 200, `Expected clean 400 or defaulted 200 for bad pagination on ${endpoint}, got ${malformed.status}`);
    assert.ok(malformed.status < 500, `Bad pagination params must never trigger 500 on ${endpoint}`);
  }
});

test('T2-F18-03: Oversized JSON body (> 64 KiB) on hot validation path returns 413 without crashing server', async () => {
  const { env } = await createAuthedClients();
  const oversizedPayload = JSON.stringify({
    product: 'oversized-test',
    licenseKey: 'TEST-AAAAA-AAAAA-AAAAA-AAAAA-AA',
    padding: 'A'.repeat(131_072),
  });

  const res = await rawRequest(env.baseUrl, 'POST', '/api/v1/client/validate', {
    rawBody: oversizedPayload,
    headers: {
      'content-type': 'application/json',
      'x-request-nonce': randomNonce(24),
      'x-request-timestamp': String(Date.now()),
    },
  });
  assert.strictEqual(res.status, 413, `Expected 413 Payload Too Large for 128 KiB JSON on hot path, got ${res.status}: ${res.text.slice(0, 200)}`);

  const ready = await rawRequest(env.baseUrl, 'GET', '/ready');
  assert.strictEqual(ready.status, 200);
});

test('T2-F18-04: Vault upload exceeding MAX_UPLOAD_BYTES is rejected cleanly (413/400) with zero orphan files', async () => {
  const iso = await spawnIsolatedServer({
    prefix: 'sls-t2-f18-cap-',
    env: { MAX_UPLOAD_BYTES: '65536' },
  });
  try {
    const admin = new AdminClient(iso.env.baseUrl);
    assert.strictEqual((await admin.login(iso.env.admin.username, iso.env.admin.password)).status, 200);
    const prod = await admin.createProduct();

    const beforeFiles = existsSync(iso.env.vaultDir) ? readdirSync(iso.env.vaultDir) : [];
    const oversizedBuf = randomBytes(131_072); // 128 KiB > 64 KiB cap

    const upRes = await admin.uploadFile('/api/v1/admin/files/upload', {
      fields: { product_id: prod.id, fileid: uid('overcap'), version: '1.0.0' },
      filename: 'too-large.bin',
      content: oversizedBuf,
      contentType: 'application/octet-stream',
    });
    assert.ok(
      upRes.status === 413 || upRes.status === 400,
      `Expected 413/400 exceeding MAX_UPLOAD_BYTES=65536, got ${upRes.status}: ${upRes.text}`,
    );

    const ready = await rawRequest(iso.env.baseUrl, 'GET', '/ready');
    assert.strictEqual(ready.status, 200, 'Server must remain healthy after oversized upload rejection');

    const afterFiles = existsSync(iso.env.vaultDir) ? readdirSync(iso.env.vaultDir) : [];
    assert.strictEqual(
      afterFiles.length,
      beforeFiles.length,
      `Oversized upload must leave zero orphan files in VAULT_DIR (before=${beforeFiles.length}, after=${afterFiles.length})`,
    );
  } finally {
    await iso.stop();
  }
});

test('T2-F18-05: Multi-MB (12 MB) streaming vault upload and download verifies exact SHA-256 while keeping server responsive', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 1, lease_ttl_seconds: 60 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });

  const sizeBytes = 12 * 1024 * 1024;
  const payload = randomBytes(sizeBytes);
  const expectedSha = createHash('sha256').update(payload).digest('hex');
  const fileid = uid('stream12m');

  const memBefore = await readServerMemoryBytes(env, admin);
  assert.ok(
    memBefore !== null && Number.isFinite(memBefore.bytes) && memBefore.bytes > 0,
    'Expected server memory/RSS telemetry from GET /metrics (Bearer METRICS_TOKEN) or GET /api/v1/admin/dashboard/system-status',
  );

  const up = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: { product_id: prod.id, fileid, description: '12MB streaming integrity', version: '1.0.0' },
    filename: 'large-artifact.bin',
    content: payload,
    contentType: 'application/octet-stream',
    timeoutMs: 60_000,
  });
  assert.ok(up.status === 200 || up.status === 201, `12 MB upload failed: ${up.status} ${up.text}`);

  const act = await client.activate({ product: prod.slug, licenseKey: extractKey(lic), fingerprint: makeFingerprint(`s12-${uid('f')}`) });
  assert.strictEqual(act.status, 200);
  const leaseToken = extractLeaseToken(act);

  const ticketRes = await client.downloadTicket(fileid, { leaseToken });
  assert.strictEqual(ticketRes.status, 200);
  const ticket = ticketRes.json?.data?.ticket ?? ticketRes.json?.data?.token ?? ticketRes.json?.ticket;

  const [dl, health] = await Promise.all([
    client.downloadFile(fileid, ticket, { timeoutMs: 60_000 }),
    (async () => {
      const t0 = performance.now();
      const h = await rawRequest(env.baseUrl, 'GET', '/health');
      return { status: h.status, elapsedMs: performance.now() - t0 };
    })(),
  ]);

  assert.strictEqual(dl.status, 200);
  assert.strictEqual(dl.rawBody.byteLength, sizeBytes);
  assert.strictEqual(createHash('sha256').update(dl.rawBody).digest('hex'), expectedSha);
  assert.strictEqual(
    String(dl.headers.get('x-content-sha256') || '').toLowerCase(),
    expectedSha,
    `Expected X-Content-SHA256 header to equal ${expectedSha}, got ${dl.headers.get('x-content-sha256')}`,
  );

  assert.strictEqual(health.status, 200);
  assert.ok(health.elapsedMs < 200, `Expected /health to stay fast during 12 MB streaming, got ${health.elapsedMs.toFixed(1)}ms`);

  const memAfter = await readServerMemoryBytes(env, admin, memBefore.source);
  assert.ok(
    memAfter !== null && Number.isFinite(memAfter.bytes) && memAfter.bytes > 0,
    `Expected post-transfer memory telemetry from ${memBefore.source}`,
  );
  const growthBytes = memAfter.bytes - memBefore.bytes;
  const maxGrowthBytes = 128 * 1024 * 1024; // 128 MiB bounded delta across 12 MB streaming upload+download
  assert.ok(
    growthBytes < maxGrowthBytes,
    `Expected bounded server memory growth (< 128 MiB) during 12 MB streaming transfer (${memBefore.source}: before=${(memBefore.bytes / 1048576).toFixed(1)}MiB, after=${(memAfter.bytes / 1048576).toFixed(1)}MiB, delta=${(growthBytes / 1048576).toFixed(1)}MiB)`,
  );
});

test('T2-F18-06: Malformed Accept-Encoding headers on /health and /api/v1/client/validate are handled safely without 500 and remain Ed25519-signed', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  // 1. Malformed Accept-Encoding cannot negotiate compression -> MUST pass full ClientApi Ed25519 verification!
  const malformedEnc = 'bogus-enc, ;;;, gzip;q=notnum';
  const hMalformed = await rawRequest(env.baseUrl, 'GET', '/health', {
    headers: { 'accept-encoding': malformedEnc },
  });
  assert.strictEqual(hMalformed.status, 200, `Expected 200 on /health with Accept-Encoding "${malformedEnc}", got ${hMalformed.status}`);
  assert.strictEqual(hMalformed.json?.success, true);

  const vMalformed = await client.validate(
    { product: prod.slug, licenseKey: key },
    { headers: { 'accept-encoding': malformedEnc } },
  );
  assert.ok(
    vMalformed.verified && vMalformed.verified.kid,
    'Expected full Ed25519 signature verification on /client/validate with malformed Accept-Encoding',
  );
  assert.strictEqual(vMalformed.status, 200, `Expected 200 on /client/validate with Accept-Encoding "${malformedEnc}", got ${vMalformed.status}`);
  assert.strictEqual(vMalformed.json?.valid, true);
  assert.strictEqual(vMalformed.json?.code, 'VALID');

  // 2. Wildcard Accept-Encoding: '*' -> verify full Ed25519 + Digest when identity; verify all signing headers + canonical Ed25519 sig even if compressed!
  const hWild = await rawRequest(env.baseUrl, 'GET', '/health', {
    headers: { 'accept-encoding': '*' },
  });
  assert.strictEqual(hWild.status, 200, `Expected 200 on /health with Accept-Encoding "*", got ${hWild.status}`);
  assert.strictEqual(hWild.json?.success, true);

  const wildNonce = randomNonce(24);
  const vWild = await rawRequest(env.baseUrl, 'POST', '/api/v1/client/validate', {
    body: { product: prod.slug, licenseKey: key },
    headers: {
      'accept-encoding': '*',
      'x-request-nonce': wildNonce,
      'x-request-timestamp': String(Date.now()),
    },
  });
  assert.strictEqual(vWild.status, 200, `Expected 200 on /client/validate with Accept-Encoding "*", got ${vWild.status}`);
  assert.strictEqual(vWild.json?.valid, true);
  assert.strictEqual(vWild.json?.code, 'VALID');

  const contentEncoding = (vWild.headers.get('content-encoding') || '').trim().toLowerCase();
  let jwks = await client.fetchJwks();
  if (!contentEncoding || contentEncoding === 'identity') {
    let verified;
    try {
      verified = verifySignedResponse({
        method: 'POST',
        pathAndQuery: vWild.pathAndQuery,
        host: vWild.host,
        status: vWild.status,
        headers: vWild.headers,
        rawBody: vWild.rawBody,
        expectedNonce: wildNonce,
        jwks,
      });
    } catch (err) {
      if (err && err.code === 'UNKNOWN_KID') {
        jwks = await client.fetchJwks(true);
        verified = verifySignedResponse({
          method: 'POST',
          pathAndQuery: vWild.pathAndQuery,
          host: vWild.host,
          status: vWild.status,
          headers: vWild.headers,
          rawBody: vWild.rawBody,
          expectedNonce: wildNonce,
          jwks,
        });
      } else {
        throw err;
      }
    }
    assert.ok(verified && verified.kid, 'Expected valid Ed25519 signature verification on Accept-Encoding "*" identity response');
  } else {
    const dateHdr = vWild.headers.get('date');
    const serverTimeHdr = vWild.headers.get('x-server-time');
    const respNonceHdr = vWild.headers.get('x-response-nonce');
    const digestHdr = vWild.headers.get('digest');
    const sigHdr = vWild.headers.get('x-license-signature');

    assert.ok(dateHdr && Number.isFinite(Date.parse(dateHdr)), `Expected valid Date header on compressed response, got ${dateHdr}`);
    assert.ok(serverTimeHdr && /^\d+$/.test(serverTimeHdr), `Expected numeric X-Server-Time header, got ${serverTimeHdr}`);
    assert.strictEqual(respNonceHdr, wildNonce, `Expected X-Response-Nonce to echo request nonce on compressed response`);
    assert.ok(typeof digestHdr === 'string' && digestHdr.startsWith('sha-256='), `Expected sha-256 Digest header, got ${digestHdr}`);

    const parsedSig = parseLicenseSignatureHeader(sigHdr);
    assert.strictEqual(parsedSig.algorithm, 'ed25519', `Expected algorithm="ed25519", got ${parsedSig.algorithm}`);
    assert.strictEqual(
      parsedSig.headers,
      '(request-target) host date x-server-time x-response-nonce digest',
      `Unexpected covered headers list: ${parsedSig.headers}`,
    );
    const sigBytes = Buffer.from(parsedSig.signature, 'base64');
    assert.strictEqual(sigBytes.length, 64, `Expected 64-byte Ed25519 signature, got ${sigBytes.length}`);

    let jwk = jwks.keys.find((k) => k.kid === parsedSig.keyid && k.status !== 'revoked');
    if (!jwk) {
      jwks = await client.fetchJwks(true);
      jwk = jwks.keys.find((k) => k.kid === parsedSig.keyid && k.status !== 'revoked');
    }
    assert.ok(jwk, `Expected active/retiring JWK for kid "${parsedSig.keyid}"`);
    const canonical = buildCanonicalSigningString({
      method: 'POST',
      pathAndQuery: vWild.pathAndQuery,
      host: vWild.host,
      date: dateHdr,
      serverTime: serverTimeHdr,
      responseNonce: respNonceHdr,
      digest: digestHdr,
    });
    assert.strictEqual(
      cryptoVerify(null, Buffer.from(canonical, 'utf8'), jwkToEd25519PublicKey(jwk), sigBytes),
      true,
      'Expected valid Ed25519 signature over canonical headers on compressed Accept-Encoding "*" response',
    );
  }
});
