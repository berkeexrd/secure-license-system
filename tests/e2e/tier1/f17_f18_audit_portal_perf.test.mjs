import test from 'node:test';
import assert from 'node:assert/strict';
import { verify } from 'node:crypto';
import { open } from 'node:fs/promises';
import http from 'node:http';
import { gunzipSync } from 'node:zlib';
import { getTestEnv, uid, makeFingerprint, sleep } from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import {
  canonicalJson,
  jwkToEd25519PublicKey,
  verifyAndDecryptOfflineCert,
} from '../lib/crypto.mjs';
import { rawRequest, AdminClient, ClientApi } from '../lib/http.mjs';
import { TlsLicenseClient } from '../lib/tls-client.mjs';

async function loginAdmin(env) {
  const admin = new AdminClient(env.baseUrl);
  const res = await admin.login(env.admin.username, env.admin.password);
  assert.equal(res.status, 200, `Admin login failed: ${res.status} ${res.text}`);
  assert.ok(admin.csrfToken);
  return admin;
}

function getLicenseKey(lic) {
  const key = lic?.key ?? lic?.licenseKey ?? lic?.license_key;
  assert.equal(typeof key, 'string');
  assert.ok(key.length >= 16);
  return key;
}

function getList(res) {
  const data = res.json?.data ?? res.json;
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data?.rows)) return data.rows;
  if (Array.isArray(data?.logs)) return data.logs;
  return [];
}

function sumValidationChartCount(data) {
  if (!data || typeof data !== 'object') return 0;
  const list = Array.isArray(data)
    ? data
    : Array.isArray(data.points)
      ? data.points
      : Array.isArray(data.series)
        ? data.series
        : Array.isArray(data.buckets)
          ? data.buckets
          : Array.isArray(data.items)
            ? data.items
            : Array.isArray(data.rows)
              ? data.rows
              : null;
  if (list) {
    let sum = 0;
    for (const pt of list) {
      if (!pt || typeof pt !== 'object') continue;
      if (typeof pt.total === 'number') sum += pt.total;
      else if (typeof pt.count === 'number') sum += pt.count;
      else if (typeof pt.validations === 'number') sum += pt.validations;
      else if (typeof pt.valid === 'number') sum += pt.valid + (typeof pt.invalid === 'number' ? pt.invalid : 0);
      else if (typeof pt.value === 'number') sum += pt.value;
      else if (Array.isArray(pt.data)) {
        for (const v of pt.data) {
          if (typeof v === 'number') sum += v;
        }
      }
    }
    if (sum > 0) return sum;
  }
  if (typeof data.total === 'number') return data.total;
  if (typeof data.count === 'number') return data.count;
  return 0;
}

function extractPem(res) {
  const d = res.json?.data ?? res.json;
  const pem =
    (typeof res.text === 'string' && res.text.trim().startsWith('-----BEGIN ') ? res.text.trim() : null) ??
    d?.certificate ??
    d?.cert ??
    d?.pem ??
    d?.lic;
  assert.equal(typeof pem, 'string', `Expected PEM .lic in response: ${res.text}`);
  assert.ok(pem.includes('-----BEGIN '));
  return pem;
}

function rawHttpGet(baseUrl, reqPath, headers = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(reqPath, baseUrl);
    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port,
        path: `${url.pathname}${url.search}`,
        method: 'GET',
        headers,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            rawBody: Buffer.concat(chunks),
          });
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

// ============================================================================
// F17: Hash-Chained Audit Log, Analytics, SSE & Portal API (6 tests)
// ============================================================================

test('T1-F17-01: Admin, client, and TLS socket actions append monotonic hash-chained audit_logs entries', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);
  const jwks = await client.fetchJwks(true);

  // 1. Admin mutation
  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'FLOATING', max_machines: 3, lease_ttl_seconds: 300 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  // 2. Client HTTP activation
  const actRes = await client.activate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
  assert.equal(actRes.status, 200);

  // 3. TLS 1.3 socket auth
  const tlsClient = new TlsLicenseClient({ jwks });
  try {
    await tlsClient.connect({
      host: env.tlsHost,
      port: env.tlsPort,
      caCertPath: env.certPath,
      pinSpki: env.spkiSha256,
    });
    const authRes = await tlsClient.auth({
      product: prod.slug,
      licenseKey,
      fingerprint: makeFingerprint(),
    });
    assert.equal(authRes.type, 'AUTH_RESPONSE');
    assert.equal(
      authRes.payload?.valid ?? authRes.payload?.authenticated ?? authRes.payload?.success,
      true,
      `Expected explicit positive TLS AUTH_RESPONSE payload, got ${JSON.stringify(authRes.payload)}`,
    );
    assert.equal(authRes.payload?.error, undefined);
    assert.ok(
      typeof tlsClient.leaseToken === 'string' && tlsClient.leaseToken.length >= 16,
      'Expected lease_token on TLS AUTH_RESPONSE',
    );
    const logoutRes = await tlsClient.logout();
    assert.equal(logoutRes.type, 'LOGOUT_RESPONSE');
    assert.equal(
      logoutRes.payload?.valid ?? logoutRes.payload?.success ?? logoutRes.payload?.ok ?? logoutRes.payload?.logged_out,
      true,
      `Expected explicit positive TLS LOGOUT_RESPONSE payload, got ${JSON.stringify(logoutRes.payload)}`,
    );
    assert.equal(logoutRes.payload?.error, undefined);
  } finally {
    await tlsClient.close();
  }

  // 1. Unfiltered audit log page MUST have strictly contiguous sequences and unbroken hash-chain links
  const auditRes = await admin.get('/api/v1/admin/audit-logs', { query: { limit: 50 } });
  assert.equal(auditRes.status, 200);
  const rows = getList(auditRes);
  assert.ok(rows.length >= 3, `Expected >= 3 audit log rows, got ${rows.length}`);

  const sorted = [...rows].sort((a, b) => Number(a.sequence) - Number(b.sequence));
  for (let i = 0; i < sorted.length; i += 1) {
    const row = sorted[i];
    assert.ok(Number.isInteger(row.sequence) && row.sequence >= 1, `Invalid audit sequence: ${row.sequence}`);
    assert.match(String(row.entry_hash || ''), /^[a-f0-9]{64}$/i, `Invalid 64-hex entry_hash: ${row.entry_hash}`);
    if (i > 0) {
      const prev = sorted[i - 1];
      assert.equal(
        row.sequence,
        prev.sequence + 1,
        `Non-contiguous audit sequence gap: ${prev.sequence} -> ${row.sequence}`,
      );
      assert.equal(
        row.prev_hash,
        prev.entry_hash,
        `Broken hash chain link between sequence ${prev.sequence} and ${row.sequence}`,
      );
    }
  }

  // 2. Verify audit logs cover BOTH actor_type ('admin' and 'client') referencing prod.id & lic.id
  let matchingRows = [];
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const scopedRes = await admin.get('/api/v1/admin/audit-logs', {
      query: { product_id: prod.id, limit: 100 },
    });
    assert.equal(scopedRes.status, 200);
    const candidates = [...getList(scopedRes), ...rows];
    matchingRows = candidates.filter((r) => {
      const serialized = JSON.stringify(r);
      return (
        r.product_id === prod.id ||
        r.resource_id === prod.id ||
        r.resource_id === lic.id ||
        serialized.includes(prod.id) ||
        serialized.includes(lic.id)
      );
    });
    const actors = new Set(matchingRows.map((r) => r.actor_type));
    if (actors.has('admin') && actors.has('client')) break;
    await sleep(150);
  }
  const observedActors = new Set(matchingRows.map((r) => r.actor_type));
  assert.ok(
    matchingRows.some((r) => r.resource_id === prod.id || r.product_id === prod.id || JSON.stringify(r).includes(prod.id)),
    `Expected audit_logs entries referencing product ${prod.id}`,
  );
  assert.ok(
    matchingRows.some((r) => r.resource_id === lic.id || JSON.stringify(r).includes(lic.id)),
    `Expected audit_logs entries referencing license ${lic.id}`,
  );
  assert.ok(
    observedActors.has('admin'),
    `Expected actor_type === 'admin' in audit_logs for product ${prod.id}, observed: ${[...observedActors].join(', ')}`,
  );
  assert.ok(
    observedActors.has('client'),
    `Expected actor_type === 'client' in audit_logs for product ${prod.id}, observed: ${[...observedActors].join(', ')}`,
  );
});

test('T1-F17-02: Audit /verify passes, /checkpoint returns Ed25519-signed head hash, and /export returns JSONL bundle', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);
  const jwks = await client.fetchJwks(true);

  // Ensure at least one fresh admin audit row exists
  await admin.createProduct();

  const verifyRes = await admin.get('/api/v1/admin/audit-logs/verify');
  assert.equal(verifyRes.status, 200);
  const verifyData = verifyRes.json?.data ?? verifyRes.json;
  assert.equal(verifyData.valid, true, `Audit chain verification failed: ${verifyRes.text}`);

  const cpRes = await admin.post('/api/v1/admin/audit-logs/checkpoint', {});
  assert.ok(cpRes.status === 200 || cpRes.status === 201, `Checkpoint failed: ${cpRes.status} ${cpRes.text}`);
  const cp = cpRes.json?.data ?? cpRes.json;
  const upToSeq = cp.up_to_sequence ?? cp.upToSequence;
  const headHash = cp.head_hash ?? cp.headHash;
  assert.ok(Number.isInteger(upToSeq) && upToSeq >= 1);
  assert.match(String(headHash || ''), /^[a-f0-9]{64}$/i);
  assert.equal(typeof cp.kid, 'string');
  assert.equal(typeof cp.signature, 'string');

  const jwk = jwks.keys.find((k) => k.kid === cp.kid);
  assert.ok(jwk, `Checkpoint kid ${cp.kid} not found in JWKS`);
  const pubKey = jwkToEd25519PublicKey(jwk);
  const sigBytes = Buffer.from(cp.signature, 'base64');
  assert.equal(sigBytes.length, 64);

  const withoutSig = { ...cp };
  delete withoutSig.signature;
  const candidateMessages = [
    canonicalJson(withoutSig),
    canonicalJson({ up_to_sequence: upToSeq, head_hash: headHash, kid: cp.kid, created_at: cp.created_at }),
    canonicalJson({ up_to_sequence: upToSeq, head_hash: headHash }),
    canonicalJson({ upToSequence: upToSeq, headHash }),
    `${upToSeq}:${headHash}`,
    `audit-checkpoint:${upToSeq}:${headHash}`,
  ];
  const sigVerified = candidateMessages.some((msg) => verify(null, Buffer.from(msg, 'utf8'), pubKey, sigBytes));
  assert.equal(sigVerified, true, 'Audit checkpoint Ed25519 signature did not verify against server JWKS');

  const exportRes = await admin.get('/api/v1/admin/audit-logs/export');
  assert.equal(exportRes.status, 200);
  const lines = exportRes.text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  assert.ok(lines.length >= 1, 'Expected non-empty JSONL audit export');
  for (const line of lines.slice(0, 20)) {
    const parsed = JSON.parse(line);
    assert.ok(Number.isInteger(parsed.sequence), 'JSONL audit line missing integer sequence');
    assert.match(String(parsed.entry_hash || ''), /^[a-f0-9]{64}$/i);
  }
});

test('T1-F17-03: Dashboard /overview, /charts/:type?range=24h|7d|30d, and /system-status return real telemetry without secret leaks', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);

  const overview = await admin.get('/api/v1/admin/dashboard/overview');
  assert.equal(overview.status, 200);
  assert.equal(overview.json?.success, true);
  assert.ok(overview.json?.data && typeof overview.json.data === 'object');

  for (const chartType of ['validations', 'downloads', 'security', 'licenses']) {
    for (const range of ['24h', '7d', '30d']) {
      const res = await admin.get(`/api/v1/admin/dashboard/charts/${chartType}`, {
        query: { range },
      });
      assert.equal(res.status, 200, `Chart ${chartType}?range=${range} failed: ${res.status} ${res.text}`);
      assert.equal(res.json?.success, true);
      assert.ok(res.json?.data !== null && res.json?.data !== undefined);
    }
  }

  const sysRes = await admin.get('/api/v1/admin/dashboard/system-status');
  assert.equal(sysRes.status, 200);
  assert.equal(sysRes.json?.success, true);
  assert.ok(sysRes.json?.data && typeof sysRes.json.data === 'object');
  for (const secret of [env.masterKek, env.keyPepper, env.tokenPepper, env.metricsToken]) {
    assert.equal(sysRes.text.includes(secret), false, 'system-status MUST NEVER leak server secrets');
  }
});

test('T1-F17-04: Authenticated SSE /api/v1/admin/realtime/stream receives live event on license mutation', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const IGNORED_SSE_EVENTS = new Set(['heartbeat', 'ping', 'connected', 'ready', 'open', 'hello']);
  const ac = new AbortController();
  const timeout = setTimeout(() => ac.abort(), 10_000);
  let receivedEvent = null;
  let streamErr = null;
  let streamTask = null;
  let triggersStarted = false;

  try {
    streamTask = (async () => {
      for await (const evt of admin.openSse('/api/v1/admin/realtime/stream', { signal: ac.signal })) {
        const evtName = String(evt.event || '').trim().toLowerCase();
        if (evt.data === undefined || evt.data === '' || IGNORED_SSE_EVENTS.has(evtName)) {
          continue;
        }
        const payloadStr = typeof evt.data === 'string' ? evt.data : JSON.stringify(evt.data);
        const matchesThisFixture =
          payloadStr.includes(lic.id) || payloadStr.includes(prod.id) || payloadStr.includes(prod.slug);
        const matchesTriggeredAction =
          triggersStarted && (/validat|revok|license/i.test(evtName) || /validat|revok/i.test(payloadStr));
        if (matchesThisFixture || matchesTriggeredAction) {
          receivedEvent = evt;
          ac.abort();
          break;
        }
      }
    })().catch((err) => {
      streamErr = err;
    });

    // Give stream a short moment to subscribe before triggering live events
    await sleep(300);
    triggersStarted = true;

    const valRes = await client.validate({ product: prod.slug, licenseKey });
    assert.equal(valRes.status, 200, `SSE trigger validate failed: ${valRes.status} ${valRes.text}`);
    assert.equal(valRes.json?.valid, true);

    const revRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/revoke`, {
      reason: 'sse-live-event-test',
    });
    assert.equal(revRes.status, 200, `SSE trigger revoke failed: ${revRes.status} ${revRes.text}`);

    await streamTask;
  } finally {
    clearTimeout(timeout);
    ac.abort();
    if (streamTask) {
      await streamTask;
    }
  }

  if (streamErr) {
    throw streamErr;
  }
  assert.ok(receivedEvent, 'Expected live validation/revocation event on authenticated SSE stream within timeout');
  assert.equal(typeof receivedEvent.event, 'string');
  assert.ok(receivedEvent.event.length > 0);
  assert.equal(IGNORED_SSE_EVENTS.has(receivedEvent.event.trim().toLowerCase()), false);
  assert.ok(receivedEvent.data !== null && receivedEvent.data !== undefined);
});

test('T1-F17-05: system_settings CRUD persists dynamic setting and POST /api/v1/admin/backup exports encrypted backup', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);

  const beforeRes = await admin.get('/api/v1/admin/settings');
  assert.equal(beforeRes.status, 200);
  assert.equal(beforeRes.json?.success, true);

  const settingKey = 'e2e_maintenance_banner';
  const updatedVal = `Banner-${uid('cfg')}`;
  const rawBefore = beforeRes.json?.data;
  const origVal = Array.isArray(rawBefore)
    ? rawBefore.find((s) => s.setting_key === settingKey)?.setting_value ?? ''
    : rawBefore?.[settingKey] ?? '';

  try {
    const patchRes = await admin.patch('/api/v1/admin/settings', {
      [settingKey]: updatedVal,
    });
    assert.equal(patchRes.status, 200, `PATCH /settings failed: ${patchRes.status} ${patchRes.text}`);

    const afterRes = await admin.get('/api/v1/admin/settings');
    assert.equal(afterRes.status, 200);
    assert.ok(afterRes.text.includes(updatedVal), 'Updated system_setting must persist on subsequent GET');
  } finally {
    await admin.patch('/api/v1/admin/settings', {
      [settingKey]: origVal,
    });
  }

  const backupRes = await admin.post('/api/v1/admin/backup', {});
  assert.equal(backupRes.status, 200, `POST /backup failed: ${backupRes.status} ${backupRes.text}`);
  assert.ok(backupRes.rawBody.length >= 32, 'Expected non-empty backup payload');
  assert.notEqual(
    backupRes.rawBody.subarray(0, 16).toString('utf8'),
    'SQLite format 3\0',
    'Encrypted backup must never begin with plaintext SQLite header',
  );
});

test('T1-F17-06: Customer Portal full happy path (session -> license -> offline-cert -> machine deactivate)', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);
  const jwks = await client.fetchJwks(true);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    max_machines: 2,
    allow_offline: true,
    offline_cert_ttl_seconds: 86400,
    protected: false,
    max_hwid_resets: 3,
    hwid_reset_cooldown_hours: 0,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const fp = makeFingerprint();
  const actRes = await client.activate({ product: prod.slug, licenseKey, fingerprint: fp, machineName: 'portal-laptop' });
  assert.equal(actRes.status, 200);
  const machineId = actRes.json?.data?.machine?.id ?? actRes.json?.data?.machineId;
  assert.ok(machineId);

  const sessRes = await client.portalSession({ product: prod.slug, licenseKey });
  assert.equal(sessRes.status, 200, `Portal session failed: ${sessRes.status} ${sessRes.text}`);
  const portalToken = sessRes.json?.data?.portalToken ?? sessRes.json?.data?.token;
  assert.equal(typeof portalToken, 'string');
  assert.ok(portalToken.length >= 24);

  const licView = await client.portalGet('/license', portalToken);
  assert.equal(licView.status, 200);
  assert.equal(licView.text.includes(licenseKey), false, 'Portal license view must redact full plaintext key');
  const machines = licView.json?.data?.machines ?? [];
  assert.ok(machines.some((m) => m.id === machineId && m.status === 'active'), 'Active machine must appear in portal view');

  // Download offline .lic from portal and verify cryptographically
  const certRes = await client.portalPost('/offline-cert', portalToken, {
    licenseKey,
    fingerprint: fp,
  });
  assert.equal(certRes.status, 200, `Portal offline-cert failed: ${certRes.status} ${certRes.text}`);
  const pemText = extractPem(certRes);
  const domain = /-----BEGIN MACHINE /.test(pemText) ? 'machine' : 'license';
  const payload = verifyAndDecryptOfflineCert({ pemText, domain, jwks, licenseKey, fingerprint: fp });
  assert.equal(payload.license_id ?? payload.licenseId ?? payload.id, lic.id);

  // Self-deactivate machine via portal
  const deactRes = await client.portalPost(`/machines/${encodeURIComponent(machineId)}/deactivate`, portalToken, {});
  assert.equal(deactRes.status, 200);

  const licViewAfter = await client.portalGet('/license', portalToken);
  assert.equal(licViewAfter.status, 200);
  assert.ok(Array.isArray(licViewAfter.json?.data?.machines), 'Expected machines array in portal view after deactivate');
  const remainingActive = licViewAfter.json.data.machines.filter((m) => m.id === machineId && m.status === 'active');
  assert.equal(remainingActive.length, 0, 'Deactivated machine must no longer be active in portal view');
});

// ============================================================================
// F18: High-Performance Hot Path (<10ms p95) (6 tests)
// ============================================================================

test('T1-F18-01: GET /health responds <20ms, /ready verifies DB+keys, and /metrics authorizes METRICS_TOKEN', async () => {
  const env = getTestEnv();

  // Warm TCP/Fastify, then measure 20 /health samples and assert nearest-rank p95 < 20ms
  for (let i = 0; i < 3; i += 1) {
    await rawRequest(env.baseUrl, 'GET', '/health');
  }
  const healthSamples = [];
  for (let i = 0; i < 20; i += 1) {
    const health = await rawRequest(env.baseUrl, 'GET', '/health');
    assert.equal(health.status, 200);
    assert.equal(health.json?.success, true);
    assert.equal(health.json?.data?.status, 'ok');
    assert.equal(typeof health.json?.data?.uptimeSec, 'number');
    healthSamples.push(health.durationMs);
  }
  healthSamples.sort((a, b) => a - b);
  const healthP95 = healthSamples[Math.ceil(healthSamples.length * 0.95) - 1];
  assert.ok(healthP95 < 20, `Expected /health p95 < 20ms across 20 samples, got ${healthP95.toFixed(2)}ms`);

  const ready = await rawRequest(env.baseUrl, 'GET', '/ready');
  assert.equal(ready.status, 200);
  assert.equal(ready.json?.success, true);
  assert.ok(ready.json?.data?.activeKid, 'Expected activeKid in /ready payload');

  const metrics = await rawRequest(env.baseUrl, 'GET', '/metrics', {
    headers: { authorization: `Bearer ${env.metricsToken}` },
  });
  assert.equal(metrics.status, 200);
  assert.match(metrics.text, /#\s*(HELP|TYPE)\s+/m, 'Expected Prometheus text format from /metrics');
});

test('T1-F18-02: Warmed cached POST /api/v1/client/validate sustains p95 < 10 ms with full Ed25519 verification', async () => {
  const srv = await spawnIsolatedServer({ prefix: 'sls-e2e-f18-perf-' });
  try {
    const admin = await loginAdmin(srv.env);
    const client = new ClientApi(srv.env.baseUrl);

    const prod = await admin.createProduct();
    const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
    const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
    const licenseKey = getLicenseKey(lic);

    // Warm LRU hot cache and JWKS
    await client.fetchJwks(true);
    for (let i = 0; i < 15; i += 1) {
      const w = await client.validate({ product: prod.slug, licenseKey });
      assert.equal(w.status, 200);
      assert.equal(w.json?.valid, true);
    }

    const samples = [];
    for (let i = 0; i < 100; i += 1) {
      const res = await client.validate({ product: prod.slug, licenseKey });
      assert.equal(res.status, 200);
      assert.equal(res.json?.valid, true);
      assert.equal(res.json?.code, 'VALID');
      assert.ok(res.verified?.kid);
      samples.push(res.durationMs);
    }

    samples.sort((a, b) => a - b);
    const p95 = samples[Math.ceil(samples.length * 0.95) - 1];
    assert.ok(p95 < 10, `Cached validate p95 (${p95.toFixed(2)}ms) exceeded 10ms SLA target`);
  } finally {
    await srv.stop();
  }
});

test('T1-F18-03: Client validation responses include valid numeric X-Response-Time header', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const res = await client.validate({ product: prod.slug, licenseKey });
  assert.equal(res.status, 200);
  const rtHeader = res.headers.get('x-response-time');
  assert.ok(rtHeader, 'Missing X-Response-Time header');
  const match = /^(\d+(?:\.\d+)?)\s*ms$/i.exec(rtHeader.trim());
  assert.ok(match, `X-Response-Time header (${rtHeader}) must match "<float>ms"`);
  assert.ok(Number(match[1]) >= 0);
});

test('T1-F18-04: Gzip compression activates for payloads >1024B and is skipped for tiny responses', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const bulk = await admin.post('/api/v1/admin/licenses/bulk', {
    product_id: prod.id,
    policy_id: policy.id,
    count: 40,
    format: 'json',
  });
  assert.ok(bulk.status === 201 || bulk.status === 200);

  // Large response (>1024B) requested with Accept-Encoding: gzip via raw node:http
  const largeRes = await rawHttpGet(
    env.baseUrl,
    `/api/v1/admin/licenses?product_id=${encodeURIComponent(prod.id)}&limit=50`,
    {
      cookie: admin.getCookieHeader(),
      'accept-encoding': 'gzip',
    },
  );
  assert.equal(largeRes.status, 200);
  assert.equal(largeRes.headers['content-encoding'], 'gzip', 'Expected gzip Content-Encoding on >1024B payload');
  const inflated = gunzipSync(largeRes.rawBody);
  assert.ok(inflated.length > 1024, `Expected inflated payload >1024B, got ${inflated.length}B`);
  assert.ok(largeRes.rawBody.length < inflated.length, 'Compressed wire payload must be smaller than inflated body');
  const parsed = JSON.parse(inflated.toString('utf8'));
  assert.equal(parsed.success, true);

  // Tiny response (<200B) MUST skip compression
  const tinyRes = await rawHttpGet(env.baseUrl, '/health', {
    'accept-encoding': 'gzip',
  });
  assert.equal(tinyRes.status, 200);
  assert.equal(tinyRes.headers['content-encoding'], undefined, 'Tiny <1024B payload must not be gzip-compressed');
});

test('T1-F18-05: SQLite database operates in WAL journal mode (verified via SQLite file header bytes 18-19)', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);

  const fh = await open(env.dbPath, 'r');
  try {
    const header = Buffer.alloc(100);
    const { bytesRead } = await fh.read(header, 0, 100, 0);
    assert.equal(bytesRead, 100);
    assert.equal(header.subarray(0, 16).toString('utf8'), 'SQLite format 3\0');
    // Per SQLite file format specification, bytes 18 (write version) and 19 (read version) equal 2 in WAL mode
    assert.equal(header[18], 2, `Expected SQLite WAL format write version 2, got ${header[18]}`);
    assert.equal(header[19], 2, `Expected SQLite WAL format read version 2, got ${header[19]}`);
  } finally {
    await fh.close();
  }

  const sysRes = await admin.get('/api/v1/admin/dashboard/system-status');
  assert.equal(sysRes.status, 200);
  assert.equal(sysRes.json?.success, true);
});

test('T1-F18-06: Concurrent hot-path reads run non-blocking alongside async telemetry batch logging', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  await client.fetchJwks(true);

  const results = await Promise.all(
    Array.from({ length: 30 }, () => client.validate({ product: prod.slug, licenseKey })),
  );
  for (const res of results) {
    assert.equal(res.status, 200);
    assert.equal(res.json?.valid, true);
    assert.equal(res.json?.code, 'VALID');
    assert.ok(res.verified?.kid);
  }

  // Confirm async telemetry batch writer flushes cleanly with non-empty validation count (>= 30)
  let chartRes = null;
  let totalValidations = 0;
  for (let attempt = 0; attempt < 12; attempt += 1) {
    chartRes = await admin.get('/api/v1/admin/dashboard/charts/validations', {
      query: { range: '24h' },
    });
    assert.equal(chartRes.status, 200);
    assert.equal(chartRes.json?.success, true);
    totalValidations = sumValidationChartCount(chartRes.json?.data);
    if (totalValidations >= 30) break;
    await sleep(200);
  }
  assert.ok(
    totalValidations >= 30,
    `Expected validation telemetry count >= 30 after 30 concurrent validates, got ${totalValidations}: ${chartRes?.text}`,
  );
});
