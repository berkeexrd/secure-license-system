import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, verify as cryptoVerify } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { DatabaseSync } from 'node:sqlite';
import { getTestEnv, uid, makeFingerprint, makeComponents, sleep } from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import { AdminClient, ClientApi, rawRequest } from '../lib/http.mjs';
import {
  canonicalJson,
  computeJwkThumbprint,
  constantTimeEqual,
  jwkToEd25519PublicKey,
  randomNonce,
} from '../lib/crypto.mjs';
import { TlsLicenseClient, encodeFrame } from '../lib/tls-client.mjs';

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

const SESSION_BUCKET_KEYS = [
  'tls',
  'tlsSessions',
  'tls_sessions',
  'liveSockets',
  'live_sockets',
  'sockets',
  'socketSessions',
  'socket_sessions',
  'tlsClients',
  'tls_clients',
  'leases',
  'httpLeases',
  'http_leases',
  'adminSessions',
  'admin_sessions',
  'sessions',
  'items',
  'rows',
];

function extractAllSessions(res) {
  const d = res?.json?.data ?? res?.json;
  if (Array.isArray(d)) return d;
  if (!d || typeof d !== 'object') return [];
  const combined = [];
  for (const key of SESSION_BUCKET_KEYS) {
    if (Array.isArray(d[key])) {
      combined.push(...d[key]);
    }
  }
  return combined;
}

async function findAdminSession(admin, predicate) {
  const MAX_PAGES = 50;
  const seenKeys = new Set();
  let page = 1;
  let totalPages = 1;
  let lastRes = null;

  do {
    const sessRes = await admin.get('/api/v1/admin/sessions', { query: { page, limit: 100 } });
    lastRes = sessRes;
    assert.strictEqual(sessRes.status, 200, `GET /api/v1/admin/sessions?page=${page}&limit=100 failed: ${sessRes.text}`);
    const sessions = extractAllSessions(sessRes);
    const match = sessions.find(predicate);
    if (match) return { session: match, lastRes };

    let addedNew = false;
    for (const s of sessions) {
      const sid = s?.id ?? s?.session_id ?? s?.sessionId ?? s?.lease_id ?? s?.leaseId ?? JSON.stringify(s);
      if (sid && !seenKeys.has(sid)) {
        seenKeys.add(sid);
        addedNew = true;
      }
    }

    const meta = sessRes.json?.meta ?? sessRes.json?.data?.meta;
    if (typeof meta?.totalPages === 'number' && meta.totalPages >= 1) {
      totalPages = Math.min(meta.totalPages, MAX_PAGES);
    } else if (typeof meta?.total === 'number' && typeof meta?.limit === 'number' && meta.limit > 0) {
      totalPages = Math.min(Math.ceil(meta.total / meta.limit), MAX_PAGES);
    } else if (sessions.length === 0 || !addedNew) {
      break;
    } else {
      totalPages = Math.min(page + 1, MAX_PAGES);
    }
    if (!addedNew && page > 1) break;
    page += 1;
  } while (page <= totalPages);

  return { session: null, lastRes };
}

async function createAuthedClients(baseUrlOverride = null, adminCreds = null) {
  const env = getTestEnv();
  const baseUrl = baseUrlOverride || env.baseUrl;
  const creds = adminCreds || env.admin;
  const admin = new AdminClient(baseUrl);
  const loginRes = await admin.login(creds.username, creds.password);
  assert.strictEqual(loginRes.status, 200, `Admin login failed: ${loginRes.text}`);
  const client = new ClientApi(baseUrl);
  return { env, admin, client };
}

const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const TLS_SOCKET_CLOSE_RE = /closed|reset|destroy|eof|ECONNRESET|EPIPE|end/i;
const TLS_TIMEOUT_RE = /timed out/i;

function isTlsSocketCloseError(err) {
  if (!(err instanceof Error)) return false;
  const combined = `${err.message || ''} ${err.code || ''}`;
  return TLS_SOCKET_CLOSE_RE.test(combined) && !TLS_TIMEOUT_RE.test(err.message || '');
}

function verifyTlsServerFrameSignature(frame, jwks, { required = true, label = 'TLS frame' } = {}) {
  assert.ok(frame && typeof frame === 'object', `${label}: Server frame must be a JSON object`);
  if (!frame.signature) {
    if (required) {
      assert.fail(`${label}: Missing Ed25519 signature on server frame "${frame.type}"`);
    }
    return false;
  }
  const keys = Array.isArray(jwks) ? jwks : jwks?.keys;
  assert.ok(Array.isArray(keys) && keys.length > 0, `${label}: JWKS must contain keys for TLS frame verification`);
  assert.ok(
    typeof frame.kid === 'string' && frame.kid.length > 0,
    `${label}: Missing kid on signed TLS server frame "${frame.type}"`,
  );
  assert.ok(
    typeof frame.signature === 'string' && STRICT_BASE64_RE.test(frame.signature),
    `${label}: Malformed base64 signature on TLS server frame "${frame.type}"`,
  );

  const sigBytes = Buffer.from(frame.signature, 'base64');
  assert.strictEqual(sigBytes.length, 64, `${label}: Ed25519 signature on "${frame.type}" must be 64 bytes`);
  assert.strictEqual(
    sigBytes.toString('base64'),
    frame.signature,
    `${label}: Non-canonical base64 signature on "${frame.type}"`,
  );

  const jwk = keys.find((entry) => entry && entry.kid === frame.kid);
  assert.ok(jwk, `${label}: TLS frame kid "${frame.kid}" not found in JWKS`);
  assert.notStrictEqual(jwk.status, 'revoked', `${label}: TLS frame kid "${frame.kid}" is revoked in JWKS`);
  const thumb = computeJwkThumbprint(jwk);
  assert.strictEqual(
    constantTimeEqual(thumb, jwk.kid),
    true,
    `${label}: TLS JWK kid "${jwk.kid}" failed RFC 7638 thumbprint check`,
  );

  const pubKey = jwkToEd25519PublicKey(jwk);
  const { signature: _sig, ...unsigned } = frame;
  const canonical = canonicalJson(unsigned);
  const ok = cryptoVerify(null, Buffer.from(canonical, 'utf8'), pubKey, sigBytes);
  assert.strictEqual(
    ok,
    true,
    `${label}: Ed25519 signature verification failed on TLS server frame "${frame.type}" (kid="${frame.kid}")`,
  );
  return true;
}

async function assertTlsFrameRejected(tlsClient, label, jwks, timeoutMs = 3000) {
  let frame = null;
  let disconnectErr = null;
  try {
    frame = await tlsClient.nextFrame(timeoutMs);
  } catch (err) {
    disconnectErr = err;
  }

  if (disconnectErr) {
    const errMsg = String(disconnectErr.message || disconnectErr);
    const errCombined = `${errMsg} ${disconnectErr.code || ''}`;
    assert.doesNotMatch(
      errMsg,
      TLS_TIMEOUT_RE,
      `${label}: TLS server timed out instead of rejecting with ERROR or closing socket (${errMsg})`,
    );
    assert.match(
      errCombined,
      TLS_SOCKET_CLOSE_RE,
      `${label}: Expected TLS socket close/reset error, got: ${errCombined}`,
    );
    return null;
  }

  assert.strictEqual(
    frame?.type,
    'ERROR',
    `${label}: Expected ERROR frame or socket close, got ${frame?.type} (${JSON.stringify(frame)})`,
  );
  if (frame.signature) {
    verifyTlsServerFrameSignature(frame, jwks, { required: true, label: `${label} ERROR frame` });
  }
  return frame;
}

test('T2-F13-01: Multi-dimensional product-scoped blacklists (ip, cidr, hwid, component_hash, key_prefix) return 403 BLACKLISTED', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const seed = `bl-multi-${uid('s')}`;
  const fp = makeFingerprint(seed);
  const components = makeComponents(seed);

  const dimensions = [
    { type: 'ip', value: '127.0.0.1' },
    { type: 'cidr', value: '127.0.0.0/24' },
    { type: 'hwid', value: fp },
    { type: 'component_hash', value: components[0].hash },
    { type: 'key_prefix', value: prod.key_prefix },
  ];

  // Test each blacklist dimension strictly scoped to this dedicated product (NEVER global 127.0.0.1!).
  for (const dim of dimensions) {
    const createRes = await admin.post('/api/v1/admin/blacklists', {
      product_id: prod.id,
      type: dim.type,
      value: dim.value,
      reason: `T2-F13-01 ${dim.type}`,
    });
    assert.ok(
      createRes.status === 200 || createRes.status === 201,
      `Create ${dim.type} blacklist failed: ${createRes.status} ${createRes.text}`,
    );
    const blId = createRes.json?.data?.id ?? createRes.json?.id;
    assert.ok(blId, `Expected blacklist entry id for ${dim.type}`);

    try {
      const blocked = await client.validate({
        product: prod.slug,
        licenseKey: key,
        fingerprint: fp,
        components,
      });
      assert.ok(blocked.verified && blocked.verified.kid, `BLACKLISTED (${dim.type}) must be Ed25519-signed`);
      assert.strictEqual(blocked.status, 403, `Expected 403 for ${dim.type} blacklist, got ${blocked.status}: ${blocked.text}`);
      assert.strictEqual(blocked.json?.valid, false);
      assert.strictEqual(blocked.json?.code, 'BLACKLISTED');
    } finally {
      const delRes = await admin.delete(`/api/v1/admin/blacklists/${blId}`);
      assert.ok(delRes.status === 200 || delRes.status === 204, `Delete ${dim.type} blacklist failed: ${delRes.text}`);
    }

    const restored = await client.validate({
      product: prod.slug,
      licenseKey: key,
      fingerprint: fp,
      components,
    });
    assert.strictEqual(restored.status, 200, `Expected 200 after removing ${dim.type} blacklist, got ${restored.status}: ${restored.text}`);
    assert.strictEqual(restored.json?.code, 'VALID');
  }
});

test('T2-F13-02: Expired TTL blacklist entry stops blocking automatically after expires_at elapses', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);
  const fp = makeFingerprint(`bl-ttl-${uid('f')}`);

  const createRes = await admin.post('/api/v1/admin/blacklists', {
    product_id: prod.id,
    type: 'hwid',
    value: fp,
    reason: 'short TTL blacklist',
    expires_at: new Date(Date.now() + 1500).toISOString(),
  });
  assert.ok(createRes.status === 200 || createRes.status === 201, `Create TTL blacklist failed: ${createRes.text}`);

  const blocked = await client.validate({ product: prod.slug, licenseKey: key, fingerprint: fp });
  assert.ok(blocked.verified && blocked.verified.kid);
  assert.strictEqual(blocked.status, 403);
  assert.strictEqual(blocked.json?.code, 'BLACKLISTED');

  await sleep(2100);

  const allowed = await client.validate({ product: prod.slug, licenseKey: key, fingerprint: fp });
  assert.ok(allowed.verified && allowed.verified.kid);
  assert.strictEqual(allowed.status, 200, `Expired TTL blacklist must stop blocking, got ${allowed.status}: ${allowed.text}`);
  assert.strictEqual(allowed.json?.valid, true);
  assert.strictEqual(allowed.json?.code, 'VALID');
});

test('T2-F13-03: Product-A scoped blacklist does NOT block identical HWID on Product-B', async () => {
  const { admin, client } = await createAuthedClients();
  const prodA = await admin.createProduct();
  const polA = await admin.createPolicy(prodA.id, { model: 'PERPETUAL' });
  const licA = await admin.createLicense({ product_id: prodA.id, policy_id: polA.id });

  const prodB = await admin.createProduct();
  const polB = await admin.createPolicy(prodB.id, { model: 'PERPETUAL' });
  const licB = await admin.createLicense({ product_id: prodB.id, policy_id: polB.id });

  const sharedFp = makeFingerprint(`bl-scope-${uid('f')}`);
  const blRes = await admin.post('/api/v1/admin/blacklists', {
    product_id: prodA.id,
    type: 'hwid',
    value: sharedFp,
    reason: 'Product A only',
  });
  assert.ok(blRes.status === 200 || blRes.status === 201);

  const resA = await client.validate({ product: prodA.slug, licenseKey: extractKey(licA), fingerprint: sharedFp });
  assert.ok(resA.verified && resA.verified.kid);
  assert.strictEqual(resA.status, 403);
  assert.strictEqual(resA.json?.code, 'BLACKLISTED');

  const resB = await client.validate({ product: prodB.slug, licenseKey: extractKey(licB), fingerprint: sharedFp });
  assert.ok(resB.verified && resB.verified.kid);
  assert.strictEqual(resB.status, 200);
  assert.strictEqual(resB.json?.valid, true);
  assert.strictEqual(resB.json?.code, 'VALID');
});

test('T2-F13-04: Rate limit returns 429 RATE_LIMITED with Retry-After and NEVER deducts usage quota', async () => {
  const iso = await spawnIsolatedServer({
    prefix: 'sls-t2-f13-rl-',
    env: {
      RATE_LIMIT_ENABLED: 'true',
      RATE_LIMIT_VALIDATE_RPM: '3',
      RATE_LIMIT_GLOBAL_RPM: '100',
    },
  });
  try {
    const admin = new AdminClient(iso.env.baseUrl);
    assert.strictEqual((await admin.login(iso.env.admin.username, iso.env.admin.password)).status, 200);
    const client = new ClientApi(iso.env.baseUrl);

    const prod = await admin.createProduct();
    const pol = await admin.createPolicy(prod.id, { model: 'METERED', duration_seconds: 86400, max_uses: 10 });
    const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
    const key = extractKey(lic);

    let okCount = 0;
    let limitedCount = 0;
    for (let i = 0; i < 6; i++) {
      const res = await client.validate({ product: prod.slug, licenseKey: key, incrementUsage: 1 });
      assert.ok(res.verified && res.verified.kid, `Validate #${i + 1} response must be Ed25519-signed`);
      if (res.status === 200) {
        assert.strictEqual(res.json?.code, 'VALID');
        okCount += 1;
      } else {
        assert.strictEqual(res.status, 429, `Expected 429 RATE_LIMITED on burst #${i + 1}, got ${res.status}: ${res.text}`);
        assert.strictEqual(res.json?.valid, false);
        assert.strictEqual(res.json?.code, 'RATE_LIMITED');
        const retryAfter = res.headers.get('retry-after');
        assert.ok(retryAfter && Number(retryAfter) > 0, `Expected positive Retry-After header on 429, got: ${retryAfter}`);
        limitedCount += 1;
      }
    }

    assert.strictEqual(okCount, 3, `Expected exactly 3 allowed validates under RPM=3, got ${okCount}`);
    assert.strictEqual(limitedCount, 3, `Expected exactly 3 rate-limited validates, got ${limitedCount}`);

    // Verify zero usage quota was deducted by the 3 rate-limited 429 calls!
    const getLic = await admin.get(`/api/v1/admin/licenses/${lic.id}`);
    assert.strictEqual(getLic.status, 200);
    assert.strictEqual(Number(getLic.json?.data?.uses ?? -1), 3, 'Rate-limited 429 requests must deduct 0 usage quota');
  } finally {
    await iso.stop();
  }
});

test('T2-F13-05: Banning a user immediately kills active HTTP lease and live TLS session via RevocationBus', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 4,
    lease_ttl_seconds: 60,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const username = uid('banusr');
  const email = `${username}@example.test`;
  const password = `E2e!Ban#${randomNonce(12)}9a`;

  const regRes = await client.register({
    product: prod.slug,
    licenseKey: key,
    username,
    email,
    password,
    fingerprint: makeFingerprint(`ban-reg-${uid('f')}`),
  });
  assert.ok(regRes.verified && regRes.verified.kid);
  assert.ok(regRes.status === 200 || regRes.status === 201, `User register failed: ${regRes.text}`);

  // Locate user id via admin API.
  const userIdFromReg = regRes.json?.data?.user?.id ?? regRes.json?.data?.userId ?? null;
  let userId = userIdFromReg;
  if (!userId) {
    const usersRes = await admin.get('/api/v1/admin/users', { query: { search: username } });
    assert.strictEqual(usersRes.status, 200);
    const list = Array.isArray(usersRes.json?.data) ? usersRes.json.data : usersRes.json?.data?.items ?? [];
    const found = list.find((u) => u.username === username);
    assert.ok(found && found.id, `Registered user ${username} not found via admin API`);
    userId = found.id;
  }

  // Open an HTTP lease via /client/login AND a live TLS socket session concurrently.
  const httpLogin = await client.login({
    product: prod.slug,
    username,
    password,
    fingerprint: makeFingerprint(`ban-http-${uid('f')}`),
  });
  assert.strictEqual(httpLogin.status, 200, `Client HTTP login failed: ${httpLogin.text}`);
  const httpLeaseToken = extractLeaseToken(httpLogin);

  const jwks = await client.fetchJwks(true);
  const tlsClient = new TlsLicenseClient({ jwks });
  try {
    await tlsClient.connect({
      host: env.tlsHost,
      port: env.tlsPort,
      caCertPath: env.certPath,
      pinSpki: env.spkiSha256,
    });
    const authFrame = await tlsClient.auth({
      product: prod.slug,
      username,
      password,
      fingerprint: makeFingerprint(`ban-tls-${uid('f')}`),
    });
    assert.strictEqual(authFrame.type, 'AUTH_RESPONSE');
    assert.notStrictEqual(
      authFrame.payload?.valid,
      false,
      `Expected TLS AUTH_RESPONSE valid !== false, got: ${JSON.stringify(authFrame.payload)}`,
    );

    // Arm SESSION_REVOKED listener BEFORE banning the user.
    const revokedPromise = tlsClient.waitForRevoked(2000);
    const banRes = await admin.post(`/api/v1/admin/users/${userId}/ban`, { reason: 'T2-F13-05 live user ban' });
    assert.strictEqual(banRes.status, 200, `Admin user ban failed: ${banRes.text}`);

    const revokedFrame = await revokedPromise;
    assert.strictEqual(revokedFrame.type, 'SESSION_REVOKED');

    // HTTP lease heartbeat MUST immediately fail after ban!
    const hbAfterBan = await client.heartbeat({ leaseToken: httpLeaseToken });
    assert.ok(hbAfterBan.verified && hbAfterBan.verified.kid);
    assert.ok([401, 403].includes(hbAfterBan.status), `Expected 401/403 on banned user heartbeat, got ${hbAfterBan.status}: ${hbAfterBan.text}`);
    assert.strictEqual(hbAfterBan.json?.valid, false);
  } finally {
    await tlsClient.close();
  }
});

test('T2-F13-06: Anomaly alerts enforce admin RBAC on resolve and record audited resolution trail', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  // Trigger REPLAY_SPIKE and BRUTE_FORCE_BURST on this dedicated product.
  const spikeNonce = randomNonce(24);
  assert.strictEqual((await client.validate({ product: prod.slug, licenseKey: key }, { nonce: spikeNonce })).status, 200);
  for (let i = 0; i < 15; i++) {
    await client.validate({ product: prod.slug, licenseKey: key }, { nonce: spikeNonce });
  }
  for (let i = 0; i < 15; i++) {
    await client.validate({ product: prod.slug, licenseKey: `BADKEY-${i}-INVALID` });
  }

  // Poll briefly for anomaly alert creation.
  let alert = null;
  const deadline = Date.now() + 4000;
  while (Date.now() < deadline && !alert) {
    const listRes = await admin.get('/api/v1/admin/anomalies', { query: { product_id: prod.id } });
    assert.strictEqual(listRes.status, 200, `GET /admin/anomalies failed: ${listRes.text}`);
    const items = Array.isArray(listRes.json?.data) ? listRes.json.data : listRes.json?.data?.items ?? [];
    alert = items.find((a) => !a.resolved_at && !a.resolvedAt) ?? items[0] ?? null;
    if (!alert) await sleep(200);
  }
  assert.ok(alert && alert.id, 'Expected anomaly alert to be recorded after replay/brute-force burst');

  // Unauthenticated resolve -> 401
  const anon = new AdminClient(env.baseUrl);
  const anonRes = await anon.post(`/api/v1/admin/anomalies/${alert.id}/resolve`, { note: 'forged' }, { includeCsrf: false });
  assert.strictEqual(anonRes.status, 401);

  // Auditor role cannot resolve anomaly -> 403
  const auditor = await admin.createUser({ role: 'auditor' });
  const auditorClient = new AdminClient(env.baseUrl);
  assert.strictEqual((await auditorClient.login(auditor.username, auditor.plainPassword)).status, 200);
  const audRes = await auditorClient.post(`/api/v1/admin/anomalies/${alert.id}/resolve`, { note: 'unauthorized' });
  assert.strictEqual(audRes.status, 403, `Auditor must be denied resolving anomalies, got ${audRes.status}: ${audRes.text}`);

  // Authorized admin resolves anomaly -> 200 + resolved_at populated + specific alert.id audit trail recorded.
  const resolveNote = 'investigated in T2-F13-06';
  const resolveRes = await admin.post(`/api/v1/admin/anomalies/${alert.id}/resolve`, { note: resolveNote });
  assert.strictEqual(resolveRes.status, 200, `Admin anomaly resolve failed: ${resolveRes.text}`);

  const resolvedInline = resolveRes.json?.data ?? resolveRes.json;
  let resolvedAt = resolvedInline?.resolved_at ?? resolvedInline?.resolvedAt ?? null;
  if (!resolvedAt) {
    const afterListRes = await admin.get('/api/v1/admin/anomalies', { query: { product_id: prod.id } });
    assert.strictEqual(afterListRes.status, 200, `Re-fetch GET /admin/anomalies failed: ${afterListRes.text}`);
    const afterItems = Array.isArray(afterListRes.json?.data)
      ? afterListRes.json.data
      : afterListRes.json?.data?.items ?? [];
    const updatedAlert = afterItems.find((a) => String(a.id) === String(alert.id));
    assert.ok(updatedAlert, `Resolved anomaly alert ${alert.id} not found on re-fetch`);
    resolvedAt = updatedAlert.resolved_at ?? updatedAlert.resolvedAt ?? null;
  }
  assert.ok(resolvedAt, `Expected anomaly alert ${alert.id} to be marked resolved (resolved_at/resolvedAt)`);

  const matchesResolutionAudit = (entry) => {
    if (!entry || typeof entry !== 'object') return false;
    const serialized = JSON.stringify(entry);
    const resId = String(entry.resource_id ?? entry.resourceId ?? '');
    const refsAlert = resId === String(alert.id) || serialized.includes(String(alert.id));
    if (!refsAlert) return false;
    const action = String(entry.action ?? '');
    if (/denied|forbid|unauthorized|reject|fail/i.test(action)) return false;
    return /resolve/i.test(action) || serialized.includes(resolveNote);
  };

  const auditRes = await admin.get('/api/v1/admin/audit-logs', { query: { limit: 100 } });
  assert.strictEqual(auditRes.status, 200, `GET /admin/audit-logs failed: ${auditRes.text}`);
  const auditItems = Array.isArray(auditRes.json?.data)
    ? auditRes.json.data
    : auditRes.json?.data?.items ?? auditRes.json?.data?.logs ?? [];
  let foundResolveAudit = auditItems.some(matchesResolutionAudit);

  // Fallback to read-only SQLite lookup in case >100 concurrent admin audit events pushed the record off page 1.
  if (!foundResolveAudit) {
    const db = new DatabaseSync(env.dbPath, { readOnly: true });
    try {
      db.exec('PRAGMA busy_timeout = 5000;');
      const dbRows = db
        .prepare('SELECT action, actor_type, resource_type, resource_id, metadata_json FROM audit_logs WHERE resource_id = ? OR metadata_json LIKE ?')
        .all(String(alert.id), `%${String(alert.id)}%`);
      foundResolveAudit = dbRows.some(matchesResolutionAudit);
    } finally {
      db.close();
    }
  }
  assert.strictEqual(
    foundResolveAudit,
    true,
    `Expected specific anomaly resolution audit record for alert.id=${alert.id}`,
  );
});

test('T2-F14-01: Oversized TLS control frame (> 65,536 B) and 10 MB length-header bomb are rejected without harming server health', async () => {
  const { env, client } = await createAuthedClients();
  const jwks = await client.fetchJwks(true);

  // Case A: real oversized control JSON frame (> 65,536 B)
  const tlsA = new TlsLicenseClient({ jwks });
  try {
    await tlsA.connect({ host: env.tlsHost, port: env.tlsPort, caCertPath: env.certPath, pinSpki: env.spkiSha256 });
    const oversized = encodeFrame({
      type: 'HEARTBEAT',
      seq: 1,
      timestamp: Date.now(),
      nonce: randomNonce(32),
      payload: { pad: 'X'.repeat(66_000) },
    });
    assert.ok(oversized.length > 65_540);
    await tlsA.sendRawBytes(oversized);

    await assertTlsFrameRejected(tlsA, 'T2-F14-01 oversized control frame', jwks);
  } finally {
    await tlsA.close();
  }

  // Case B: 10 MB uint32be length-header bomb (without sending 10 MB payload)
  const tlsB = new TlsLicenseClient({ jwks });
  try {
    await tlsB.connect({ host: env.tlsHost, port: env.tlsPort, caCertPath: env.certPath, pinSpki: env.spkiSha256 });
    const headerBomb = Buffer.alloc(4);
    headerBomb.writeUInt32BE(10_000_000, 0);
    await tlsB.sendRawBytes(Buffer.concat([headerBomb, Buffer.from('{')]));

    await assertTlsFrameRejected(tlsB, 'T2-F14-01 10 MB length-header bomb', jwks);
  } finally {
    await tlsB.close();
  }

  // Server MUST remain completely healthy and accept fresh TLS connections.
  const readyRes = await rawRequest(env.baseUrl, 'GET', '/ready');
  assert.strictEqual(readyRes.status, 200);

  const tlsCheck = new TlsLicenseClient({ jwks });
  try {
    const hello = await tlsCheck.connect({ host: env.tlsHost, port: env.tlsPort, caCertPath: env.certPath, pinSpki: env.spkiSha256 });
    assert.strictEqual(hello.type, 'SERVER_HELLO');
  } finally {
    await tlsCheck.close();
  }
});

test('T2-F14-02: Split 1-byte TCP framing and coalesced multi-frame writes decode cleanly with valid HEARTBEAT_RESPONSEs', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 2, lease_ttl_seconds: 60 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const jwks = await client.fetchJwks(true);

  const tlsClient = new TlsLicenseClient({ jwks });
  try {
    await tlsClient.connect({ host: env.tlsHost, port: env.tlsPort, caCertPath: env.certPath, pinSpki: env.spkiSha256 });
    const authRes = await tlsClient.auth({
      product: prod.slug,
      licenseKey: extractKey(lic),
      fingerprint: makeFingerprint(`split-coal-${uid('f')}`),
    });
    assert.strictEqual(authRes.type, 'AUTH_RESPONSE');
    assert.notStrictEqual(
      authRes.payload?.valid,
      false,
      `Expected TLS AUTH_RESPONSE valid !== false, got: ${JSON.stringify(authRes.payload)}`,
    );

    // 1. Split packet: 1 byte per write across 4-byte uint32be length prefix + JSON body (consumes seq=2).
    const splitSent = await tlsClient.sendFrame('HEARTBEAT', {}, { splitBytes: 1 });
    const r1 = await tlsClient.nextFrame(5000);
    assert.strictEqual(r1.type, 'HEARTBEAT_RESPONSE');
    assert.strictEqual(r1.nonce, splitSent.nonce);
    verifyTlsServerFrameSignature(r1, jwks, { required: true, label: 'T2-F14-02 split HEARTBEAT_RESPONSE r1' });

    // 2. Coalesced multi-frame packet: 2 complete frames concatenated into a single TCP write (seq=3, seq=4).
    const n3 = randomNonce(32);
    const n4 = randomNonce(32);
    const f3 = encodeFrame({ type: 'HEARTBEAT', seq: 3, timestamp: Date.now(), nonce: n3, payload: {} });
    const f4 = encodeFrame({ type: 'HEARTBEAT', seq: 4, timestamp: Date.now(), nonce: n4, payload: {} });
    await tlsClient.sendRawBytes(Buffer.concat([f3, f4]));

    const r2 = await tlsClient.nextFrame(5000);
    const r3 = await tlsClient.nextFrame(5000);
    assert.strictEqual(r2.type, 'HEARTBEAT_RESPONSE');
    assert.strictEqual(r3.type, 'HEARTBEAT_RESPONSE');
    assert.strictEqual(r2.nonce, n3);
    assert.strictEqual(r3.nonce, n4);
    verifyTlsServerFrameSignature(r2, jwks, { required: true, label: 'T2-F14-02 coalesced HEARTBEAT_RESPONSE r2' });
    verifyTlsServerFrameSignature(r3, jwks, { required: true, label: 'T2-F14-02 coalesced HEARTBEAT_RESPONSE r3' });
  } finally {
    await tlsClient.close();
  }
});

test('T2-F14-03: Non-monotonic TLS sequence numbers (duplicate seq and backward seq) are rejected', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 2, lease_ttl_seconds: 60 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);
  const jwks = await client.fetchJwks(true);

  // Case A: Duplicate seq (2 repeated after 2)
  const tlsDup = new TlsLicenseClient({ jwks });
  try {
    await tlsDup.connect({ host: env.tlsHost, port: env.tlsPort, caCertPath: env.certPath, pinSpki: env.spkiSha256 });
    await tlsDup.auth({ product: prod.slug, licenseKey: key, fingerprint: makeFingerprint(`seq-dup-${uid('f')}`) }); // seq=1
    const hbOk = await tlsDup.heartbeat(); // seq=2
    assert.strictEqual(hbOk.type, 'HEARTBEAT_RESPONSE');

    await tlsDup.sendFrame('HEARTBEAT', {}, { seq: 2 });
    await assertTlsFrameRejected(tlsDup, 'T2-F14-03 duplicate seq=2', jwks);
  } finally {
    await tlsDup.close();
  }

  // Case B: Backward seq (1 sent after 3)
  const tlsBack = new TlsLicenseClient({ jwks });
  try {
    await tlsBack.connect({ host: env.tlsHost, port: env.tlsPort, caCertPath: env.certPath, pinSpki: env.spkiSha256 });
    await tlsBack.auth({ product: prod.slug, licenseKey: key, fingerprint: makeFingerprint(`seq-back-${uid('f')}`) }); // seq=1
    assert.strictEqual((await tlsBack.heartbeat()).type, 'HEARTBEAT_RESPONSE'); // seq=2
    assert.strictEqual((await tlsBack.heartbeat()).type, 'HEARTBEAT_RESPONSE'); // seq=3

    await tlsBack.sendFrame('HEARTBEAT', {}, { seq: 1 });
    await assertTlsFrameRejected(tlsBack, 'T2-F14-03 backward seq=1', jwks);
  } finally {
    await tlsBack.close();
  }
});

test('T2-F14-04: Stale TLS frame timestamp and replayed frame nonce are rejected', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 2, lease_ttl_seconds: 60 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);
  const jwks = await client.fetchJwks(true);

  // Case A: Stale timestamp (-600s, beyond ±300s skew)
  const tlsStale = new TlsLicenseClient({ jwks });
  try {
    await tlsStale.connect({ host: env.tlsHost, port: env.tlsPort, caCertPath: env.certPath, pinSpki: env.spkiSha256 });
    await tlsStale.auth({ product: prod.slug, licenseKey: key, fingerprint: makeFingerprint(`tls-stale-${uid('f')}`) });

    await tlsStale.sendFrame('HEARTBEAT', {}, { timestamp: Date.now() - 600_000 });
    await assertTlsFrameRejected(tlsStale, 'T2-F14-04 stale -600s timestamp', jwks);
  } finally {
    await tlsStale.close();
  }

  // Case B: Replayed nonce with advancing monotonic seq
  const tlsReplay = new TlsLicenseClient({ jwks });
  try {
    await tlsReplay.connect({ host: env.tlsHost, port: env.tlsPort, caCertPath: env.certPath, pinSpki: env.spkiSha256 });
    await tlsReplay.auth({ product: prod.slug, licenseKey: key, fingerprint: makeFingerprint(`tls-rep-${uid('f')}`) });

    const sent = await tlsReplay.sendFrame('HEARTBEAT', {});
    const okResp = await tlsReplay.nextFrame(5000);
    assert.strictEqual(okResp.type, 'HEARTBEAT_RESPONSE');
    verifyTlsServerFrameSignature(okResp, jwks, { required: true, label: 'T2-F14-04 baseline HEARTBEAT_RESPONSE' });

    // Re-send exact same nonce with incremented seq.
    await tlsReplay.sendFrame('HEARTBEAT', {}, { nonce: sent.nonce });
    await assertTlsFrameRejected(tlsReplay, 'T2-F14-04 replayed frame nonce', jwks);
  } finally {
    await tlsReplay.close();
  }
});

test('T2-F14-05: Malicious DOWNLOAD_REQUEST chunk_size (0, -1, 99999999) is safely clamped to [4096, 262144]', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 2, lease_ttl_seconds: 60 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });

  // 300,000 bytes > 262,144 max chunk clamp so clamping forces >= 2 chunks and <= ceil(300000/4096)=74 chunks!
  const fileid = uid('tls-clamp');
  const original = randomBytes(300_000);
  const expectedSha = createHash('sha256').update(original).digest('hex');

  const up = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: { product_id: prod.id, fileid, description: 'chunk clamp test', version: '1.0.0' },
    filename: 'clamp-payload.bin',
    content: original,
    contentType: 'application/octet-stream',
  });
  assert.ok(up.status === 200 || up.status === 201, `Upload failed: ${up.text}`);

  const jwks = await client.fetchJwks(true);
  const tlsClient = new TlsLicenseClient({ jwks });
  try {
    await tlsClient.connect({ host: env.tlsHost, port: env.tlsPort, caCertPath: env.certPath, pinSpki: env.spkiSha256 });
    await tlsClient.auth({
      product: prod.slug,
      licenseKey: extractKey(lic),
      fingerprint: makeFingerprint(`tls-clamp-${uid('f')}`),
    });

    for (const badChunkSize of [0, -1, 99_999_999]) {
      const dl = await tlsClient.downloadFile(fileid, { chunkSize: badChunkSize, timeoutMs: 20_000 });
      assert.strictEqual(dl.sha256, expectedSha, `SHA-256 mismatch for chunkSize=${badChunkSize}`);
      assert.strictEqual(dl.buffer.equals(original), true, `Byte mismatch for chunkSize=${badChunkSize}`);

      const metaPayload = dl.meta?.payload ?? {};
      const reportedChunkSize = metaPayload.chunk_size ?? metaPayload.chunkSize;
      if (reportedChunkSize !== undefined) {
        assert.ok(
          reportedChunkSize >= 4096 && reportedChunkSize <= 262_144,
          `chunk_size=${badChunkSize} must clamp into [4096, 262144], got ${reportedChunkSize}`,
        );
      }
      const totalChunks = Number(metaPayload.total_chunks ?? metaPayload.totalChunks ?? 0);
      assert.ok(
        totalChunks >= 2 && totalChunks <= 74,
        `300 KiB file with clamped chunk_size (${badChunkSize}) must use [2..74] chunks, got ${totalChunks}`,
      );
    }
  } finally {
    await tlsClient.close();
  }
});

test('T2-F14-06: Live admin license revoke and session kick push signed SESSION_REVOKED and close TLS socket in < 200 ms', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 2, lease_ttl_seconds: 60 });
  const jwks = await client.fetchJwks(true);

  // Part A: Admin license revoke triggers live SESSION_REVOKED < 200ms post-commit
  const licA = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const tlsA = new TlsLicenseClient({ jwks });
  try {
    await tlsA.connect({ host: env.tlsHost, port: env.tlsPort, caCertPath: env.certPath, pinSpki: env.spkiSha256 });
    await tlsA.auth({
      product: prod.slug,
      licenseKey: extractKey(licA),
      fingerprint: makeFingerprint(`live-rev-${uid('f')}`),
    });

    const revokedPromise = tlsA.waitForRevoked(2000);
    const tBefore = performance.now();
    const revRes = await admin.post(`/api/v1/admin/licenses/${licA.id}/revoke`, { reason: 'T2-F14-06 live revoke' });
    const tAfterAdmin = performance.now();
    assert.strictEqual(revRes.status, 200, `Admin revoke failed: ${revRes.text}`);

    const revokedFrame = await revokedPromise;
    const tRevoked = performance.now();
    assert.strictEqual(revokedFrame.type, 'SESSION_REVOKED');
    assert.ok(
      tRevoked - tAfterAdmin < 200,
      `Expected SESSION_REVOKED push latency < 200ms post-commit, got ${(tRevoked - tAfterAdmin).toFixed(1)}ms (total ${(tRevoked - tBefore).toFixed(1)}ms)`,
    );

    // Socket MUST close promptly after SESSION_REVOKED (not time out).
    await assert.rejects(
      () => tlsA.nextFrame(1500),
      isTlsSocketCloseError,
      'TLS socket must close promptly after SESSION_REVOKED (received timeout or unexpected error)',
    );
  } finally {
    await tlsA.close();
  }

  // Part B: Admin DELETE /api/v1/admin/sessions/:id live session kick
  const licB = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const tlsB = new TlsLicenseClient({ jwks });
  try {
    await tlsB.connect({ host: env.tlsHost, port: env.tlsPort, caCertPath: env.certPath, pinSpki: env.spkiSha256 });
    await tlsB.auth({
      product: prod.slug,
      licenseKey: extractKey(licB),
      fingerprint: makeFingerprint(`live-kick-${uid('f')}`),
    });

    const { session: tlsSess, lastRes: sessRes } = await findAdminSession(admin, (s) => {
      const lid = s.license_id ?? s.licenseId;
      const stype = String(s.session_type ?? s.sessionType ?? s.type ?? '').toLowerCase();
      return lid === licB.id && (!stype || stype.includes('tls') || stype.includes('socket') || stype.includes('client'));
    });
    const tlsSessId = tlsSess?.id ?? tlsSess?.session_id ?? tlsSess?.sessionId;
    assert.ok(tlsSessId, `Active TLS session for license ${licB.id} not found in /admin/sessions: ${sessRes?.text}`);

    const kickPromise = tlsB.waitForRevoked(2000);
    const kickRes = await admin.delete(`/api/v1/admin/sessions/${encodeURIComponent(tlsSessId)}`);
    const tAfterKick = performance.now();
    assert.ok(kickRes.status === 200 || kickRes.status === 204, `Admin session kick failed: ${kickRes.text}`);

    const kickedFrame = await kickPromise;
    const tKicked = performance.now();
    assert.strictEqual(kickedFrame.type, 'SESSION_REVOKED');
    assert.ok(tKicked - tAfterKick < 200, `Session kick latency must be < 200ms, got ${(tKicked - tAfterKick).toFixed(1)}ms`);
    await assert.rejects(
      () => tlsB.nextFrame(1500),
      isTlsSocketCloseError,
      'TLS socket must close promptly after admin session kick SESSION_REVOKED (received timeout or unexpected error)',
    );
  } finally {
    await tlsB.close();
  }
});
