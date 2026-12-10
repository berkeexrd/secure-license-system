import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { getTestEnv, uid, makeFingerprint, makeComponents, sleep } from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import { randomNonce } from '../lib/crypto.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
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
  if (Array.isArray(data?.alerts)) return data.alerts;
  if (Array.isArray(data?.anomalies)) return data.anomalies;
  if (Array.isArray(data?.blacklists)) return data.blacklists;
  return [];
}

function assertTlsAuthOk(frame, tlsClient, label = 'TLS AUTH_RESPONSE') {
  assert.equal(frame.type, 'AUTH_RESPONSE', `${label}: expected AUTH_RESPONSE, got ${frame.type}`);
  assert.equal(
    frame.payload?.valid ?? frame.payload?.authenticated ?? frame.payload?.success,
    true,
    `${label}: expected explicit positive auth payload, got ${JSON.stringify(frame.payload)}`,
  );
  assert.equal(frame.payload?.error, undefined, `${label}: unexpected error ${JSON.stringify(frame.payload?.error)}`);
  assert.equal(tlsClient.sessionKey?.length, 32, `${label}: expected 32-byte HKDF sessionKey`);
  assert.ok(
    typeof tlsClient.leaseToken === 'string' && tlsClient.leaseToken.length >= 16,
    `${label}: expected non-empty lease_token on AUTH_RESPONSE, got ${JSON.stringify(frame.payload)}`,
  );
}

function assertTlsHeartbeatOk(frame, label = 'TLS HEARTBEAT_RESPONSE') {
  assert.equal(frame.type, 'HEARTBEAT_RESPONSE', `${label}: expected HEARTBEAT_RESPONSE, got ${frame.type}`);
  assert.equal(
    frame.payload?.valid ?? frame.payload?.authenticated ?? frame.payload?.success ?? frame.payload?.ok,
    true,
    `${label}: expected explicit positive heartbeat payload, got ${JSON.stringify(frame.payload)}`,
  );
  assert.equal(frame.payload?.error, undefined, `${label}: unexpected error ${JSON.stringify(frame.payload?.error)}`);
  assert.equal(typeof frame.server_time, 'number', `${label}: expected numeric server_time`);
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j += 1) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildValidZip(entryName, payloadBuf) {
  const nameBuf = Buffer.from(entryName, 'utf8');
  const checksum = crc32(payloadBuf);
  const size = payloadBuf.length;

  const localHeader = Buffer.alloc(30 + nameBuf.length);
  localHeader.writeUInt32LE(0x04034b50, 0);
  localHeader.writeUInt16LE(20, 4);
  localHeader.writeUInt16LE(0, 6);
  localHeader.writeUInt16LE(0, 8);
  localHeader.writeUInt16LE(0, 10);
  localHeader.writeUInt16LE(0, 12);
  localHeader.writeUInt32LE(checksum, 14);
  localHeader.writeUInt32LE(size, 18);
  localHeader.writeUInt32LE(size, 22);
  localHeader.writeUInt16LE(nameBuf.length, 26);
  localHeader.writeUInt16LE(0, 28);
  nameBuf.copy(localHeader, 30);

  const centralOffset = localHeader.length + payloadBuf.length;
  const centralHeader = Buffer.alloc(46 + nameBuf.length);
  centralHeader.writeUInt32LE(0x02014b50, 0);
  centralHeader.writeUInt16LE(20, 4);
  centralHeader.writeUInt16LE(20, 6);
  centralHeader.writeUInt16LE(0, 8);
  centralHeader.writeUInt16LE(0, 10);
  centralHeader.writeUInt16LE(0, 12);
  centralHeader.writeUInt16LE(0, 14);
  centralHeader.writeUInt32LE(checksum, 16);
  centralHeader.writeUInt32LE(size, 20);
  centralHeader.writeUInt32LE(size, 24);
  centralHeader.writeUInt16LE(nameBuf.length, 28);
  centralHeader.writeUInt16LE(0, 30);
  centralHeader.writeUInt16LE(0, 32);
  centralHeader.writeUInt16LE(0, 34);
  centralHeader.writeUInt16LE(0, 36);
  centralHeader.writeUInt32LE(0, 38);
  centralHeader.writeUInt32LE(0, 42);
  nameBuf.copy(centralHeader, 46);

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(centralHeader.length, 12);
  eocd.writeUInt32LE(centralOffset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([localHeader, payloadBuf, centralHeader, eocd]);
}

// ============================================================================
// F13: Instant Revocation Bus, Blacklists, Rate Limits & Anomalies (6 tests)
// ============================================================================

test('T1-F13-01: Synchronous LRU cache eviction ensures immediate REVOKED response right after revoke', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  // Warm LRU hot cache with 3 consecutive validations
  for (let i = 0; i < 3; i += 1) {
    const warm = await client.validate({ product: prod.slug, licenseKey });
    assert.equal(warm.status, 200);
    assert.equal(warm.json?.valid, true);
    assert.equal(warm.json?.code, 'VALID');
  }

  // Revoke license
  const revRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/revoke`, {
    reason: 'instant-lru-eviction-test',
  });
  assert.equal(revRes.status, 200);

  // Immediately validate with zero sleep: MUST NOT serve stale cached VALID!
  const afterRev = await client.validate({ product: prod.slug, licenseKey });
  assert.equal(afterRev.status, 403);
  assert.equal(afterRev.json?.valid, false);
  assert.equal(afterRev.json?.code, 'REVOKED');
  assert.ok(afterRev.verified?.kid);
});

test('T1-F13-02: Multi-dimensional blacklist CRUD enforces immediately and lifts cleanly on delete', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const fp = makeFingerprint();
  const comps = makeComponents();
  const blIds = [];

  try {
    // Create across ip, cidr, username (non-loopback RFC 5737 test ranges), hwid, component_hash, key_prefix
    const entries = [
      { product_id: prod.id, type: 'ip', value: '203.0.113.42', reason: 'test-ip-ban' },
      { product_id: prod.id, type: 'cidr', value: '198.51.100.0/24', reason: 'test-cidr-ban' },
      { product_id: prod.id, type: 'username', value: uid('badusr'), reason: 'test-user-ban' },
      { product_id: prod.id, type: 'hwid', value: fp, reason: 'test-hwid-ban' },
      { product_id: prod.id, type: 'component_hash', value: comps[0].hash, reason: 'test-comp-ban' },
      { product_id: prod.id, type: 'key_prefix', value: prod.key_prefix, reason: 'test-prefix-ban' },
    ];

    for (const item of entries) {
      const r = await admin.post('/api/v1/admin/blacklists', item);
      assert.ok(r.status === 201 || r.status === 200, `Blacklist create (${item.type}) failed: ${r.status} ${r.text}`);
      assert.ok(r.json?.data?.id);
      blIds.push(r.json.data.id);
    }

    const listRes = await admin.get('/api/v1/admin/blacklists', { query: { product_id: prod.id } });
    assert.equal(listRes.status, 200);
    const listed = getList(listRes);
    for (const id of blIds) {
      assert.ok(listed.some((b) => b.id === id), `Blacklist entry ${id} missing from list`);
    }

    const blocked = await client.validate({
      product: prod.slug,
      licenseKey,
      fingerprint: fp,
      components: comps,
    });
    assert.equal(blocked.status, 403);
    assert.equal(blocked.json?.valid, false);
    assert.equal(blocked.json?.code, 'BLACKLISTED');

    // Delete all entries (removing each ID only after deletion succeeds so finally cleans any leftovers)
    for (const id of [...blIds]) {
      const del = await admin.delete(`/api/v1/admin/blacklists/${encodeURIComponent(id)}`);
      assert.ok(del.status === 200 || del.status === 204, `Blacklist delete (${id}) failed: ${del.status} ${del.text}`);
      const idx = blIds.indexOf(id);
      if (idx !== -1) blIds.splice(idx, 1);
    }

    const unblocked = await client.validate({
      product: prod.slug,
      licenseKey,
      fingerprint: fp,
      components: comps,
    });
    assert.equal(unblocked.status, 200);
    assert.equal(unblocked.json?.valid, true);
    assert.equal(unblocked.json?.code, 'VALID');
  } finally {
    for (const id of [...blIds]) {
      await admin.delete(`/api/v1/admin/blacklists/${encodeURIComponent(id)}`);
    }
  }
});

test('T1-F13-03: Global vs product-scoped blacklist isolation and automatic short-TTL expiry', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prodA = await admin.createProduct();
  const prodB = await admin.createProduct();
  const polA = await admin.createPolicy(prodA.id, { model: 'PERPETUAL' });
  const polB = await admin.createPolicy(prodB.id, { model: 'PERPETUAL' });
  const licA = await admin.createLicense({ product_id: prodA.id, policy_id: polA.id });
  const licB = await admin.createLicense({ product_id: prodB.id, policy_id: polB.id });
  const keyA = getLicenseKey(licA);
  const keyB = getLicenseKey(licB);
  const sharedFp = makeFingerprint();
  const globalFp = makeFingerprint();

  let scopedBlId = null;
  let globalBlId = null;

  try {
    // 1. Product-scoped blacklist with short TTL: blocks Product A only, expires automatically
    const expiresAt = new Date(Date.now() + 2000).toISOString();
    const createBl = await admin.post('/api/v1/admin/blacklists', {
      product_id: prodA.id,
      type: 'hwid',
      value: sharedFp,
      reason: 'short-ttl-isolation-test',
      expires_at: expiresAt,
    });
    assert.ok(createBl.status === 201 || createBl.status === 200, `Product blacklist create failed: ${createBl.status} ${createBl.text}`);
    scopedBlId = createBl.json?.data?.id ?? null;

    const resA = await client.validate({ product: prodA.slug, licenseKey: keyA, fingerprint: sharedFp });
    assert.equal(resA.status, 403);
    assert.equal(resA.json?.valid, false);
    assert.equal(resA.json?.code, 'BLACKLISTED');

    const resB = await client.validate({ product: prodB.slug, licenseKey: keyB, fingerprint: sharedFp });
    assert.equal(resB.status, 200);
    assert.equal(resB.json?.valid, true);
    assert.equal(resB.json?.code, 'VALID');

    await sleep(2400);
    const resAAfter = await client.validate({ product: prodA.slug, licenseKey: keyA, fingerprint: sharedFp });
    assert.equal(resAAfter.status, 200);
    assert.equal(resAAfter.json?.valid, true);
    assert.equal(resAAfter.json?.code, 'VALID');

    // 2. Global (product_id: null) blacklist for a fresh unique HWID: blocks BOTH Product A and Product B
    const createGlobal = await admin.post('/api/v1/admin/blacklists', {
      product_id: null,
      type: 'hwid',
      value: globalFp,
      reason: 'global-scope-hwid-ban',
    });
    assert.ok(createGlobal.status === 201 || createGlobal.status === 200, `Global blacklist create failed: ${createGlobal.status} ${createGlobal.text}`);
    globalBlId = createGlobal.json?.data?.id;
    assert.ok(globalBlId, `Expected id for global blacklist entry: ${createGlobal.text}`);

    const globA = await client.validate({ product: prodA.slug, licenseKey: keyA, fingerprint: globalFp });
    assert.equal(globA.status, 403);
    assert.equal(globA.json?.valid, false);
    assert.equal(globA.json?.code, 'BLACKLISTED');

    const globB = await client.validate({ product: prodB.slug, licenseKey: keyB, fingerprint: globalFp });
    assert.equal(globB.status, 403);
    assert.equal(globB.json?.valid, false);
    assert.equal(globB.json?.code, 'BLACKLISTED');

    const delGlob = await admin.delete(`/api/v1/admin/blacklists/${encodeURIComponent(globalBlId)}`);
    assert.ok(delGlob.status === 200 || delGlob.status === 204);
    globalBlId = null;

    const globAAfter = await client.validate({ product: prodA.slug, licenseKey: keyA, fingerprint: globalFp });
    assert.equal(globAAfter.status, 200);
    assert.equal(globAAfter.json?.valid, true);
    const globBAfter = await client.validate({ product: prodB.slug, licenseKey: keyB, fingerprint: globalFp });
    assert.equal(globBAfter.status, 200);
    assert.equal(globBAfter.json?.valid, true);
  } finally {
    if (globalBlId) {
      await admin.delete(`/api/v1/admin/blacklists/${encodeURIComponent(globalBlId)}`);
    }
    if (scopedBlId) {
      await admin.delete(`/api/v1/admin/blacklists/${encodeURIComponent(scopedBlId)}`);
    }
  }
});

test('T1-F13-04: Sliding-window rate limit enforces 429 RATE_LIMITED with positive Retry-After on isolated server', async () => {
  const srv = await spawnIsolatedServer({
    prefix: 'sls-e2e-f13-rl-',
    env: {
      RATE_LIMIT_ENABLED: 'true',
      RATE_LIMIT_VALIDATE_RPM: '5',
      RATE_LIMIT_GLOBAL_RPM: '500',
    },
  });
  try {
    const admin = await loginAdmin(srv.env);
    const client = new ClientApi(srv.env.baseUrl);

    const prod = await admin.createProduct();
    const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
    const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
    const licenseKey = getLicenseKey(lic);

    let rateLimitedRes = null;
    let passedCount = 0;
    for (let i = 0; i < 8; i += 1) {
      const res = await client.validate({ product: prod.slug, licenseKey });
      if (res.status === 429) {
        rateLimitedRes = res;
        break;
      }
      assert.equal(res.status, 200);
      assert.equal(res.json?.valid, true);
      passedCount += 1;
    }

    assert.ok(passedCount >= 1 && passedCount <= 5, `Expected <=5 requests before rate limit, got ${passedCount}`);
    assert.ok(rateLimitedRes, 'Expected 429 RATE_LIMITED within 8 rapid requests at RPM=5');
    assert.equal(rateLimitedRes.json?.valid, false);
    assert.equal(rateLimitedRes.json?.code, 'RATE_LIMITED');
    assert.ok(rateLimitedRes.verified?.kid, '429 RATE_LIMITED response must still be Ed25519 signed');

    const retryAfter = Number(rateLimitedRes.headers.get('retry-after'));
    assert.ok(Number.isFinite(retryAfter) && retryAfter > 0, `Expected positive Retry-After header, got ${rateLimitedRes.headers.get('retry-after')}`);
  } finally {
    await srv.stop();
  }
});

test('T1-F13-05: Anomaly detector records velocity alerts visible in admin anomalies and resolvable cleanly', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400, max_machines: 25 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);
  const startedAt = Date.now();

  // Trigger KEY_SHARING_SUSPECTED via distinct-HWID activations & validations directly tied to lic.id
  for (let i = 0; i < 12; i += 1) {
    const fp = makeFingerprint();
    const act = await client.activate({ product: prod.slug, licenseKey, fingerprint: fp });
    assert.equal(act.status, 200, `Distinct-HWID activate #${i} failed: ${act.status} ${act.text}`);
    const val = await client.validate({ product: prod.slug, licenseKey, fingerprint: fp });
    assert.equal(val.status, 200, `Distinct-HWID validate #${i} failed: ${val.status} ${val.text}`);
  }
  // Also trigger REPLAY_SPIKE with repeated duplicate nonce
  const dupNonce = randomNonce(24);
  await client.validate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() }, { nonce: dupNonce });
  for (let i = 0; i < 12; i += 1) {
    await client.validate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() }, { nonce: dupNonce });
  }

  const validRules = ['IP_HOPPING', 'KEY_SHARING_SUSPECTED', 'BRUTE_FORCE_BURST', 'REPLAY_SPIKE', 'GEO_ASN_JUMP'];
  let matchedAlert = null;
  for (let attempt = 0; attempt < 15; attempt += 1) {
    // Query unfiltered so alerts with product_id=null (e.g. pre-lookup REPLAY_SPIKE) are never missed
    const anomRes = await admin.get('/api/v1/admin/anomalies', { query: { limit: 100 } });
    assert.equal(anomRes.status, 200, `GET /anomalies failed: ${anomRes.status} ${anomRes.text}`);
    const alerts = getList(anomRes);
    matchedAlert =
      alerts.find(
        (a) =>
          (a.license_id === lic.id || a.product_id === prod.id) &&
          validRules.includes(a.rule) &&
          !a.resolved_at,
      ) ??
      alerts.find(
        (a) =>
          a.rule === 'REPLAY_SPIKE' &&
          !a.resolved_at &&
          (!a.created_at || Date.parse(a.created_at) >= startedAt - 5_000),
      );
    if (matchedAlert) break;
    await sleep(150);
  }
  assert.ok(matchedAlert, 'Expected anomaly detector to record an unresolved alert for key-sharing/replay burst');
  assert.ok(['low', 'medium', 'high', 'critical'].includes(matchedAlert.severity));

  const resolveRes = await admin.post(`/api/v1/admin/anomalies/${encodeURIComponent(matchedAlert.id)}/resolve`, {
    reason: 'Reviewed and cleared by security ops',
  });
  assert.equal(resolveRes.status, 200, `Resolve anomaly failed: ${resolveRes.status} ${resolveRes.text}`);

  const afterRes = await admin.get('/api/v1/admin/anomalies', { query: { limit: 100 } });
  assert.equal(afterRes.status, 200);
  const resolvedEntry = getList(afterRes).find((a) => a.id === matchedAlert.id);
  assert.ok(resolvedEntry?.resolved_at, 'Resolved anomaly must have non-null resolved_at');
});

test('T1-F13-06: AUTO_SUSPEND anomaly action transitions offending license to SUSPENDED automatically', async () => {
  const srv = await spawnIsolatedServer({
    prefix: 'sls-e2e-f13-autosusp-',
  });
  try {
    const admin = await loginAdmin(srv.env);
    const client = new ClientApi(srv.env.baseUrl);

    // Configure AUTO_SUSPEND via documented dynamic system_settings CRUD
    const patchRes = await admin.patch('/api/v1/admin/settings', {
      anomaly_action: 'AUTO_SUSPEND',
      anomaly_key_sharing_action: 'AUTO_SUSPEND',
      anomaly_replay_action: 'AUTO_SUSPEND',
    });
    assert.equal(patchRes.status, 200, `PATCH /api/v1/admin/settings failed: ${patchRes.status} ${patchRes.text}`);

    const prod = await admin.createProduct();
    const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400, max_machines: 30 });
    const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
    const licenseKey = getLicenseKey(lic);

    // Trigger rapid distinct-HWID activations & validations directly tied to lic.id until AUTO_SUSPEND fires
    for (let i = 0; i < 20; i += 1) {
      const fp = makeFingerprint();
      const act = await client.activate({ product: prod.slug, licenseKey, fingerprint: fp });
      if (act.status === 403 && act.json?.code === 'SUSPENDED') break;
      const val = await client.validate({ product: prod.slug, licenseKey, fingerprint: fp });
      if (val.status === 403 && val.json?.code === 'SUSPENDED') break;
    }

    let autoSuspAlert = null;
    for (let attempt = 0; attempt < 15; attempt += 1) {
      const anomRes = await admin.get('/api/v1/admin/anomalies', { query: { limit: 100 } });
      assert.equal(anomRes.status, 200, `GET /anomalies failed: ${anomRes.status} ${anomRes.text}`);
      autoSuspAlert = getList(anomRes).find(
        (a) => (a.license_id === lic.id || a.product_id === prod.id) && a.action_taken === 'AUTO_SUSPEND',
      );
      if (autoSuspAlert) break;
      await sleep(150);
    }
    assert.ok(autoSuspAlert, 'Expected anomaly alert with action_taken === AUTO_SUSPEND');

    const postVal = await client.validate({ product: prod.slug, licenseKey });
    assert.equal(postVal.status, 403);
    assert.equal(postVal.json?.valid, false);
    assert.equal(postVal.json?.code, 'SUSPENDED');
    assert.ok(postVal.verified?.kid);

    const licRes = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
    assert.equal(licRes.status, 200);
    assert.equal((licRes.json?.data ?? licRes.json)?.status, 'suspended');
  } finally {
    await srv.stop();
  }
});

// ============================================================================
// F14: TLS 1.3 Framed Socket Server — Protocol v2 (6 tests)
// ============================================================================

test('T1-F14-01: TLS 1.3 handshake with SPKI pin succeeds and verifies Ed25519-signed SERVER_HELLO', async () => {
  const env = getTestEnv();
  const client = new ClientApi(env.baseUrl);
  const jwks = await client.fetchJwks(true);

  const tlsClient = new TlsLicenseClient({ jwks });
  try {
    const hello = await tlsClient.connect({
      host: env.tlsHost,
      port: env.tlsPort,
      caCertPath: env.certPath,
      pinSpki: env.spkiSha256,
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
    });

    assert.equal(tlsClient.protocol, 'TLSv1.3');
    assert.equal(tlsClient.peerSpkiSha256, env.spkiSha256);
    assert.equal(hello.type, 'SERVER_HELLO');
    assert.equal(hello.payload?.protocol_version ?? hello.protocol_version, 2);
    assert.equal(tlsClient.serverNonceRaw.length, 32);
    assert.equal(tlsClient.serverX25519PubRaw.length, 32);
    assert.equal(typeof hello.kid, 'string');
    assert.equal(typeof hello.signature, 'string');
  } finally {
    await tlsClient.close();
  }
});

test('T1-F14-02: TLS AUTH_REQUEST succeeds in both license-key and username+password modes with X25519+HKDF session key', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);
  const jwks = await client.fetchJwks(true);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'FLOATING', max_machines: 2, lease_ttl_seconds: 300 });
  const licA = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licB = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const keyA = getLicenseKey(licA);
  const keyB = getLicenseKey(licB);

  // Register user for Flow B
  const username = uid('tlsusr');
  const password = `Tls!Str0ng#${uid('pw')}`;
  const regRes = await client.register({
    product: prod.slug,
    licenseKey: keyB,
    username,
    email: `${username}@example.test`,
    password,
  });
  assert.ok(regRes.status === 201 || regRes.status === 200);

  // Flow A: License key auth over TLS 1.3
  const tlsA = new TlsLicenseClient({ jwks });
  try {
    await tlsA.connect({
      host: env.tlsHost,
      port: env.tlsPort,
      caCertPath: env.certPath,
      pinSpki: env.spkiSha256,
    });
    const resA = await tlsA.auth({
      product: prod.slug,
      licenseKey: keyA,
      fingerprint: makeFingerprint(),
      components: makeComponents(),
      clientVersion: '1.0.0',
    });
    assertTlsAuthOk(resA, tlsA, 'T1-F14-02 Flow A (key auth)');
  } finally {
    await tlsA.close();
  }

  // Flow B: Username + plaintext password over TLS 1.3 (Argon2id)
  const tlsB = new TlsLicenseClient({ jwks });
  try {
    await tlsB.connect({
      host: env.tlsHost,
      port: env.tlsPort,
      caCertPath: env.certPath,
      pinSpki: env.spkiSha256,
    });
    const resB = await tlsB.auth({
      product: prod.slug,
      username,
      password,
      fingerprint: makeFingerprint(),
      components: makeComponents(),
      clientVersion: '1.0.0',
    });
    assertTlsAuthOk(resB, tlsB, 'T1-F14-02 Flow B (user+password auth)');
  } finally {
    await tlsB.close();
  }
});

test('T1-F14-03: Post-auth TLS HEARTBEAT frames return Ed25519-signed HEARTBEAT_RESPONSE frames', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);
  const jwks = await client.fetchJwks(true);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'FLOATING', max_machines: 1, lease_ttl_seconds: 300 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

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
    assertTlsAuthOk(authRes, tlsClient, 'T1-F14-03 auth');

    const hb1 = await tlsClient.heartbeat();
    assertTlsHeartbeatOk(hb1, 'T1-F14-03 hb1');

    const hb2 = await tlsClient.heartbeat();
    assertTlsHeartbeatOk(hb2, 'T1-F14-03 hb2');
    assert.ok(hb2.server_time >= hb1.server_time);
  } finally {
    await tlsClient.close();
  }
});

test('T1-F14-04: Post-auth TLS GET_VARIABLE frame returns Ed25519-signed VARIABLE_RESPONSE with runtime secret', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);
  const jwks = await client.fetchJwks(true);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL', max_machines: 2 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const expectedSecret = `https://tls-secret-${uid('var')}.example.test/api`;
  const varRes = await admin.post('/api/v1/admin/variables', {
    product_id: prod.id,
    scope: 'license',
    scope_id: lic.id,
    var_key: 'tls_endpoint_secret',
    var_value: expectedSecret,
    is_secret: true,
  });
  assert.ok(varRes.status === 201 || varRes.status === 200);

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
    assertTlsAuthOk(authRes, tlsClient, 'T1-F14-04 auth');

    const frame = await tlsClient.getVariable('tls_endpoint_secret');
    assert.equal(frame.type, 'VARIABLE_RESPONSE');
    assert.equal(frame.payload?.error, undefined);
    const returnedVal = frame.payload?.value ?? frame.payload?.variables?.tls_endpoint_secret;
    assert.equal(returnedVal, expectedSecret);
  } finally {
    await tlsClient.close();
  }
});

test('T1-F14-05: TLS DOWNLOAD_REQUEST streams AES-256-GCM AAD chunks and signed DOWNLOAD_COMPLETE matching SHA-256', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);
  const jwks = await client.fetchJwks(true);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL', max_machines: 2 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  // Build ~80 KiB valid ZIP so transfer spans multiple 16 KiB AEAD chunks
  const fileid = uid('tls-dl');
  const rawContent = buildValidZip('firmware.bin', Buffer.from(`TLS-CHUNK-${fileid}-`.repeat(2800), 'utf8'));
  const expectedSha = createHash('sha256').update(rawContent).digest('hex');

  const up = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: { product_id: prod.id, fileid, version: '3.0.0' },
    filename: 'firmware-v3.zip',
    content: rawContent,
    contentType: 'application/zip',
  });
  assert.ok(up.status === 201 || up.status === 200);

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
    assertTlsAuthOk(authRes, tlsClient, 'T1-F14-05 auth');

    const dl = await tlsClient.downloadFile(fileid, { chunkSize: 16_384 });
    assert.equal(dl.meta.type, 'DOWNLOAD_META');
    const totalChunks = Number(dl.meta.payload?.total_chunks ?? dl.meta.payload?.totalChunks ?? 0);
    assert.ok(
      Number.isInteger(totalChunks) && totalChunks >= 2,
      `Expected multi-chunk TLS download (total_chunks >= 2), got ${JSON.stringify(dl.meta.payload)}`,
    );
    assert.equal(dl.complete.type, 'DOWNLOAD_COMPLETE');
    assert.equal(dl.sha256, expectedSha);
    assert.ok(dl.buffer.equals(rawContent), 'Reassembled decrypted TLS chunks must equal original file');
  } finally {
    await tlsClient.close();
  }
});

test('T1-F14-06: TLS DEACTIVATE releases seat for another machine and LOGOUT cleanly closes session', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);
  const jwks = await client.fetchJwks(true);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    max_machines: 1,
    overage_strategy: 'NO_OVERAGE',
    lease_ttl_seconds: 300,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  // Machine 1 authenticates and deactivates over TLS
  let token1 = null;
  const tls1 = new TlsLicenseClient({ jwks });
  try {
    await tls1.connect({
      host: env.tlsHost,
      port: env.tlsPort,
      caCertPath: env.certPath,
      pinSpki: env.spkiSha256,
    });
    const a1 = await tls1.auth({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
    assertTlsAuthOk(a1, tls1, 'T1-F14-06 machine 1 auth');
    token1 = tls1.leaseToken;

    const deact = await tls1.deactivate();
    assert.equal(deact.type, 'DEACTIVATE_RESPONSE');
    assert.equal(
      deact.payload?.valid ?? deact.payload?.success ?? deact.payload?.ok ?? deact.payload?.deactivated,
      true,
      `Expected explicit positive DEACTIVATE_RESPONSE payload, got ${JSON.stringify(deact.payload)}`,
    );
    assert.equal(deact.payload?.error, undefined);
  } finally {
    await tls1.close();
  }

  // Machine 2 can now occupy the freed seat and cleanly LOGOUT
  const tls2 = new TlsLicenseClient({ jwks });
  try {
    await tls2.connect({
      host: env.tlsHost,
      port: env.tlsPort,
      caCertPath: env.certPath,
      pinSpki: env.spkiSha256,
    });
    const a2 = await tls2.auth({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
    assertTlsAuthOk(a2, tls2, 'T1-F14-06 machine 2 auth');
    assert.notEqual(tls2.leaseToken, token1, 'Second machine must receive a distinct lease_token after seat release');

    const logout = await tls2.logout();
    assert.equal(logout.type, 'LOGOUT_RESPONSE');
    assert.equal(
      logout.payload?.valid ?? logout.payload?.success ?? logout.payload?.ok ?? logout.payload?.logged_out,
      true,
      `Expected explicit positive LOGOUT_RESPONSE payload, got ${JSON.stringify(logout.payload)}`,
    );
    assert.equal(logout.payload?.error, undefined);
  } finally {
    await tls2.close();
  }
});
