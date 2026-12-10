import test from 'node:test';
import assert from 'node:assert/strict';
import { getTestEnv, uid, makeFingerprint, makeComponents } from '../lib/env.mjs';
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

function getLeaseToken(res) {
  const data = res.json?.data ?? res.json;
  const tok = data?.leaseToken ?? data?.lease_token;
  assert.equal(typeof tok, 'string', `Expected leaseToken in response: ${res.text}`);
  assert.ok(tok.length >= 32, `Expected opaque high-entropy leaseToken (>=32 chars), got len=${tok.length}`);
  return tok;
}

function getApiKeySecret(created) {
  const secret = created?.key ?? created?.apiKey ?? created?.api_key ?? created?.token;
  assert.equal(typeof secret, 'string', 'Expected raw one-time slsk_ API key');
  assert.match(secret, /^slsk_(live|test)_/);
  return secret;
}

function getList(res) {
  const data = res.json?.data ?? res.json;
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data?.rows)) return data.rows;
  return [];
}

// ============================================================================
// F05: Challenge-Response Anti-Replay & Clock-Skew (6 tests)
// ============================================================================

test('T1-F05-01: Fresh CSPRNG nonce and current timestamp are accepted and echoed in X-Response-Nonce and body', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const nonce = randomNonce(24);
  const ts = Date.now();
  const res = await client.validate({ product: prod.slug, licenseKey }, { nonce, timestamp: ts });

  assert.equal(res.status, 200);
  assert.equal(res.json?.valid, true);
  assert.equal(res.json?.code, 'VALID');
  assert.equal(res.headers.get('x-response-nonce'), nonce);
  assert.equal(res.json?.nonce, nonce);
  assert.equal(typeof res.json?.serverTime, 'number');
  assert.ok(Math.abs(res.json.serverTime - Date.now()) < 30_000, 'serverTime must track real server clock');
});

test('T1-F05-02: POST /api/v1/client/challenge issues a 30s single-use Ed25519-signed server challenge nonce', async () => {
  const env = getTestEnv();
  const client = new ClientApi(env.baseUrl);

  const c1 = await client.challenge();
  assert.equal(c1.status, 200);
  assert.equal(c1.json?.success, true);
  assert.ok(c1.verified?.kid, 'Challenge response must be Ed25519 signed');

  const n1 = c1.json?.data?.challenge ?? c1.json?.data?.nonce;
  assert.equal(typeof n1, 'string');
  assert.ok(n1.length >= 22, `Expected >=128-bit challenge nonce, got len=${n1.length}`);

  const d1 = c1.json?.data ?? {};
  const rawExp = d1.expiresAt ?? d1.expires_at;
  const rawTtlSec = d1.ttlSeconds ?? d1.ttl_seconds ?? d1.expiresIn ?? d1.expires_in;
  const rawTtlMs = d1.ttlMs ?? d1.ttl_ms;
  const rawTtlGeneric = d1.ttl;
  assert.ok(
    rawExp !== undefined || rawTtlSec !== undefined || rawTtlMs !== undefined || rawTtlGeneric !== undefined,
    `Challenge response must include TTL or expiration (expiresAt/expires_at/ttlSeconds/expiresIn/ttlMs/ttl), got: ${c1.text}`,
  );
  if (rawExp !== undefined) {
    const expMs =
      typeof rawExp === 'number'
        ? rawExp > 1e9 && rawExp < 1e12
          ? rawExp * 1000
          : rawExp
        : Date.parse(rawExp);
    assert.ok(Number.isFinite(expMs), `Invalid challenge expiresAt: ${JSON.stringify(rawExp)}`);
    const deltaMs = expMs - Date.now();
    assert.ok(deltaMs > 5_000 && deltaMs <= 65_000, `Challenge TTL (${deltaMs}ms) should be ~30s`);
  } else if (rawTtlSec !== undefined) {
    const secNum = Number(rawTtlSec);
    assert.ok(Number.isFinite(secNum), `Invalid challenge TTL seconds: ${JSON.stringify(rawTtlSec)}`);
    const ttlMs = secNum * 1_000;
    assert.ok(ttlMs > 5_000 && ttlMs <= 65_000, `Challenge TTL (${ttlMs}ms from ${secNum}s) should be ~30s`);
  } else if (rawTtlMs !== undefined) {
    const ttlMs = Number(rawTtlMs);
    assert.ok(Number.isFinite(ttlMs), `Invalid challenge TTL ms: ${JSON.stringify(rawTtlMs)}`);
    assert.ok(ttlMs > 5_000 && ttlMs <= 65_000, `Challenge TTL (${ttlMs}ms) should be ~30s`);
  } else {
    const secNum = Number(rawTtlGeneric);
    assert.ok(Number.isFinite(secNum), `Invalid challenge TTL: ${JSON.stringify(rawTtlGeneric)}`);
    const ttlMs = secNum * 1_000;
    assert.ok(ttlMs > 5_000 && ttlMs <= 65_000, `Challenge TTL (${ttlMs}ms from ${secNum}s) should be ~30s`);
  }

  const c2 = await client.challenge();
  assert.equal(c2.status, 200);
  assert.equal(c2.json?.success, true);
  assert.ok(c2.verified?.kid, 'Second challenge response must be Ed25519 signed');
  const n2 = c2.json?.data?.challenge ?? c2.json?.data?.nonce;
  assert.equal(typeof n2, 'string', `Expected second challenge nonce string, got ${typeof n2}`);
  assert.ok(n2.length >= 22, `Expected >=128-bit second challenge nonce, got len=${n2.length}`);
  assert.notEqual(n1, n2, 'Each challenge call must emit a distinct CSPRNG nonce');
});

test('T1-F05-03: Server-issued 2-step /challenge nonce is accepted on POST /api/v1/client/activate', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'NODE_LOCKED', max_machines: 1 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const challengeRes = await client.challenge();
  assert.equal(challengeRes.status, 200);
  const challengeNonce = challengeRes.json?.data?.challenge ?? challengeRes.json?.data?.nonce;
  assert.equal(typeof challengeNonce, 'string');

  const actRes = await client.activate(
    {
      product: prod.slug,
      licenseKey,
      fingerprint: makeFingerprint(),
    },
    { nonce: challengeNonce },
  );
  assert.equal(actRes.status, 200);
  assert.equal(actRes.json?.valid, true);
  assert.equal(actRes.json?.code, 'VALID');
  assert.equal(actRes.headers.get('x-response-nonce'), challengeNonce);
  assert.equal(actRes.json?.nonce, challengeNonce);
  getLeaseToken(actRes);
});

test('T1-F05-04: Both HTTP header transport (X-Request-Nonce/Timestamp) and JSON body transport succeed', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  // Transport 1: Headers
  const headerNonce = randomNonce(24);
  const headerRes = await client.validate(
    { product: prod.slug, licenseKey },
    { nonce: headerNonce, timestamp: Date.now() },
  );
  assert.equal(headerRes.status, 200);
  assert.equal(headerRes.json?.valid, true);
  assert.equal(headerRes.json?.code, 'VALID');
  assert.equal(headerRes.headers.get('x-response-nonce'), headerNonce);

  // Transport 2: JSON body fields only (no X-Request-Nonce / X-Request-Timestamp headers)
  const bodyNonce = randomNonce(24);
  const bodyRes = await client.validate(
    { product: prod.slug, licenseKey },
    { nonce: bodyNonce, timestamp: Date.now(), nonceInBody: true, timestampInBody: true },
  );
  assert.equal(bodyRes.status, 200);
  assert.equal(bodyRes.json?.valid, true);
  assert.equal(bodyRes.json?.code, 'VALID');
  assert.equal(bodyRes.headers.get('x-response-nonce'), bodyNonce);
  assert.equal(bodyRes.json?.nonce, bodyNonce);
});

test('T1-F05-05: Request timestamps inside +/-300s skew window (+290s and -290s) succeed with signed serverTime', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const plusRes = await client.validate(
    { product: prod.slug, licenseKey },
    { nonce: randomNonce(24), timestamp: Date.now() + 290_000 },
  );
  assert.equal(plusRes.status, 200);
  assert.equal(plusRes.json?.valid, true);
  assert.equal(plusRes.json?.code, 'VALID');
  assert.ok(Math.abs(plusRes.json.serverTime - Date.now()) < 30_000);

  const minusRes = await client.validate(
    { product: prod.slug, licenseKey },
    { nonce: randomNonce(24), timestamp: Date.now() - 290_000 },
  );
  assert.equal(minusRes.status, 200);
  assert.equal(minusRes.json?.valid, true);
  assert.equal(minusRes.json?.code, 'VALID');
  assert.ok(Math.abs(minusRes.json.serverTime - Date.now()) < 30_000);
});

test('T1-F05-06: TLS 1.3 SERVER_HELLO provides verified 32B server_nonce and accepts monotonic seq frames (1->2->3)', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'FLOATING', max_machines: 2, lease_ttl_seconds: 300 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);
  const jwks = await client.fetchJwks(true);

  const tlsClient = new TlsLicenseClient({ jwks });
  try {
    const hello = await tlsClient.connect({
      host: env.tlsHost,
      port: env.tlsPort,
      caCertPath: env.certPath,
      pinSpki: env.spkiSha256,
    });
    assert.equal(hello.type, 'SERVER_HELLO');
    assert.equal(tlsClient.serverNonceRaw.length, 32);
    assert.equal(tlsClient.serverX25519PubRaw.length, 32);

    // seq = 1: AUTH_REQUEST
    const authFrame = await tlsClient.auth({
      product: prod.slug,
      licenseKey,
      fingerprint: makeFingerprint(),
      components: makeComponents(),
    });
    assert.equal(authFrame.type, 'AUTH_RESPONSE');
    assert.equal(
      authFrame.payload?.valid ?? authFrame.payload?.authenticated ?? authFrame.payload?.success,
      true,
      `Expected explicit positive TLS AUTH_RESPONSE, got: ${JSON.stringify(authFrame.payload)}`,
    );
    assert.notEqual(authFrame.payload?.valid, false);
    assert.notEqual(authFrame.payload?.success, false);
    assert.equal(authFrame.payload?.error, undefined, `Unexpected error in AUTH_RESPONSE: ${JSON.stringify(authFrame.payload)}`);
    assert.ok(
      typeof tlsClient.leaseToken === 'string' && tlsClient.leaseToken.length >= 32,
      'Expected opaque high-entropy lease_token on TLS AUTH_RESPONSE',
    );
    assert.equal(tlsClient.sessionKey.length, 32);

    // seq = 2: HEARTBEAT
    const hbFrame = await tlsClient.heartbeat();
    assert.equal(hbFrame.type, 'HEARTBEAT_RESPONSE');
    assert.equal(
      hbFrame.payload?.valid ?? hbFrame.payload?.success ?? hbFrame.payload?.ok,
      true,
      `Expected explicit positive TLS HEARTBEAT_RESPONSE, got: ${JSON.stringify(hbFrame.payload)}`,
    );
    assert.notEqual(hbFrame.payload?.valid, false);
    assert.notEqual(hbFrame.payload?.success, false);
    assert.equal(hbFrame.payload?.error, undefined, `Unexpected error in HEARTBEAT_RESPONSE: ${JSON.stringify(hbFrame.payload)}`);
    assert.equal(typeof hbFrame.server_time, 'number');

    // seq = 3: LOGOUT
    const logoutFrame = await tlsClient.logout();
    assert.equal(logoutFrame.type, 'LOGOUT_RESPONSE');
    assert.notEqual(logoutFrame.payload?.valid, false);
    assert.notEqual(logoutFrame.payload?.success, false);
    assert.notEqual(logoutFrame.payload?.ok, false);
    assert.equal(logoutFrame.payload?.error, undefined, `Unexpected error in LOGOUT_RESPONSE: ${JSON.stringify(logoutFrame.payload)}`);
    assert.equal(typeof logoutFrame.server_time, 'number');
  } finally {
    await tlsClient.close();
  }
});

// ============================================================================
// F06: Dual Validation Pipeline: Public Client vs Server RPC (6 tests)
// ============================================================================

test('T1-F06-01: Public POST /api/v1/client/validate passes ordered 28-code pipeline with complete VALID envelope', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const res = await client.validate({
    product: prod.slug,
    licenseKey,
    fingerprint: makeFingerprint(),
  });
  assert.equal(res.status, 200);
  assert.equal(res.json?.success, true);
  assert.equal(res.json?.valid, true);
  assert.equal(res.json?.code, 'VALID');
  assert.equal(typeof res.json?.message, 'string');
  assert.ok(res.json.message.length > 0);
  assert.equal(typeof res.json?.serverTime, 'number');
  assert.ok(res.json?.data && typeof res.json.data === 'object');
  assert.ok(res.verified?.kid);
});

test('T1-F06-02: Server-to-Server RPC POST /api/v1/licenses/validate succeeds with Bearer slsk_ API key (licenses:verify)', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const apiKeyObj = await admin.createApiKey({
    scopes: ['licenses:verify'],
    product_ids: [prod.id],
  });
  const apiKeySecret = getApiKeySecret(apiKeyObj);

  const res = await client.rpcPost('validate', apiKeySecret, {
    product: prod.slug,
    licenseKey,
  });
  assert.equal(res.status, 200);
  assert.equal(res.json?.success, true);
  assert.equal(res.json?.valid, true);
  assert.equal(res.json?.code, 'VALID');
  assert.ok(res.verified?.kid, 'Server RPC responses must also be Ed25519 signed');
});

test('T1-F06-03: Server RPC activate, heartbeat, and deactivate complete full seat lifecycle with scoped API key', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    max_machines: 1,
    lease_ttl_seconds: 300,
    heartbeat_interval_seconds: 60,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const apiKeyObj = await admin.createApiKey({
    scopes: ['licenses:verify', 'licenses:write'],
    product_ids: [prod.id],
  });
  const apiKeySecret = getApiKeySecret(apiKeyObj);
  const fp = makeFingerprint();

  const actRes = await client.rpcPost('activate', apiKeySecret, {
    product: prod.slug,
    licenseKey,
    fingerprint: fp,
  });
  assert.equal(actRes.status, 200);
  assert.equal(actRes.json?.valid, true);
  assert.equal(actRes.json?.code, 'VALID');
  const leaseToken = getLeaseToken(actRes);

  const hbRes = await client.rpcPost('heartbeat', apiKeySecret, { leaseToken });
  assert.equal(hbRes.status, 200);
  assert.equal(hbRes.json?.valid, true);
  assert.equal(hbRes.json?.code, 'VALID');
  assert.ok(hbRes.json?.data?.expiresAt ?? hbRes.json?.data?.expires_at);

  const deactRes = await client.rpcPost('deactivate', apiKeySecret, {
    product: prod.slug,
    licenseKey,
    fingerprint: fp,
    leaseToken,
  });
  assert.equal(deactRes.status, 200);
  assert.equal(deactRes.json?.success, true);

  // Confirm seat was actually freed by activating a different machine
  const actOther = await client.rpcPost('activate', apiKeySecret, {
    product: prod.slug,
    licenseKey,
    fingerprint: makeFingerprint(),
  });
  assert.equal(actOther.status, 200);
  assert.equal(actOther.json?.valid, true);
  assert.equal(actOther.json?.code, 'VALID');
});

test('T1-F06-04: Activation conditions (enforced) and meta (informational) persist on machine and pass matching validation', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'NODE_LOCKED', max_machines: 1 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);
  const fp = makeFingerprint();

  const actRes = await client.activate({
    product: prod.slug,
    licenseKey,
    fingerprint: fp,
    machineName: 'eu-prod-worker-01',
    conditions: { env: 'prod', region: 'eu-central' },
    meta: { hostname: 'worker-01', buildNumber: '420' },
  });
  assert.equal(actRes.status, 200);
  assert.equal(actRes.json?.valid, true);
  assert.equal(actRes.json?.code, 'VALID');

  const valRes = await client.validate({
    product: prod.slug,
    licenseKey,
    fingerprint: fp,
    conditions: { env: 'prod', region: 'eu-central' },
  });
  assert.equal(valRes.status, 200);
  assert.equal(valRes.json?.valid, true);
  assert.equal(valRes.json?.code, 'VALID');

  const machinesRes = await admin.get('/api/v1/admin/machines', { query: { license_id: lic.id } });
  assert.equal(machinesRes.status, 200);
  const machines = getList(machinesRes);
  const machine = machines.find((m) => m.license_id === lic.id);
  assert.ok(machine, 'Expected activated machine record in admin machines list');
  const rawConditions = typeof machine.conditions_json === 'string' ? JSON.parse(machine.conditions_json) : (machine.conditions ?? machine.conditions_json);
  const rawMeta = typeof machine.meta_json === 'string' ? JSON.parse(machine.meta_json) : (machine.meta ?? machine.meta_json);
  assert.equal(rawConditions?.env, 'prod');
  assert.equal(rawConditions?.region, 'eu-central');
  assert.equal(rawMeta?.hostname, 'worker-01');
});

test('T1-F06-05: End-user register redeems unused license key and login with username+password+HWID issues leaseToken', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 86400,
    max_machines: 2,
    lease_ttl_seconds: 300,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const username = uid('enduser');
  const email = `${username}@example.test`;
  const password = `Str0ng!Pass#${uid('pw')}`;

  const regRes = await client.register({
    product: prod.slug,
    licenseKey,
    username,
    email,
    password,
  });
  assert.ok(regRes.status === 201 || regRes.status === 200, `Register failed: ${regRes.status} ${regRes.text}`);
  assert.equal(regRes.json?.success, true);
  assert.equal(regRes.json?.valid, true);
  assert.equal(regRes.json?.code, 'VALID');
  assert.ok(regRes.verified?.kid);

  const loginRes = await client.login({
    product: prod.slug,
    username,
    password,
    fingerprint: makeFingerprint(),
    components: makeComponents(),
  });
  assert.equal(loginRes.status, 200);
  assert.equal(loginRes.json?.valid, true);
  assert.equal(loginRes.json?.code, 'VALID');
  const leaseToken = getLeaseToken(loginRes);

  const hbRes = await client.heartbeat({ leaseToken });
  assert.equal(hbRes.status, 200);
  assert.equal(hbRes.json?.valid, true);
  assert.equal(hbRes.json?.code, 'VALID');
});

test('T1-F06-06: Authenticated end-user upgrade applies a new higher-tier license key cleanly', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const entBasic = await admin.createEntitlement(prod.id, { slug: 'tier-basic', name: 'Basic Tier' });
  const entPro = await admin.createEntitlement(prod.id, { slug: 'tier-pro', name: 'Pro Tier' });

  const basicPol = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 86400,
    max_machines: 2,
    entitlement_ids: [entBasic.id],
  });
  const proPol = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 2592000,
    max_machines: 5,
    entitlement_ids: [entBasic.id, entPro.id],
  });

  const basicLic = await admin.createLicense({ product_id: prod.id, policy_id: basicPol.id });
  const proLic = await admin.createLicense({ product_id: prod.id, policy_id: proPol.id });
  const basicKey = getLicenseKey(basicLic);
  const proKey = getLicenseKey(proLic);

  const attachProRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(proLic.id)}/entitlements`, {
    entitlement_id: entPro.id,
  });
  assert.ok(
    attachProRes.status === 200 || attachProRes.status === 201,
    `Attach tier-pro entitlement failed: ${attachProRes.status} ${attachProRes.text}`,
  );

  const username = uid('upguser');
  const password = `Upg!Str0ng#${uid('pw')}`;
  const regRes = await client.register({
    product: prod.slug,
    licenseKey: basicKey,
    username,
    email: `${username}@example.test`,
    password,
  });
  assert.ok(regRes.status === 201 || regRes.status === 200, `Register failed: ${regRes.status} ${regRes.text}`);
  assert.equal(regRes.json?.valid, true);

  // Confirm basicLic is bound to the registered user and proLic starts unowned
  const basicAfterReg = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(basicLic.id)}`);
  assert.equal(basicAfterReg.status, 200);
  const registeredUserId = basicAfterReg.json?.data?.user_id;
  assert.ok(typeof registeredUserId === 'string' && registeredUserId.length > 0, 'Expected registered user_id on basicLic');

  const proBeforeUpgrade = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(proLic.id)}`);
  assert.equal(proBeforeUpgrade.status, 200);
  assert.equal(proBeforeUpgrade.json?.data?.user_id ?? null, null, 'Unused proLic must start unowned prior to upgrade');

  const fp = makeFingerprint();
  const loginRes = await client.login({
    product: prod.slug,
    username,
    password,
    fingerprint: fp,
  });
  assert.equal(loginRes.status, 200);
  assert.equal(loginRes.json?.valid, true);
  const leaseToken = getLeaseToken(loginRes);

  const upgradeRes = await client.upgrade({
    leaseToken,
    product: prod.slug,
    licenseKey: proKey,
    username,
    password,
    fingerprint: fp,
  });
  assert.equal(upgradeRes.status, 200, `Upgrade failed: ${upgradeRes.status} ${upgradeRes.text}`);
  assert.equal(upgradeRes.json?.success, true);
  assert.equal(upgradeRes.json?.valid, true);
  assert.equal(upgradeRes.json?.code, 'VALID');
  assert.ok(upgradeRes.verified?.kid);

  // Verify DB ownership mutation: proLic must now be owned by the registered user
  const proAfterUpgrade = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(proLic.id)}`);
  assert.equal(proAfterUpgrade.status, 200);
  assert.equal(
    proAfterUpgrade.json?.data?.user_id,
    registeredUserId,
    `Upgraded license ${proLic.id} must be bound to registered user ${registeredUserId}, got: ${proAfterUpgrade.text}`,
  );

  // Verify fresh user login reflects the upgraded license and tier-pro entitlement
  const postLoginRes = await client.login({
    product: prod.slug,
    username,
    password,
    fingerprint: fp,
  });
  assert.equal(postLoginRes.status, 200, `Post-upgrade login failed: ${postLoginRes.status} ${postLoginRes.text}`);
  assert.equal(postLoginRes.json?.valid, true);
  assert.equal(postLoginRes.json?.code, 'VALID');
  assert.ok(postLoginRes.verified?.kid);
  const upgradedLease = getLeaseToken(postLoginRes);

  const postLoginLicId =
    postLoginRes.json?.data?.license?.id ??
    postLoginRes.json?.data?.licenseId ??
    postLoginRes.json?.data?.license_id;
  if (postLoginLicId !== undefined && postLoginLicId !== null) {
    assert.equal(postLoginLicId, proLic.id, 'Post-upgrade login must bind to the upgraded proLic');
  }

  let postEnts =
    postLoginRes.json?.data?.entitlements ?? postLoginRes.json?.data?.license?.entitlements;
  if (!Array.isArray(postEnts)) {
    const hbAfter = await client.heartbeat({ leaseToken: upgradedLease });
    assert.equal(hbAfter.status, 200, `Post-upgrade heartbeat failed: ${hbAfter.status} ${hbAfter.text}`);
    assert.equal(hbAfter.json?.valid, true);
    assert.equal(hbAfter.json?.code, 'VALID');
    postEnts = hbAfter.json?.data?.entitlements ?? hbAfter.json?.data?.license?.entitlements;
  }
  assert.ok(Array.isArray(postEnts), 'Expected entitlements array on post-upgrade login or heartbeat');
  const postSlugs = postEnts.map((e) => (typeof e === 'string' ? e : e?.slug));
  assert.ok(
    postSlugs.includes('tier-pro'),
    `Post-upgrade login session must reflect upgraded entitlement tier-pro, got: ${JSON.stringify(postEnts)}`,
  );

  const proVal = await client.validate({
    product: prod.slug,
    licenseKey: proKey,
    entitlements: ['tier-pro'],
  });
  assert.equal(proVal.status, 200);
  assert.equal(proVal.json?.valid, true);
  assert.equal(proVal.json?.code, 'VALID');
});
