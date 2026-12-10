import { test } from 'node:test';
import assert from 'node:assert/strict';
import { getTestEnv, makeFingerprint, sleep } from '../lib/env.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import { randomNonce, mutateKeyTypo } from '../lib/crypto.mjs';

function extractKey(lic) {
  const key = lic?.licenseKey ?? lic?.license_key ?? lic?.key;
  assert.ok(typeof key === 'string' && key.length > 8, `Expected license key string, got: ${JSON.stringify(lic)}`);
  return key;
}

function extractApiKeySecret(apiKeyObj) {
  const secret = apiKeyObj?.key ?? apiKeyObj?.apiKey ?? apiKeyObj?.api_key ?? apiKeyObj?.secret ?? apiKeyObj?.token;
  assert.ok(typeof secret === 'string' && secret.startsWith('slsk_'), `Expected slsk_ API key secret, got: ${JSON.stringify(apiKeyObj)}`);
  return secret;
}

function extractChallengeNonce(chRes) {
  const data = chRes.json?.data;
  assert.ok(
    data && typeof data === 'object' && !Array.isArray(data),
    `Expected object chRes.json.data from /api/v1/client/challenge, got: ${chRes.text}`,
  );
  const nonce = data.challengeNonce ?? data.challenge ?? data.nonce;
  assert.ok(typeof nonce === 'string' && nonce.length >= 16, `Expected server-issued challenge nonce in data, got: ${chRes.text}`);
  const echoedResponseNonce = chRes.headers.get('x-response-nonce');
  assert.notStrictEqual(
    nonce,
    echoedResponseNonce,
    `Challenge nonce must be freshly server-issued, not echoed X-Response-Nonce (${echoedResponseNonce})`,
  );
  return nonce;
}

async function createAuthedClients() {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);
  const loginRes = await admin.login(env.admin.username, env.admin.password);
  assert.strictEqual(loginRes.status, 200, `Admin login failed: ${loginRes.text}`);
  const client = new ClientApi(env.baseUrl);
  return { env, admin, client };
}

test('T2-F05-01: Replaying an already-used request nonce returns 409 REPLAY_DETECTED (Ed25519-signed)', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const reusedNonce = randomNonce(24);
  const first = await client.validate({ product: prod.slug, licenseKey: key }, { nonce: reusedNonce });
  assert.ok(first.verified && first.verified.kid);
  assert.strictEqual(first.status, 200);
  assert.strictEqual(first.json?.valid, true);

  const replay = await client.validate({ product: prod.slug, licenseKey: key }, { nonce: reusedNonce });
  assert.ok(replay.verified && replay.verified.kid, 'REPLAY_DETECTED must be Ed25519-signed');
  assert.strictEqual(replay.status, 409);
  assert.strictEqual(replay.json?.valid, false);
  assert.strictEqual(replay.json?.code, 'REPLAY_DETECTED');
});

test('T2-F05-02: Future timestamp beyond +CLOCK_SKEW_MS returns 400 CLOCK_SKEW with signed serverTime', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const futureTs = Date.now() + 360_000;
  const res = await client.validate({ product: prod.slug, licenseKey: key }, { timestamp: futureTs });
  assert.ok(res.verified && res.verified.kid, 'CLOCK_SKEW response must be Ed25519-signed');
  assert.strictEqual(res.status, 400);
  assert.strictEqual(res.json?.valid, false);
  assert.strictEqual(res.json?.code, 'CLOCK_SKEW');
  const bodyServerTime = res.json?.serverTime ?? res.json?.server_time ?? res.json?.data?.serverTime;
  assert.ok(Number.isFinite(Number(bodyServerTime)), `Expected serverTime in CLOCK_SKEW body: ${res.text}`);
  assert.ok(Math.abs(Number(bodyServerTime) - Date.now()) < 30_000, 'Signed serverTime must reflect current server clock');
});

test('T2-F05-03: Past timestamp beyond -CLOCK_SKEW_MS returns 400 CLOCK_SKEW with signed serverTime', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const pastTs = Date.now() - 360_000;
  const res = await client.validate({ product: prod.slug, licenseKey: key }, { timestamp: pastTs });
  assert.ok(res.verified && res.verified.kid, 'CLOCK_SKEW response must be Ed25519-signed');
  assert.strictEqual(res.status, 400);
  assert.strictEqual(res.json?.valid, false);
  assert.strictEqual(res.json?.code, 'CLOCK_SKEW');
  const bodyServerTime = res.json?.serverTime ?? res.json?.server_time ?? res.json?.data?.serverTime;
  assert.ok(Number.isFinite(Number(bodyServerTime)), `Expected serverTime in CLOCK_SKEW body: ${res.text}`);
  assert.ok(Math.abs(Number(bodyServerTime) - Date.now()) < 30_000);
});

test('T2-F05-04: Reusing a single-use 2-step /api/v1/client/challenge nonce returns 409 REPLAY_DETECTED', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 2 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);
  const fp = makeFingerprint('t2-f05-04-fp');

  const chRes = await client.challenge();
  assert.ok(chRes.verified && chRes.verified.kid);
  assert.strictEqual(chRes.status, 200);
  const chNonce = extractChallengeNonce(chRes);

  const act1 = await client.activate({ product: prod.slug, licenseKey: key, fingerprint: fp }, { nonce: chNonce });
  assert.ok(act1.verified && act1.verified.kid);
  assert.strictEqual(act1.status, 200, `Challenge-backed activate failed: ${act1.text}`);
  assert.strictEqual(act1.json?.valid, true);

  const act2 = await client.activate({ product: prod.slug, licenseKey: key, fingerprint: fp }, { nonce: chNonce });
  assert.ok(act2.verified && act2.verified.kid, 'Reused challenge nonce error must be Ed25519-signed');
  assert.strictEqual(act2.status, 409);
  assert.strictEqual(act2.json?.valid, false);
  assert.strictEqual(act2.json?.code, 'REPLAY_DETECTED');
});

test('T2-F05-05: Expired 2-step /challenge nonce (past 30s TTL) and forged challenge nonce are rejected', { timeout: 60_000 }, async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 2 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);
  const fp = makeFingerprint('t2-f05-05-fp');

  const chRes = await client.challenge();
  assert.ok(chRes.verified && chRes.verified.kid);
  assert.strictEqual(chRes.status, 200);
  const chNonce = extractChallengeNonce(chRes);

  // Wait past the 30s single-use challenge TTL.
  await sleep(31_500);

  const expiredRes = await client.activate(
    { product: prod.slug, licenseKey: key, fingerprint: fp },
    { nonce: chNonce },
  );
  assert.ok(expiredRes.verified && expiredRes.verified.kid, 'Expired challenge error must be Ed25519-signed');
  assert.ok(
    [400, 401, 409].includes(expiredRes.status),
    `Expected expired 30s challenge nonce rejection (400/401/409), got ${expiredRes.status}: ${expiredRes.text}`,
  );
  assert.strictEqual(expiredRes.json?.valid, false);
  assert.ok(
    typeof expiredRes.json?.code === 'string' && expiredRes.json.code.length > 0 && expiredRes.json.code !== 'VALID',
    `Expected non-empty non-VALID error code on expired challenge rejection: ${expiredRes.text}`,
  );

  // Forged challenge nonce reusing server challenge prefix (if any) must also fail with a non-empty error code.
  const prefixMatch = /^([a-z]+_)/i.exec(chNonce);
  if (prefixMatch) {
    const forgedChallenge = `${prefixMatch[1]}${randomNonce(20)}`;
    const forgedRes = await client.activate(
      { product: prod.slug, licenseKey: key, fingerprint: fp },
      { nonce: forgedChallenge },
    );
    assert.ok(forgedRes.verified && forgedRes.verified.kid, 'Forged challenge error must be Ed25519-signed');
    assert.ok(
      [400, 401, 409].includes(forgedRes.status),
      `Expected forged prefixed challenge nonce rejection, got ${forgedRes.status}: ${forgedRes.text}`,
    );
    assert.strictEqual(forgedRes.json?.valid, false);
    assert.ok(
      typeof forgedRes.json?.code === 'string' && forgedRes.json.code.length > 0 && forgedRes.json.code !== 'VALID',
      `Expected non-empty non-VALID error code on forged challenge rejection: ${forgedRes.text}`,
    );
  }
});

test('T2-F05-06: Short/malformed nonce (< 16 bytes) and non-numeric or negative timestamp return 400 MALFORMED_REQUEST', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  // Short nonce (< 16 chars)
  const shortNonceRes = await client.validate(
    { product: prod.slug, licenseKey: key },
    { nonce: 'short', expectedNonce: null },
  );
  assert.ok(shortNonceRes.verified && shortNonceRes.verified.kid, 'Short nonce error must be Ed25519-signed');
  assert.strictEqual(shortNonceRes.status, 400);
  assert.strictEqual(shortNonceRes.json?.valid, false);
  assert.strictEqual(shortNonceRes.json?.code, 'MALFORMED_REQUEST');
  assert.ok(['none', 'short'].includes(shortNonceRes.headers.get('x-response-nonce')));

  // Missing nonce completely
  const omitNonceRes = await client.validate(
    { product: prod.slug, licenseKey: key },
    { omitNonce: true },
  );
  assert.ok(omitNonceRes.verified && omitNonceRes.verified.kid);
  assert.strictEqual(omitNonceRes.status, 400);
  assert.strictEqual(omitNonceRes.json?.valid, false);
  assert.strictEqual(omitNonceRes.json?.code, 'MALFORMED_REQUEST');
  assert.strictEqual(omitNonceRes.headers.get('x-response-nonce'), 'none');

  // Non-numeric timestamp
  const badTsRes = await client.validate(
    { product: prod.slug, licenseKey: key },
    { timestamp: 'not-a-number' },
  );
  assert.ok(badTsRes.verified && badTsRes.verified.kid);
  assert.strictEqual(badTsRes.status, 400);
  assert.strictEqual(badTsRes.json?.valid, false);
  assert.strictEqual(badTsRes.json?.code, 'MALFORMED_REQUEST');

  // Negative timestamp
  const negTsRes = await client.validate(
    { product: prod.slug, licenseKey: key },
    { timestamp: -1000 },
  );
  assert.ok(negTsRes.verified && negTsRes.verified.kid);
  assert.strictEqual(negTsRes.status, 400);
  assert.strictEqual(negTsRes.json?.valid, false);
  assert.ok(['MALFORMED_REQUEST', 'CLOCK_SKEW'].includes(negTsRes.json?.code));
});

test('T2-F06-01: Server RPC /api/v1/licenses/validate returns HTTP 200 with valid:false and exact code for expired/revoked/suspended/missing', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const expPol = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 1,
    expiration_basis: 'FROM_CREATION',
    grace_period_seconds: 0,
  });

  const apiKeyObj = await admin.createApiKey({ scopes: ['licenses:verify'], product_ids: [prod.id] });
  const apiKey = extractApiKeySecret(apiKeyObj);

  const expLic = await admin.createLicense({ product_id: prod.id, policy_id: expPol.id });
  const revLic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const suspLic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const rotLic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const missingKey = extractKey(rotLic);

  assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${revLic.id}/revoke`, { reason: 'rpc revoke' })).status, 200);
  assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${suspLic.id}/suspend`, { reason: 'rpc suspend' })).status, 200);
  assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${rotLic.id}/rotate`, { reason: 'rpc missing' })).status, 200);

  await sleep(1400);

  const cases = [
    { key: extractKey(expLic), expectedCode: 'EXPIRED' },
    { key: extractKey(revLic), expectedCode: 'REVOKED' },
    { key: extractKey(suspLic), expectedCode: 'SUSPENDED' },
    { key: missingKey, expectedCode: 'NOT_FOUND' },
  ];

  for (const c of cases) {
    const res = await client.rpcPost('validate', apiKey, { product: prod.slug, licenseKey: c.key });
    assert.ok(res.verified && res.verified.kid, `Server RPC (${c.expectedCode}) must be Ed25519-signed`);
    assert.strictEqual(res.status, 200, `Server RPC must return HTTP 200 for ${c.expectedCode}, got ${res.status}: ${res.text}`);
    assert.strictEqual(res.json?.valid, false);
    assert.strictEqual(res.json?.code, c.expectedCode);
  }
});

function assertRpcAuthRejection(res, expectedStatus, label) {
  assert.strictEqual(res.status, expectedStatus, `Expected ${expectedStatus} for ${label}, got ${res.status}: ${res.text}`);
  assert.ok(res.json && typeof res.json === 'object', `Expected structured JSON error envelope for ${label}, got: ${res.text}`);
  assert.strictEqual(res.json.success, false, `Expected success:false for ${label}: ${res.text}`);
  const errCode = res.json?.error?.code ?? res.json?.code;
  assert.ok(typeof errCode === 'string' && errCode.length > 0, `Expected non-empty error code for ${label}: ${res.text}`);
  const errMsg = res.json?.error?.message ?? res.json?.message;
  assert.ok(typeof errMsg === 'string' && errMsg.length > 0, `Expected non-empty error message for ${label}: ${res.text}`);
  assert.notStrictEqual(res.json.valid, true, `Rejected RPC auth response for ${label} must never report valid:true`);
}

test('T2-F06-02: Server RPC /api/v1/licenses/validate rejects missing, forged, and wrong-scope API keys', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  // Missing Authorization header -> 401
  const missingRes = await client.rpcPost('validate', '', { product: prod.slug, licenseKey: key }, { skipVerify: true });
  assertRpcAuthRejection(missingRes, 401, 'missing API key');

  // Forged API key -> 401
  const forgedRes = await client.rpcPost(
    'validate',
    'slsk_test_forgedid0001_00000000000000000000000000000000',
    { product: prod.slug, licenseKey: key },
    { skipVerify: true },
  );
  assertRpcAuthRejection(forgedRes, 401, 'forged API key');

  // Valid API key lacking licenses:verify scope (audit:read only) -> 403
  const wrongScopeObj = await admin.createApiKey({ scopes: ['audit:read'], product_ids: [prod.id] });
  const wrongScopeKey = extractApiKeySecret(wrongScopeObj);
  const forbiddenRes = await client.rpcPost(
    'validate',
    wrongScopeKey,
    { product: prod.slug, licenseKey: key },
    { skipVerify: true },
  );
  assertRpcAuthRejection(forbiddenRes, 403, 'wrong-scope API key');
});

test('T2-F06-03: Activation conditions mismatch returns 403 CONDITION_MISMATCH while matching conditions succeed', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'NODE_LOCKED', duration_seconds: 86400, max_machines: 1 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);
  const fp = makeFingerprint('t2-f06-03-cond');

  const actRes = await client.activate({
    product: prod.slug,
    licenseKey: key,
    fingerprint: fp,
    conditions: { env: 'prod', region: 'eu-central' },
    meta: { hostLabel: 'workstation-1' },
  });
  assert.ok(actRes.verified && actRes.verified.kid);
  assert.strictEqual(actRes.status, 200, `Condition activate failed: ${actRes.text}`);

  // Mismatched conditions -> 403 CONDITION_MISMATCH
  const badCond = await client.validate({
    product: prod.slug,
    licenseKey: key,
    fingerprint: fp,
    conditions: { env: 'dev', region: 'eu-central' },
  });
  assert.ok(badCond.verified && badCond.verified.kid);
  assert.strictEqual(badCond.status, 403);
  assert.strictEqual(badCond.json?.valid, false);
  assert.strictEqual(badCond.json?.code, 'CONDITION_MISMATCH');

  // Matching conditions -> 200 VALID
  const goodCond = await client.validate({
    product: prod.slug,
    licenseKey: key,
    fingerprint: fp,
    conditions: { env: 'prod', region: 'eu-central' },
  });
  assert.ok(goodCond.verified && goodCond.verified.kid);
  assert.strictEqual(goodCond.status, 200);
  assert.strictEqual(goodCond.json?.valid, true);
  assert.strictEqual(goodCond.json?.code, 'VALID');
});

test('T2-F06-04: Failed validation or activation NEVER deducts usage quota or allocates a floating seat', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 1,
    max_uses: 10,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${lic.id}/suspend`, { reason: 'no-deduct test' })).status, 200);

  const fp1 = makeFingerprint('t2-f06-04-m1');
  const failVal = await client.validate({
    product: prod.slug,
    licenseKey: key,
    fingerprint: fp1,
    incrementUsage: 5,
  });
  assert.ok(failVal.verified && failVal.verified.kid);
  assert.strictEqual(failVal.status, 403);
  assert.strictEqual(failVal.json?.code, 'SUSPENDED');

  const failAct = await client.activate({
    product: prod.slug,
    licenseKey: key,
    fingerprint: fp1,
    incrementUsage: 3,
  });
  assert.ok(failAct.verified && failAct.verified.kid);
  assert.strictEqual(failAct.status, 403);
  assert.strictEqual(failAct.json?.code, 'SUSPENDED');

  // Reinstate and verify 0 uses deducted and 0 machines occupied.
  assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${lic.id}/reinstate`, { reason: 'resume' })).status, 200);

  const getLic = await admin.get(`/api/v1/admin/licenses/${lic.id}`);
  assert.strictEqual(getLic.status, 200);
  assert.strictEqual(Number(getLic.json?.data?.uses ?? 0), 0, 'Suspended calls must deduct 0 usage');

  const machinesRes = await admin.get('/api/v1/admin/machines', { query: { license_id: lic.id } });
  assert.strictEqual(machinesRes.status, 200);
  const machines = Array.isArray(machinesRes.json?.data) ? machinesRes.json.data : machinesRes.json?.data?.items ?? [];
  assert.strictEqual(machines.length, 0, 'Suspended activate must occupy 0 seats');

  // Seat 1 can now activate cleanly.
  const okAct = await client.activate({ product: prod.slug, licenseKey: key, fingerprint: makeFingerprint('t2-f06-04-m2') });
  assert.strictEqual(okAct.status, 200);
  assert.strictEqual(okAct.json?.code, 'VALID');
});

test('T2-F06-05: Strict short-circuit validation precedence order (CLOCK_SKEW > KEY_FORMAT > NOT_FOUND; REPLAY > KILL_SWITCH > REVOKED > VERSION_OUTDATED)', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct({ min_client_version: '3.0.0' });
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  // Create and rotate away a second license to obtain a valid-format nonexistent (NOT_FOUND) key.
  const ghostLic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const notFoundKey = extractKey(ghostLic);
  const ghostRot = await admin.post(`/api/v1/admin/licenses/${ghostLic.id}/rotate`, { reason: 'T2-F06-05 not-found key' });
  assert.strictEqual(ghostRot.status, 200, `Rotate ghost license failed: ${ghostRot.text}`);

  // Control: valid timestamp + rotated-away valid-format key MUST return 404 NOT_FOUND (not KEY_FORMAT_INVALID).
  const notFoundCtrl = await client.validate({ product: prod.slug, licenseKey: notFoundKey, clientVersion: '3.0.0' });
  assert.ok(notFoundCtrl.verified && notFoundCtrl.verified.kid);
  assert.strictEqual(notFoundCtrl.status, 404);
  assert.strictEqual(notFoundCtrl.json?.valid, false);
  assert.strictEqual(notFoundCtrl.json?.code, 'NOT_FOUND');

  // 1a. CLOCK_SKEW (2) MUST beat KEY_FORMAT_INVALID (5).
  const skewVsFmt = await client.validate(
    { product: prod.slug, licenseKey: mutateKeyTypo(key), clientVersion: '1.0.0' },
    { timestamp: Date.now() - 400_000 },
  );
  assert.ok(skewVsFmt.verified && skewVsFmt.verified.kid);
  assert.strictEqual(skewVsFmt.status, 400);
  assert.strictEqual(skewVsFmt.json?.valid, false);
  assert.strictEqual(skewVsFmt.json?.code, 'CLOCK_SKEW');

  // 1b. CLOCK_SKEW (2) MUST beat NOT_FOUND (6) for a valid-format rotated-away key.
  const skewVsNotFound = await client.validate(
    { product: prod.slug, licenseKey: notFoundKey, clientVersion: '1.0.0' },
    { timestamp: Date.now() + 400_000 },
  );
  assert.ok(skewVsNotFound.verified && skewVsNotFound.verified.kid);
  assert.strictEqual(skewVsNotFound.status, 400);
  assert.strictEqual(skewVsNotFound.json?.valid, false);
  assert.strictEqual(skewVsNotFound.json?.code, 'CLOCK_SKEW');

  // Consume a valid nonce first so we can replay it under kill-switch.
  const consumedNonce = randomNonce(24);
  const prime = await client.validate(
    { product: prod.slug, licenseKey: key, clientVersion: '3.0.0' },
    { nonce: consumedNonce },
  );
  assert.strictEqual(prime.status, 200);

  // Revoke license and enable kill-switch.
  assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${lic.id}/revoke`, { reason: 'precedence test' })).status, 200);
  assert.strictEqual((await admin.post(`/api/v1/admin/products/${prod.id}/kill-switch`, { enabled: true, message: 'ks precedence' })).status, 200);

  // 2. REPLAY_DETECTED (3) MUST beat KILL_SWITCH_ACTIVE (4).
  const replayVsKs = await client.validate(
    { product: prod.slug, licenseKey: key, clientVersion: '1.0.0' },
    { nonce: consumedNonce },
  );
  assert.ok(replayVsKs.verified && replayVsKs.verified.kid);
  assert.strictEqual(replayVsKs.status, 409);
  assert.strictEqual(replayVsKs.json?.valid, false);
  assert.strictEqual(replayVsKs.json?.code, 'REPLAY_DETECTED');

  // 3. KILL_SWITCH_ACTIVE (4) MUST beat REVOKED (10) & VERSION_OUTDATED (14).
  const ksVsRev = await client.validate({ product: prod.slug, licenseKey: key, clientVersion: '1.0.0' });
  assert.ok(ksVsRev.verified && ksVsRev.verified.kid);
  assert.strictEqual(ksVsRev.status, 503);
  assert.strictEqual(ksVsRev.json?.valid, false);
  assert.strictEqual(ksVsRev.json?.code, 'KILL_SWITCH_ACTIVE');

  // Disable kill-switch -> 4. REVOKED (10) MUST beat VERSION_OUTDATED (14).
  assert.strictEqual((await admin.post(`/api/v1/admin/products/${prod.id}/kill-switch`, { enabled: false })).status, 200);
  const revVsVer = await client.validate({ product: prod.slug, licenseKey: key, clientVersion: '1.0.0' });
  assert.ok(revVsVer.verified && revVsVer.verified.kid);
  assert.strictEqual(revVsVer.status, 403);
  assert.strictEqual(revVsVer.json?.valid, false);
  assert.strictEqual(revVsVer.json?.code, 'REVOKED');
});

test('T2-F06-06: Invalid raw JSON, non-object JSON, and missing required fields return signed 400 MALFORMED_REQUEST', async () => {
  const { client } = await createAuthedClients();

  // Broken raw JSON syntax
  const brokenJson = await client.signedPost('/api/v1/client/validate', null, {
    rawBody: '{broken-json',
    headers: { 'content-type': 'application/json' },
    expectedNonce: null,
  });
  assert.ok(brokenJson.verified && brokenJson.verified.kid, 'Invalid JSON 400 response must be Ed25519-signed');
  assert.strictEqual(brokenJson.status, 400);
  assert.strictEqual(brokenJson.json?.valid, false);
  assert.strictEqual(brokenJson.json?.code, 'MALFORMED_REQUEST');

  // Non-object JSON (array)
  const arrayJson = await client.signedPost('/api/v1/client/validate', null, {
    rawBody: '["not","an","object"]',
    headers: { 'content-type': 'application/json' },
    expectedNonce: null,
  });
  assert.ok(arrayJson.verified && arrayJson.verified.kid);
  assert.strictEqual(arrayJson.status, 400);
  assert.strictEqual(arrayJson.json?.valid, false);
  assert.strictEqual(arrayJson.json?.code, 'MALFORMED_REQUEST');

  // Empty object missing required product & licenseKey
  const emptyObj = await client.validate({});
  assert.ok(emptyObj.verified && emptyObj.verified.kid);
  assert.strictEqual(emptyObj.status, 400);
  assert.strictEqual(emptyObj.json?.valid, false);
  assert.strictEqual(emptyObj.json?.code, 'MALFORMED_REQUEST');
});
