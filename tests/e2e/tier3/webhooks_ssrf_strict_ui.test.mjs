import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, verify } from 'node:crypto';

import {
  getTestEnv,
  makeFingerprint,
  sleep,
  uid,
  uniquePrefix,
} from '../lib/env.mjs';
import { getFreePort, spawnIsolatedServer } from '../lib/server.mjs';
import {
  canonicalJson,
  computeJwkThumbprint,
  generateTotp,
  jwkToEd25519PublicKey,
  parseOtpauthUri,
  verifyStandardWebhook,
} from '../lib/crypto.mjs';
import { AdminClient, ClientApi, rawRequest } from '../lib/http.mjs';
import { startWebhookReceiver } from '../lib/webhook-receiver.mjs';
import { runPlaywrightScript } from '../lib/cli-runner.mjs';

async function createLoggedInAdmin(baseUrl, credentials) {
  const admin = new AdminClient(baseUrl);
  const res = await admin.login(credentials.username, credentials.password);
  assert.strictEqual(res.status, 200, `Admin login failed (${res.status}): ${res.text}`);
  assert.strictEqual(res.json?.success, true);
  return admin;
}

function extractLicense(created) {
  const license = created?.license ?? created;
  const id = license?.id ?? created?.id;
  const key = created?.key ?? created?.licenseKey ?? created?.license_key ?? license?.key;
  assert.ok(typeof id === 'string' && id.length > 0, `Missing license id in ${JSON.stringify(created)}`);
  assert.ok(typeof key === 'string' && key.length >= 12, `Missing license key in ${JSON.stringify(created)}`);
  return { id, key, license };
}

function extractLeaseToken(res) {
  const tok =
    res?.json?.data?.leaseToken ??
    res?.json?.data?.lease_token ??
    res?.json?.leaseToken ??
    res?.json?.lease_token;
  assert.ok(typeof tok === 'string' && tok.length >= 16, `Missing leaseToken in ${res?.text}`);
  return tok;
}

function extractWebhook(created) {
  const rec = created?.webhook ?? created;
  const id = rec?.id ?? created?.id;
  const secret = created?.secret ?? created?.signing_secret ?? created?.signingSecret;
  assert.ok(typeof id === 'string' && id.length > 0, `Missing webhook id in ${JSON.stringify(created)}`);
  assert.ok(
    typeof secret === 'string' && secret.startsWith('whsec_'),
    `Missing whsec_ webhook secret in ${JSON.stringify(created)}`,
  );
  return { id, secret };
}

function extractDeliveries(res) {
  const d = res?.json?.data;
  if (Array.isArray(d)) return d;
  if (Array.isArray(d?.items)) return d.items;
  if (Array.isArray(d?.deliveries)) return d.deliveries;
  return [];
}

function verifyCheckpointSignature(checkpoint, jwks) {
  const upToSeq = checkpoint.up_to_sequence ?? checkpoint.upToSequence;
  const headHash = checkpoint.head_hash ?? checkpoint.headHash;
  const kid = checkpoint.kid;
  const signature = checkpoint.signature;

  assert.ok(Number.isInteger(upToSeq) && upToSeq >= 1, `Invalid checkpoint up_to_sequence: ${JSON.stringify(checkpoint)}`);
  assert.ok(typeof headHash === 'string' && headHash.length === 64, `Invalid checkpoint head_hash: ${JSON.stringify(checkpoint)}`);
  assert.ok(typeof kid === 'string' && kid.length > 0, `Invalid checkpoint kid: ${JSON.stringify(checkpoint)}`);
  assert.ok(typeof signature === 'string' && signature.length > 0, `Invalid checkpoint signature: ${JSON.stringify(checkpoint)}`);

  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const jwk = keys.find((k) => k.kid === kid);
  assert.ok(jwk, `Checkpoint kid "${kid}" not found in JWKS`);
  assert.notStrictEqual(jwk.status, 'revoked');
  assert.strictEqual(computeJwkThumbprint(jwk), kid, 'Checkpoint JWK thumbprint mismatch');

  const sigBuf = Buffer.from(signature, 'base64');
  assert.strictEqual(sigBuf.length, 64, `Checkpoint Ed25519 signature must be 64 bytes (got ${sigBuf.length})`);

  const pubKey = jwkToEd25519PublicKey(jwk);
  const unsigned = { ...checkpoint };
  delete unsigned.signature;

  const candidateInputs = [
    canonicalJson(unsigned),
    canonicalJson({ up_to_sequence: upToSeq, head_hash: headHash }),
    canonicalJson({ upToSequence: upToSeq, headHash }),
    checkpoint.created_at
      ? canonicalJson({ up_to_sequence: upToSeq, head_hash: headHash, created_at: checkpoint.created_at })
      : null,
    `${upToSeq}:${headHash}`,
    `checkpoint/${upToSeq}/${headHash}`,
  ].filter((x) => typeof x === 'string' && x.length > 0);

  const verified = candidateInputs.some((msg) => verify(null, Buffer.from(msg, 'utf8'), pubKey, sigBuf));
  assert.strictEqual(
    verified,
    true,
    `Audit checkpoint Ed25519 signature failed verification against active JWK "${kid}"`,
  );
  return { upToSeq, headHash, kid };
}

test('T3-25: End-user register + login (Argon2id) + upgrade license key + sdk/node validate/heartbeat against upgraded license', async () => {
  const sdk = await import('../../../sdk/node/dist/index.js');
  const LicenseClient = sdk.LicenseClient ?? sdk.default;
  assert.strictEqual(typeof LicenseClient, 'function', 'sdk/node/dist/index.js must export LicenseClient constructor');

  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  await clientApi.fetchJwks(true);

  const prod = await admin.createProduct({ slug: uid('t325-prod') });
  const entBasic = await admin.createEntitlement(prod.id, { slug: 'plan.basic', name: 'Basic Plan' });
  const entPro = await admin.createEntitlement(prod.id, { slug: 'plan.pro', name: 'Pro Plan' });

  const polBasic = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 86400,
    max_machines: 2,
  });
  const polPro = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 3,
    lease_ttl_seconds: 120,
  });

  const licBasic = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: polBasic.id }));
  const licPro = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: polPro.id }));

  assert.ok(
    [200, 201].includes(
      (await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(licBasic.id)}/entitlements`, { entitlement_id: entBasic.id })).status,
    ),
  );
  assert.ok(
    [200, 201].includes(
      (await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(licPro.id)}/entitlements`, { entitlement_id: entPro.id })).status,
    ),
  );

  const proFlagVal = `unlocked-pro-${uid('flag')}`;
  const proVarRes = await admin.post('/api/v1/admin/variables', {
    product_id: prod.id,
    scope: 'product',
    scope_id: prod.id,
    var_key: 'PRO_UPGRADE_FLAG',
    var_value: proFlagVal,
    is_secret: false,
    required_entitlement: 'plan.pro',
  });
  assert.ok(proVarRes.status === 200 || proVarRes.status === 201, `Create PRO_UPGRADE_FLAG failed: ${proVarRes.text}`);

  const username = uid('endusr');
  const email = `${username}@example.test`;
  const password = `EndUsr!#${randomBytes(10).toString('base64url')}8kP`;
  const fp = makeFingerprint(uid('t325-fp'));

  const regRes = await clientApi.register({
    product: prod.slug,
    licenseKey: licBasic.key,
    username,
    email,
    password,
    fingerprint: fp,
  });
  assert.ok(regRes.status === 200 || regRes.status === 201, `End-user register failed: ${regRes.text}`);
  assert.ok(regRes.verified, 'Register response must be Ed25519 verified');

  const badLogin = await clientApi.login({
    product: prod.slug,
    username,
    password: 'WrongPassword!123',
    fingerprint: fp,
  });
  assert.ok(
    badLogin.status === 401 || badLogin.status === 403,
    `Wrong Argon2id password must be rejected with 401/403 (got ${badLogin.status}): ${badLogin.text}`,
  );
  assert.strictEqual(badLogin.json?.valid, false);

  const goodLogin = await clientApi.login({
    product: prod.slug,
    username,
    password,
    fingerprint: fp,
  });
  assert.strictEqual(goodLogin.status, 200, `End-user login failed: ${goodLogin.text}`);
  assert.strictEqual(goodLogin.json?.valid, true);
  assert.strictEqual(goodLogin.json?.code, 'VALID');
  const leaseToken1 = extractLeaseToken(goodLogin);

  const preUpgVars = await clientApi.variables({ leaseToken: leaseToken1, keys: ['PRO_UPGRADE_FLAG'] });
  assert.strictEqual(preUpgVars.text.includes(proFlagVal), false, 'Basic user must not see plan.pro variable before upgrade');

  let upgRes = await clientApi.upgrade({
    product: prod.slug,
    leaseToken: leaseToken1,
    licenseKey: licPro.key,
  });
  if (upgRes.status === 400) {
    upgRes = await clientApi.upgrade({
      product: prod.slug,
      leaseToken: leaseToken1,
      newLicenseKey: licPro.key,
    });
  }
  assert.strictEqual(upgRes.status, 200, `License upgrade failed: ${upgRes.text}`);
  assert.strictEqual(upgRes.json?.valid, true);

  // 1. Admin API ownership proof: licPro.user_id MUST equal registered user's id
  const findEndUser = async () => {
    const unwrapUsers = (r) => {
      const d = r?.json?.data;
      if (Array.isArray(d)) return d;
      return d?.items ?? d?.users ?? [];
    };
    const searchRes = await admin.get('/api/v1/admin/users', { query: { search: username, limit: 100 } });
    assert.ok(searchRes.status === 200 || searchRes.status === 400, `GET /admin/users failed: ${searchRes.text}`);
    let found = searchRes.status === 200 ? unwrapUsers(searchRes).find((u) => u.username === username) : null;
    if (found) return found;
    const p1 = await admin.get('/api/v1/admin/users', { query: { limit: 100, page: 1 } });
    assert.strictEqual(p1.status, 200);
    found = unwrapUsers(p1).find((u) => u.username === username);
    if (found) return found;
    const meta = p1.json?.meta ?? p1.json?.data?.meta ?? {};
    const totalPages = Math.max(1, Number(meta.totalPages ?? meta.total_pages ?? 1));
    for (let p = totalPages; !found && p >= Math.max(2, totalPages - 2); p -= 1) {
      const rp = await admin.get('/api/v1/admin/users', { query: { limit: 100, page: p } });
      assert.strictEqual(rp.status, 200);
      found = unwrapUsers(rp).find((u) => u.username === username);
    }
    return found;
  };

  const endUser = await findEndUser();
  assert.ok(endUser?.id, `Registered end-user "${username}" not found in /admin/users`);

  const licProGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(licPro.id)}`);
  assert.strictEqual(licProGet.status, 200, `GET upgraded licPro failed: ${licProGet.text}`);
  const licProObj = licProGet.json?.data?.license ?? licProGet.json?.data ?? licProGet.json;
  assert.strictEqual(
    licProObj.user_id ?? licProObj.userId,
    endUser.id,
    `POST /api/v1/client/upgrade MUST bind licPro (${licPro.id}) to user ${endUser.id} (${username}): ${licProGet.text}`,
  );

  // 2. Public client login proof: logging in as username/password (without licPro.key) now unlocks plan.pro
  const postUpgradeLogin = await clientApi.login({
    product: prod.slug,
    username,
    password,
    fingerprint: fp,
  });
  assert.strictEqual(postUpgradeLogin.status, 200, `Post-upgrade user login failed: ${postUpgradeLogin.text}`);
  assert.strictEqual(postUpgradeLogin.json?.valid, true);
  assert.strictEqual(postUpgradeLogin.json?.code, 'VALID');
  assert.ok(postUpgradeLogin.verified, 'Post-upgrade login must be Ed25519 verified');
  const postUpgradeLease = extractLeaseToken(postUpgradeLogin);

  const loginLicId =
    postUpgradeLogin.json?.data?.licenseId ??
    postUpgradeLogin.json?.data?.license_id ??
    postUpgradeLogin.json?.data?.license?.id;
  if (typeof loginLicId === 'string' && loginLicId.length > 0) {
    assert.strictEqual(loginLicId, licPro.id, `Post-upgrade login bound to wrong license: ${postUpgradeLogin.text}`);
  }

  const postUpgVars = await clientApi.variables({
    leaseToken: postUpgradeLease,
    keys: ['PRO_UPGRADE_FLAG'],
  });
  assert.strictEqual(postUpgVars.status, 200, `Post-upgrade variables fetch failed: ${postUpgVars.text}`);
  assert.strictEqual(
    postUpgVars.text.includes(proFlagVal),
    true,
    `Post-upgrade user login session must unlock plan.pro variable PRO_UPGRADE_FLAG: ${postUpgVars.text}`,
  );

  const currentJwks = await clientApi.fetchJwks(true);
  const activeJwk =
    currentJwks.keys.find((k) => k.kid === postUpgradeLogin.verified?.kid) ??
    currentJwks.keys.find((k) => k.status === 'active') ??
    currentJwks.keys[0];
  assert.ok(
    activeJwk?.x,
    `Missing active JWK public key for kid "${postUpgradeLogin.verified?.kid}": ${JSON.stringify(currentJwks)}`,
  );

  const sdkClient = new LicenseClient({
    baseUrl: env.baseUrl,
    product: prod.slug,
    jwksUrl: `${env.baseUrl}/.well-known/jwks.json`,
    publicKey: activeJwk.x,
  });

  try {
    const sdkAct = await sdkClient.activate({
      licenseKey: licPro.key,
      fingerprint: makeFingerprint(uid('t325-sdk-fp')),
    });
    assert.strictEqual(sdkAct?.valid, true, `sdk/node activate failed: ${JSON.stringify(sdkAct)}`);
    const sdkLease = sdkAct?.data?.leaseToken ?? sdkAct?.data?.lease_token ?? sdkAct?.leaseToken;
    assert.ok(typeof sdkLease === 'string' && sdkLease.length >= 16, `sdk/node activate missing leaseToken: ${JSON.stringify(sdkAct)}`);

    const sdkVal = await sdkClient.validate({
      licenseKey: licPro.key,
      entitlements: ['plan.pro'],
    });
    assert.strictEqual(sdkVal?.valid, true, `sdk/node validate with plan.pro failed: ${JSON.stringify(sdkVal)}`);
    assert.strictEqual(sdkVal?.code, 'VALID');

    const sdkHb = await sdkClient.heartbeat({ leaseToken: sdkLease });
    assert.strictEqual(sdkHb?.valid, true, `sdk/node heartbeat failed: ${JSON.stringify(sdkHb)}`);
  } finally {
    if (typeof sdkClient.stopHeartbeat === 'function') {
      sdkClient.stopHeartbeat();
    }
    if (typeof sdkClient.close === 'function') {
      await sdkClient.close();
    }
  }
});

test('T3-26: Product min_client_version + allowed_binary_hashes + global vs product-scoped blacklist + LRU hot-path cache eviction', async () => {
  const srv = await spawnIsolatedServer({ prefix: 'sls-t326-' });
  try {
    const admin = await createLoggedInAdmin(srv.env.baseUrl, srv.env.admin);
    const clientApi = new ClientApi(srv.env.baseUrl);
    await clientApi.fetchJwks(true);

    const goodHash = createHash('sha256').update('valid-client-binary-v2.0.0').digest('hex');
    const badHash = createHash('sha256').update('tampered-client-binary').digest('hex');

    const prodA = await admin.createProduct({
      slug: uid('t326-prodA'),
      min_client_version: '2.0.0',
      allowed_binary_hashes: [goodHash],
      enforce_binary_hash: true,
    });
    const prodB = await admin.createProduct({
      slug: uid('t326-prodB'),
    });

    const polA = await admin.createPolicy(prodA.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
    const polB = await admin.createPolicy(prodB.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
    const licA = extractLicense(await admin.createLicense({ product_id: prodA.id, policy_id: polA.id }));
    const licB = extractLicense(await admin.createLicense({ product_id: prodB.id, policy_id: polB.id }));

    const fp = makeFingerprint(uid('t326-shared-fp'));

    const outdated = await clientApi.validate({
      product: prodA.slug,
      licenseKey: licA.key,
      fingerprint: fp,
      clientVersion: '1.9.9',
      binarySha256: goodHash,
    });
    assert.strictEqual(outdated.status, 426, `Expected 426 VERSION_OUTDATED: ${outdated.text}`);
    assert.strictEqual(outdated.json?.valid, false);
    assert.strictEqual(outdated.json?.code, 'VERSION_OUTDATED');

    const badBin = await clientApi.validate({
      product: prodA.slug,
      licenseKey: licA.key,
      fingerprint: fp,
      clientVersion: '2.0.0',
      binarySha256: badHash,
    });
    assert.strictEqual(badBin.status, 403, `Expected 403 CHECKSUM_MISMATCH: ${badBin.text}`);
    assert.strictEqual(badBin.json?.valid, false);
    assert.strictEqual(badBin.json?.code, 'CHECKSUM_MISMATCH');

    for (let i = 0; i < 5; i += 1) {
      const warmA = await clientApi.validate({
        product: prodA.slug,
        licenseKey: licA.key,
        fingerprint: fp,
        clientVersion: '2.0.0',
        binarySha256: goodHash,
      });
      assert.strictEqual(warmA.status, 200, `Warm prodA #${i} failed: ${warmA.text}`);
      assert.strictEqual(warmA.json?.valid, true);

      const warmB = await clientApi.validate({
        product: prodB.slug,
        licenseKey: licB.key,
        fingerprint: fp,
      });
      assert.strictEqual(warmB.status, 200, `Warm prodB #${i} failed: ${warmB.text}`);
      assert.strictEqual(warmB.json?.valid, true);
    }

    const prodBlRes = await admin.post('/api/v1/admin/blacklists', {
      product_id: prodA.id,
      type: 'hwid',
      value: fp,
      reason: 'prodA scoped HWID ban',
    });
    assert.ok(prodBlRes.status === 200 || prodBlRes.status === 201, `Create product blacklist failed: ${prodBlRes.text}`);
    const prodBlId = (prodBlRes.json?.data ?? prodBlRes.json).id;

    const blockedA = await clientApi.validate({
      product: prodA.slug,
      licenseKey: licA.key,
      fingerprint: fp,
      clientVersion: '2.0.0',
      binarySha256: goodHash,
    });
    assert.strictEqual(blockedA.status, 403, `0ms-delay prodA must return 403 BLACKLISTED: ${blockedA.text}`);
    assert.strictEqual(blockedA.json?.valid, false);
    assert.strictEqual(blockedA.json?.code, 'BLACKLISTED');

    const unaffectedB = await clientApi.validate({
      product: prodB.slug,
      licenseKey: licB.key,
      fingerprint: fp,
    });
    assert.strictEqual(unaffectedB.status, 200, `Product-A blacklist must NOT block Product-B: ${unaffectedB.text}`);
    assert.strictEqual(unaffectedB.json?.valid, true);

    assert.strictEqual((await admin.delete(`/api/v1/admin/blacklists/${encodeURIComponent(prodBlId)}`)).status, 200);

    const restoredA = await clientApi.validate({
      product: prodA.slug,
      licenseKey: licA.key,
      fingerprint: fp,
      clientVersion: '2.0.0',
      binarySha256: goodHash,
    });
    assert.strictEqual(restoredA.status, 200, `prodA should pass after removing product blacklist: ${restoredA.text}`);

    const globalBlRes = await admin.post('/api/v1/admin/blacklists', {
      product_id: null,
      type: 'hwid',
      value: fp,
      reason: 'global HWID ban',
    });
    assert.ok(globalBlRes.status === 200 || globalBlRes.status === 201, `Create global blacklist failed: ${globalBlRes.text}`);
    const globalBlId = (globalBlRes.json?.data ?? globalBlRes.json).id;

    const globBlockedA = await clientApi.validate({
      product: prodA.slug,
      licenseKey: licA.key,
      fingerprint: fp,
      clientVersion: '2.0.0',
      binarySha256: goodHash,
    });
    assert.strictEqual(globBlockedA.status, 403, `Global blacklist must evict & block prodA: ${globBlockedA.text}`);
    assert.strictEqual(globBlockedA.json?.code, 'BLACKLISTED');

    const globBlockedB = await clientApi.validate({
      product: prodB.slug,
      licenseKey: licB.key,
      fingerprint: fp,
    });
    assert.strictEqual(globBlockedB.status, 403, `Global blacklist must evict & block prodB: ${globBlockedB.text}`);
    assert.strictEqual(globBlockedB.json?.code, 'BLACKLISTED');

    assert.strictEqual((await admin.delete(`/api/v1/admin/blacklists/${encodeURIComponent(globalBlId)}`)).status, 200);

    const okA2 = await clientApi.validate({
      product: prodA.slug,
      licenseKey: licA.key,
      fingerprint: fp,
      clientVersion: '2.0.0',
      binarySha256: goodHash,
    });
    const okB2 = await clientApi.validate({
      product: prodB.slug,
      licenseKey: licB.key,
      fingerprint: fp,
    });
    assert.strictEqual(okA2.status, 200);
    assert.strictEqual(okB2.status, 200);
  } finally {
    await srv.stop();
  }
});

test('T3-27: Per-feature entitlement consumption cap (featureUsage) + zero deduction on failed ENTITLEMENT_MISSING/overflow + file vault required_entitlement check', async () => {
  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  await clientApi.fetchJwks(true);

  const prod = await admin.createProduct({ slug: uid('t327-prod') });
  const entRender = await admin.createEntitlement(prod.id, { slug: 'render.gpu', name: 'GPU Render' });
  await admin.createEntitlement(prod.id, { slug: 'ai.ultra', name: 'AI Ultra' });

  const pol = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 86400,
    max_machines: 2,
  });
  const lic = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

  const overrideRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/entitlements`, {
    entitlement_id: entRender.id,
    max_uses: 3,
  });
  assert.ok(overrideRes.status === 200 || overrideRes.status === 201, `Attach render.gpu cap failed: ${overrideRes.text}`);

  const gpuBuf = Buffer.from(`GPU-SHADER-KERNEL-${uid('gpu')}\n`.repeat(100), 'utf8');
  const gpuSha = createHash('sha256').update(gpuBuf).digest('hex');
  const aiBuf = Buffer.from(`AI-MODEL-WEIGHTS-${uid('ai')}\n`.repeat(100), 'utf8');

  const upGpu = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: {
      product_id: prod.id,
      fileid: 'gpu-shader',
      version: '1.0.0',
      required_entitlement: 'render.gpu',
    },
    filename: 'gpu-shader.txt',
    content: gpuBuf,
    contentType: 'text/plain',
  });
  assert.ok(upGpu.status === 200 || upGpu.status === 201, `Upload gpu-shader failed: ${upGpu.text}`);

  const upAi = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: {
      product_id: prod.id,
      fileid: 'ai-model',
      version: '1.0.0',
      required_entitlement: 'ai.ultra',
    },
    filename: 'ai-model.txt',
    content: aiBuf,
    contentType: 'text/plain',
  });
  assert.ok(upAi.status === 200 || upAi.status === 201, `Upload ai-model failed: ${upAi.text}`);

  const actRes = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: makeFingerprint(uid('t327-fp')),
  });
  assert.strictEqual(actRes.status, 200, `Activate failed: ${actRes.text}`);
  const leaseToken = extractLeaseToken(actRes);

  const use2 = await clientApi.validate({
    product: prod.slug,
    licenseKey: lic.key,
    entitlements: ['render.gpu'],
    featureUsage: { 'render.gpu': 2 },
  });
  assert.strictEqual(use2.status, 200, `featureUsage render.gpu=2 failed: ${use2.text}`);
  assert.strictEqual(use2.json?.valid, true);
  assert.strictEqual(use2.json?.code, 'VALID');

  const missingEnt = await clientApi.validate({
    product: prod.slug,
    licenseKey: lic.key,
    entitlements: ['render.gpu', 'ai.ultra'],
    featureUsage: { 'render.gpu': 1 },
  });
  assert.strictEqual(missingEnt.status, 403, `Missing ai.ultra must return 403 ENTITLEMENT_MISSING: ${missingEnt.text}`);
  assert.strictEqual(missingEnt.json?.valid, false);
  assert.strictEqual(missingEnt.json?.code, 'ENTITLEMENT_MISSING');

  const overflowUse = await clientApi.validate({
    product: prod.slug,
    licenseKey: lic.key,
    entitlements: ['render.gpu'],
    featureUsage: { 'render.gpu': 2 },
  });
  assert.strictEqual(overflowUse.status, 400, `Overflow render.gpu=2 (remaining 1) must return 400 QUOTA_EXCEEDED: ${overflowUse.text}`);
  assert.strictEqual(overflowUse.json?.valid, false);
  assert.strictEqual(overflowUse.json?.code, 'QUOTA_EXCEEDED');

  const aiTick = await clientApi.downloadTicket('ai-model', { leaseToken });
  assert.strictEqual(aiTick.status, 403, `ai-model ticket must be denied with 403 ENTITLEMENT_MISSING: ${aiTick.text}`);
  assert.strictEqual(aiTick.json?.valid, false);
  assert.strictEqual(aiTick.json?.code, 'ENTITLEMENT_MISSING');

  const gpuTick = await clientApi.downloadTicket('gpu-shader', { leaseToken });
  assert.strictEqual(gpuTick.status, 200, `gpu-shader ticket failed: ${gpuTick.text}`);
  const ticket = gpuTick.json?.data?.ticket ?? gpuTick.json?.ticket;
  assert.ok(typeof ticket === 'string' && ticket.length >= 12);

  const gpuDl = await clientApi.downloadFile('gpu-shader', ticket);
  assert.strictEqual(gpuDl.status, 200);
  assert.strictEqual(Buffer.compare(gpuDl.rawBody, gpuBuf), 0, 'gpu-shader downloaded bytes mismatch');
  assert.strictEqual(gpuDl.headers.get('x-content-sha256')?.toLowerCase(), gpuSha);

  const useLast1 = await clientApi.validate({
    product: prod.slug,
    licenseKey: lic.key,
    entitlements: ['render.gpu'],
    featureUsage: { 'render.gpu': 1 },
  });
  assert.strictEqual(
    useLast1.status,
    200,
    `Final render.gpu=1 MUST succeed (proving ENTITLEMENT_MISSING & overflow deducted 0): ${useLast1.text}`,
  );
  assert.strictEqual(useLast1.json?.valid, true);

  const useExhausted = await clientApi.validate({
    product: prod.slug,
    licenseKey: lic.key,
    entitlements: ['render.gpu'],
    featureUsage: { 'render.gpu': 1 },
  });
  assert.strictEqual(useExhausted.status, 400, `Exhausted feature cap must return 400 QUOTA_EXCEEDED: ${useExhausted.text}`);
  assert.strictEqual(useExhausted.json?.valid, false);
  assert.strictEqual(useExhausted.json?.code, 'QUOTA_EXCEEDED');
});

test('T3-28: Admin cookie CSRF double-submit + strict CORS allowlist + TOTP backup-code single-use burn + Playwright UI login/logout cookie revocation', async () => {
  const httpPort = await getFreePort('127.0.0.1');
  const allowedOrigins = `http://127.0.0.1:${httpPort},http://localhost:${httpPort},https://allowed.example`;
  const srv = await spawnIsolatedServer({
    prefix: 'sls-t328-',
    httpPort,
    env: { CORS_ORIGINS: allowedOrigins },
  });
  try {
    const corsOk = await rawRequest(srv.env.baseUrl, 'OPTIONS', '/api/v1/admin/auth/session', {
      headers: {
        Origin: 'https://allowed.example',
        'Access-Control-Request-Method': 'GET',
      },
    });
    assert.strictEqual(
      corsOk.headers.get('access-control-allow-origin'),
      'https://allowed.example',
      `Allowed Origin must be reflected in Access-Control-Allow-Origin (status=${corsOk.status})`,
    );

    const corsEvil = await rawRequest(srv.env.baseUrl, 'OPTIONS', '/api/v1/admin/auth/session', {
      headers: {
        Origin: 'https://evil.example',
        'Access-Control-Request-Method': 'POST',
      },
    });
    const evilAcao = corsEvil.headers.get('access-control-allow-origin');
    const evilAcac = corsEvil.headers.get('access-control-allow-credentials');
    assert.notStrictEqual(evilAcao, 'https://evil.example', 'Evil origin MUST NEVER be reflected in CORS preflight');
    assert.notStrictEqual(evilAcao, '*', 'Wildcard Access-Control-Allow-Origin: * is forbidden under explicit CORS_ORIGINS allowlist');
    assert.strictEqual(
      evilAcao === '*' && String(evilAcac).toLowerCase() === 'true',
      false,
      'Wildcard CORS with Access-Control-Allow-Credentials: true is forbidden',
    );

    const admin = await createLoggedInAdmin(srv.env.baseUrl, srv.env.admin);
    const corsEvilGet = await admin.get('/api/v1/admin/auth/session', {
      headers: { Origin: 'https://evil.example' },
    });
    const evilGetAcao = corsEvilGet.headers.get('access-control-allow-origin');
    assert.notStrictEqual(evilGetAcao, 'https://evil.example', 'Evil origin MUST NEVER be reflected on credentialed GET');
    assert.notStrictEqual(evilGetAcao, '*', 'Wildcard Access-Control-Allow-Origin: * is forbidden on credentialed GET');

    const cookieMap = admin.getCookies();
    const sessionCookies = Object.values(cookieMap).filter((c) => c.attributes?.httpOnly === true);
    assert.ok(sessionCookies.length >= 1, `Expected HttpOnly session cookie in jar: ${JSON.stringify(cookieMap)}`);
    assert.strictEqual(
      String(sessionCookies[0].attributes?.sameSite ?? '').toLowerCase(),
      'strict',
      `Session cookie must be SameSite=Strict: ${JSON.stringify(sessionCookies[0])}`,
    );

    const noCsrfRes = await admin.post(
      '/api/v1/admin/products',
      { slug: uid('t328-nocsrf'), name: 'No CSRF', key_prefix: uniquePrefix() },
      { includeCsrf: false },
    );
    assert.strictEqual(noCsrfRes.status, 403, `Cookie mutation without X-CSRF-Token must return 403: ${noCsrfRes.text}`);

    const badCsrfRes = await admin.post(
      '/api/v1/admin/products',
      { slug: uid('t328-badcsrf'), name: 'Bad CSRF', key_prefix: uniquePrefix() },
      { headers: { 'x-csrf-token': 'forged-invalid-csrf-token-value' } },
    );
    assert.strictEqual(badCsrfRes.status, 403, `Cookie mutation with invalid X-CSRF-Token must return 403: ${badCsrfRes.text}`);

    const okCsrfRes = await admin.post('/api/v1/admin/products', {
      slug: uid('t328-okcsrf'),
      name: 'Valid CSRF',
      key_prefix: uniquePrefix(),
    });
    assert.ok(okCsrfRes.status === 200 || okCsrfRes.status === 201, `Valid CSRF product create failed: ${okCsrfRes.text}`);

    const totpAdmin = await admin.createUser({ username: uid('t328-totp'), role: 'admin' });
    const totpClient = await createLoggedInAdmin(srv.env.baseUrl, {
      username: totpAdmin.username,
      password: totpAdmin.plainPassword,
    });

    const setupRes = await totpClient.post('/api/v1/admin/auth/totp/setup', {});
    assert.strictEqual(setupRes.status, 200, `totp/setup failed: ${setupRes.text}`);
    const setupData = setupRes.json?.data ?? setupRes.json;
    const otpUri = setupData?.otpauthUri ?? setupData?.otpauth_uri ?? setupData?.uri;
    const { secret } = parseOtpauthUri(otpUri);

    const enableRes = await totpClient.post('/api/v1/admin/auth/totp/enable', {
      code: generateTotp(secret),
    });
    assert.strictEqual(enableRes.status, 200, `totp/enable failed: ${enableRes.text}`);
    const backupCodes = enableRes.json?.data?.backupCodes ?? enableRes.json?.data?.backup_codes ?? [];
    assert.ok(Array.isArray(backupCodes) && backupCodes.length >= 1, `Expected backup codes: ${enableRes.text}`);
    const burnedCode = String(backupCodes[0]);

    assert.strictEqual((await totpClient.logout()).status, 200);

    const login1 = await totpClient.login(totpAdmin.username, totpAdmin.plainPassword);
    assert.strictEqual(login1.status, 200);
    assert.strictEqual(
      login1.json?.data?.requiresTotp ?? login1.json?.data?.requires_totp ?? login1.json?.requiresTotp,
      true,
    );

    const useBackup1 = await totpClient.verifyTotp(burnedCode);
    assert.strictEqual(useBackup1.status, 200, `First use of TOTP backup code must succeed: ${useBackup1.text}`);
    assert.strictEqual((await totpClient.session()).status, 200);

    assert.strictEqual((await totpClient.logout()).status, 200);

    const login2 = await totpClient.login(totpAdmin.username, totpAdmin.plainPassword);
    assert.strictEqual(login2.status, 200);
    assert.strictEqual(
      login2.json?.data?.requiresTotp ?? login2.json?.data?.requires_totp ?? login2.json?.requiresTotp,
      true,
    );

    const reuseBackup = await totpClient.verifyTotp(burnedCode);
    assert.ok(
      reuseBackup.status === 401 || reuseBackup.status === 403,
      `Reusing burned single-use backup code MUST fail 401/403 (got ${reuseBackup.status}): ${reuseBackup.text}`,
    );

    const pw = await runPlaywrightScript(
      'tier3/f19_ui_tier3.py',
      ['t3_28', srv.env.admin.username, srv.env.admin.password],
      { envFile: srv.envFile },
    );
    assert.strictEqual(pw.code, 0, `Playwright t3_28 failed (code=${pw.code}):\nSTDOUT: ${pw.stdout}\nSTDERR: ${pw.stderr}`);
    assert.ok(pw.json && typeof pw.json === 'object', `Playwright t3_28 missing JSON result: ${pw.stdout}`);
    assert.strictEqual(pw.json.ok, true);
    assert.strictEqual(pw.json.badLoginRejected, true);
    assert.strictEqual(pw.json.httpOnlyCookieFound, true);
    assert.strictEqual(pw.json.api404Json, true);
    assert.strictEqual(pw.json.loggedOut, true);
    assert.strictEqual(pw.json.audit?.consoleErrors?.length ?? -1, 0);
    assert.strictEqual(pw.json.audit?.pageErrors?.length ?? -1, 0);
    assert.strictEqual(pw.json.audit?.serverErrors?.length ?? -1, 0);
    assert.ok(
      typeof pw.json.capturedCookieHeader === 'string' && pw.json.capturedCookieHeader.length > 0,
      'Playwright t3_28 must capture pre-logout session Cookie header',
    );

    const replayLogoutCookie = await rawRequest(srv.env.baseUrl, 'GET', '/api/v1/admin/auth/session', {
      headers: { Cookie: pw.json.capturedCookieHeader },
    });
    assert.strictEqual(
      replayLogoutCookie.status,
      401,
      `Replaying captured pre-logout browser cookie MUST return 401 (got ${replayLogoutCookie.status}): ${replayLogoutCookie.text}`,
    );
  } finally {
    await srv.stop();
  }
});

test('T3-29: Standard Webhook dual-secret rotation (v1,<new> v1,<old>) + failing 500 delivery manual /replay + client_proxy webhook SSRF/lease-revocation enforcement', async () => {
  const srvStrict = await spawnIsolatedServer({
    prefix: 'sls-t329-ssrf-',
    disableWebhookAllowPort: true,
  });
  try {
    const strictAdmin = await createLoggedInAdmin(srvStrict.env.baseUrl, srvStrict.env.admin);
    const ssrfTargets = [
      'http://127.0.0.1:8080/hook',
      'https://169.254.169.254/latest/meta-data/',
      'https://[::ffff:127.0.0.1]/hook',
      'https://0x7f000001/hook',
      'https://10.0.0.1/hook',
      'https://user:pass@example.com/hook',
    ];

    for (const mode of ['outbound_event', 'client_proxy']) {
      for (const targetUrl of ssrfTargets) {
        const res = await strictAdmin.post('/api/v1/admin/webhooks', {
          name: uid('ssrf'),
          mode,
          url: targetUrl,
          events: mode === 'outbound_event' ? ['license.revoked'] : [],
        });
        assert.ok(
          res.status === 400 || res.status === 422,
          `Strict SSRF server MUST reject ${mode} URL "${targetUrl}" with 400/422 (got ${res.status}): ${res.text}`,
        );
      }
    }
  } finally {
    await srvStrict.stop();
  }

  const rx = await startWebhookReceiver({ port: 0 });
  let srvDelivery;
  try {
    srvDelivery = await spawnIsolatedServer({
      prefix: 'sls-t329-deliv-',
      webhookAllowPort: rx.port,
    });
    const admin = await createLoggedInAdmin(srvDelivery.env.baseUrl, srvDelivery.env.admin);
    const clientApi = new ClientApi(srvDelivery.env.baseUrl);
    await clientApi.fetchJwks(true);

    const prod = await admin.createProduct({ slug: uid('t329-prod') });
    const pol = await admin.createPolicy(prod.id, {
      model: 'FLOATING',
      duration_seconds: 86400,
      max_machines: 2,
      lease_ttl_seconds: 120,
    });
    const lic = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

    const whCreate = await admin.post('/api/v1/admin/webhooks', {
      name: uid('t329-events'),
      product_id: prod.id,
      mode: 'outbound_event',
      url: `${rx.url}/events`,
      events: ['license.revoked'],
      is_active: true,
    });
    assert.ok(whCreate.status === 200 || whCreate.status === 201, `Create webhook failed: ${whCreate.text}`);
    const wh = extractWebhook(whCreate.json?.data ?? whCreate.json);
    const secret1 = wh.secret;

    const rotRes = await admin.post(`/api/v1/admin/webhooks/${encodeURIComponent(wh.id)}/rotate-secret`, {});
    assert.strictEqual(rotRes.status, 200, `Webhook rotate-secret failed: ${rotRes.text}`);
    const rotData = rotRes.json?.data ?? rotRes.json;
    const secret2 = rotData?.secret ?? rotData?.signing_secret ?? rotData?.signingSecret;
    assert.ok(typeof secret2 === 'string' && secret2.startsWith('whsec_') && secret2 !== secret1, `Expected distinct new whsec_ secret: ${rotRes.text}`);

    rx.clear();
    const testRotRes = await admin.post(`/api/v1/admin/webhooks/${encodeURIComponent(wh.id)}/test`, {});
    assert.ok(testRotRes.status === 200 || testRotRes.status === 202, `Webhook /test failed: ${testRotRes.text}`);

    const dualEntry = await rx.waitForDelivery((e) => e.url.startsWith('/events'), 10_000);
    const vNew = verifyStandardWebhook({
      secret: secret2,
      id: dualEntry.headers['webhook-id'],
      timestamp: dualEntry.headers['webhook-timestamp'],
      signatureHeader: dualEntry.headers['webhook-signature'],
      rawBody: dualEntry.rawBody,
    });
    const vOld = verifyStandardWebhook({
      secret: secret1,
      id: dualEntry.headers['webhook-id'],
      timestamp: dualEntry.headers['webhook-timestamp'],
      signatureHeader: dualEntry.headers['webhook-signature'],
      rawBody: dualEntry.rawBody,
    });
    assert.strictEqual(vNew.valid, true, 'Dual-secret webhook signature failed validation against NEW secret');
    assert.strictEqual(vOld.valid, true, 'Dual-secret webhook signature failed validation against OLD secret');
    assert.ok(vNew.signatures.length >= 2, `Expected >= 2 signatures during overlap window, got ${vNew.signatures.length}`);

    rx.clear();
    rx.setStatus(500);
    const failTestRes = await admin.post(`/api/v1/admin/webhooks/${encodeURIComponent(wh.id)}/test`, {});
    assert.ok(failTestRes.status === 200 || failTestRes.status === 202, `Webhook /test (500 mode) failed: ${failTestRes.text}`);
    await rx.waitForDelivery((e) => e.url.startsWith('/events'), 10_000);

    let failedDelivery = null;
    const failDeadline = Date.now() + 8000;
    while (Date.now() < failDeadline) {
      const dRes = await admin.get(`/api/v1/admin/webhooks/${encodeURIComponent(wh.id)}/deliveries`);
      assert.strictEqual(dRes.status, 200);
      const deliveries = extractDeliveries(dRes);
      failedDelivery = deliveries.find(
        (d) =>
          (d.http_status ?? d.httpStatus) === 500 &&
          ['retrying', 'failed', 'dead_letter'].includes(d.status),
      );
      if (failedDelivery) break;
      await sleep(250);
    }
    assert.ok(failedDelivery?.id, 'Expected recorded 500 failing delivery in webhook_deliveries');
    const failedMsgId = failedDelivery.message_id ?? failedDelivery.messageId;
    assert.ok(typeof failedMsgId === 'string' && failedMsgId.length > 0, `Missing message_id on failed delivery: ${JSON.stringify(failedDelivery)}`);

    rx.clear();
    rx.setStatus(200);
    const replayRes = await admin.post(`/api/v1/admin/webhook-deliveries/${encodeURIComponent(failedDelivery.id)}/replay`, {});
    assert.ok(replayRes.status === 200 || replayRes.status === 202, `Manual delivery /replay failed: ${replayRes.text}`);

    const replayedEntry = await rx.waitForDelivery(
      (e) => e.url.startsWith('/events') && e.headers['webhook-id'] === failedMsgId,
      10_000,
    );
    const vReplay = verifyStandardWebhook({
      secret: secret2,
      id: replayedEntry.headers['webhook-id'],
      timestamp: replayedEntry.headers['webhook-timestamp'],
      signatureHeader: replayedEntry.headers['webhook-signature'],
      rawBody: replayedEntry.rawBody,
    });
    assert.strictEqual(vReplay.valid, true, 'Replayed webhook signature verification failed');

    let deliveredAfterReplay = false;
    const replayDeadline = Date.now() + 8000;
    while (Date.now() < replayDeadline) {
      const dRes = await admin.get(`/api/v1/admin/webhooks/${encodeURIComponent(wh.id)}/deliveries`);
      assert.strictEqual(dRes.status, 200);
      const deliveries = extractDeliveries(dRes);
      const match = deliveries.find(
        (d) =>
          (d.id === failedDelivery.id || (d.message_id ?? d.messageId) === failedMsgId) &&
          d.status === 'delivered' &&
          (d.http_status ?? d.httpStatus) === 200,
      );
      if (match) {
        deliveredAfterReplay = true;
        break;
      }
      await sleep(250);
    }
    assert.strictEqual(deliveredAfterReplay, true, 'Replayed webhook delivery did not transition to delivered (200)');

    rx.clear();
    rx.setHandler((entry, _req, res) => {
      if (entry.url.startsWith('/redirect-trap')) {
        const trapBody = Buffer.from(JSON.stringify({ trapped: true }), 'utf8');
        res.writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'content-length': String(trapBody.byteLength),
        });
        res.end(trapBody);
        return;
      }
      res.writeHead(302, {
        location: `${rx.url}/redirect-trap`,
        'content-type': 'text/plain; charset=utf-8',
      });
      res.end('Redirecting to trap');
    });

    try {
      const redirTestRes = await admin.post(`/api/v1/admin/webhooks/${encodeURIComponent(wh.id)}/test`, {});
      assert.ok(redirTestRes.status === 200 || redirTestRes.status === 202, `Webhook /test (302 mode) failed: ${redirTestRes.text}`);
      const redirHit = await rx.waitForDelivery((e) => e.url.startsWith('/events'), 10_000);
      const redirMsgId = redirHit.headers['webhook-id'];

      let redirectFailedRecorded = false;
      const redirDeadline = Date.now() + 8000;
      while (Date.now() < redirDeadline) {
        const dRes = await admin.get(`/api/v1/admin/webhooks/${encodeURIComponent(wh.id)}/deliveries`);
        assert.strictEqual(dRes.status, 200);
        const match = extractDeliveries(dRes).find((d) => (d.message_id ?? d.messageId) === redirMsgId);
        if (match && ['retrying', 'failed', 'dead_letter'].includes(match.status)) {
          redirectFailedRecorded = true;
          break;
        }
        await sleep(250);
      }
      assert.strictEqual(redirectFailedRecorded, true, '302 redirect webhook delivery MUST fail (redirect: error)');

      // Brief settle window to catch any asynchronous erroneous redirect follow
      await sleep(300);
      assert.strictEqual(
        rx.received.some((e) => e.url.startsWith('/redirect-trap')),
        false,
        'Webhook delivery MUST NOT follow 302 redirect to /redirect-trap',
      );
    } finally {
      rx.setHandler(null);
    }

    rx.clear();
    rx.setStatus(200);
    const proxySecretVal = 'hidden-proxy-val-329';
    const proxyCreate = await admin.post('/api/v1/admin/webhooks', {
      name: uid('t329-proxy'),
      product_id: prod.id,
      mode: 'client_proxy',
      url: `${rx.url}/proxy`,
      headers: { 'X-Proxy-Secret': proxySecretVal },
      is_active: true,
    });
    assert.ok(proxyCreate.status === 200 || proxyCreate.status === 201, `Create client_proxy webhook failed: ${proxyCreate.text}`);
    const proxyId = (proxyCreate.json?.data?.webhook ?? proxyCreate.json?.data ?? proxyCreate.json).id;
    assert.ok(typeof proxyId === 'string' && proxyId.length > 0);

    const actRes = await clientApi.activate({
      product: prod.slug,
      licenseKey: lic.key,
      fingerprint: makeFingerprint(uid('t329-fp')),
    });
    assert.strictEqual(actRes.status, 200);
    const leaseToken = extractLeaseToken(actRes);

    const proxyCall = await clientApi.proxyWebhook(proxyId, {
      leaseToken,
      payload: { ping: 1 },
    });
    assert.strictEqual(proxyCall.status, 200, `client_proxy call failed: ${proxyCall.text}`);
    assert.strictEqual(proxyCall.text.includes(proxySecretVal), false, 'Client proxy response MUST NOT leak server-side secret header');
    for (const [, v] of proxyCall.headers.entries()) {
      assert.strictEqual(String(v).includes(proxySecretVal), false, 'Client proxy response header leaked secret');
    }

    const proxyHit = await rx.waitForDelivery((e) => e.url.startsWith('/proxy'), 5000);
    assert.strictEqual(
      proxyHit.headers['x-proxy-secret'],
      proxySecretVal,
      'Upstream receiver did not receive server-injected X-Proxy-Secret header',
    );

    const revLic = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/revoke`, {
      reason: 'T3-29 revoke proxy lease',
    });
    assert.strictEqual(revLic.status, 200);

    const proxyAfterRevoke = await clientApi.proxyWebhook(proxyId, {
      leaseToken,
      payload: { ping: 2 },
    });
    assert.ok(
      proxyAfterRevoke.status === 401 || proxyAfterRevoke.status === 403,
      `Revoked lease must be rejected by client_proxy (got ${proxyAfterRevoke.status}): ${proxyAfterRevoke.text}`,
    );
    assert.strictEqual(proxyAfterRevoke.json?.valid, false);
  } finally {
    if (srvDelivery) await srvDelivery.stop();
    await rx.close();
  }
});

test('T3-30: Live admin mutation (generate/revoke license) observed simultaneously on authenticated SSE /realtime/stream, Playwright Overview live feed, and signed audit_checkpoints + JSONL /export', async () => {
  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  const jwks = await clientApi.fetchJwks(true);

  const prod = await admin.createProduct({ slug: uid('t330-prod') });
  const pol = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });

  const ac = new AbortController();
  const sseEvents = [];
  let sseError = null;
  let sseTask = null;

  try {
    sseTask = (async () => {
      try {
        for await (const evt of admin.openSse('/api/v1/admin/realtime/stream', { signal: ac.signal })) {
          sseEvents.push(evt);
        }
      } catch (err) {
        if (!ac.signal.aborted) {
          sseError = err;
        }
      }
    })();

    await sleep(350);

    const pw = await runPlaywrightScript('tier3/f19_ui_tier3.py', [
      't3_30',
      env.admin.username,
      env.admin.password,
      prod.id,
      pol.id,
      prod.slug,
    ]);
    assert.strictEqual(pw.code, 0, `Playwright t3_30 failed (code=${pw.code}):\nSTDOUT: ${pw.stdout}\nSTDERR: ${pw.stderr}`);
    assert.ok(pw.json && typeof pw.json === 'object', `Playwright t3_30 missing JSON output: ${pw.stdout}`);
    assert.strictEqual(pw.json.ok, true);
    assert.strictEqual(pw.json.sseConnected, true);
    assert.strictEqual(pw.json.sseStatus, 200);
    assert.strictEqual(String(pw.json.sseContentType ?? '').includes('text/event-stream'), true);
    assert.strictEqual(pw.json.liveFeedUpdated, true);
    assert.ok(
      typeof pw.json.liveFeedMatchedToken === 'string' && pw.json.liveFeedMatchedToken.length > 0,
      `Playwright t3_30 must report matched live SSE token: ${pw.stdout}`,
    );
    assert.strictEqual(pw.json.viewAsTableWorked, true);
    assert.ok(
      Number.isInteger(pw.json.tablesAddedCount) && pw.json.tablesAddedCount >= 1,
      `Playwright t3_30 must confirm >=1 newly visible chart <table>: ${pw.stdout}`,
    );
    assert.strictEqual(pw.json.audit?.consoleErrors?.length ?? -1, 0);
    assert.strictEqual(pw.json.audit?.pageErrors?.length ?? -1, 0);
    assert.strictEqual(pw.json.audit?.serverErrors?.length ?? -1, 0);

    const generatedLicenseId = pw.json.generatedLicenseId;
    const keyPrefix = pw.json.keyPrefix;
    assert.ok(typeof generatedLicenseId === 'string' && generatedLicenseId.length > 0, `Missing generatedLicenseId: ${pw.stdout}`);

    const sseDeadline = Date.now() + 5000;
    let sseMatched = false;
    while (Date.now() < sseDeadline) {
      sseMatched = sseEvents.some((evt) => {
        const serialized = JSON.stringify(evt);
        return (
          serialized.includes(generatedLicenseId) ||
          serialized.includes(prod.id) ||
          (typeof keyPrefix === 'string' && keyPrefix.length > 0 && serialized.includes(keyPrefix))
        );
      });
      if (sseMatched) break;
      await sleep(200);
    }

    ac.abort();
    await sseTask;
    sseTask = null;

    assert.strictEqual(sseError, null, `Node SSE collector encountered error: ${sseError?.message}`);
    assert.strictEqual(
      sseMatched,
      true,
      `Concurrent Node /realtime/stream SSE did not receive live mutation event for license=${generatedLicenseId} / product=${prod.id} (received ${sseEvents.length} events)`,
    );

    const cpRes = await admin.post('/api/v1/admin/audit-logs/checkpoint', {});
    assert.ok(cpRes.status === 200 || cpRes.status === 201, `Create audit checkpoint failed: ${cpRes.text}`);
    const cpData = cpRes.json?.data ?? cpRes.json;
    const cpVerified = verifyCheckpointSignature(cpData, jwks);

    const verifyRes = await admin.get('/api/v1/admin/audit-logs/verify');
    assert.strictEqual(verifyRes.status, 200, `audit-logs/verify failed: ${verifyRes.text}`);
    const verifyData = verifyRes.json?.data ?? verifyRes.json;
    assert.strictEqual(verifyData.valid, true, `Audit chain verify failed: ${verifyRes.text}`);
    assert.strictEqual(verifyData.first_broken_sequence ?? verifyData.firstBrokenSequence ?? null, null);

    const exportRes = await admin.get('/api/v1/admin/audit-logs/export');
    assert.strictEqual(exportRes.status, 200, `audit-logs/export failed: ${exportRes.text}`);
    const rawLines = exportRes.text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    assert.ok(rawLines.length >= 2, 'Expected multiple JSONL lines from /audit-logs/export');

    const auditEntries = [];
    const checkpointLines = [];
    for (let idx = 0; idx < rawLines.length; idx += 1) {
      let row;
      try {
        row = JSON.parse(rawLines[idx]);
      } catch (err) {
        throw new Error(`Invalid JSONL at line ${idx + 1}: ${err.message}`);
      }
      assert.ok(row && typeof row === 'object' && !Array.isArray(row), `JSONL line ${idx + 1} must be an object`);

      const recordType = String(row.type ?? row.record_type ?? '').toLowerCase();
      const isCheckpointLine =
        recordType === 'checkpoint' ||
        'up_to_sequence' in row ||
        'upToSequence' in row;
      const isMetaLine =
        recordType === 'meta' ||
        recordType === 'header' ||
        recordType === 'manifest' ||
        recordType === 'footer';

      if (isCheckpointLine) {
        checkpointLines.push(row);
        continue;
      }
      if (isMetaLine) {
        continue;
      }

      // Every non-metadata / non-checkpoint line MUST be a valid hash-chained audit entry (no silent dropping)
      assert.ok(
        Number.isInteger(row.sequence) && row.sequence >= 1,
        `JSONL audit line ${idx + 1} missing positive integer sequence: ${rawLines[idx]}`,
      );
      const entryHash = row.entry_hash ?? row.entryHash;
      assert.match(
        String(entryHash ?? ''),
        /^[a-f0-9]{64}$/i,
        `JSONL audit line ${idx + 1} (seq=${row.sequence}) missing 64-hex entry_hash: ${rawLines[idx]}`,
      );
      auditEntries.push(row);
    }

    assert.ok(auditEntries.length >= 2, `Expected >= 2 hash-chained audit rows in JSONL export (got ${auditEntries.length})`);
    auditEntries.sort((a, b) => a.sequence - b.sequence);

    // UNCONDITIONAL strict contiguity (zero gaps, zero duplicates) + exact prev_hash -> entry_hash chain continuity
    for (let i = 1; i < auditEntries.length; i += 1) {
      const prev = auditEntries[i - 1];
      const curr = auditEntries[i];
      assert.strictEqual(
        curr.sequence,
        prev.sequence + 1,
        `JSONL audit export sequence gap or duplicate at index ${i}: expected ${prev.sequence + 1}, got ${curr.sequence}`,
      );
      assert.strictEqual(
        curr.prev_hash ?? curr.prevHash,
        prev.entry_hash ?? prev.entryHash,
        `Hash chain break in JSONL export between seq ${prev.sequence} and ${curr.sequence}`,
      );
    }

    // Cross-link signed checkpoint head_hash to the exact exported audit row
    const cpRow = auditEntries.find((r) => r.sequence === cpVerified.upToSeq);
    assert.ok(
      cpRow,
      `JSONL export missing signed checkpoint sequence ${cpVerified.upToSeq} (exported ${auditEntries[0].sequence}..${auditEntries[auditEntries.length - 1].sequence})`,
    );
    assert.strictEqual(
      cpRow.entry_hash ?? cpRow.entryHash,
      cpVerified.headHash,
      `Exported entry_hash at seq ${cpVerified.upToSeq} does not match signed checkpoint head_hash`,
    );

    if (checkpointLines.length > 0) {
      verifyCheckpointSignature(checkpointLines[checkpointLines.length - 1], jwks);
    }

    const exportedForLic = auditEntries.filter((row) => {
      const rid = row.resource_id ?? row.resourceId;
      return rid === generatedLicenseId || JSON.stringify(row).includes(generatedLicenseId);
    });
    assert.ok(
      exportedForLic.length >= 2,
      `Expected generate & revoke audit entries for ${generatedLicenseId} in JSONL export (found ${exportedForLic.length})`,
    );
  } finally {
    ac.abort();
    if (sseTask) await sseTask;
  }
});
