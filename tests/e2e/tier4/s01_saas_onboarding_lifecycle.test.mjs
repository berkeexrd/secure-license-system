import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { getTestEnv, uid, makeFingerprint, makeComponents } from '../lib/env.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import {
  canonicalJson,
  computeJwkThumbprint,
  jwkToEd25519PublicKey,
} from '../lib/crypto.mjs';

const CROCKFORD_BODY_RE = /^[0-9A-HJKMNP-TV-Z]+$/;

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
  if (Array.isArray(d?.licenses)) return d.licenses;
  if (Array.isArray(d?.keys)) return d.keys;
  if (Array.isArray(d?.entitlements)) return d.entitlements;
  if (Array.isArray(d?.variables)) return d.variables;
  if (Array.isArray(d?.history)) return d.history;
  if (Array.isArray(d?.logs)) return d.logs;
  if (Array.isArray(d?.users)) return d.users;
  return [];
}

function extractVariablesMap(json) {
  const d = json?.data ?? json;
  if (d?.variables && typeof d.variables === 'object' && !Array.isArray(d.variables)) {
    return d.variables;
  }
  if (d && typeof d === 'object' && !Array.isArray(d)) {
    return d;
  }
  return {};
}

function extractEntitlementSlugs(json) {
  const d = json?.data ?? json;
  const raw =
    d?.entitlements ??
    d?.license?.entitlements ??
    d?.grantedEntitlements ??
    d?.granted_entitlements ??
    [];
  if (Array.isArray(raw)) {
    return raw.map((e) => (typeof e === 'string' ? e : e?.slug ?? e?.name)).filter(Boolean);
  }
  if (raw && typeof raw === 'object') {
    return Object.keys(raw).filter((k) => Boolean(raw[k]));
  }
  return [];
}

function verifyCheckpointSignature(checkpoint, jwks) {
  const kid = pick(checkpoint, 'kid');
  const sigB64 = pick(checkpoint, 'signature');
  const headHash = pick(checkpoint, 'head_hash', 'headHash');
  const upToSeq = pick(checkpoint, 'up_to_sequence', 'upToSequence');
  const createdAt = pick(checkpoint, 'created_at', 'createdAt');

  assert.ok(typeof kid === 'string' && kid.length > 0, 'checkpoint must include kid');
  assert.ok(typeof sigB64 === 'string' && sigB64.length > 0, 'checkpoint must include signature');
  assert.ok(typeof headHash === 'string' && /^[0-9a-f]{64}$/i.test(headHash), 'checkpoint head_hash must be 64-hex SHA-256');
  assert.ok(Number.isInteger(upToSeq) && upToSeq >= 1, 'checkpoint up_to_sequence must be positive integer');

  const keys = Array.isArray(jwks) ? jwks : jwks?.keys ?? [];
  const jwk = keys.find((k) => k?.kid === kid);
  assert.ok(jwk, `checkpoint kid ${kid} not found in live JWKS`);
  assert.notStrictEqual(jwk.status, 'revoked', `checkpoint kid ${kid} must not be revoked`);
  assert.strictEqual(computeJwkThumbprint(jwk), kid, 'checkpoint JWK kid must match RFC 7638 thumbprint');

  const sigBytes = Buffer.from(sigB64, 'base64');
  assert.strictEqual(sigBytes.byteLength, 64, 'checkpoint Ed25519 signature must be 64 bytes');
  const pubKey = jwkToEd25519PublicKey(jwk);

  const withoutSig = { ...checkpoint };
  delete withoutSig.signature;
  const withoutSigAndId = { ...withoutSig };
  delete withoutSigAndId.id;

  const candidates = [
    Buffer.from(canonicalJson(withoutSig), 'utf8'),
    Buffer.from(canonicalJson(withoutSigAndId), 'utf8'),
    Buffer.from(canonicalJson({ up_to_sequence: upToSeq, head_hash: headHash }), 'utf8'),
    Buffer.from(canonicalJson({ upToSequence: upToSeq, headHash }), 'utf8'),
    Buffer.from(`${upToSeq}:${headHash}`, 'utf8'),
    Buffer.from(`checkpoint/${upToSeq}/${headHash}`, 'utf8'),
    Buffer.from(`checkpoint:${upToSeq}:${headHash}`, 'utf8'),
    Buffer.from(`audit-checkpoint:${upToSeq}:${headHash}`, 'utf8'),
    Buffer.from(headHash, 'utf8'),
    Buffer.from(headHash, 'hex'),
  ];
  if (createdAt !== undefined && createdAt !== null) {
    candidates.push(
      Buffer.from(
        canonicalJson({ up_to_sequence: upToSeq, head_hash: headHash, created_at: createdAt }),
        'utf8',
      ),
      Buffer.from(
        canonicalJson({ upToSequence: upToSeq, headHash, createdAt }),
        'utf8',
      ),
    );
  }
  if (typeof checkpoint.payload === 'string') {
    assert.ok(
      checkpoint.payload.includes(String(upToSeq)) &&
        checkpoint.payload.toLowerCase().includes(headHash.toLowerCase()),
      `checkpoint.payload must bind both up_to_sequence (${upToSeq}) and head_hash (${headHash})`,
    );
    candidates.unshift(Buffer.from(checkpoint.payload, 'utf8'));
  }

  const verified = candidates.some((msg) => crypto.verify(null, msg, pubKey, sigBytes));
  assert.ok(verified, 'checkpoint Ed25519 signature failed cryptographic verification against JWKS');
}

test('T4-01: Complete SaaS product onboarding, bulk keys, scoped variables precedence, upgrade, revoke & audit chain', async (t) => {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);
  const client = new ClientApi(env.baseUrl);

  const loginRes = await admin.login(env.admin.username, env.admin.password);
  assert.strictEqual(loginRes.status, 200, `admin login failed: ${loginRes.text}`);
  assert.ok(admin.csrfToken, 'admin login must establish CSRF token');

  const jwks = await client.fetchJwks(true);
  assert.ok(jwks.keys.length >= 1, 'JWKS must contain at least one Ed25519 key');

  let product;
  let coreEnt;
  let proEnt;
  let starterPolicy;
  let proPolicy;
  let bulkKeys = [];
  let starterKey;
  let starterLicenseId;
  let proKey;
  let proLicenseId;
  let endUserId;
  let leaseToken;

  const endUsername = uid('saasusr');
  const endEmail = `${endUsername}@saas.example.test`;
  const endPassword = `Saas!Usr#${crypto.randomBytes(8).toString('base64url')}8mN`;
  const machineFp = makeFingerprint(`saas-machine-${endUsername}`);
  const machineComponents = makeComponents(`saas-machine-${endUsername}`);

  await t.test('1. Create product, entitlements & Starter/Pro policies', async () => {
    product = await admin.createProduct({
      description: 'Tier 4 SaaS Onboarding Lifecycle Product',
      enumeration_protection: 'STANDARD',
    });
    assert.ok(product?.id, 'product.id must be returned');
    assert.ok(product?.slug, 'product.slug must be returned');
    assert.ok(product?.key_prefix, 'product.key_prefix must be returned');

    coreEnt = await admin.createEntitlement(product.id, {
      slug: 'core-api',
      name: 'Core API Access',
      description: 'Base entitlement for Starter and Pro tiers',
    });
    proEnt = await admin.createEntitlement(product.id, {
      slug: 'pro-analytics',
      name: 'Pro Analytics Suite',
      description: 'Premium entitlement unlocked on Pro tier',
    });

    const entListRes = await admin.get(`/api/v1/admin/products/${encodeURIComponent(product.id)}/entitlements`);
    assert.strictEqual(entListRes.status, 200);
    const entSlugs = extractList(entListRes.json).map((e) => e.slug);
    assert.ok(entSlugs.includes('core-api'), 'core-api entitlement must be listed');
    assert.ok(entSlugs.includes('pro-analytics'), 'pro-analytics entitlement must be listed');

    starterPolicy = await admin.createPolicy(product.id, {
      name: `Starter ${uid('pol')}`,
      model: 'SUBSCRIPTION',
      duration_seconds: 86_400 * 30,
      expiration_basis: 'FROM_FIRST_ACTIVATION',
      max_machines: 2,
      lease_ttl_seconds: 300,
      heartbeat_interval_seconds: 60,
      entitlement_ids: [coreEnt.id],
    });
    assert.ok(starterPolicy?.id, 'starterPolicy.id must be returned');

    proPolicy = await admin.createPolicy(product.id, {
      name: `Pro ${uid('pol')}`,
      model: 'SUBSCRIPTION',
      duration_seconds: 86_400 * 365,
      expiration_basis: 'FROM_FIRST_ACTIVATION',
      max_machines: 5,
      lease_ttl_seconds: 300,
      heartbeat_interval_seconds: 60,
      entitlement_ids: [coreEnt.id, proEnt.id],
    });
    assert.ok(proPolicy?.id, 'proPolicy.id must be returned');
  });

  await t.test('2. Bulk generate 50 Crockford keys (returned once, never leaked on GET)', async () => {
    const bulkRes = await admin.post('/api/v1/admin/licenses/bulk', {
      product_id: product.id,
      policy_id: starterPolicy.id,
      count: 50,
    });
    assert.ok(bulkRes.status === 200 || bulkRes.status === 201, `bulk create failed: ${bulkRes.status} ${bulkRes.text}`);

    const rawItems = extractList(bulkRes.json);
    assert.strictEqual(rawItems.length, 50, `expected 50 bulk keys, got ${rawItems.length}`);

    const seenKeys = new Set();
    const batchIds = new Set();
    for (const item of rawItems) {
      const k = typeof item === 'string' ? item : pick(item, 'key', 'licenseKey', 'license_key');
      assert.ok(typeof k === 'string' && k.length > 0, 'each bulk entry must expose one-time plaintext key');
      assert.ok(!seenKeys.has(k), `duplicate key generated in bulk batch: ${k}`);
      seenKeys.add(k);

      const parts = k.split('-');
      assert.ok(parts.length >= 3, `expected segmented Crockford key, got ${k}`);
      assert.strictEqual(parts[0], product.key_prefix, `key prefix mismatch for ${k}`);
      for (let i = 1; i < parts.length; i += 1) {
        assert.match(parts[i], CROCKFORD_BODY_RE, `non-Crockford segment in ${k}`);
      }

      const bId = pick(item, 'batch_id', 'batchId');
      if (bId) batchIds.add(bId);
    }
    if (batchIds.size > 0) {
      assert.strictEqual(batchIds.size, 1, 'all 50 bulk keys should share one batch_id');
    }

    bulkKeys = rawItems.map((item) => ({
      id: typeof item === 'object' ? pick(item, 'id', 'license_id', 'licenseId') : undefined,
      key: typeof item === 'string' ? item : pick(item, 'key', 'licenseKey', 'license_key'),
    }));
    starterKey = bulkKeys[0].key;
    starterLicenseId = bulkKeys[0].id;

    const listRes = await admin.get('/api/v1/admin/licenses', {
      query: { product_id: product.id, limit: 50 },
    });
    assert.strictEqual(listRes.status, 200);
    const listed = extractList(listRes.json);
    assert.ok(listed.length >= 50, `expected >= 50 licenses listed, got ${listed.length}`);
    for (const { key } of bulkKeys) {
      assert.ok(!listRes.text.includes(key), `plaintext license key must NEVER be exposed on GET /admin/licenses`);
    }
    for (const row of listed.slice(0, 5)) {
      assert.ok(pick(row, 'key_prefix', 'keyPrefix'), 'listed license must include key_prefix');
      assert.ok(pick(row, 'key_last4', 'keyLast4'), 'listed license must include key_last4');
    }

    if (!starterLicenseId) {
      const last4 = starterKey.replace(/-/g, '').slice(-4);
      const matched = listed.find((r) => pick(r, 'key_last4', 'keyLast4') === last4);
      assert.ok(matched?.id, 'could not resolve starterLicenseId from admin list');
      starterLicenseId = matched.id;
    }

    const proLic = await admin.createLicense({
      product_id: product.id,
      policy_id: proPolicy.id,
    });
    proKey = pick(proLic, 'key', 'licenseKey', 'license_key');
    proLicenseId = pick(proLic, 'id', 'license_id', 'licenseId');
    assert.ok(proKey && proLicenseId, 'Pro license creation must return id and one-time key');
  });

  await t.test('3. End-user register, activate & login (Ed25519 verified)', async () => {
    const regRes = await client.register({
      product: product.slug,
      licenseKey: starterKey,
      username: endUsername,
      email: endEmail,
      password: endPassword,
      fingerprint: machineFp,
      components: machineComponents,
    });
    assert.ok(regRes.status === 200 || regRes.status === 201, `register failed: ${regRes.status} ${regRes.text}`);
    assert.strictEqual(regRes.json?.valid, true);
    assert.strictEqual(regRes.json?.code, 'VALID');
    assert.ok(regRes.verified?.kid, 'register response must be Ed25519 verified');

    endUserId = pick(regRes.json?.data?.user, 'id') ?? pick(regRes.json?.data, 'userId', 'user_id');
    if (!endUserId) {
      const usersRes = await admin.get('/api/v1/admin/users', { query: { search: endUsername } });
      assert.strictEqual(usersRes.status, 200);
      const found = extractList(usersRes.json).find((u) => u.username === endUsername);
      assert.ok(found?.id, 'registered end-user must exist in admin users list');
      endUserId = found.id;
    }

    const actRes = await client.activate({
      product: product.slug,
      licenseKey: starterKey,
      fingerprint: machineFp,
      components: machineComponents,
      machineName: 'saas-workstation-01',
      platform: 'linux',
    });
    assert.strictEqual(actRes.status, 200, `activate failed: ${actRes.status} ${actRes.text}`);
    assert.strictEqual(actRes.json?.valid, true);
    assert.strictEqual(actRes.json?.code, 'VALID');
    assert.ok(actRes.verified?.kid, 'activate response must be Ed25519 verified');
    leaseToken = pick(actRes.json?.data, 'leaseToken', 'lease_token');
    assert.ok(typeof leaseToken === 'string' && leaseToken.length >= 16, 'activate must issue opaque leaseToken');

    const loginClientRes = await client.login({
      product: product.slug,
      username: endUsername,
      password: endPassword,
      fingerprint: machineFp,
      components: machineComponents,
    });
    assert.strictEqual(loginClientRes.status, 200, `client login failed: ${loginClientRes.status} ${loginClientRes.text}`);
    assert.strictEqual(loginClientRes.json?.valid, true);
    assert.strictEqual(loginClientRes.json?.code, 'VALID');
    assert.ok(loginClientRes.verified?.kid, 'client login response must be Ed25519 verified');
    const loginLease = pick(loginClientRes.json?.data, 'leaseToken', 'lease_token');
    assert.ok(typeof loginLease === 'string' && loginLease.length >= 16, 'client login must return active leaseToken');
    leaseToken = loginLease;
  });

  await t.test('4. Scoped runtime variables precedence (user > license > policy > product), secret reveal & entitlement gating', async () => {
    const secretValue = `sk-live-secret-${uid('var')}`;
    const proEndpointValue = 'https://pro-analytics.example.test/v2';

    const createVar = async (payload) => {
      const r = await admin.post('/api/v1/admin/variables', payload);
      assert.ok(r.status === 200 || r.status === 201, `create variable failed (${payload.var_key}/${payload.scope}): ${r.status} ${r.text}`);
      return r.json?.data ?? r.json;
    };

    const prodTierVar = await createVar({
      product_id: product.id,
      scope: 'product',
      scope_id: product.id,
      var_key: 'tier_limit',
      value: '10',
      is_secret: false,
    });
    const polTierVar = await createVar({
      product_id: product.id,
      scope: 'policy',
      scope_id: starterPolicy.id,
      var_key: 'tier_limit',
      value: '100',
      is_secret: false,
    });
    const licTierVar = await createVar({
      product_id: product.id,
      scope: 'license',
      scope_id: starterLicenseId,
      var_key: 'tier_limit',
      value: '500',
      is_secret: false,
    });
    const usrTierVar = await createVar({
      product_id: product.id,
      scope: 'user',
      scope_id: endUserId,
      var_key: 'tier_limit',
      value: '1000',
      is_secret: false,
    });

    await createVar({ product_id: product.id, scope: 'product', scope_id: product.id, var_key: 'prod_only', value: 'p-val', is_secret: false });
    await createVar({ product_id: product.id, scope: 'policy', scope_id: starterPolicy.id, var_key: 'pol_only', value: 'pol-val', is_secret: false });
    await createVar({ product_id: product.id, scope: 'license', scope_id: starterLicenseId, var_key: 'lic_only', value: 'lic-val', is_secret: false });
    await createVar({ product_id: product.id, scope: 'user', scope_id: endUserId, var_key: 'usr_only', value: 'usr-val', is_secret: false });

    const secretVar = await createVar({
      product_id: product.id,
      scope: 'product',
      scope_id: product.id,
      var_key: 'api_secret',
      value: secretValue,
      is_secret: true,
    });
    await createVar({
      product_id: product.id,
      scope: 'product',
      scope_id: product.id,
      var_key: 'pro_endpoint',
      value: proEndpointValue,
      is_secret: false,
      required_entitlement: 'pro-analytics',
    });

    assert.ok(prodTierVar?.id && polTierVar?.id && licTierVar?.id && usrTierVar?.id && secretVar?.id);

    // Admin GET must mask secret variable
    const adminVarsRes = await admin.get('/api/v1/admin/variables', { query: { product_id: product.id } });
    assert.strictEqual(adminVarsRes.status, 200);
    assert.ok(!adminVarsRes.text.includes(secretValue), 'secret variable plaintext MUST be masked on admin GET /variables');

    // Explicit audited reveal returns plaintext
    const revealRes = await admin.post(`/api/v1/admin/variables/${encodeURIComponent(secretVar.id)}/reveal`, {});
    assert.strictEqual(revealRes.status, 200, `reveal failed: ${revealRes.status} ${revealRes.text}`);
    const revealedVal = pick(revealRes.json?.data ?? revealRes.json, 'value', 'var_value', 'plaintext');
    assert.strictEqual(revealedVal, secretValue, 'explicit reveal must return exact secret value');

    // Client fetch verifies user > license > policy > product precedence + secret + entitlement gating
    const v1 = await client.variables({ leaseToken });
    assert.strictEqual(v1.status, 200, `client variables failed: ${v1.status} ${v1.text}`);
    assert.strictEqual(v1.json?.valid, true);
    assert.ok(v1.verified?.kid, 'client variables must be Ed25519 verified');
    const map1 = extractVariablesMap(v1.json);
    assert.strictEqual(String(map1.tier_limit), '1000', 'user scope must beat license/policy/product');
    assert.strictEqual(String(map1.prod_only), 'p-val');
    assert.strictEqual(String(map1.pol_only), 'pol-val');
    assert.strictEqual(String(map1.lic_only), 'lic-val');
    assert.strictEqual(String(map1.usr_only), 'usr-val');
    assert.strictEqual(String(map1.api_secret), secretValue, 'active lease must receive decrypted secret variable');
    assert.strictEqual(map1.pro_endpoint, undefined, 'entitlement-gated variable must be hidden before Pro upgrade');

    // Delete user-scoped override -> license ('500') must win
    assert.strictEqual((await admin.delete(`/api/v1/admin/variables/${encodeURIComponent(usrTierVar.id)}`)).status, 200);
    const v2 = await client.variables({ leaseToken, keys: ['tier_limit'] });
    assert.strictEqual(v2.status, 200);
    assert.strictEqual(String(extractVariablesMap(v2.json).tier_limit), '500', 'license scope must beat policy/product');

    // Delete license-scoped override -> policy ('100') must win
    assert.strictEqual((await admin.delete(`/api/v1/admin/variables/${encodeURIComponent(licTierVar.id)}`)).status, 200);
    const v3 = await client.variables({ leaseToken, keys: ['tier_limit'] });
    assert.strictEqual(v3.status, 200);
    assert.strictEqual(String(extractVariablesMap(v3.json).tier_limit), '100', 'policy scope must beat product');

    // Delete policy-scoped override -> product ('10') must win
    assert.strictEqual((await admin.delete(`/api/v1/admin/variables/${encodeURIComponent(polTierVar.id)}`)).status, 200);
    const v4 = await client.variables({ leaseToken, keys: ['tier_limit'] });
    assert.strictEqual(v4.status, 200);
    assert.strictEqual(String(extractVariablesMap(v4.json).tier_limit), '10', 'product scope fallback must resolve');
  });

  await t.test('5. Heartbeat extends active lease (Ed25519 verified)', async () => {
    const hbRes = await client.heartbeat({ leaseToken });
    assert.strictEqual(hbRes.status, 200, `heartbeat failed: ${hbRes.status} ${hbRes.text}`);
    assert.strictEqual(hbRes.json?.valid, true);
    assert.strictEqual(hbRes.json?.code, 'VALID');
    assert.ok(hbRes.verified?.kid, 'heartbeat response must be Ed25519 verified');
    assert.ok(pick(hbRes.json?.data, 'expiresAt', 'expires_at'), 'heartbeat must return updated expiresAt');
    const rotatedLease = pick(hbRes.json?.data, 'leaseToken', 'lease_token');
    if (rotatedLease) leaseToken = rotatedLease;
  });

  await t.test('6. Upgrade user to Pro key unlocking pro-analytics & entitlement-gated variable', async () => {
    const upgRes = await client.upgrade({
      leaseToken,
      product: product.slug,
      licenseKey: proKey,
      newLicenseKey: proKey,
      username: endUsername,
      password: endPassword,
      fingerprint: machineFp,
      components: machineComponents,
    });
    assert.strictEqual(upgRes.status, 200, `upgrade failed: ${upgRes.status} ${upgRes.text}`);
    assert.strictEqual(upgRes.json?.valid, true);
    assert.strictEqual(upgRes.json?.code, 'VALID');
    assert.ok(upgRes.verified?.kid, 'upgrade response must be Ed25519 verified');

    const upgradedLease = pick(upgRes.json?.data, 'leaseToken', 'lease_token');
    if (upgradedLease) {
      leaseToken = upgradedLease;
    } else {
      const actProRes = await client.activate({
        product: product.slug,
        licenseKey: proKey,
        fingerprint: machineFp,
        components: machineComponents,
        machineName: 'saas-workstation-01',
        platform: 'linux',
      });
      assert.strictEqual(actProRes.status, 200);
      leaseToken = pick(actProRes.json?.data, 'leaseToken', 'lease_token');
    }

    const valProRes = await client.validate({
      product: product.slug,
      licenseKey: proKey,
      fingerprint: machineFp,
      components: machineComponents,
      entitlements: ['core-api', 'pro-analytics'],
    });
    assert.strictEqual(valProRes.status, 200, `Pro validate failed: ${valProRes.status} ${valProRes.text}`);
    assert.strictEqual(valProRes.json?.valid, true);
    assert.strictEqual(valProRes.json?.code, 'VALID');
    assert.ok(valProRes.verified?.kid, 'Pro validate response must be Ed25519 verified');
    const slugs = extractEntitlementSlugs(valProRes.json);
    assert.ok(
      slugs.includes('pro-analytics'),
      `Pro license validate response must grant pro-analytics entitlement (got: ${JSON.stringify(slugs)})`,
    );
    assert.ok(
      slugs.includes('core-api'),
      `Pro license validate response must grant core-api entitlement (got: ${JSON.stringify(slugs)})`,
    );

    const varsAfterUpgrade = await client.variables({ leaseToken });
    assert.strictEqual(varsAfterUpgrade.status, 200);
    assert.ok(varsAfterUpgrade.verified?.kid);
    const mapAfter = extractVariablesMap(varsAfterUpgrade.json);
    assert.strictEqual(
      String(mapAfter.pro_endpoint),
      'https://pro-analytics.example.test/v2',
      'pro_endpoint variable must unlock after upgrading to Pro license',
    );
  });

  await t.test('7. Revoke Pro license (irreversible 409, immediate cache eviction, revoked lease & history)', async () => {
    // Prime validation hot cache before revocation
    const warmRes = await client.validate({
      product: product.slug,
      licenseKey: proKey,
      fingerprint: machineFp,
      components: machineComponents,
    });
    assert.strictEqual(warmRes.status, 200);
    assert.strictEqual(warmRes.json?.code, 'VALID');

    const revRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(proLicenseId)}/revoke`, {
      reason: 'E2E SaaS onboarding final revocation',
    });
    assert.strictEqual(revRes.status, 200, `revoke failed: ${revRes.status} ${revRes.text}`);

    // Irreversibility: reinstate MUST return 409
    const reinstateRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(proLicenseId)}/reinstate`, {
      reason: 'Attempt illegal reinstate after revoke',
    });
    assert.strictEqual(reinstateRes.status, 409, `reinstating revoked license must return 409, got ${reinstateRes.status}`);

    // Synchronous LRU cache eviction: immediate validate MUST return 403 REVOKED
    const afterRevokeVal = await client.validate({
      product: product.slug,
      licenseKey: proKey,
      fingerprint: machineFp,
      components: machineComponents,
    });
    assert.strictEqual(afterRevokeVal.status, 403, `revoked validate must return 403, got ${afterRevokeVal.status}`);
    assert.strictEqual(afterRevokeVal.json?.valid, false);
    assert.strictEqual(afterRevokeVal.json?.code, 'REVOKED');
    assert.ok(afterRevokeVal.verified?.kid, 'revoked validate response must still be Ed25519 signed');

    // Revoked leaseToken rejected on heartbeat and variables
    const hbRevoked = await client.heartbeat({ leaseToken });
    assert.ok(hbRevoked.status === 401 || hbRevoked.status === 403, `revoked lease heartbeat expected 401/403, got ${hbRevoked.status}`);
    assert.notStrictEqual(hbRevoked.json?.valid, true);

    const varsRevoked = await client.variables({ leaseToken });
    assert.ok(varsRevoked.status === 401 || varsRevoked.status === 403, `revoked lease variables expected 401/403, got ${varsRevoked.status}`);
    assert.notStrictEqual(varsRevoked.json?.valid, true);

    // License history trail
    const histRes = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(proLicenseId)}/history`);
    assert.strictEqual(histRes.status, 200);
    const history = extractList(histRes.json);
    assert.ok(history.length >= 1, 'license_history must record lifecycle trail');
    assert.ok(
      history.some((h) => String(h.action ?? '').toLowerCase().includes('revok')),
      'license_history must include revoke action',
    );
  });

  await t.test('8. Full audit chain verify, Ed25519 checkpoint & JSONL export', async () => {
    const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
    const GENESIS_ZERO_HASH = '0'.repeat(64);

    const assertAuditChainRows = (rows, label) => {
      assert.ok(rows.length >= 3, `${label} must contain >= 3 audit entries`);
      const sorted = [...rows].sort((a, b) => Number(a.sequence) - Number(b.sequence));
      for (let i = 0; i < sorted.length; i += 1) {
        const entry = sorted[i];
        const seq = entry.sequence;
        const prevHash = pick(entry, 'prev_hash', 'prevHash');
        const entryHash = pick(entry, 'entry_hash', 'entryHash');

        assert.ok(Number.isInteger(seq) && seq >= 1, `${label}: entry must have positive integer sequence, got ${seq}`);
        assert.match(String(entryHash ?? ''), SHA256_HEX_RE, `${label}: seq=${seq} must have 64-hex entry_hash`);

        if (seq === 1) {
          assert.ok(
            prevHash === undefined ||
              prevHash === null ||
              prevHash === '' ||
              prevHash === GENESIS_ZERO_HASH ||
              SHA256_HEX_RE.test(String(prevHash)),
            `${label}: genesis seq=1 has unexpected prev_hash ${JSON.stringify(prevHash)}`,
          );
        } else {
          assert.match(String(prevHash ?? ''), SHA256_HEX_RE, `${label}: seq=${seq} must have 64-hex prev_hash`);
        }

        if (i > 0) {
          const prev = sorted[i - 1];
          const prevEntryHash = pick(prev, 'entry_hash', 'entryHash');
          assert.ok(seq > prev.sequence, `${label}: sequences must be strictly monotonic (${prev.sequence} -> ${seq})`);
          if (seq === prev.sequence + 1) {
            assert.strictEqual(
              prevHash,
              prevEntryHash,
              `${label}: hash chain break between seq=${prev.sequence} and seq=${seq}`,
            );
          }
        }
      }
    };

    const auditListRes = await admin.get('/api/v1/admin/audit-logs', { query: { limit: 25 } });
    assert.strictEqual(auditListRes.status, 200);
    const entries = extractList(auditListRes.json);
    assertAuditChainRows(entries, 'GET /audit-logs');

    const verifyRes = await admin.get('/api/v1/admin/audit-logs/verify');
    assert.strictEqual(verifyRes.status, 200, `audit verify failed: ${verifyRes.status} ${verifyRes.text}`);
    const verifyData = verifyRes.json?.data ?? verifyRes.json;
    assert.strictEqual(verifyData?.valid, true, `audit chain must verify intact: ${verifyRes.text}`);
    const brokenSeq = pick(verifyData, 'first_broken_sequence', 'firstBrokenSequence');
    assert.ok(brokenSeq === undefined || brokenSeq === null, `expected no broken sequence, got ${brokenSeq}`);

    const cpRes = await admin.post('/api/v1/admin/audit-logs/checkpoint', {});
    assert.ok(cpRes.status === 200 || cpRes.status === 201, `checkpoint creation failed: ${cpRes.status} ${cpRes.text}`);
    const checkpoint = cpRes.json?.data ?? cpRes.json;
    const latestJwks = await client.fetchJwks(true);
    verifyCheckpointSignature(checkpoint, latestJwks);

    const exportRes = await admin.get('/api/v1/admin/audit-logs/export');
    assert.strictEqual(exportRes.status, 200, `audit export failed: ${exportRes.status}`);
    const lines = exportRes.text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    assert.ok(lines.length >= 3, 'JSONL audit export must contain multiple entries');
    const parsedExport = lines.map((line, idx) => {
      try {
        return JSON.parse(line);
      } catch (err) {
        assert.fail(`JSONL audit line ${idx + 1} failed JSON.parse: ${err.message}`);
      }
    });
    const chainRows = parsedExport.filter((row) => Number.isInteger(row?.sequence));
    assertAuditChainRows(chainRows, 'GET /audit-logs/export');
  });
});
