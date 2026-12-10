import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, verify } from 'node:crypto';
import { getTestEnv, uniquePrefix, sleep } from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import {
  constantTimeEqual,
  randomNonce,
  computeJwkThumbprint,
  jwkToEd25519PublicKey,
  parseLicenseSignatureHeader,
  buildCanonicalSigningString,
  verifySignedResponse,
  verifyRfc9421Headers,
  normalizeVariantKey,
} from '../lib/crypto.mjs';
import { rawRequest, AdminClient, ClientApi } from '../lib/http.mjs';

async function loginAdmin(env) {
  const admin = new AdminClient(env.baseUrl);
  const res = await admin.login(env.admin.username, env.admin.password);
  assert.equal(res.status, 200, `Admin login failed: ${res.status} ${res.text}`);
  assert.ok(admin.csrfToken, 'Expected csrfToken after admin login');
  return admin;
}

function getLicenseKey(lic) {
  const key = lic?.key ?? lic?.licenseKey ?? lic?.license_key;
  assert.equal(typeof key, 'string', 'Expected plaintext license key');
  assert.ok(key.length >= 16);
  return key;
}

function getExpiresAtMs(entity) {
  const raw = entity?.expires_at ?? entity?.expiresAt;
  if (raw === null || raw === undefined) return null;
  const ms = typeof raw === 'number' ? raw : Date.parse(raw);
  assert.ok(Number.isFinite(ms), `Invalid expires_at: ${JSON.stringify(raw)}`);
  return ms;
}

function getList(res) {
  const data = res.json?.data ?? res.json;
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data?.rows)) return data.rows;
  if (Array.isArray(data?.keys)) return data.keys;
  if (Array.isArray(data?.licenses)) return data.licenses;
  return [];
}

const CROCKFORD_BODY_PATTERN = '(?:-[0-9A-HJKMNP-TV-Z]{5}){4,6}-[0-9A-HJKMNP-TV-Z]{2}';

function crockfordKeyRegex(prefix) {
  return new RegExp(`^${prefix}${CROCKFORD_BODY_PATTERN}$`);
}

function crockfordKeyGlobalRegex(prefix) {
  return new RegExp(`\\b${prefix}${CROCKFORD_BODY_PATTERN}\\b`, 'g');
}

// ============================================================================
// F03: Crockford Base32 License Keys & Lifecycle (6 tests)
// ============================================================================

test('T1-F03-01: Single license generation uses Crockford Base32 segmented format and hides plaintext on subsequent reads', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prefix = uniquePrefix();
  const prod = await admin.createProduct({ key_prefix: prefix });
  const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const key = getLicenseKey(lic);

  assert.match(key, crockfordKeyRegex(prefix), `Generated key (${key}) did not match Crockford Base32 format`);
  const bodyWithoutPrefix = key.slice(prefix.length + 1);
  assert.doesNotMatch(bodyWithoutPrefix, /[ILOU]/, 'Crockford Base32 body must never include I, L, O, or U');

  const compact = key.replace(/-/g, '');
  const getRes = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(getRes.status, 200);
  assert.equal(getRes.json?.data?.key_prefix, prefix);
  assert.equal(getRes.json?.data?.key_last4, compact.slice(-4));
  assert.equal(getRes.text.includes(key), false, 'GET /licenses/:id must NEVER expose raw plaintext key');

  const valRes = await client.validate({ product: prod.slug, licenseKey: key });
  assert.equal(valRes.status, 200);
  assert.equal(valRes.json?.valid, true);
  assert.equal(valRes.json?.code, 'VALID');
  assert.ok(valRes.verified?.kid);
});

test('T1-F03-02: Crockford Base32 normalization accepts lowercase, stripped hyphens, and i/l->1, o->0 variants', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prefix = uniquePrefix();
  const prod = await admin.createProduct({ key_prefix: prefix });
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });

  // Deterministically select a key whose body+check segments contain BOTH '0' and '1'
  // (P(batch of 30 has match) ≈ 99.98%; 5 batches => > 1 - 10^-18).
  let key = null;
  for (let attempt = 0; attempt < 5 && !key; attempt += 1) {
    const bulkRes = await admin.post('/api/v1/admin/licenses/bulk', {
      product_id: prod.id,
      policy_id: policy.id,
      count: 30,
      format: 'json',
    });
    assert.ok(
      bulkRes.status === 201 || bulkRes.status === 200,
      `Bulk key generation failed in T1-F03-02: ${bulkRes.status} ${bulkRes.text}`,
    );
    assert.equal(bulkRes.json?.success, true);
    const batchKeys = getList(bulkRes).map((item) => (typeof item === 'string' ? item : getLicenseKey(item)));
    key =
      batchKeys.find((k) => {
        const bodyAndCheck = k.slice(prefix.length + 1);
        return bodyAndCheck.includes('0') && bodyAndCheck.includes('1');
      }) ?? null;
  }
  assert.ok(key, 'Expected a generated Crockford license key containing both "0" and "1" in body/check segments');

  // Lowercase, hyphen-stripped, 0->o and 1->l
  const variantNormalized = normalizeVariantKey(key);
  assert.equal(variantNormalized.includes('-'), false, 'Normalized variant must strip hyphens');
  const normBody = variantNormalized.slice(prefix.length);
  assert.ok(
    normBody.includes('o') && normBody.includes('l'),
    `Expected both "o" (from 0) and "l" (from 1) in hyphen-stripped variant: ${variantNormalized}`,
  );

  // Lowercase with hyphens and 1->i, 0->o in body/check segments
  const parts = key.split('-');
  const variantWithI = [
    parts[0].toLowerCase(),
    ...parts.slice(1).map((seg) => seg.toLowerCase().replace(/1/g, 'i').replace(/0/g, 'o')),
  ].join('-');
  const withIBody = variantWithI.slice(prefix.length + 1);
  assert.ok(
    withIBody.includes('o') && withIBody.includes('i'),
    `Expected both "o" (from 0) and "i" (from 1) in hyphenated variant: ${variantWithI}`,
  );

  for (const candidate of [variantNormalized, variantWithI]) {
    const res = await client.validate({ product: prod.slug, licenseKey: candidate });
    assert.equal(res.status, 200, `Expected 200 for normalized key variant (${candidate}), got ${res.status}: ${res.text}`);
    assert.equal(res.json?.valid, true);
    assert.equal(res.json?.code, 'VALID');
    assert.ok(res.verified?.kid);
  }
});

test('T1-F03-03: Bulk key generation returns unique one-time keys in both JSON and CSV export formats', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prefix = uniquePrefix();
  const prod = await admin.createProduct({ key_prefix: prefix });
  const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
  const keyRe = crockfordKeyRegex(prefix);

  // JSON bulk generation
  const jsonBulk = await admin.post('/api/v1/admin/licenses/bulk', {
    product_id: prod.id,
    policy_id: policy.id,
    count: 15,
    format: 'json',
  });
  assert.ok(jsonBulk.status === 201 || jsonBulk.status === 200, `Bulk JSON failed: ${jsonBulk.status} ${jsonBulk.text}`);
  assert.equal(jsonBulk.json?.success, true);
  const items = getList(jsonBulk);
  assert.equal(items.length, 15, `Expected 15 generated keys, got ${items.length}`);

  const jsonKeys = items.map((item) => (typeof item === 'string' ? item : getLicenseKey(item)));
  assert.equal(new Set(jsonKeys).size, 15, 'All bulk-generated JSON keys must be unique');
  for (const k of jsonKeys) {
    assert.match(k, keyRe);
  }

  // CSV bulk generation
  const csvBulk = await admin.post('/api/v1/admin/licenses/bulk', {
    product_id: prod.id,
    policy_id: policy.id,
    count: 5,
    format: 'csv',
  });
  assert.ok(csvBulk.status === 201 || csvBulk.status === 200, `Bulk CSV failed: ${csvBulk.status} ${csvBulk.text}`);

  const csvContentType = (csvBulk.headers.get('content-type') || '').toLowerCase();
  const isRawCsv =
    (csvContentType.includes('text/csv') || csvContentType.includes('application/csv')) && csvBulk.json === null;
  const hasEmbeddedCsv = typeof csvBulk.json?.data?.csv === 'string';
  assert.ok(
    isRawCsv || hasEmbeddedCsv,
    `Bulk CSV request must return text/csv (non-JSON) or data.csv string, got content-type="${csvContentType}", json=${csvBulk.json !== null}`,
  );

  const csvText = hasEmbeddedCsv ? csvBulk.json.data.csv : csvBulk.text;
  const trimmedCsv = csvText.trim();
  assert.equal(trimmedCsv.startsWith('{'), false, 'CSV export must not be a raw JSON object');
  assert.equal(trimmedCsv.startsWith('['), false, 'CSV export must not be a raw JSON array');

  const csvLines = trimmedCsv.split(/\r?\n/).filter((line) => line.trim().length > 0);
  assert.ok(csvLines.length >= 5, `Expected at least 5 non-empty CSV rows, got ${csvLines.length}`);
  const keyLines = csvLines.filter((line) => {
    const matches = [...line.matchAll(crockfordKeyGlobalRegex(prefix))];
    return matches.length === 1;
  });
  assert.equal(keyLines.length, 5, `Expected 5 distinct CSV lines each containing 1 key, found ${keyLines.length}`);

  const csvKeys = [...csvText.matchAll(crockfordKeyGlobalRegex(prefix))].map((m) => m[0]);
  assert.equal(new Set(csvKeys).size, 5, `Expected 5 unique Crockford keys in CSV output, found ${csvKeys.length}`);
  for (const k of csvKeys) {
    assert.match(k, keyRe);
  }

  // Validate one sampled key from each batch
  for (const sampled of [jsonKeys[0], csvKeys[0]]) {
    const val = await client.validate({ product: prod.slug, licenseKey: sampled });
    assert.equal(val.status, 200);
    assert.equal(val.json?.valid, true);
    assert.equal(val.json?.code, 'VALID');
  }
});

test('T1-F03-04: License suspend pauses validation (SUSPENDED) and reinstate restores active VALID state', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const before = await client.validate({ product: prod.slug, licenseKey });
  assert.equal(before.status, 200);
  assert.equal(before.json?.valid, true);

  const suspendRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/suspend`, {
    reason: 'billing-review',
  });
  assert.equal(suspendRes.status, 200);

  const whileSuspended = await client.validate({ product: prod.slug, licenseKey });
  assert.equal(whileSuspended.status, 403);
  assert.equal(whileSuspended.json?.valid, false);
  assert.equal(whileSuspended.json?.code, 'SUSPENDED');
  assert.ok(whileSuspended.verified?.kid, 'SUSPENDED response must be Ed25519 signed');

  const reinstateRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/reinstate`, {
    reason: 'payment-settled',
  });
  assert.equal(reinstateRes.status, 200);

  const afterReinstate = await client.validate({ product: prod.slug, licenseKey });
  assert.equal(afterReinstate.status, 200);
  assert.equal(afterReinstate.json?.valid, true);
  assert.equal(afterReinstate.json?.code, 'VALID');
});

test('T1-F03-05: License freeze preserves remaining duration (frozen_remaining_sec) and unfreeze restores validity', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 3600,
    expiration_basis: 'FROM_CREATION',
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const initialGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(initialGet.status, 200);
  const initialExpMs = getExpiresAtMs(initialGet.json.data);
  assert.notEqual(initialExpMs, null);

  const freezeRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/freeze`, {
    reason: 'customer-pause',
  });
  assert.equal(freezeRes.status, 200);

  const frozenGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(frozenGet.status, 200);
  assert.equal(frozenGet.json?.data?.status, 'frozen');
  const remainingSec = frozenGet.json?.data?.frozen_remaining_sec ?? frozenGet.json?.data?.frozenRemainingSec;
  assert.ok(typeof remainingSec === 'number' && remainingSec > 3500, `Expected frozen_remaining_sec > 3500, got ${remainingSec}`);

  await sleep(3100);

  const unfreezeRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/unfreeze`, {
    reason: 'customer-resumed',
  });
  assert.equal(unfreezeRes.status, 200);

  const resumedGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(resumedGet.status, 200);
  assert.equal(resumedGet.json?.data?.status, 'active');
  const resumedExpMs = getExpiresAtMs(resumedGet.json.data);
  assert.ok(resumedExpMs >= initialExpMs + 1000, `Expected expires_at to shift forward preserving frozen time (${resumedExpMs} vs ${initialExpMs})`);

  const valRes = await client.validate({ product: prod.slug, licenseKey });
  assert.equal(valRes.status, 200);
  assert.equal(valRes.json?.valid, true);
  assert.equal(valRes.json?.code, 'VALID');
});

test('T1-F03-06: License extend, transfer, and rotate mutations succeed and record license_history trail', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 3600,
    expiration_basis: 'FROM_CREATION',
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const oldKey = getLicenseKey(lic);

  const beforeGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(beforeGet.status, 200);
  const expBefore = getExpiresAtMs(beforeGet.json.data);
  assert.notEqual(expBefore, null, 'Expected initial expires_at before extend');

  // Extend
  const extRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/extend`, {
    duration_seconds: 7200,
    reason: 'loyalty-extension',
  });
  assert.equal(extRes.status, 200);
  const afterExt = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(afterExt.status, 200);
  const expAfter = getExpiresAtMs(afterExt.json.data);
  assert.notEqual(expAfter, null, 'Expected expires_at after extend');
  assert.ok(expAfter >= expBefore + 7100_000, `Expected expires_at to extend by ~7200s (${expAfter - expBefore}ms)`);

  // Transfer
  const newUser = await admin.createUser({ role: 'user' });
  const transferRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/transfer`, {
    user_id: newUser.id,
    reason: 'ownership-transfer',
  });
  assert.equal(transferRes.status, 200);
  const afterTransfer = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(afterTransfer.status, 200);
  assert.equal(afterTransfer.json?.data?.user_id, newUser.id);

  // Rotate
  const rotateRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/rotate`, {
    reason: 'routine-rotation',
  });
  assert.equal(rotateRes.status, 200);
  const newKey = getLicenseKey(rotateRes.json?.data);
  assert.notEqual(newKey, oldKey, 'Rotated license key must differ from previous key');

  const valNew = await client.validate({ product: prod.slug, licenseKey: newKey });
  assert.equal(valNew.status, 200);
  assert.equal(valNew.json?.valid, true);
  assert.equal(valNew.json?.code, 'VALID');

  const valOld = await client.validate({ product: prod.slug, licenseKey: oldKey });
  assert.equal(valOld.json?.valid, false, 'Old key must no longer validate after rotation');
  assert.ok(valOld.status === 404 || valOld.status === 403);

  // History trail
  const histRes = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/history`);
  assert.equal(histRes.status, 200);
  const history = getList(histRes);
  assert.ok(history.length >= 3, `Expected at least 3 history entries, got ${history.length}`);
  const actions = history.map((h) => String(h.action || '').toLowerCase());
  assert.ok(actions.some((a) => a.includes('extend')), `Missing extend in history: ${JSON.stringify(actions)}`);
  assert.ok(actions.some((a) => a.includes('transfer')), `Missing transfer in history: ${JSON.stringify(actions)}`);
  assert.ok(actions.some((a) => a.includes('rotate')), `Missing rotate in history: ${JSON.stringify(actions)}`);
});

// ============================================================================
// F04: Ed25519 Signed Responses & JWKS Rotation (6 tests)
// ============================================================================

test('T1-F04-01: GET /.well-known/jwks.json returns RFC 7517/8037 OKP Ed25519 keys with RFC 7638 kid thumbprints', async () => {
  const env = getTestEnv();
  const res = await rawRequest(env.baseUrl, 'GET', '/.well-known/jwks.json');
  assert.equal(res.status, 200);

  const cacheControl = res.headers.get('cache-control') || '';
  assert.match(cacheControl, /\bpublic\b/i, `Expected public Cache-Control, got ${cacheControl}`);
  assert.match(cacheControl, /max-age=\d+/i, `Expected max-age in Cache-Control, got ${cacheControl}`);

  const keys = res.json?.keys;
  assert.ok(Array.isArray(keys) && keys.length >= 1, 'JWKS must contain at least 1 active Ed25519 key');

  for (const jwk of keys) {
    assert.equal(jwk.kty, 'OKP');
    assert.equal(jwk.crv, 'Ed25519');
    assert.equal(jwk.d, undefined, 'JWKS MUST NEVER expose private key parameter d');
    assert.equal(typeof jwk.x, 'string');
    assert.equal(computeJwkThumbprint(jwk), jwk.kid, 'kid must equal RFC 7638 JWK thumbprint');
    const pubKey = jwkToEd25519PublicKey(jwk);
    assert.equal(pubKey.asymmetricKeyType, 'ed25519');
  }
});

test('T1-F04-02: Valid client response includes full canonical signing headers and verifies end-to-end against JWKS', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const nonce = randomNonce(24);
  const res = await client.validate({ product: prod.slug, licenseKey }, { nonce });
  assert.equal(res.status, 200);
  assert.equal(res.json?.valid, true);
  assert.equal(res.json?.code, 'VALID');

  assert.ok(res.headers.get('date'), 'Missing Date header');
  assert.ok(res.headers.get('x-server-time'), 'Missing X-Server-Time header');
  assert.equal(res.headers.get('x-response-nonce'), nonce);
  assert.match(res.headers.get('digest') || '', /^sha-256=[A-Za-z0-9+/=]+$/);
  assert.ok(res.headers.get('x-response-time'), 'Missing X-Response-Time header');

  const sigHeader = res.headers.get('x-license-signature');
  assert.ok(sigHeader, 'Missing X-License-Signature header');
  const parsed = parseLicenseSignatureHeader(sigHeader);
  assert.equal(parsed.algorithm, 'ed25519');
  assert.equal(parsed.headers, '(request-target) host date x-server-time x-response-nonce digest');
  assert.equal(res.verified.kid, parsed.keyid);
  assert.equal(res.verified.signatureBytes.length, 64);
});

test('T1-F04-03: Invalid/error client validation response is ALSO signed with Ed25519', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct({ enumeration_protection: 'STANDARD' });
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const revokeRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/revoke`, {
    reason: 'signed-error-check',
  });
  assert.equal(revokeRes.status, 200);

  // Default skipVerify: false MUST verify Ed25519 signature even on 403 error!
  const res = await client.validate({ product: prod.slug, licenseKey });
  assert.equal(res.status, 403);
  assert.equal(res.json?.valid, false);
  assert.equal(res.json?.code, 'REVOKED');
  assert.ok(res.verified, 'Expected verified signature info on error response');
  assert.equal(res.verified.signatureBytes.length, 64);
  assert.ok(res.verified.kid.length === 43);
});

test('T1-F04-04: Sending Accept-Signature returns valid RFC 9421 Signature-Input and Signature headers', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const res = await client.validate({ product: prod.slug, licenseKey }, { acceptSignature: true });
  assert.equal(res.status, 200);
  assert.equal(res.json?.valid, true);
  assert.equal(res.json?.code, 'VALID');
  assert.ok(res.verified?.kid);

  const rfc9421 = verifyRfc9421Headers(res.headers);
  assert.equal(rfc9421.params.alg, 'ed25519');
  assert.equal(rfc9421.params.keyid, res.verified.kid);
  assert.equal(rfc9421.signatureBytes.length, 64);
  assert.ok(rfc9421.components.length >= 1);
});

test('T1-F04-05: Zero-downtime Ed25519 key rotation keeps retiring and active keys in JWKS while signing new responses with new kid', async () => {
  const srv = await spawnIsolatedServer({ prefix: 'sls-e2e-f04-rot-' });
  try {
    const admin = await loginAdmin(srv.env);
    const client = new ClientApi(srv.env.baseUrl);

    const prod = await admin.createProduct();
    const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
    const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
    const licenseKey = getLicenseKey(lic);

    const preNonce = randomNonce(24);
    const preRes = await client.validate({ product: prod.slug, licenseKey }, { nonce: preNonce });
    assert.equal(preRes.status, 200);
    assert.equal(preRes.json?.valid, true);
    const oldKid = preRes.verified.kid;

    const rotateRes = await admin.post('/api/v1/admin/signing-keys/rotate', {});
    assert.ok(rotateRes.status === 200 || rotateRes.status === 201, `Key rotation failed: ${rotateRes.status} ${rotateRes.text}`);

    const rotatedJwks = await client.fetchJwks(true);
    const kidsInJwks = new Set(rotatedJwks.keys.map((k) => k.kid));
    assert.ok(kidsInJwks.has(oldKid), 'Retiring key must remain published in JWKS during overlap window');
    assert.ok(rotatedJwks.keys.length >= 2, 'Expected at least 2 keys (active + retiring) in JWKS after rotation');

    // Pre-rotation response must still verify against rotated JWKS (zero downtime)
    const reVerified = verifySignedResponse({
      method: 'POST',
      pathAndQuery: preRes.pathAndQuery,
      host: preRes.host,
      status: preRes.status,
      headers: preRes.headers,
      rawBody: preRes.rawBody,
      expectedNonce: preNonce,
      jwks: rotatedJwks,
    });
    assert.equal(reVerified.kid, oldKid);

    // Post-rotation response must be signed with the newly active kid
    const postRes = await client.validate({ product: prod.slug, licenseKey });
    assert.equal(postRes.status, 200);
    assert.equal(postRes.json?.valid, true);
    assert.notEqual(postRes.verified.kid, oldKid, 'Post-rotation response must use the new active signing kid');
    assert.ok(kidsInJwks.has(postRes.verified.kid));

    const keysListRes = await admin.get('/api/v1/admin/signing-keys');
    assert.equal(keysListRes.status, 200);
    const keysList = getList(keysListRes);
    const oldEntry = keysList.find((k) => k.kid === oldKid);
    const newEntry = keysList.find((k) => k.kid === postRes.verified.kid);
    assert.equal(oldEntry?.status, 'retiring');
    assert.equal(newEntry?.status, 'active');
  } finally {
    await srv.stop();
  }
});

test('T1-F04-06: Raw wire-byte SHA-256 matches Digest header and canonical signing string verifies independently via node:crypto', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const jwks = await client.fetchJwks(true);
  const nonce = randomNonce(24);
  const res = await client.validate({ product: prod.slug, licenseKey }, { nonce, skipVerify: true });
  assert.equal(res.status, 200);
  assert.equal(res.json?.valid, true);
  assert.ok(Buffer.isBuffer(res.rawBody) && res.rawBody.length > 0);

  // Independent raw-byte Digest check
  const computedDigest = `sha-256=${createHash('sha256').update(res.rawBody).digest('base64')}`;
  const headerDigest = res.headers.get('digest');
  assert.equal(constantTimeEqual(headerDigest, computedDigest), true, 'Digest header must match exact SHA-256 of wire bytes');

  // Independent canonical string + node:crypto Ed25519 verification
  const canonical = buildCanonicalSigningString({
    method: 'POST',
    pathAndQuery: res.pathAndQuery,
    host: res.host,
    date: res.headers.get('date'),
    serverTime: res.headers.get('x-server-time'),
    responseNonce: res.headers.get('x-response-nonce'),
    digest: headerDigest,
  });
  assert.equal(canonical.endsWith('\n'), false, 'Canonical signing string must not have trailing newline');

  const sigMeta = parseLicenseSignatureHeader(res.headers.get('x-license-signature'));
  const jwk = jwks.keys.find((k) => k.kid === sigMeta.keyid);
  assert.ok(jwk, `Signing kid ${sigMeta.keyid} not found in JWKS`);
  const pubKey = jwkToEd25519PublicKey(jwk);
  const sigBytes = Buffer.from(sigMeta.signature, 'base64');
  assert.equal(sigBytes.length, 64);
  assert.equal(verify(null, Buffer.from(canonical, 'utf8'), pubKey, sigBytes), true);

  // Cross-check with harness verifier
  const verified = verifySignedResponse({
    method: 'POST',
    pathAndQuery: res.pathAndQuery,
    host: res.host,
    status: res.status,
    headers: res.headers,
    rawBody: res.rawBody,
    expectedNonce: nonce,
    jwks,
  });
  assert.equal(verified.kid, sigMeta.keyid);
});
