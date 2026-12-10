import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { getTestEnv, uid, makeFingerprint, sleep } from '../lib/env.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import { mutateKeyTypo } from '../lib/crypto.mjs';

function extractKey(lic) {
  const key = lic?.licenseKey ?? lic?.license_key ?? lic?.key;
  assert.ok(typeof key === 'string' && key.length > 8, `Expected created license key string, got: ${JSON.stringify(lic)}`);
  return key;
}

function extractExpiresAt(lic) {
  return lic?.expires_at ?? lic?.expiresAt ?? null;
}

async function createAuthedClients() {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);
  const loginRes = await admin.login(env.admin.username, env.admin.password);
  assert.strictEqual(loginRes.status, 200, `Admin login failed: ${loginRes.text}`);
  const client = new ClientApi(env.baseUrl);
  return { env, admin, client };
}

test('T2-F01-01: Cross-product key isolation (PRODUCT_SCOPE_MISMATCH) and nonexistent valid-format key (NOT_FOUND)', async () => {
  const { admin, client } = await createAuthedClients();
  const prodA = await admin.createProduct();
  const polA = await admin.createPolicy(prodA.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
  const licA = await admin.createLicense({ product_id: prodA.id, policy_id: polA.id });
  const keyA = extractKey(licA);

  const prodB = await admin.createProduct();
  await admin.createPolicy(prodB.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });

  // Cross-product validation MUST reject with PRODUCT_SCOPE_MISMATCH (403) or NOT_FOUND (404), Ed25519-signed.
  const crossRes = await client.validate({ product: prodB.slug, licenseKey: keyA });
  assert.ok(crossRes.verified && crossRes.verified.kid, 'Cross-product error response must be Ed25519-signed');
  assert.strictEqual(crossRes.json?.valid, false);
  assert.ok(
    ['PRODUCT_SCOPE_MISMATCH', 'NOT_FOUND'].includes(crossRes.json?.code),
    `Expected PRODUCT_SCOPE_MISMATCH or NOT_FOUND, got ${crossRes.json?.code} (HTTP ${crossRes.status})`,
  );
  if (crossRes.json.code === 'PRODUCT_SCOPE_MISMATCH') {
    assert.strictEqual(crossRes.status, 403);
  } else {
    assert.strictEqual(crossRes.status, 404);
  }

  // Rotate licA so keyA keeps 100% valid Crockford check digits yet no longer exists in licenses -> deterministic 404 NOT_FOUND.
  const rotateRes = await admin.post(`/api/v1/admin/licenses/${licA.id}/rotate`, { reason: 'T2-F01-01 not-found check' });
  assert.strictEqual(rotateRes.status, 200, `Rotate failed: ${rotateRes.text}`);
  const newKey = extractKey(rotateRes.json?.data ?? rotateRes.json);
  assert.notStrictEqual(newKey, keyA);

  const missingRes = await client.validate({ product: prodA.slug, licenseKey: keyA });
  assert.ok(missingRes.verified && missingRes.verified.kid, 'NOT_FOUND response must be Ed25519-signed');
  assert.strictEqual(missingRes.status, 404);
  assert.strictEqual(missingRes.json?.valid, false);
  assert.strictEqual(missingRes.json?.code, 'NOT_FOUND');

  // Control: rotated new key validates cleanly on Product A.
  const okRes = await client.validate({ product: prodA.slug, licenseKey: newKey });
  assert.ok(okRes.verified && okRes.verified.kid);
  assert.strictEqual(okRes.status, 200);
  assert.strictEqual(okRes.json?.valid, true);
  assert.strictEqual(okRes.json?.code, 'VALID');
});

test('T2-F01-02: Product emergency kill-switch returns 503 KILL_SWITCH_ACTIVE and toggling off restores VALID', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const baseline = await client.validate({ product: prod.slug, licenseKey: key });
  assert.strictEqual(baseline.status, 200);
  assert.strictEqual(baseline.json?.code, 'VALID');

  const ksMsg = `Emergency maintenance ${uid('ks')}`;
  const enableRes = await admin.post(`/api/v1/admin/products/${prod.id}/kill-switch`, {
    enabled: true,
    message: ksMsg,
  });
  assert.strictEqual(enableRes.status, 200, `Enable kill-switch failed: ${enableRes.text}`);

  const blocked = await client.validate({ product: prod.slug, licenseKey: key });
  assert.ok(blocked.verified && blocked.verified.kid, 'KILL_SWITCH_ACTIVE response must be Ed25519-signed');
  assert.strictEqual(blocked.status, 503);
  assert.strictEqual(blocked.json?.valid, false);
  assert.strictEqual(blocked.json?.code, 'KILL_SWITCH_ACTIVE');
  assert.ok(
    blocked.text.includes(ksMsg),
    `Expected custom kill-switch message "${ksMsg}" in response body: ${blocked.text}`,
  );

  const disableRes = await admin.post(`/api/v1/admin/products/${prod.id}/kill-switch`, {
    enabled: false,
  });
  assert.strictEqual(disableRes.status, 200, `Disable kill-switch failed: ${disableRes.text}`);

  const restored = await client.validate({ product: prod.slug, licenseKey: key });
  assert.ok(restored.verified && restored.verified.kid);
  assert.strictEqual(restored.status, 200);
  assert.strictEqual(restored.json?.valid, true);
  assert.strictEqual(restored.json?.code, 'VALID');
});

test('T2-F01-03: Client SemVer below min_client_version returns 426 VERSION_OUTDATED', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct({
    min_client_version: '2.0.0',
    latest_client_version: '2.4.0',
  });
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  for (const oldVersion of ['1.9.9', '0.1.0', '2.0.0-alpha.1']) {
    const res = await client.validate({
      product: prod.slug,
      licenseKey: key,
      clientVersion: oldVersion,
    });
    assert.ok(res.verified && res.verified.kid, `VERSION_OUTDATED (${oldVersion}) must be Ed25519-signed`);
    assert.strictEqual(res.status, 426, `Expected 426 for ${oldVersion}, got ${res.status}: ${res.text}`);
    assert.strictEqual(res.json?.valid, false);
    assert.strictEqual(res.json?.code, 'VERSION_OUTDATED');
  }

  const okRes = await client.validate({
    product: prod.slug,
    licenseKey: key,
    clientVersion: '2.0.0',
  });
  assert.ok(okRes.verified && okRes.verified.kid);
  assert.strictEqual(okRes.status, 200);
  assert.strictEqual(okRes.json?.valid, true);
  assert.strictEqual(okRes.json?.code, 'VALID');
});

test('T2-F01-04: Explicitly blocked SemVer in blocked_versions returns 426 VERSION_OUTDATED', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct({
    min_client_version: '1.0.0',
    latest_client_version: '2.5.0',
    blocked_versions: ['2.1.3', '2.2.0'],
  });
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const blockedRes = await client.validate({
    product: prod.slug,
    licenseKey: key,
    clientVersion: '2.1.3',
  });
  assert.ok(blockedRes.verified && blockedRes.verified.kid);
  assert.strictEqual(blockedRes.status, 426);
  assert.strictEqual(blockedRes.json?.valid, false);
  assert.strictEqual(blockedRes.json?.code, 'VERSION_OUTDATED');

  const okRes = await client.validate({
    product: prod.slug,
    licenseKey: key,
    clientVersion: '2.1.4',
  });
  assert.ok(okRes.verified && okRes.verified.kid);
  assert.strictEqual(okRes.status, 200);
  assert.strictEqual(okRes.json?.valid, true);
  assert.strictEqual(okRes.json?.code, 'VALID');
});

test('T2-F01-05: Binary SHA-256 whitelist mismatch or omission returns 403 CHECKSUM_MISMATCH', async () => {
  const { admin, client } = await createAuthedClients();
  const goodHash = createHash('sha256').update(`valid-bin-${uid('h')}`).digest('hex');
  const badHash = createHash('sha256').update(`tampered-bin-${uid('h')}`).digest('hex');

  const prod = await admin.createProduct({
    enforce_binary_hash: true,
    allowed_binary_hashes: [goodHash],
  });
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const wrongRes = await client.validate({
    product: prod.slug,
    licenseKey: key,
    binarySha256: badHash,
  });
  assert.ok(wrongRes.verified && wrongRes.verified.kid);
  assert.strictEqual(wrongRes.status, 403);
  assert.strictEqual(wrongRes.json?.valid, false);
  assert.strictEqual(wrongRes.json?.code, 'CHECKSUM_MISMATCH');

  const missingRes = await client.validate({
    product: prod.slug,
    licenseKey: key,
  });
  assert.ok(missingRes.verified && missingRes.verified.kid);
  assert.strictEqual(missingRes.status, 403);
  assert.strictEqual(missingRes.json?.valid, false);
  assert.strictEqual(missingRes.json?.code, 'CHECKSUM_MISMATCH');

  const okRes = await client.validate({
    product: prod.slug,
    licenseKey: key,
    binarySha256: goodHash,
  });
  assert.ok(okRes.verified && okRes.verified.kid);
  assert.strictEqual(okRes.status, 200);
  assert.strictEqual(okRes.json?.valid, true);
  assert.strictEqual(okRes.json?.code, 'VALID');
});

test('T2-F01-06: STRICT anti-enumeration collapses all 10 codes (5-13 & 19) to 404 INVALID_LICENSE while preserving validation_logs and 503 KILL_SWITCH_ACTIVE', async () => {
  const { env, admin, client } = await createAuthedClients();
  const strictProd = await admin.createProduct({ enumeration_protection: 'STRICT' });
  const pol = await admin.createPolicy(strictProd.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 86400,
    grace_period_seconds: 0,
  });
  const shortPol = await admin.createPolicy(strictProd.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 1,
    expiration_basis: 'FROM_CREATION',
    grace_period_seconds: 0,
  });

  // Other product for code 7 (PRODUCT_SCOPE_MISMATCH)
  const otherProd = await admin.createProduct({ enumeration_protection: 'STANDARD' });
  const otherPol = await admin.createPolicy(otherProd.id, { model: 'PERPETUAL' });
  const otherLic = await admin.createLicense({ product_id: otherProd.id, policy_id: otherPol.id });
  const otherKey = extractKey(otherLic);

  // Code 6 (NOT_FOUND): create and rotate away a key
  const rotLic = await admin.createLicense({ product_id: strictProd.id, policy_id: pol.id });
  const rotatedAwayKey = extractKey(rotLic);
  const rotRes = await admin.post(`/api/v1/admin/licenses/${rotLic.id}/rotate`, { reason: 'T2-F01-06' });
  assert.strictEqual(rotRes.status, 200);
  const validStrictKey = extractKey(rotRes.json?.data ?? rotRes.json);

  // Code 8 (BLACKLISTED): product-scoped HWID blacklist
  const blFp = makeFingerprint(`strict-bl-${uid('fp')}`);
  const blRes = await admin.post('/api/v1/admin/blacklists', {
    product_id: strictProd.id,
    type: 'hwid',
    value: blFp,
    reason: 'T2-F01-06 strict blacklist',
  });
  assert.ok(blRes.status === 200 || blRes.status === 201, `Create blacklist failed: ${blRes.text}`);

  // Codes 9..13: BANNED, REVOKED, SUSPENDED, FROZEN, EXPIRED
  const bannedLic = await admin.createLicense({ product_id: strictProd.id, policy_id: pol.id });
  assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${bannedLic.id}/ban`, { reason: 'strict ban' })).status, 200);

  const revokedLic = await admin.createLicense({ product_id: strictProd.id, policy_id: pol.id });
  assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${revokedLic.id}/revoke`, { reason: 'strict revoke' })).status, 200);

  const suspendedLic = await admin.createLicense({ product_id: strictProd.id, policy_id: pol.id });
  assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${suspendedLic.id}/suspend`, { reason: 'strict suspend' })).status, 200);

  const frozenLic = await admin.createLicense({ product_id: strictProd.id, policy_id: pol.id });
  assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${frozenLic.id}/freeze`, { reason: 'strict freeze' })).status, 200);

  const expiredLic = await admin.createLicense({ product_id: strictProd.id, policy_id: shortPol.id });

  // Code 19 (CONDITION_MISMATCH): activate with condition env=prod, later validate env=staging
  const condLic = await admin.createLicense({ product_id: strictProd.id, policy_id: pol.id });
  const condKey = extractKey(condLic);
  const condFp = makeFingerprint(`strict-cond-${uid('fp')}`);
  const condAct = await client.activate({
    product: strictProd.slug,
    licenseKey: condKey,
    fingerprint: condFp,
    conditions: { env: 'prod' },
  });
  assert.strictEqual(condAct.status, 200, `Condition activate failed: ${condAct.text}`);

  // Wait for 1-second license to expire
  await sleep(1400);

  const probes = [
    { expectedInternal: 'KEY_FORMAT_INVALID', body: { product: strictProd.slug, licenseKey: mutateKeyTypo(validStrictKey) } },
    { expectedInternal: 'NOT_FOUND', body: { product: strictProd.slug, licenseKey: rotatedAwayKey } },
    { expectedInternal: 'PRODUCT_SCOPE_MISMATCH', body: { product: strictProd.slug, licenseKey: otherKey } },
    { expectedInternal: 'BLACKLISTED', body: { product: strictProd.slug, licenseKey: validStrictKey, fingerprint: blFp } },
    { expectedInternal: 'BANNED', body: { product: strictProd.slug, licenseKey: extractKey(bannedLic) } },
    { expectedInternal: 'REVOKED', body: { product: strictProd.slug, licenseKey: extractKey(revokedLic) } },
    { expectedInternal: 'SUSPENDED', body: { product: strictProd.slug, licenseKey: extractKey(suspendedLic) } },
    { expectedInternal: 'FROZEN', body: { product: strictProd.slug, licenseKey: extractKey(frozenLic) } },
    { expectedInternal: 'EXPIRED', body: { product: strictProd.slug, licenseKey: extractKey(expiredLic) } },
    { expectedInternal: 'CONDITION_MISMATCH', body: { product: strictProd.slug, licenseKey: condKey, fingerprint: condFp, conditions: { env: 'staging' } } },
  ];

  for (const probe of probes) {
    const res = await client.validate(probe.body);
    assert.ok(res.verified && res.verified.kid, `STRICT probe (${probe.expectedInternal}) must be Ed25519-signed`);
    assert.strictEqual(res.status, 404, `STRICT probe (${probe.expectedInternal}) must return 404, got ${res.status}: ${res.text}`);
    assert.strictEqual(res.json?.valid, false);
    assert.strictEqual(
      res.json?.code,
      'INVALID_LICENSE',
      `STRICT probe (${probe.expectedInternal}) must collapse to INVALID_LICENSE, got ${res.json?.code}`,
    );
  }

  // Poll SQLite validation_logs (up to 3s for async batcher flush) to confirm granular internal codes are retained.
  const expectedGranular = ['KEY_FORMAT_INVALID', 'NOT_FOUND', 'BLACKLISTED', 'BANNED', 'REVOKED', 'SUSPENDED', 'FROZEN', 'EXPIRED', 'CONDITION_MISMATCH'];
  let loggedCodes = new Set();
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    const db = new DatabaseSync(env.dbPath, { readOnly: true });
    try {
      db.exec('PRAGMA busy_timeout = 5000;');
      const rows = db.prepare('SELECT DISTINCT code FROM validation_logs WHERE product_id = ?').all(strictProd.id);
      loggedCodes = new Set(rows.map((r) => String(r.code)));
    } finally {
      db.close();
    }
    if (expectedGranular.every((c) => loggedCodes.has(c))) break;
    await sleep(150);
  }
  for (const code of expectedGranular) {
    assert.ok(
      loggedCodes.has(code),
      `Expected granular internal code ${code} preserved in validation_logs; found: ${[...loggedCodes].join(', ')}`,
    );
  }

  // Code 4 (503 KILL_SWITCH_ACTIVE) MUST NOT be collapsed even in STRICT mode!
  assert.strictEqual(
    (await admin.post(`/api/v1/admin/products/${strictProd.id}/kill-switch`, { enabled: true, message: 'strict-ks' })).status,
    200,
  );
  const ksRes = await client.validate({ product: strictProd.slug, licenseKey: validStrictKey });
  assert.ok(ksRes.verified && ksRes.verified.kid);
  assert.strictEqual(ksRes.status, 503);
  assert.strictEqual(ksRes.json?.valid, false);
  assert.strictEqual(ksRes.json?.code, 'KILL_SWITCH_ACTIVE');
});

test('T2-F02-01: Invalid policy model, expiration_basis, or non-positive duration_seconds rejected with 400', async () => {
  const { admin } = await createAuthedClients();
  const prod = await admin.createProduct();

  const invalidPayloads = [
    { product_id: prod.id, name: uid('pol'), model: 'INVALID_MODEL', duration_seconds: 3600 },
    { product_id: prod.id, name: uid('pol'), model: 'SUBSCRIPTION', duration_seconds: 0 },
    { product_id: prod.id, name: uid('pol'), model: 'SUBSCRIPTION', duration_seconds: -86400 },
    { product_id: prod.id, name: uid('pol'), model: 'TRIAL', duration_seconds: -60 },
    { product_id: prod.id, name: uid('pol'), model: 'SUBSCRIPTION', duration_seconds: 3600, expiration_basis: 'FROM_NOWHERE' },
  ];

  for (const payload of invalidPayloads) {
    const res = await admin.post('/api/v1/admin/policies', payload);
    assert.strictEqual(res.status, 400, `Expected 400 for invalid policy ${JSON.stringify(payload)}, got ${res.status}: ${res.text}`);
    assert.strictEqual(res.json?.success, false);
    assert.ok(res.json?.error?.code && res.json?.error?.message, `Expected standard error envelope: ${res.text}`);
  }
});

test('T2-F02-02: FROM_FIRST_ACTIVATION stays inactive and unset before activation, then locks active + expires_at synchronously on 1st activate', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  // Omit max_machines (null) so pre-activation validate without fingerprint cannot collide with FINGERPRINT_SCOPE_REQUIRED.
  const pol = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 3600,
    expiration_basis: 'FROM_FIRST_ACTIVATION',
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  // Before activation: status is inactive and expires_at is null.
  const beforeGet = await admin.get(`/api/v1/admin/licenses/${lic.id}`);
  assert.strictEqual(beforeGet.status, 200);
  assert.strictEqual(beforeGet.json?.data?.status, 'inactive', 'FROM_FIRST_ACTIVATION license must start inactive before activation');
  assert.strictEqual(extractExpiresAt(beforeGet.json?.data), null, 'FROM_FIRST_ACTIVATION must not set expires_at on creation');

  // Pre-activation validate MUST NOT trigger FROM_FIRST_ACTIVATION expiry lock or activate status.
  const preVal = await client.validate({ product: prod.slug, licenseKey: key });
  assert.ok(preVal.verified && preVal.verified.kid);
  assert.strictEqual(preVal.status, 200);
  assert.strictEqual(preVal.json?.valid, true);
  assert.strictEqual(preVal.json?.code, 'VALID');

  const afterValGet = await admin.get(`/api/v1/admin/licenses/${lic.id}`);
  assert.strictEqual(afterValGet.status, 200);
  assert.strictEqual(afterValGet.json?.data?.status, 'inactive', 'Pre-activation validate must leave FROM_FIRST_ACTIVATION status inactive');
  assert.strictEqual(extractExpiresAt(afterValGet.json?.data), null, 'Validate must not lock FROM_FIRST_ACTIVATION expires_at');

  // 1st activation transitions status to active and locks expires_at synchronously.
  const fp = makeFingerprint(`lazy-act-${uid('fp')}`);
  const act1 = await client.activate({ product: prod.slug, licenseKey: key, fingerprint: fp });
  assert.ok(act1.verified && act1.verified.kid);
  assert.strictEqual(act1.status, 200);
  assert.strictEqual(act1.json?.valid, true);
  assert.strictEqual(act1.json?.code, 'VALID');

  const afterAct1Get = await admin.get(`/api/v1/admin/licenses/${lic.id}`);
  assert.strictEqual(afterAct1Get.status, 200);
  assert.strictEqual(afterAct1Get.json?.data?.status, 'active', '1st activation must transition license status to active');
  const lockedExpiresAt = extractExpiresAt(afterAct1Get.json?.data);
  assert.ok(lockedExpiresAt !== null && lockedExpiresAt !== undefined, '1st activation must lock expires_at');
  const lockedMs = Date.parse(String(lockedExpiresAt));
  assert.ok(
    Number.isFinite(lockedMs) && lockedMs > Date.now() + 3000 * 1000 && lockedMs <= Date.now() + 3700 * 1000,
    `Unexpected locked expires_at: ${lockedExpiresAt}`,
  );

  // Wait > 1s and verify 2nd validate & idempotent activate preserve active status and exact locked expires_at.
  await sleep(1100);
  const val2 = await client.validate({ product: prod.slug, licenseKey: key, fingerprint: fp });
  assert.ok(val2.verified && val2.verified.kid);
  assert.strictEqual(val2.status, 200);
  const act2 = await client.activate({ product: prod.slug, licenseKey: key, fingerprint: fp });
  assert.ok(act2.verified && act2.verified.kid);
  assert.strictEqual(act2.status, 200);

  const afterAct2Get = await admin.get(`/api/v1/admin/licenses/${lic.id}`);
  assert.strictEqual(afterAct2Get.status, 200);
  assert.strictEqual(afterAct2Get.json?.data?.status, 'active');
  assert.strictEqual(extractExpiresAt(afterAct2Get.json?.data), lockedExpiresAt, 'expires_at must remain immutably locked after 1st activation');
});

test('T2-F02-03: Expired license past grace_period_seconds returns 403 EXPIRED', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 1,
    expiration_basis: 'FROM_CREATION',
    grace_period_seconds: 0,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  await sleep(1500);

  const res = await client.validate({ product: prod.slug, licenseKey: key });
  assert.ok(res.verified && res.verified.kid, 'EXPIRED response must be Ed25519-signed');
  assert.strictEqual(res.status, 403);
  assert.strictEqual(res.json?.valid, false);
  assert.strictEqual(res.json?.code, 'EXPIRED');
});

test('T2-F02-04: Expired license inside grace_period_seconds still returns 200 VALID', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 1,
    expiration_basis: 'FROM_CREATION',
    grace_period_seconds: 60,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  await sleep(1500);

  const res = await client.validate({ product: prod.slug, licenseKey: key });
  assert.ok(res.verified && res.verified.kid);
  assert.strictEqual(res.status, 200);
  assert.strictEqual(res.json?.valid, true);
  assert.strictEqual(res.json?.code, 'VALID');
});

test('T2-F02-05: Deleting a policy referenced by active licenses is rejected cleanly without 500', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const delRes = await admin.delete(`/api/v1/admin/policies/${pol.id}`);
  assert.ok(
    delRes.status === 409 || delRes.status === 400,
    `Expected 409 or 400 deleting policy with active license, got ${delRes.status}: ${delRes.text}`,
  );
  assert.strictEqual(delRes.json?.success, false);
  assert.ok(delRes.json?.error?.code, `Expected error.code in response: ${delRes.text}`);

  const getPol = await admin.get(`/api/v1/admin/policies/${pol.id}`);
  assert.strictEqual(getPol.status, 200);

  const valRes = await client.validate({ product: prod.slug, licenseKey: key });
  assert.strictEqual(valRes.status, 200);
  assert.strictEqual(valRes.json?.code, 'VALID');
});

test('T2-F02-06: Negative and zero policy numeric limit bounds are rejected with 400', async () => {
  const { admin } = await createAuthedClients();
  const prod = await admin.createProduct();

  const badBounds = [
    // Negative bounds
    { max_machines: -1 },
    { max_processes: -2 },
    { max_cores: -4 },
    { max_memory_bytes: -1024 },
    { max_disk_bytes: -4096 },
    { max_uses: -1 },
    { lease_ttl_seconds: -5 },
    { heartbeat_interval_seconds: -5 },
    { grace_period_seconds: -10 },
    { max_hwid_resets: -1 },
    // Zero bounds on strictly-positive fields
    { max_machines: 0 },
    { max_processes: 0 },
    { max_cores: 0 },
    { max_uses: 0 },
    { lease_ttl_seconds: 0 },
    { heartbeat_interval_seconds: 0 },
  ];

  for (const bound of badBounds) {
    const res = await admin.post('/api/v1/admin/policies', {
      product_id: prod.id,
      name: uid('bad-bound'),
      model: 'FLOATING',
      duration_seconds: 86400,
      ...bound,
    });
    assert.strictEqual(
      res.status,
      400,
      `Expected 400 for invalid policy bound ${JSON.stringify(bound)}, got ${res.status}: ${res.text}`,
    );
    assert.strictEqual(res.json?.success, false);
    assert.ok(res.json?.error?.code && res.json?.error?.message, `Expected standard error envelope for ${JSON.stringify(bound)}: ${res.text}`);
  }
});
