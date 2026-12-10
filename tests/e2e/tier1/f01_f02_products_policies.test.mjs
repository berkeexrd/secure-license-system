import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { getTestEnv, uid, uniquePrefix, makeFingerprint, sleep } from '../lib/env.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';

async function loginAdmin(env) {
  const admin = new AdminClient(env.baseUrl);
  const res = await admin.login(env.admin.username, env.admin.password);
  assert.equal(res.status, 200, `Admin login failed: ${res.status} ${res.text}`);
  assert.ok(admin.csrfToken, 'Expected non-empty csrfToken after admin login');
  return admin;
}

function getLicenseKey(lic) {
  const key = lic?.key ?? lic?.licenseKey ?? lic?.license_key;
  assert.equal(typeof key, 'string', 'Expected plaintext license key on creation');
  assert.ok(key.length >= 16, `Unexpected short license key: ${key}`);
  return key;
}

function getList(res) {
  const data = res.json?.data ?? res.json;
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data?.rows)) return data.rows;
  return [];
}

function getExpiresAtMs(entity) {
  const raw = entity?.expires_at ?? entity?.expiresAt;
  if (raw === null || raw === undefined) return null;
  const ms = typeof raw === 'number' ? raw : Date.parse(raw);
  assert.ok(Number.isFinite(ms), `Invalid expires_at value: ${JSON.stringify(raw)}`);
  return ms;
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

function buildValidZip(filename, payloadBuf) {
  const nameBuf = Buffer.from(filename, 'utf8');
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
// F01: Multi-Product Isolation, Kill-Switch & Version/Binary Gate (6 tests)
// ============================================================================

test('T1-F01-01: Product full CRUD lifecycle persists fields and archives/deletes cleanly', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);

  const slug = uid('prod-crud');
  const prefix = uniquePrefix();
  const createRes = await admin.post('/api/v1/admin/products', {
    slug,
    name: `CRUD Product ${slug}`,
    description: 'Initial product description',
    key_prefix: prefix,
    enumeration_protection: 'STANDARD',
  });
  assert.ok(createRes.status === 201 || createRes.status === 200, `Expected 201/200, got ${createRes.status}: ${createRes.text}`);
  assert.equal(createRes.json?.success, true);
  const created = createRes.json.data;
  assert.ok(created?.id, 'Expected created product id');
  assert.equal(created.slug, slug);
  assert.equal(created.key_prefix, prefix);

  let foundProduct = false;
  const searchRes = await admin.get('/api/v1/admin/products', {
    query: { search: slug, page: 1, limit: 100 },
  });
  assert.equal(searchRes.status, 200);
  assert.equal(searchRes.json?.success, true);
  if (getList(searchRes).some((p) => p.id === created.id && p.slug === slug)) {
    foundProduct = true;
  }

  if (!foundProduct) {
    let page = 1;
    let totalPages = 1;
    const MAX_PAGES = 50;
    const seenIds = new Set();
    do {
      const pageRes = await admin.get('/api/v1/admin/products', {
        query: { page, limit: 100 },
      });
      assert.equal(pageRes.status, 200);
      assert.equal(pageRes.json?.success, true);
      const pageItems = getList(pageRes);
      if (pageItems.some((p) => p.id === created.id && p.slug === slug)) {
        foundProduct = true;
        break;
      }
      let addedNew = false;
      for (const item of pageItems) {
        if (item?.id && !seenIds.has(item.id)) {
          seenIds.add(item.id);
          addedNew = true;
        }
      }
      const meta = pageRes.json?.meta ?? pageRes.json?.data?.meta;
      if (typeof meta?.totalPages === 'number' && meta.totalPages >= 1) {
        totalPages = Math.min(meta.totalPages, MAX_PAGES);
      } else if (typeof meta?.total === 'number' && typeof meta?.limit === 'number' && meta.limit > 0) {
        totalPages = Math.min(Math.ceil(meta.total / meta.limit), MAX_PAGES);
      } else if (pageItems.length === 0 || !addedNew) {
        break;
      } else {
        totalPages = Math.min(page + 1, MAX_PAGES);
      }
      if (!addedNew && page > 1) break;
      page += 1;
    } while (page <= totalPages);
  }
  assert.ok(foundProduct, `Created product ${created.id} (${slug}) missing from GET /api/v1/admin/products`);

  const getRes = await admin.get(`/api/v1/admin/products/${encodeURIComponent(created.id)}`);
  assert.equal(getRes.status, 200);
  assert.equal(getRes.json?.data?.id, created.id);
  assert.equal(getRes.json?.data?.description, 'Initial product description');

  const patchRes = await admin.patch(`/api/v1/admin/products/${encodeURIComponent(created.id)}`, {
    name: `Updated ${slug}`,
    description: 'Updated description',
    latest_client_version: '2.4.0',
    update_url: 'https://releases.example.test/v2.4.0',
  });
  assert.equal(patchRes.status, 200);
  assert.equal(patchRes.json?.success, true);

  const afterPatch = await admin.get(`/api/v1/admin/products/${encodeURIComponent(created.id)}`);
  assert.equal(afterPatch.status, 200);
  assert.equal(afterPatch.json?.data?.name, `Updated ${slug}`);
  assert.equal(afterPatch.json?.data?.description, 'Updated description');
  assert.equal(afterPatch.json?.data?.latest_client_version, '2.4.0');
  assert.equal(afterPatch.json?.data?.update_url, 'https://releases.example.test/v2.4.0');

  const delRes = await admin.delete(`/api/v1/admin/products/${encodeURIComponent(created.id)}`);
  assert.ok(delRes.status === 200 || delRes.status === 204, `Expected 200/204 on delete, got ${delRes.status}`);

  const afterDel = await admin.get(`/api/v1/admin/products/${encodeURIComponent(created.id)}`);
  assert.ok(
    afterDel.status === 404 || (afterDel.status === 200 && afterDel.json?.data?.status === 'archived'),
    `Expected deleted product to be 404 or archived, got ${afterDel.status}: ${afterDel.text}`,
  );
});

test('T1-F01-02: Distinct products with unique slug and key_prefix isolate generated keyspaces', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prodA = await admin.createProduct({ slug: uid('iso-a'), key_prefix: uniquePrefix() });
  const prodB = await admin.createProduct({ slug: uid('iso-b'), key_prefix: uniquePrefix() });
  assert.notEqual(prodA.id, prodB.id);
  assert.notEqual(prodA.key_prefix, prodB.key_prefix);

  const polA = await admin.createPolicy(prodA.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
  const polB = await admin.createPolicy(prodB.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });

  const licA = await admin.createLicense({ product_id: prodA.id, policy_id: polA.id });
  const licB = await admin.createLicense({ product_id: prodB.id, policy_id: polB.id });
  const keyA = getLicenseKey(licA);
  const keyB = getLicenseKey(licB);

  assert.ok(keyA.startsWith(`${prodA.key_prefix}-`), `Expected keyA (${keyA}) to start with ${prodA.key_prefix}-`);
  assert.ok(keyB.startsWith(`${prodB.key_prefix}-`), `Expected keyB (${keyB}) to start with ${prodB.key_prefix}-`);

  const valA = await client.validate({ product: prodA.slug, licenseKey: keyA });
  assert.equal(valA.status, 200);
  assert.equal(valA.json?.valid, true);
  assert.equal(valA.json?.code, 'VALID');
  assert.ok(valA.verified?.kid, 'Expected Ed25519 verified response for product A');

  const valB = await client.validate({ product: prodB.slug, licenseKey: keyB });
  assert.equal(valB.status, 200);
  assert.equal(valB.json?.valid, true);
  assert.equal(valB.json?.code, 'VALID');
  assert.ok(valB.verified?.kid, 'Expected Ed25519 verified response for product B');
});

test('T1-F01-03: SemVer version gate passes at min_client_version, latest_client_version, and higher SemVer', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct({
    min_client_version: '1.2.0',
    latest_client_version: '1.5.0',
    blocked_versions: ['1.3.0'],
    update_url: 'https://updates.example.test/desktop',
  });
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  for (const version of ['1.2.0', '1.5.0', '2.0.0']) {
    const res = await client.validate({
      product: prod.slug,
      licenseKey,
      clientVersion: version,
    });
    assert.equal(res.status, 200, `Expected 200 for allowed version ${version}, got ${res.status}: ${res.text}`);
    assert.equal(res.json?.success, true);
    assert.equal(res.json?.valid, true);
    assert.equal(res.json?.code, 'VALID');
    assert.ok(res.verified?.kid);
  }
});

test('T1-F01-04: Binary integrity gate passes when enforce_binary_hash is enabled and binarySha256 is whitelisted', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const sha1 = createHash('sha256').update(`binary-v1-${uid('bin')}`).digest('hex');
  const sha2 = createHash('sha256').update(`binary-v2-${uid('bin')}`).digest('hex');

  const prod = await admin.createProduct({
    enforce_binary_hash: true,
    allowed_binary_hashes: [sha1, sha2],
  });
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  for (const hash of [sha1, sha2]) {
    const res = await client.validate({
      product: prod.slug,
      licenseKey,
      binarySha256: hash,
    });
    assert.equal(res.status, 200, `Expected 200 for whitelisted hash, got ${res.status}: ${res.text}`);
    assert.equal(res.json?.valid, true);
    assert.equal(res.json?.code, 'VALID');
    assert.ok(res.verified?.kid);
  }
});

test('T1-F01-05: STANDARD enumeration mode validates cleanly and recovers immediately when kill-switch is disabled', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct({ enumeration_protection: 'STANDARD' });
  assert.equal(prod.enumeration_protection, 'STANDARD');
  const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const res1 = await client.validate({ product: prod.slug, licenseKey });
  assert.equal(res1.status, 200);
  assert.equal(res1.json?.valid, true);
  assert.equal(res1.json?.code, 'VALID');
  assert.equal(typeof res1.json?.serverTime, 'number');
  assert.equal(res1.json?.nonce, res1.headers.get('x-response-nonce'));

  const ksOn = await admin.post(`/api/v1/admin/products/${encodeURIComponent(prod.id)}/kill-switch`, {
    enabled: true,
    message: 'Planned maintenance window',
  });
  assert.equal(ksOn.status, 200);

  const ksBlocked = await client.validate({ product: prod.slug, licenseKey });
  assert.equal(ksBlocked.status, 503);
  assert.equal(ksBlocked.json?.valid, false);
  assert.equal(ksBlocked.json?.code, 'KILL_SWITCH_ACTIVE');
  assert.ok(ksBlocked.verified?.kid, 'Kill-switch response must still be Ed25519 signed');

  const ksOff = await admin.post(`/api/v1/admin/products/${encodeURIComponent(prod.id)}/kill-switch`, {
    enabled: false,
  });
  assert.equal(ksOff.status, 200);

  const resRecovered = await client.validate({ product: prod.slug, licenseKey });
  assert.equal(resRecovered.status, 200);
  assert.equal(resRecovered.json?.valid, true);
  assert.equal(resRecovered.json?.code, 'VALID');
});

test('T1-F01-06: STRICT anti-enumeration mode passes legitimate active license with full signed VALID response', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct({ enumeration_protection: 'STRICT' });
  assert.equal(prod.enumeration_protection, 'STRICT');
  const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const res = await client.validate({ product: prod.slug, licenseKey });
  assert.equal(res.status, 200);
  assert.equal(res.json?.success, true);
  assert.equal(res.json?.valid, true);
  assert.equal(res.json?.code, 'VALID');
  assert.equal(typeof res.json?.serverTime, 'number');
  assert.ok(res.json?.data && typeof res.json.data === 'object');
  assert.ok(res.verified?.kid);
});

// ============================================================================
// F02: Policies, Licensing Models & Expiration Basis (6 tests)
// ============================================================================

test('T1-F02-01: Policy CRUD succeeds across all 6 licensing models (PERPETUAL, SUBSCRIPTION, TRIAL, FLOATING, NODE_LOCKED, METERED)', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const prod = await admin.createProduct();

  const specs = [
    { model: 'PERPETUAL', duration_seconds: null, max_machines: 2 },
    { model: 'SUBSCRIPTION', duration_seconds: 2592000, max_machines: 3 },
    { model: 'TRIAL', duration_seconds: 604800, max_machines: 1, hwid_uniqueness_strategy: 'UNIQUE_PER_POLICY' },
    { model: 'FLOATING', duration_seconds: 2592000, max_machines: 5, lease_ttl_seconds: 300, heartbeat_interval_seconds: 60 },
    { model: 'NODE_LOCKED', duration_seconds: 31536000, max_machines: 1, hwid_matching_strategy: 'EXACT' },
    { model: 'METERED', duration_seconds: 2592000, max_uses: 100, max_machines: 2 },
  ];

  const createdIds = [];
  for (const spec of specs) {
    const res = await admin.post('/api/v1/admin/policies', {
      product_id: prod.id,
      name: `Policy-${spec.model}-${uid('pol')}`,
      expiration_basis: 'FROM_CREATION',
      ...spec,
    });
    assert.ok(res.status === 201 || res.status === 200, `Failed creating ${spec.model} policy: ${res.status} ${res.text}`);
    assert.equal(res.json?.success, true);
    assert.equal(res.json?.data?.model, spec.model);
    createdIds.push(res.json.data.id);
  }

  const listRes = await admin.get('/api/v1/admin/policies', { query: { product_id: prod.id } });
  assert.equal(listRes.status, 200);
  const policies = getList(listRes);
  for (const id of createdIds) {
    assert.ok(policies.some((p) => p.id === id), `Policy ${id} missing from list`);
  }

  const targetId = createdIds[0];
  const patchRes = await admin.patch(`/api/v1/admin/policies/${encodeURIComponent(targetId)}`, {
    name: `Patched-Perpetual-${uid('p')}`,
    max_machines: 4,
  });
  assert.equal(patchRes.status, 200);
  const getRes = await admin.get(`/api/v1/admin/policies/${encodeURIComponent(targetId)}`);
  assert.equal(getRes.status, 200);
  assert.equal(getRes.json?.data?.max_machines, 4);

  const delRes = await admin.delete(`/api/v1/admin/policies/${encodeURIComponent(targetId)}`);
  assert.ok(delRes.status === 200 || delRes.status === 204);
  const afterDel = await admin.get(`/api/v1/admin/policies/${encodeURIComponent(targetId)}`);
  assert.equal(afterDel.status, 404);
});

test('T1-F02-02: FROM_CREATION expiration basis sets deterministic expires_at immediately upon license creation', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const durationSec = 3600;
  const policy = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: durationSec,
    expiration_basis: 'FROM_CREATION',
  });

  const beforeCreate = Date.now();
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const afterCreate = Date.now();
  const licenseKey = getLicenseKey(lic);

  const getRes = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(getRes.status, 200);
  const expMs = getExpiresAtMs(getRes.json.data);
  assert.notEqual(expMs, null, 'Expected immediate expires_at for FROM_CREATION license');
  assert.ok(
    expMs >= beforeCreate + (durationSec - 60) * 1000 && expMs <= afterCreate + (durationSec + 60) * 1000,
    `expires_at (${expMs}) outside expected window around now + ${durationSec}s`,
  );

  const valRes = await client.validate({ product: prod.slug, licenseKey });
  assert.equal(valRes.status, 200);
  assert.equal(valRes.json?.valid, true);
  assert.equal(valRes.json?.code, 'VALID');
});

test('T1-F02-03: FROM_FIRST_VALIDATION lazy expiration starts clock atomically on first validate and remains fixed', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const durationSec = 7200;
  const policy = await admin.createPolicy(prod.id, {
    model: 'TRIAL',
    duration_seconds: durationSec,
    expiration_basis: 'FROM_FIRST_VALIDATION',
  });

  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const preGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(preGet.status, 200);
  assert.equal(getExpiresAtMs(preGet.json.data), null, 'expires_at must be null before first validation');
  assert.equal(preGet.json.data.first_validated_at ?? preGet.json.data.firstValidatedAt ?? null, null);

  const tBefore = Date.now();
  const val1 = await client.validate({ product: prod.slug, licenseKey });
  const tAfter = Date.now();
  assert.equal(val1.status, 200);
  assert.equal(val1.json?.valid, true);
  assert.equal(val1.json?.code, 'VALID');

  const postGet1 = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(postGet1.status, 200);
  const exp1 = getExpiresAtMs(postGet1.json.data);
  assert.notEqual(exp1, null, 'expires_at must be locked after first validation');
  assert.ok(
    exp1 >= tBefore + (durationSec - 60) * 1000 && exp1 <= tAfter + (durationSec + 60) * 1000,
    `expires_at (${exp1}) not aligned with first validation + ${durationSec}s`,
  );
  assert.ok(postGet1.json.data.first_validated_at ?? postGet1.json.data.firstValidatedAt, 'first_validated_at must be recorded');

  await sleep(1100);
  const val2 = await client.validate({ product: prod.slug, licenseKey });
  assert.equal(val2.status, 200);
  assert.equal(val2.json?.valid, true);
  assert.equal(val2.json?.code, 'VALID');

  const postGet2 = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(postGet2.status, 200);
  assert.equal(getExpiresAtMs(postGet2.json.data), exp1, 'Subsequent validation must not slide expires_at forward');
});

test('T1-F02-04: FROM_FIRST_ACTIVATION lazy expiration defers expires_at until first machine activation', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const durationSec = 86400;
  const policy = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: durationSec,
    expiration_basis: 'FROM_FIRST_ACTIVATION',
    max_machines: 1,
  });

  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const preGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(preGet.status, 200);
  assert.equal(getExpiresAtMs(preGet.json.data), null, 'expires_at must be null before activation');
  assert.equal(preGet.json.data.first_activated_at ?? preGet.json.data.firstActivatedAt ?? null, null);

  const tBefore = Date.now();
  const actRes = await client.activate({
    product: prod.slug,
    licenseKey,
    fingerprint: makeFingerprint(),
  });
  const tAfter = Date.now();
  assert.equal(actRes.status, 200);
  assert.equal(actRes.json?.valid, true);
  assert.equal(actRes.json?.code, 'VALID');
  assert.ok(actRes.json?.data?.leaseToken ?? actRes.json?.data?.lease_token, 'Expected leaseToken on activation');

  const postGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(postGet.status, 200);
  const expMs = getExpiresAtMs(postGet.json.data);
  assert.notEqual(expMs, null, 'expires_at must be locked synchronously upon first activation');
  assert.ok(
    expMs >= tBefore + (durationSec - 60) * 1000 && expMs <= tAfter + (durationSec + 60) * 1000,
    `expires_at (${expMs}) outside expected window`,
  );
  assert.ok(postGet.json.data.first_activated_at ?? postGet.json.data.firstActivatedAt, 'first_activated_at must be set');
});

test('T1-F02-05: FROM_FIRST_USE and FROM_FIRST_DOWNLOAD lazy expirations lock expires_at on first usage and download', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const durationSec = 3600;

  // Part A: FROM_FIRST_USE
  const usePolicy = await admin.createPolicy(prod.id, {
    model: 'METERED',
    duration_seconds: durationSec,
    expiration_basis: 'FROM_FIRST_USE',
    max_uses: 10,
  });
  const useLic = await admin.createLicense({ product_id: prod.id, policy_id: usePolicy.id });
  const useKey = getLicenseKey(useLic);

  const valNoUse = await client.validate({ product: prod.slug, licenseKey: useKey });
  assert.equal(valNoUse.status, 200);
  assert.equal(valNoUse.json?.valid, true);
  const preUseGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(useLic.id)}`);
  assert.equal(preUseGet.status, 200);
  assert.equal(getExpiresAtMs(preUseGet.json.data), null, 'FROM_FIRST_USE must remain unset before usage increment');

  const tUseStart = Date.now();
  const valWithUse = await client.validate({ product: prod.slug, licenseKey: useKey, incrementUsage: 1 });
  const tUseEnd = Date.now();
  assert.equal(valWithUse.status, 200);
  assert.equal(valWithUse.json?.valid, true);
  assert.equal(valWithUse.json?.code, 'VALID');

  const postUseGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(useLic.id)}`);
  assert.equal(postUseGet.status, 200);
  const useExpMs = getExpiresAtMs(postUseGet.json.data);
  assert.notEqual(useExpMs, null, 'FROM_FIRST_USE must lock expires_at on first incrementUsage');
  assert.ok(useExpMs >= tUseStart + (durationSec - 60) * 1000 && useExpMs <= tUseEnd + (durationSec + 60) * 1000);
  assert.equal(postUseGet.json.data.uses, 1);

  // Part B: FROM_FIRST_DOWNLOAD
  const dlPolicy = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: durationSec,
    expiration_basis: 'FROM_FIRST_DOWNLOAD',
    max_machines: 1,
  });
  const dlLic = await admin.createLicense({ product_id: prod.id, policy_id: dlPolicy.id });
  const dlKey = getLicenseKey(dlLic);

  const fileid = uid('dl-exp');
  const zipBytes = buildValidZip('readme.txt', Buffer.from(`first-download-basis-${fileid}`, 'utf8'));
  const uploadRes = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: {
      product_id: prod.id,
      fileid,
      version: '1.0.0',
      description: 'First download test artifact',
    },
    filename: `${fileid}.zip`,
    content: zipBytes,
    contentType: 'application/zip',
  });
  assert.ok(uploadRes.status === 201 || uploadRes.status === 200, `Upload failed: ${uploadRes.status} ${uploadRes.text}`);

  const actRes = await client.activate({
    product: prod.slug,
    licenseKey: dlKey,
    fingerprint: makeFingerprint(),
  });
  assert.equal(actRes.status, 200);
  assert.equal(actRes.json?.valid, true);
  const leaseToken = actRes.json.data.leaseToken ?? actRes.json.data.lease_token;
  assert.ok(leaseToken);

  const preDlGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(dlLic.id)}`);
  assert.equal(preDlGet.status, 200);
  assert.equal(getExpiresAtMs(preDlGet.json.data), null, 'FROM_FIRST_DOWNLOAD must stay unset before first download');

  const ticketRes = await client.downloadTicket(fileid, { leaseToken });
  assert.equal(ticketRes.status, 200);
  const ticket = ticketRes.json.data.ticket ?? ticketRes.json.data.downloadTicket;
  assert.ok(typeof ticket === 'string' && ticket.length > 0);

  const tDlStart = Date.now();
  const dlRes = await client.downloadFile(fileid, ticket);
  const tDlEnd = Date.now();
  assert.equal(dlRes.status, 200);
  assert.ok(dlRes.rawBody.equals(zipBytes), 'Downloaded bytes must match uploaded artifact');

  const postDlGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(dlLic.id)}`);
  assert.equal(postDlGet.status, 200);
  const dlExpMs = getExpiresAtMs(postDlGet.json.data);
  assert.notEqual(dlExpMs, null, 'FROM_FIRST_DOWNLOAD must lock expires_at on first vault download');
  assert.ok(dlExpMs >= tDlStart + (durationSec - 60) * 1000 && dlExpMs <= tDlEnd + (durationSec + 60) * 1000);
});

test('T1-F02-06: Per-license overrides (max_machines_override, max_uses_override, protected) supersede policy defaults', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'METERED',
    duration_seconds: 86400,
    max_machines: 1,
    max_uses: 2,
    protected: false,
  });

  const lic = await admin.createLicense({
    product_id: prod.id,
    policy_id: policy.id,
    max_machines_override: 2,
    max_uses_override: 5,
    protected: true,
  });
  const licenseKey = getLicenseKey(lic);

  const act1 = await client.activate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
  assert.equal(act1.status, 200);
  assert.equal(act1.json?.valid, true);
  assert.equal(act1.json?.code, 'VALID');

  const act2 = await client.activate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
  assert.equal(act2.status, 200, 'Second machine must succeed under max_machines_override: 2');
  assert.equal(act2.json?.valid, true);
  assert.equal(act2.json?.code, 'VALID');

  for (let i = 1; i <= 3; i += 1) {
    const val = await client.validate({ product: prod.slug, licenseKey, incrementUsage: 1 });
    assert.equal(val.status, 200, `Usage increment #${i} must succeed under max_uses_override: 5`);
    assert.equal(val.json?.valid, true);
    assert.equal(val.json?.code, 'VALID');
  }

  const getRes = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(getRes.status, 200);
  assert.equal(getRes.json.data.uses, 3);
  assert.equal(getRes.json.data.max_machines_override, 2);
  assert.equal(getRes.json.data.max_uses_override, 5);
  assert.equal(Boolean(getRes.json.data.protected), true);
});
