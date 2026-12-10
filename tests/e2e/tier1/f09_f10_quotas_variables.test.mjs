import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import {
  createDecipheriv,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
} from 'node:crypto';
import { getTestEnv, uid, makeFingerprint, sleep } from '../lib/env.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';

const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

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
  assert.ok(tok.length >= 32);
  return tok;
}

function getList(res) {
  const data = res.json?.data ?? res.json;
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data?.rows)) return data.rows;
  return [];
}

function extractVariablesMap(res) {
  const d = res.json?.data ?? res.json;
  const vars = d?.variables ?? d?.vars ?? d;
  assert.ok(vars && typeof vars === 'object' && !Array.isArray(vars), `Expected variables map: ${res.text}`);
  return vars;
}

function decodeFlexB64(str) {
  const norm = str.replace(/-/g, '+').replace(/_/g, '/');
  const padded = norm.padEnd(norm.length + ((4 - (norm.length % 4)) % 4), '=');
  return Buffer.from(padded, 'base64');
}

// ============================================================================
// F09: Metered Usage Quotas & Feature Entitlements (6 tests)
// ============================================================================

test('T1-F09-01: Entitlement CRUD on a product and attachment to a policy succeed cleanly', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const slugKeep = uid('ent-keep');
  const slugDrop = uid('ent-drop');

  const entKeep = await admin.createEntitlement(prod.id, {
    slug: slugKeep,
    name: 'AI Copilot Module',
    description: 'Enables AI copilot features',
  });
  const entDrop = await admin.createEntitlement(prod.id, {
    slug: slugDrop,
    name: 'Temporary Module',
    description: 'To be deleted',
  });
  assert.ok(entKeep.id);
  assert.equal(entKeep.slug, slugKeep);
  assert.ok(entDrop.id);

  const listRes = await admin.get(`/api/v1/admin/products/${encodeURIComponent(prod.id)}/entitlements`);
  assert.equal(listRes.status, 200);
  const ents = getList(listRes);
  assert.ok(ents.some((e) => e.id === entKeep.id && e.slug === slugKeep));
  assert.ok(ents.some((e) => e.id === entDrop.id && e.slug === slugDrop));

  const policy = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 86400,
    entitlement_ids: [entKeep.id],
  });
  assert.ok(policy.id);

  // Verify entitlement is attached on policy detail
  const polGet = await admin.get(`/api/v1/admin/policies/${encodeURIComponent(policy.id)}`);
  assert.equal(polGet.status, 200);
  const polData = polGet.json?.data ?? {};
  const polEnts = polData.entitlements ?? polData.entitlement_ids ?? [];
  const attachedOnPolicy =
    Array.isArray(polEnts) &&
    polEnts.some((item) => {
      if (typeof item === 'string') return item === entKeep.id || item === slugKeep;
      return item?.id === entKeep.id || item?.entitlement_id === entKeep.id || item?.slug === slugKeep;
    });
  assert.ok(
    attachedOnPolicy,
    `Policy ${policy.id} detail must reflect attached entitlement ${entKeep.id} (${slugKeep}): ${polGet.text}`,
  );

  const delRes = await admin.delete(`/api/v1/admin/entitlements/${encodeURIComponent(entDrop.id)}`);
  assert.ok(delRes.status === 200 || delRes.status === 204);

  const listAfter = await admin.get(`/api/v1/admin/products/${encodeURIComponent(prod.id)}/entitlements`);
  assert.equal(listAfter.status, 200);
  const entsAfter = getList(listAfter);
  assert.equal(entsAfter.some((e) => e.id === entDrop.id), false, 'Deleted entitlement must not appear in list');
  assert.equal(
    entsAfter.some((e) => e.id === entKeep.id && e.slug === slugKeep),
    true,
    'Retained entitlement must remain in list after deleting sibling entitlement',
  );

  // Verify a license created under this policy inherits entKeep at runtime validation
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);
  const valRes = await client.validate({
    product: prod.slug,
    licenseKey,
    entitlements: [entKeep.slug],
  });
  assert.equal(
    valRes.status,
    200,
    `License inheriting policy entitlement ${entKeep.slug} must validate: ${valRes.status} ${valRes.text}`,
  );
  assert.equal(valRes.json?.valid, true);
  assert.equal(valRes.json?.code, 'VALID');
  assert.ok(valRes.verified?.kid);
});

test('T1-F09-02: Per-license entitlement override attaches independent expires_at and max_uses', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const ent = await admin.createEntitlement(prod.id, { slug: uid('ent-ovr'), name: 'Premium Addon' });
  const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const featureExpiry = new Date(Date.now() + 7 * 86400 * 1000).toISOString();
  const attachRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/entitlements`, {
    entitlement_id: ent.id,
    expires_at: featureExpiry,
    max_uses: 25,
  });
  assert.ok(attachRes.status === 200 || attachRes.status === 201, `Attach entitlement failed: ${attachRes.status} ${attachRes.text}`);

  const valRes = await client.validate({
    product: prod.slug,
    licenseKey,
    entitlements: [ent.slug],
  });
  assert.equal(valRes.status, 200);
  assert.equal(valRes.json?.valid, true);
  assert.equal(valRes.json?.code, 'VALID');
  assert.ok(valRes.verified?.kid);

  const getRes = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(getRes.status, 200);
  const licEnts = getRes.json?.data?.entitlements ?? [];
  assert.ok(Array.isArray(licEnts), `Expected entitlements array on license detail: ${getRes.text}`);
  const entRec = licEnts.find(
    (e) => e && (e.entitlement_id === ent.id || e.id === ent.id || e.slug === ent.slug),
  );
  assert.ok(entRec, `Attached entitlement ${ent.slug} (${ent.id}) missing from license detail: ${getRes.text}`);
  assert.equal(
    entRec.max_uses ?? entRec.maxUses,
    25,
    `Expected persisted license entitlement max_uses === 25, got: ${JSON.stringify(entRec)}`,
  );
  const rawEntExp = entRec.expires_at ?? entRec.expiresAt;
  assert.ok(
    rawEntExp !== null && rawEntExp !== undefined,
    `Expected persisted expires_at on license entitlement, got: ${JSON.stringify(entRec)}`,
  );
  const persistedExpMs = typeof rawEntExp === 'number' ? rawEntExp : Date.parse(rawEntExp);
  const expectedExpMs = Date.parse(featureExpiry);
  assert.ok(
    Number.isFinite(persistedExpMs) && Math.abs(persistedExpMs - expectedExpMs) <= 5_000,
    `Persisted entitlement expires_at (${rawEntExp}) does not match requested (${featureExpiry})`,
  );
});

test('T1-F09-03: Client validate with entitlements[] passes all held entitlements and returns granted slugs', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const entA = await admin.createEntitlement(prod.id, { slug: uid('feat-a'), name: 'Feature A' });
  const entB = await admin.createEntitlement(prod.id, { slug: uid('feat-b'), name: 'Feature B' });
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  for (const ent of [entA, entB]) {
    const r = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/entitlements`, {
      entitlement_id: ent.id,
    });
    assert.ok(r.status === 200 || r.status === 201);
  }

  const valRes = await client.validate({
    product: prod.slug,
    licenseKey,
    entitlements: [entA.slug, entB.slug],
  });
  assert.equal(valRes.status, 200);
  assert.equal(valRes.json?.valid, true);
  assert.equal(valRes.json?.code, 'VALID');

  const returnedEnts = valRes.json?.data?.entitlements ?? [];
  const slugs = returnedEnts.map((item) => (typeof item === 'string' ? item : item?.slug));
  assert.ok(slugs.includes(entA.slug), `Expected ${entA.slug} in response entitlements: ${JSON.stringify(returnedEnts)}`);
  assert.ok(slugs.includes(entB.slug), `Expected ${entB.slug} in response entitlements: ${JSON.stringify(returnedEnts)}`);
});

test('T1-F09-04: Atomic incrementUsage on validate increments uses and decrements remaining accurately', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'METERED',
    duration_seconds: 86400,
    max_uses: 10,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const readUsageFields = (res) => {
    const d = res.json?.data ?? {};
    return {
      uses: d.uses ?? d.license?.uses ?? d.usage?.uses,
      remaining:
        d.remaining ??
        d.remainingUses ??
        d.remaining_uses ??
        d.license?.remaining ??
        d.license?.remainingUses ??
        d.license?.remaining_uses ??
        d.usage?.remaining,
    };
  };

  const val1 = await client.validate({
    product: prod.slug,
    licenseKey,
    incrementUsage: 3,
  });
  assert.equal(val1.status, 200);
  assert.equal(val1.json?.valid, true);
  assert.equal(val1.json?.code, 'VALID');
  const u1 = readUsageFields(val1);
  assert.equal(u1.uses, 3, `Expected uses === 3 after first increment, got: ${val1.text}`);
  assert.equal(u1.remaining, 7, `Expected remaining === 7 after first increment, got: ${val1.text}`);

  const val2 = await client.validate({
    product: prod.slug,
    licenseKey,
    incrementUsage: 4,
  });
  assert.equal(val2.status, 200);
  assert.equal(val2.json?.valid, true);
  assert.equal(val2.json?.code, 'VALID');
  const u2 = readUsageFields(val2);
  assert.equal(u2.uses, 7, `Expected cumulative uses === 7 in validate response, got: ${val2.text}`);
  assert.equal(u2.remaining, 3, `Expected remaining === 3 in validate response, got: ${val2.text}`);

  const getRes = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(getRes.status, 200);
  assert.equal(getRes.json?.data?.uses, 7, 'Expected exact cumulative uses === 7 in DB');
});

test('T1-F09-05: Per-feature featureUsage metering tracks consumption independently per entitlement', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const entOcr = await admin.createEntitlement(prod.id, { slug: 'ocr-pages', name: 'OCR Pages' });
  const entPdf = await admin.createEntitlement(prod.id, { slug: 'pdf-export', name: 'PDF Export' });
  const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const attachOcr = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/entitlements`, {
    entitlement_id: entOcr.id,
    max_uses: 20,
  });
  assert.ok(attachOcr.status === 200 || attachOcr.status === 201);

  const attachPdf = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/entitlements`, {
    entitlement_id: entPdf.id,
    max_uses: 10,
  });
  assert.ok(attachPdf.status === 200 || attachPdf.status === 201);

  const v1 = await client.validate({
    product: prod.slug,
    licenseKey,
    featureUsage: { 'ocr-pages': 5 },
  });
  assert.equal(v1.status, 200);
  assert.equal(v1.json?.valid, true);
  assert.equal(v1.json?.code, 'VALID');

  const v2 = await client.validate({
    product: prod.slug,
    licenseKey,
    featureUsage: { 'ocr-pages': 3, 'pdf-export': 2 },
  });
  assert.equal(v2.status, 200);
  assert.equal(v2.json?.valid, true);
  assert.equal(v2.json?.code, 'VALID');

  const getRes = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(getRes.status, 200);
  const ents = getRes.json?.data?.entitlements ?? [];
  const ocrRec = ents.find((e) => e.slug === 'ocr-pages' || e.entitlement_id === entOcr.id);
  const pdfRec = ents.find((e) => e.slug === 'pdf-export' || e.entitlement_id === entPdf.id);
  assert.ok(ocrRec && pdfRec, `Expected per-feature records on license detail: ${getRes.text}`);
  assert.equal(ocrRec.uses, 8, 'Expected ocr-pages uses === 8');
  assert.equal(pdfRec.uses, 2, 'Expected pdf-export uses === 2');
});

test('T1-F09-06: Admin POST /api/v1/admin/licenses/:id/usage executes increment, decrement, and reset accurately', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'METERED',
    duration_seconds: 86400,
    max_uses: 50,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });

  const incRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/usage`, {
    action: 'increment',
    amount: 12,
  });
  assert.equal(incRes.status, 200, `Admin usage increment failed: ${incRes.status} ${incRes.text}`);
  const afterInc = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(afterInc.status, 200);
  assert.equal(afterInc.json?.data?.uses, 12);

  const decRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/usage`, {
    action: 'decrement',
    amount: 5,
  });
  assert.equal(decRes.status, 200, `Admin usage decrement failed: ${decRes.status} ${decRes.text}`);
  const afterDec = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(afterDec.status, 200);
  assert.equal(afterDec.json?.data?.uses, 7);

  const resetRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/usage`, {
    action: 'reset',
  });
  assert.equal(resetRes.status, 200, `Admin usage reset failed: ${resetRes.status} ${resetRes.text}`);
  const afterReset = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.equal(afterReset.status, 200);
  assert.equal(afterReset.json?.data?.uses, 0);
});

// ============================================================================
// F10: Server-Side Dynamic Runtime Variables & Secrets (6 tests)
// ============================================================================

test('T1-F10-01: Scoped runtime variables CRUD resolves precedence (user > license > policy > product)', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400, max_machines: 2 });
  const user = await admin.createUser({ role: 'user' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id, user_id: user.id });
  const licenseKey = getLicenseKey(lic);

  // Create same key across product -> policy -> license -> user scopes
  const createVar = async (body) => {
    const r = await admin.post('/api/v1/admin/variables', body);
    assert.ok(r.status === 201 || r.status === 200, `Create var failed: ${r.status} ${r.text}`);
    return r.json.data;
  };

  await createVar({ product_id: prod.id, scope: 'product', scope_id: prod.id, var_key: 'precedence_key', var_value: 'from-product', is_secret: false });
  await createVar({ product_id: prod.id, scope: 'policy', scope_id: policy.id, var_key: 'precedence_key', var_value: 'from-policy', is_secret: false });
  await createVar({ product_id: prod.id, scope: 'license', scope_id: lic.id, var_key: 'precedence_key', var_value: 'from-license', is_secret: false });
  await createVar({ product_id: prod.id, scope: 'user', scope_id: user.id, var_key: 'precedence_key', var_value: 'from-user', is_secret: false });

  await createVar({ product_id: prod.id, scope: 'product', scope_id: prod.id, var_key: 'tier_key', var_value: 'prod-val', is_secret: false });
  await createVar({ product_id: prod.id, scope: 'policy', scope_id: policy.id, var_key: 'tier_key', var_value: 'pol-val', is_secret: false });
  await createVar({ product_id: prod.id, scope: 'license', scope_id: lic.id, var_key: 'tier_key', var_value: 'lic-val', is_secret: false });

  await createVar({ product_id: prod.id, scope: 'product', scope_id: prod.id, var_key: 'policy_key', var_value: 'prod-pol-val', is_secret: false });
  await createVar({ product_id: prod.id, scope: 'policy', scope_id: policy.id, var_key: 'policy_key', var_value: 'pol-wins-val', is_secret: false });

  const patchTarget = await createVar({ product_id: prod.id, scope: 'product', scope_id: prod.id, var_key: 'editable_key', var_value: 'v1', is_secret: false });
  const delTarget = await createVar({ product_id: prod.id, scope: 'product', scope_id: prod.id, var_key: 'temp_key', var_value: 'to-delete', is_secret: false });

  const patchRes = await admin.patch(`/api/v1/admin/variables/${encodeURIComponent(patchTarget.id)}`, {
    var_value: 'v2-updated',
  });
  assert.equal(patchRes.status, 200);

  const delRes = await admin.delete(`/api/v1/admin/variables/${encodeURIComponent(delTarget.id)}`);
  assert.ok(delRes.status === 200 || delRes.status === 204);

  const actRes = await client.activate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
  assert.equal(actRes.status, 200);
  const leaseToken = getLeaseToken(actRes);

  const varsRes = await client.variables({ leaseToken });
  assert.equal(varsRes.status, 200);
  assert.equal(varsRes.json?.valid, true);
  assert.equal(varsRes.json?.code, 'VALID');

  const vars = extractVariablesMap(varsRes);
  assert.equal(vars.precedence_key, 'from-user', 'User scope must win over license/policy/product');
  assert.equal(vars.tier_key, 'lic-val', 'License scope must win over policy/product scope');
  assert.equal(vars.policy_key, 'pol-wins-val', 'Policy scope must win over product scope');
  assert.equal(vars.editable_key, 'v2-updated', 'Patched variable value must be returned');
  assert.equal(Object.hasOwn(vars, 'temp_key'), false, 'Deleted variable must not be returned');
});

test('T1-F10-02: Secret variables (is_secret: true) are encrypted at rest and masked in admin list responses', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);

  const prod = await admin.createProduct();
  const secretPlaintext = `sk_live_secret_${uid('var')}_998877`;

  const createRes = await admin.post('/api/v1/admin/variables', {
    product_id: prod.id,
    scope: 'product',
    scope_id: prod.id,
    var_key: 'upstream_signing_secret',
    var_value: secretPlaintext,
    is_secret: true,
  });
  assert.ok(createRes.status === 201 || createRes.status === 200);
  const created = createRes.json.data;
  assert.ok(created?.id);

  const listRes = await admin.get('/api/v1/admin/variables', { query: { product_id: prod.id } });
  assert.equal(listRes.status, 200);
  assert.equal(
    listRes.text.includes(secretPlaintext),
    false,
    'GET /api/v1/admin/variables MUST mask secret variables and never leak plaintext',
  );

  const vars = getList(listRes);
  const found = vars.find((v) => v.id === created.id && v.var_key === 'upstream_signing_secret');
  assert.ok(found, 'Secret variable metadata must appear in list');
  assert.equal(Boolean(found.is_secret), true);
  assert.equal(found.var_value_enc, undefined, 'Admin list must NEVER expose var_value_enc');
  assert.notEqual(found.var_value, secretPlaintext, 'Admin list must mask secret var_value');

  // Verify at-rest encryption directly on SQLite DB file (and WAL if present)
  assert.ok(existsSync(env.dbPath), `Expected SQLite DB file at ${env.dbPath}`);
  const secretNeedle = Buffer.from(secretPlaintext, 'utf8');
  const dbBytes = await readFile(env.dbPath);
  assert.equal(
    dbBytes.includes(secretNeedle),
    false,
    'Secret variable plaintext MUST NOT appear unencrypted in SQLite DB file',
  );
  const walPath = `${env.dbPath}-wal`;
  if (existsSync(walPath)) {
    const walBytes = await readFile(walPath);
    assert.equal(
      walBytes.includes(secretNeedle),
      false,
      'Secret variable plaintext MUST NOT appear unencrypted in SQLite WAL file',
    );
  }
});

test('T1-F10-03: Audited POST /api/v1/admin/variables/:id/reveal returns plaintext secret and appends audit log', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);

  const prod = await admin.createProduct();
  const secretPlaintext = `wh_reveal_secret_${uid('rev')}`;

  const createRes = await admin.post('/api/v1/admin/variables', {
    product_id: prod.id,
    scope: 'product',
    scope_id: prod.id,
    var_key: 'reveal_target_secret',
    var_value: secretPlaintext,
    is_secret: true,
  });
  assert.ok(createRes.status === 201 || createRes.status === 200);
  const varId = createRes.json.data.id;

  const revealRes = await admin.post(`/api/v1/admin/variables/${encodeURIComponent(varId)}/reveal`, {});
  assert.equal(revealRes.status, 200, `Reveal failed: ${revealRes.status} ${revealRes.text}`);
  const revealedValue = revealRes.json?.data?.var_value ?? revealRes.json?.data?.value;
  assert.equal(revealedValue, secretPlaintext);

  const matchesRevealAudit = (entry) =>
    entry &&
    typeof entry === 'object' &&
    String(entry.action || '').toLowerCase().includes('reveal') &&
    (entry.resource_id === varId || JSON.stringify(entry).includes(varId));

  let hasRevealAudit = false;
  const deadline = Date.now() + 2000;
  while (!hasRevealAudit && Date.now() < deadline) {
    const firstRes = await admin.get('/api/v1/admin/audit-logs', {
      query: { product_id: prod.id, page: 1, limit: 100 },
    });
    assert.equal(firstRes.status, 200);
    if (getList(firstRes).some(matchesRevealAudit)) {
      hasRevealAudit = true;
      break;
    }

    const totalPages = Math.min(
      Number(firstRes.json?.meta?.totalPages ?? firstRes.json?.data?.meta?.totalPages ?? 1),
      20,
    );
    if (Number.isInteger(totalPages) && totalPages > 1) {
      // Check final page first (covers ASC-sorted logs), then remaining intermediate pages
      const remainingPages = [totalPages];
      for (let p = 2; p < totalPages; p += 1) remainingPages.push(p);
      for (const p of remainingPages) {
        const pageRes = await admin.get('/api/v1/admin/audit-logs', {
          query: { product_id: prod.id, page: p, limit: 100 },
        });
        assert.equal(pageRes.status, 200);
        if (getList(pageRes).some(matchesRevealAudit)) {
          hasRevealAudit = true;
          break;
        }
      }
    }
    if (!hasRevealAudit) {
      await sleep(150);
    }
  }
  assert.ok(
    hasRevealAudit,
    `Secret variable reveal for ${varId} must append an audit_logs entry with action containing "reveal"`,
  );
});

test('T1-F10-04: POST /api/v1/client/variables returns Ed25519-signed resolved map including decrypted secrets for active lease', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400, max_machines: 2 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const secretVal = `runtime_secret_${uid('sec')}`;
  const pubVarRes = await admin.post('/api/v1/admin/variables', {
    product_id: prod.id,
    scope: 'product',
    scope_id: prod.id,
    var_key: 'public_api_url',
    var_value: 'https://api.example.test/v1',
    is_secret: false,
  });
  assert.ok(
    pubVarRes.status === 201 || pubVarRes.status === 200,
    `Create public variable failed: ${pubVarRes.status} ${pubVarRes.text}`,
  );

  const secVarRes = await admin.post('/api/v1/admin/variables', {
    product_id: prod.id,
    scope: 'license',
    scope_id: lic.id,
    var_key: 'model_decrypt_key',
    var_value: secretVal,
    is_secret: true,
  });
  assert.ok(
    secVarRes.status === 201 || secVarRes.status === 200,
    `Create secret variable failed: ${secVarRes.status} ${secVarRes.text}`,
  );

  const actRes = await client.activate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
  assert.equal(actRes.status, 200);
  const leaseToken = getLeaseToken(actRes);

  const varsRes = await client.variables({ leaseToken });
  assert.equal(varsRes.status, 200);
  assert.equal(varsRes.json?.valid, true);
  assert.equal(varsRes.json?.code, 'VALID');
  assert.ok(varsRes.verified?.kid, 'Client variables response must be Ed25519 signed');

  const vars = extractVariablesMap(varsRes);
  assert.equal(vars.public_api_url, 'https://api.example.test/v1');
  assert.equal(vars.model_decrypt_key, secretVal);
});

test('T1-F10-05: Selective keys[] filter on POST /api/v1/client/variables returns strictly requested subset', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL', max_machines: 2 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  for (const [k, v] of [
    ['k1', 'alpha-val'],
    ['k2', 'beta-val'],
    ['k3', 'gamma-val'],
  ]) {
    const r = await admin.post('/api/v1/admin/variables', {
      product_id: prod.id,
      scope: 'product',
      scope_id: prod.id,
      var_key: k,
      var_value: v,
      is_secret: false,
    });
    assert.ok(r.status === 201 || r.status === 200);
  }

  const actRes = await client.activate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
  assert.equal(actRes.status, 200);
  const leaseToken = getLeaseToken(actRes);

  const varsRes = await client.variables({ leaseToken, keys: ['k1', 'k3'] });
  assert.equal(varsRes.status, 200);
  assert.equal(varsRes.json?.valid, true);
  assert.equal(varsRes.json?.code, 'VALID');

  const vars = extractVariablesMap(varsRes);
  assert.equal(vars.k1, 'alpha-val');
  assert.equal(vars.k3, 'gamma-val');
  assert.equal(Object.hasOwn(vars, 'k2'), false, 'Unrequested variable k2 must be omitted by keys[] filter');
});

test('T1-F10-06: Supplying clientX25519Pub wraps runtime variables via X25519+HKDF AES-256-GCM decryptable client-side', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL', max_machines: 2 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const secretMarker = `e2e_wrapped_secret_${uid('wrap')}`;
  const createVar = await admin.post('/api/v1/admin/variables', {
    product_id: prod.id,
    scope: 'license',
    scope_id: lic.id,
    var_key: 'sealed_token',
    var_value: secretMarker,
    is_secret: true,
  });
  assert.ok(createVar.status === 201 || createVar.status === 200);

  const actRes = await client.activate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
  assert.equal(actRes.status, 200);
  const leaseToken = getLeaseToken(actRes);

  const { publicKey: clientPub, privateKey: clientPriv } = generateKeyPairSync('x25519');
  const spkiDer = clientPub.export({ type: 'spki', format: 'der' });
  const clientPubRaw = spkiDer.subarray(spkiDer.length - 32);
  const clientX25519Pub = clientPubRaw.toString('base64url');

  const varsRes = await client.variables({ leaseToken, clientX25519Pub });
  assert.equal(varsRes.status, 200);
  assert.equal(varsRes.json?.valid, true);
  assert.equal(varsRes.json?.code, 'VALID');
  assert.ok(varsRes.verified?.kid, 'Wrapped variables response must still be Ed25519 signed');
  assert.equal(
    varsRes.text.includes(secretMarker),
    false,
    'Plaintext secret must NOT appear unencrypted on wire when clientX25519Pub is requested',
  );

  const d = varsRes.json.data;
  const wrapped = d.encrypted ?? d.wrapped ?? d.envelope ?? d;
  const serverPubStr =
    wrapped.serverX25519Pub ??
    wrapped.server_x25519_pub ??
    wrapped.ephemeralPub ??
    wrapped.ephemeralPublicKey ??
    d.serverX25519Pub ??
    d.server_x25519_pub ??
    d.ephemeralPub ??
    d.ephemeralPublicKey;
  const ivStr = wrapped.iv ?? d.iv;
  const tagStr = wrapped.tag ?? wrapped.authTag ?? d.tag ?? d.authTag;
  const ctStr = wrapped.ciphertext ?? (wrapped !== d ? wrapped.data : undefined) ?? d.ciphertext;
  assert.ok(
    typeof serverPubStr === 'string' &&
      typeof ivStr === 'string' &&
      typeof tagStr === 'string' &&
      typeof ctStr === 'string' &&
      serverPubStr.length > 0 &&
      ivStr.length > 0 &&
      tagStr.length > 0 &&
      ctStr.length > 0,
    `Expected X25519+AES-GCM wrapped fields in ${varsRes.text}`,
  );

  const serverPubRaw = decodeFlexB64(serverPubStr);
  assert.equal(serverPubRaw.length, 32, 'Server ephemeral X25519 public key must be 32 bytes');
  const ivBuf = decodeFlexB64(ivStr);
  assert.equal(ivBuf.length, 12, `AES-256-GCM IV must be strictly 12 bytes (96-bit), got ${ivBuf.length}`);
  const tagBuf = decodeFlexB64(tagStr);
  assert.equal(tagBuf.length, 16, `AES-256-GCM auth tag must be strictly 16 bytes (128-bit), got ${tagBuf.length}`);
  const ctBuf = decodeFlexB64(ctStr);
  assert.ok(ctBuf.length > 0, 'AES-256-GCM ciphertext must be non-empty');

  const serverPubObj = createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, serverPubRaw]),
    format: 'der',
    type: 'spki',
  });

  const sharedSecret = diffieHellman({ privateKey: clientPriv, publicKey: serverPubObj });
  const rawSalt = wrapped.salt ?? d.salt;
  const saltBuf = typeof rawSalt === 'string' && rawSalt.length > 0 ? decodeFlexB64(rawSalt) : Buffer.alloc(0);
  const infoStr = wrapped.info ?? d.info ?? 'sls-v2-variables';
  const aesKey = Buffer.from(hkdfSync('sha256', sharedSecret, saltBuf, Buffer.from(infoStr, 'utf8'), 32));

  const decipher = createDecipheriv('aes-256-gcm', aesKey, ivBuf);
  decipher.setAuthTag(tagBuf);
  const plainBuf = Buffer.concat([decipher.update(ctBuf), decipher.final()]);
  const decrypted = JSON.parse(plainBuf.toString('utf8'));
  const map = decrypted.variables ?? decrypted;
  assert.equal(map.sealed_token, secretMarker, 'Decrypted X25519+HKDF+AES-GCM variable must match secret');
});
