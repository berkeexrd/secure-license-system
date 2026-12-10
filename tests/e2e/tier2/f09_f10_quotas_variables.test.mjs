import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { getTestEnv, uid, makeFingerprint, sleep } from '../lib/env.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import { randomNonce } from '../lib/crypto.mjs';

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

function extractVariablesMap(res) {
  return res.json?.data?.variables ?? res.json?.data ?? {};
}

async function createAuthedClients() {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);
  const loginRes = await admin.login(env.admin.username, env.admin.password);
  assert.strictEqual(loginRes.status, 200, `Admin login failed: ${loginRes.text}`);
  const client = new ClientApi(env.baseUrl);
  return { env, admin, client };
}

test('T2-F09-01: Requesting an ungranted feature entitlement returns 403 ENTITLEMENT_MISSING', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  await admin.createEntitlement(prod.id, { slug: 'enterprise-ai', name: 'Enterprise AI' });
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const res = await client.validate({
    product: prod.slug,
    licenseKey: key,
    entitlements: ['enterprise-ai'],
  });
  assert.ok(res.verified && res.verified.kid, 'ENTITLEMENT_MISSING must be Ed25519-signed');
  assert.strictEqual(res.status, 403);
  assert.strictEqual(res.json?.valid, false);
  assert.strictEqual(res.json?.code, 'ENTITLEMENT_MISSING');
});

test('T2-F09-02: Expired per-feature entitlement override returns 403 ENTITLEMENT_MISSING while base license remains VALID', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const ent = await admin.createEntitlement(prod.id, { slug: `short-feat-${uid('e')}`, name: 'Short-Lived Feature' });
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  // Attach entitlement override expiring in 1.2s, then wait past expiry.
  const attachRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/entitlements`, {
    entitlement_id: ent.id,
    expires_at: new Date(Date.now() + 1200).toISOString(),
  });
  assert.ok(attachRes.status === 200 || attachRes.status === 201, `Attach entitlement failed: ${attachRes.text}`);

  await sleep(1600);

  const expiredEntRes = await client.validate({
    product: prod.slug,
    licenseKey: key,
    entitlements: [ent.slug],
  });
  assert.ok(expiredEntRes.verified && expiredEntRes.verified.kid);
  assert.strictEqual(expiredEntRes.status, 403);
  assert.strictEqual(expiredEntRes.json?.valid, false);
  assert.strictEqual(expiredEntRes.json?.code, 'ENTITLEMENT_MISSING');

  // Base license without the expired feature remains 200 VALID.
  const baseRes = await client.validate({ product: prod.slug, licenseKey: key });
  assert.ok(baseRes.verified && baseRes.verified.kid);
  assert.strictEqual(baseRes.status, 200);
  assert.strictEqual(baseRes.json?.valid, true);
  assert.strictEqual(baseRes.json?.code, 'VALID');
});

test('T2-F09-03: Metered incrementUsage overflow returns 400 QUOTA_EXCEEDED and deducts 0 units', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'METERED',
    duration_seconds: 86400,
    max_uses: 10,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  // Consume 7/10 -> 3 remaining
  const use7 = await client.validate({ product: prod.slug, licenseKey: key, incrementUsage: 7 });
  assert.ok(use7.verified && use7.verified.kid);
  assert.strictEqual(use7.status, 200);
  assert.strictEqual(use7.json?.code, 'VALID');

  // Request 5 when only 3 remain -> 400 QUOTA_EXCEEDED, 0 deducted
  const overflow5 = await client.validate({ product: prod.slug, licenseKey: key, incrementUsage: 5 });
  assert.ok(overflow5.verified && overflow5.verified.kid, 'QUOTA_EXCEEDED must be Ed25519-signed');
  assert.strictEqual(overflow5.status, 400);
  assert.strictEqual(overflow5.json?.valid, false);
  assert.strictEqual(overflow5.json?.code, 'QUOTA_EXCEEDED');

  // Exact remaining 3 MUST still succeed, proving 0 units were deducted on overflow!
  const use3 = await client.validate({ product: prod.slug, licenseKey: key, incrementUsage: 3 });
  assert.ok(use3.verified && use3.verified.kid);
  assert.strictEqual(use3.status, 200);
  assert.strictEqual(use3.json?.code, 'VALID');

  // Now at 10/10 -> requesting 1 fails with 400 QUOTA_EXCEEDED.
  const over1 = await client.validate({ product: prod.slug, licenseKey: key, incrementUsage: 1 });
  assert.ok(over1.verified && over1.verified.kid);
  assert.strictEqual(over1.status, 400);
  assert.strictEqual(over1.json?.code, 'QUOTA_EXCEEDED');
});

test('T2-F09-04: Failed validation (SUSPENDED) with incrementUsage deducts 0 units', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'METERED',
    duration_seconds: 86400,
    max_uses: 5,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${lic.id}/suspend`, { reason: 'quota check' })).status, 200);

  const failRes = await client.validate({ product: prod.slug, licenseKey: key, incrementUsage: 4 });
  assert.ok(failRes.verified && failRes.verified.kid);
  assert.strictEqual(failRes.status, 403);
  assert.strictEqual(failRes.json?.code, 'SUSPENDED');

  assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${lic.id}/reinstate`, { reason: 'resume' })).status, 200);

  const getLic = await admin.get(`/api/v1/admin/licenses/${lic.id}`);
  assert.strictEqual(getLic.status, 200);
  assert.strictEqual(Number(getLic.json?.data?.uses ?? 0), 0, 'Failed suspended validate must deduct 0 usage');

  // Full 5 units remain consumable.
  const consumeAll = await client.validate({ product: prod.slug, licenseKey: key, incrementUsage: 5 });
  assert.strictEqual(consumeAll.status, 200);
  assert.strictEqual(consumeAll.json?.code, 'VALID');
});

test('T2-F09-05: Negative, fractional, or non-numeric incrementUsage returns 400 MALFORMED_REQUEST without mutating uses', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'METERED',
    duration_seconds: 86400,
    max_uses: 10,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  for (const badDelta of [-3, 1.5, 'five']) {
    const res = await client.validate({
      product: prod.slug,
      licenseKey: key,
      incrementUsage: badDelta,
    });
    assert.ok(res.verified && res.verified.kid);
    assert.strictEqual(res.status, 400, `Expected 400 for incrementUsage=${JSON.stringify(badDelta)}, got ${res.status}: ${res.text}`);
    assert.strictEqual(res.json?.valid, false);
    assert.strictEqual(res.json?.code, 'MALFORMED_REQUEST');
  }

  const getLic = await admin.get(`/api/v1/admin/licenses/${lic.id}`);
  assert.strictEqual(Number(getLic.json?.data?.uses ?? 0), 0);
});

test('T2-F09-06: Per-feature consumption cap overflow (featureUsage) returns 400 QUOTA_EXCEEDED and deducts 0', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const ent = await admin.createEntitlement(prod.id, { slug: `credits-${uid('e')}`, name: 'Feature Credits' });
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const attach = await admin.post(`/api/v1/admin/licenses/${lic.id}/entitlements`, {
    entitlement_id: ent.id,
    max_uses: 5,
  });
  assert.ok(attach.status === 200 || attach.status === 201, `Attach feature quota failed: ${attach.text}`);

  const use4 = await client.validate({
    product: prod.slug,
    licenseKey: key,
    entitlements: [ent.slug],
    featureUsage: { [ent.slug]: 4 },
  });
  assert.ok(use4.verified && use4.verified.kid);
  assert.strictEqual(use4.status, 200, `Consuming 4/5 feature quota failed: ${use4.text}`);

  const over3 = await client.validate({
    product: prod.slug,
    licenseKey: key,
    entitlements: [ent.slug],
    featureUsage: { [ent.slug]: 3 },
  });
  assert.ok(over3.verified && over3.verified.kid);
  assert.strictEqual(over3.status, 400);
  assert.strictEqual(over3.json?.valid, false);
  assert.strictEqual(over3.json?.code, 'QUOTA_EXCEEDED');

  // Remaining 1 unit MUST succeed, proving 0 deducted on overflow!
  const use1 = await client.validate({
    product: prod.slug,
    licenseKey: key,
    entitlements: [ent.slug],
    featureUsage: { [ent.slug]: 1 },
  });
  assert.strictEqual(use1.status, 200);
  assert.strictEqual(use1.json?.code, 'VALID');

  const over1 = await client.validate({
    product: prod.slug,
    licenseKey: key,
    entitlements: [ent.slug],
    featureUsage: { [ent.slug]: 1 },
  });
  assert.strictEqual(over1.status, 400);
  assert.strictEqual(over1.json?.code, 'QUOTA_EXCEEDED');
});

test('T2-F10-01: Unauthenticated, missing, or forged leaseToken on /api/v1/client/variables is rejected with 401/403', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const secretVal = `TOP_SECRET_${uid('v')}`;
  const createVar = await admin.post('/api/v1/admin/variables', {
    product_id: prod.id,
    scope: 'product',
    scope_id: prod.id,
    var_key: 'api_endpoint_secret',
    var_value: secretVal,
    is_secret: true,
  });
  assert.ok(createVar.status === 200 || createVar.status === 201, `Create variable failed: ${createVar.text}`);

  const missingTok = await client.variables({});
  assert.ok(missingTok.verified && missingTok.verified.kid);
  assert.ok([400, 401, 403].includes(missingTok.status), `Expected 400/401/403 without leaseToken, got ${missingTok.status}`);
  assert.strictEqual(missingTok.json?.valid, false);
  assert.ok(!missingTok.text.includes(secretVal), 'Unauthenticated response must never leak secret variable');

  const forgedTok = await client.variables({ leaseToken: randomNonce(32) });
  assert.ok(forgedTok.verified && forgedTok.verified.kid);
  assert.ok([401, 403].includes(forgedTok.status), `Expected 401/403 for forged leaseToken, got ${forgedTok.status}`);
  assert.strictEqual(forgedTok.json?.valid, false);
  assert.ok(!forgedTok.text.includes(secretVal));
});

test('T2-F10-02: Revoked license and expired lease cannot read runtime variables', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 1, lease_ttl_seconds: 60 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const secretVal = `REVOKED_SECRET_${uid('v')}`;

  assert.ok(
    [200, 201].includes(
      (
        await admin.post('/api/v1/admin/variables', {
          product_id: prod.id,
          scope: 'product',
          scope_id: prod.id,
          var_key: 'runtime_token',
          var_value: secretVal,
          is_secret: true,
        })
      ).status,
    ),
  );

  // Part A: Revoked license lease
  const act = await client.activate({
    product: prod.slug,
    licenseKey: extractKey(lic),
    fingerprint: makeFingerprint(`var-rev-${uid('f')}`),
  });
  assert.strictEqual(act.status, 200);
  const leaseToken = extractLeaseToken(act);

  // Sanity: active lease CAN read the variable before revocation.
  const beforeVars = await client.variables({ leaseToken });
  assert.ok(beforeVars.verified && beforeVars.verified.kid);
  assert.strictEqual(beforeVars.status, 200);
  assert.strictEqual(extractVariablesMap(beforeVars).runtime_token, secretVal);

  // Revoke license -> lease MUST immediately be denied access to variables.
  assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${lic.id}/revoke`, { reason: 'var revoke test' })).status, 200);

  const afterVars = await client.variables({ leaseToken });
  assert.ok(afterVars.verified && afterVars.verified.kid);
  assert.ok([401, 403].includes(afterVars.status), `Expected 401/403 after license revoke, got ${afterVars.status}: ${afterVars.text}`);
  assert.strictEqual(afterVars.json?.valid, false);
  assert.ok(!afterVars.text.includes(secretVal), 'Revoked lease response must never leak secret variable');

  // Part B: Short-TTL expired lease (lease_ttl_seconds: 2)
  const shortPol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 1,
    lease_ttl_seconds: 2,
    heartbeat_interval_seconds: 1,
    cull_strategy: 'KEEP_DEAD',
    resurrection_strategy: 'NO_REVIVE',
  });
  const expLic = await admin.createLicense({ product_id: prod.id, policy_id: shortPol.id });
  const expKey = extractKey(expLic);
  const expFp = makeFingerprint(`var-exp-${uid('f')}`);

  const expAct = await client.activate({
    product: prod.slug,
    licenseKey: expKey,
    fingerprint: expFp,
  });
  assert.strictEqual(expAct.status, 200, `Short-TTL activate failed: ${expAct.text}`);
  const expLeaseToken = extractLeaseToken(expAct);

  // Sanity: active short-TTL lease CAN read the variable before expiry.
  const beforeExpVars = await client.variables({ leaseToken: expLeaseToken });
  assert.ok(beforeExpVars.verified && beforeExpVars.verified.kid);
  assert.strictEqual(beforeExpVars.status, 200);
  assert.strictEqual(extractVariablesMap(beforeExpVars).runtime_token, secretVal);

  // Wait past lease_ttl_seconds: 2 and poll read-only validate() (never heartbeat!) until dead/expired.
  await sleep(2300);
  let leaseDead = false;
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline && !leaseDead) {
    const vCheck = await client.validate({ product: prod.slug, licenseKey: expKey, fingerprint: expFp });
    if (vCheck.status === 403 && vCheck.json?.code === 'HEARTBEAT_DEAD') {
      assert.ok(vCheck.verified && vCheck.verified.kid);
      assert.strictEqual(vCheck.json?.valid, false);
      leaseDead = true;
      break;
    }
    await sleep(400);
  }
  assert.strictEqual(leaseDead, true, 'Short-TTL lease must reach 403 HEARTBEAT_DEAD before checking /client/variables');

  const afterExpVars = await client.variables({ leaseToken: expLeaseToken });
  assert.ok(afterExpVars.verified && afterExpVars.verified.kid, 'Expired lease /variables error must be Ed25519-signed');
  assert.ok(
    [401, 403].includes(afterExpVars.status),
    `Expected 401/403 for expired lease on /client/variables, got ${afterExpVars.status}: ${afterExpVars.text}`,
  );
  assert.strictEqual(afterExpVars.json?.valid, false);
  assert.ok(!afterExpVars.text.includes(secretVal), 'Expired lease response must never leak secret variable');
});

test('T2-F10-03: Variable with required_entitlement is withheld or returns 403 ENTITLEMENT_MISSING for leases lacking entitlement', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const vipEnt = await admin.createEntitlement(prod.id, { slug: `vip-${uid('e')}`, name: 'VIP Feature' });
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 1, lease_ttl_seconds: 60 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });

  const publicVal = `PUB_${uid('v')}`;
  const vipVal = `VIP_ONLY_${uid('v')}`;

  assert.ok(
    [200, 201].includes(
      (
        await admin.post('/api/v1/admin/variables', {
          product_id: prod.id,
          scope: 'product',
          scope_id: prod.id,
          var_key: 'public_cfg',
          var_value: publicVal,
          is_secret: false,
        })
      ).status,
    ),
  );
  assert.ok(
    [200, 201].includes(
      (
        await admin.post('/api/v1/admin/variables', {
          product_id: prod.id,
          scope: 'product',
          scope_id: prod.id,
          var_key: 'vip_secret',
          var_value: vipVal,
          is_secret: true,
          required_entitlement: vipEnt.slug,
        })
      ).status,
    ),
  );

  const act = await client.activate({
    product: prod.slug,
    licenseKey: extractKey(lic),
    fingerprint: makeFingerprint(`var-ent-${uid('f')}`),
  });
  assert.strictEqual(act.status, 200);
  const leaseToken = extractLeaseToken(act);

  // Unfiltered fetch returns public_cfg but MUST NOT include vip_secret.
  const allVars = await client.variables({ leaseToken });
  assert.ok(allVars.verified && allVars.verified.kid);
  assert.strictEqual(allVars.status, 200);
  const allMap = extractVariablesMap(allVars);
  assert.strictEqual(allMap.public_cfg, publicVal);
  assert.strictEqual(allMap.vip_secret, undefined, 'Entitlement-gated variable must be omitted from unfiltered fetch');
  assert.ok(!allVars.text.includes(vipVal));

  // Explicit request for vip_secret either returns 403 ENTITLEMENT_MISSING or omits it cleanly.
  const explicitReq = await client.variables({ leaseToken, keys: ['vip_secret'] });
  assert.ok(explicitReq.verified && explicitReq.verified.kid);
  assert.ok(!explicitReq.text.includes(vipVal), 'Entitlement-gated variable must never leak on explicit keys[] fetch');
  if (explicitReq.status === 403) {
    assert.strictEqual(explicitReq.json?.code, 'ENTITLEMENT_MISSING');
  } else {
    assert.strictEqual(explicitReq.status, 200);
    assert.strictEqual(extractVariablesMap(explicitReq).vip_secret, undefined);
  }
});

test('T2-F10-04: Cross-product variable isolation prevents Product A lease from reading Product B variables', async () => {
  const { admin, client } = await createAuthedClients();
  const prodA = await admin.createProduct();
  const polA = await admin.createPolicy(prodA.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 1, lease_ttl_seconds: 60 });
  const licA = await admin.createLicense({ product_id: prodA.id, policy_id: polA.id });

  // Product A control variable proving /client/variables actively returns Product A's own scoped variables.
  const valA = `PROD_A_CFG_${uid('v')}`;
  const createVarA = await admin.post('/api/v1/admin/variables', {
    product_id: prodA.id,
    scope: 'product',
    scope_id: prodA.id,
    var_key: 'prod_a_cfg',
    var_value: valA,
    is_secret: false,
  });
  assert.ok([200, 201].includes(createVarA.status), `Create Product A control variable failed: ${createVarA.text}`);

  const prodB = await admin.createProduct();
  const secretB = `PROD_B_ONLY_${uid('v')}`;
  const createVarB = await admin.post('/api/v1/admin/variables', {
    product_id: prodB.id,
    scope: 'product',
    scope_id: prodB.id,
    var_key: 'other_prod_secret',
    var_value: secretB,
    is_secret: true,
  });
  assert.ok([200, 201].includes(createVarB.status), `Create Product B secret variable failed: ${createVarB.text}`);

  const actA = await client.activate({
    product: prodA.slug,
    licenseKey: extractKey(licA),
    fingerprint: makeFingerprint(`var-iso-${uid('f')}`),
  });
  assert.strictEqual(actA.status, 200);
  const tokenA = extractLeaseToken(actA);

  // Unfiltered fetch on Product A returns 200 with prod_a_cfg and excludes Product B's variable.
  const allA = await client.variables({ leaseToken: tokenA });
  assert.ok(allA.verified && allA.verified.kid, 'Unfiltered Product A variables response must be Ed25519-signed');
  assert.strictEqual(allA.status, 200, `Expected 200 on unfiltered Product A variables fetch, got ${allA.status}: ${allA.text}`);
  assert.strictEqual(allA.json?.valid, true);
  const mapA = extractVariablesMap(allA);
  assert.strictEqual(mapA.prod_a_cfg, valA, 'Product A lease must receive its own control variable prod_a_cfg');
  assert.strictEqual(mapA.other_prod_secret, undefined, 'Unfiltered Product A fetch must exclude Product B variable key');
  assert.ok(!allA.text.includes(secretB), 'Unfiltered Product A fetch must never leak Product B variable value');

  // Explicit request for Product B's key must return explicit 200/403/404 with zero leak.
  const res = await client.variables({ leaseToken: tokenA, keys: ['other_prod_secret'] });
  assert.ok(res.verified && res.verified.kid, 'Cross-product keys[] response must be Ed25519-signed');
  assert.ok(
    [200, 403, 404].includes(res.status),
    `Expected HTTP 200, 403, or 404 for cross-product keys[] fetch, got ${res.status}: ${res.text}`,
  );
  assert.ok(!res.text.includes(secretB), 'Product A lease must never receive Product B variable value');
  assert.strictEqual(extractVariablesMap(res).other_prod_secret, undefined);
  if (res.status !== 200) {
    assert.strictEqual(res.json?.valid, false);
  }
});

test('T2-F10-05: Admin list masks secret variables and insufficient RBAC roles (auditor/support/user) cannot reveal secrets', async () => {
  const { env, admin } = await createAuthedClients();
  const prod = await admin.createProduct();
  const secretVal = `MASKED_SECRET_VALUE_${uid('s')}`;

  const createRes = await admin.post('/api/v1/admin/variables', {
    product_id: prod.id,
    scope: 'product',
    scope_id: prod.id,
    var_key: 'db_webhook_secret',
    var_value: secretVal,
    is_secret: true,
  });
  assert.ok(createRes.status === 200 || createRes.status === 201, `Create secret var failed: ${createRes.text}`);
  const varId = createRes.json?.data?.id ?? createRes.json?.id;
  assert.ok(varId, `Expected created variable id: ${createRes.text}`);

  // GET /api/v1/admin/variables MUST include created varId with is_secret truthy and masked value !== secretVal.
  const listRes = await admin.get('/api/v1/admin/variables', { query: { product_id: prod.id } });
  assert.strictEqual(listRes.status, 200);
  const varItems = Array.isArray(listRes.json?.data) ? listRes.json.data : listRes.json?.data?.items ?? [];
  const listedVar = varItems.find(
    (v) => String(v.id) === String(varId) || v.var_key === 'db_webhook_secret' || v.varKey === 'db_webhook_secret',
  );
  assert.ok(listedVar, `Created secret variable ${varId} (db_webhook_secret) must appear in GET /admin/variables list: ${listRes.text}`);
  assert.strictEqual(String(listedVar.id), String(varId));
  const isSecretFlag = listedVar.is_secret ?? listedVar.isSecret;
  assert.ok(isSecretFlag === true || isSecretFlag === 1, `Expected is_secret truthy on listed variable: ${JSON.stringify(listedVar)}`);
  const listedVal = listedVar.var_value ?? listedVar.varValue ?? listedVar.value;
  assert.notStrictEqual(listedVal, secretVal, 'Listed secret variable value must be masked, never equal to plaintext secretVal');
  assert.ok(!listRes.text.includes(secretVal), 'GET /admin/variables must mask is_secret values');

  // Create auditor & support users and verify neither can call POST /admin/variables/:id/reveal.
  for (const role of ['auditor', 'support']) {
    const u = await admin.createUser({ role });
    const roleClient = new AdminClient(env.baseUrl);
    const lRes = await roleClient.login(u.username, u.plainPassword);
    assert.strictEqual(lRes.status, 200, `${role} login failed: ${lRes.text}`);

    const revealRes = await roleClient.post(`/api/v1/admin/variables/${varId}/reveal`, {});
    assert.strictEqual(revealRes.status, 403, `Expected 403 for ${role} revealing secret var, got ${revealRes.status}: ${revealRes.text}`);
    assert.strictEqual(revealRes.json?.success, false);
    assert.ok(!revealRes.text.includes(secretVal), `Denied ${role} reveal must not leak secret`);
  }

  // End-user ('user' role) MUST be rejected with uniform 401 on admin login and cannot reveal secrets.
  const regularUser = await admin.createUser({ role: 'user' });
  const userClient = new AdminClient(env.baseUrl);
  const userLoginRes = await userClient.login(regularUser.username, regularUser.plainPassword);
  assert.strictEqual(
    userLoginRes.status,
    401,
    `Expected uniform 401 rejecting 'user' role on admin login, got ${userLoginRes.status}: ${userLoginRes.text}`,
  );
  assert.strictEqual(userLoginRes.json?.success, false);
  const userRevealRes = await userClient.post(`/api/v1/admin/variables/${varId}/reveal`, {}, { includeCsrf: false });
  assert.ok(
    [401, 403].includes(userRevealRes.status),
    `Expected 401/403 for 'user' role calling /reveal, got ${userRevealRes.status}: ${userRevealRes.text}`,
  );
  assert.ok(!userRevealRes.text.includes(secretVal), 'Denied user reveal must not leak secret');

  // Unauthenticated reveal -> 401
  const anon = new AdminClient(env.baseUrl);
  const anonReveal = await anon.post(`/api/v1/admin/variables/${varId}/reveal`, {}, { includeCsrf: false });
  assert.strictEqual(anonReveal.status, 401);
  assert.ok(!anonReveal.text.includes(secretVal));
});

test('T2-F10-06: Secret runtime variable is stored encrypted at rest in SQLite runtime_variables.var_value_enc', async () => {
  const { env, admin } = await createAuthedClients();
  const prod = await admin.createProduct();
  const secretVal = `PLAINTEXT_NEVER_IN_SQLITE_${uid('enc')}`;

  const createRes = await admin.post('/api/v1/admin/variables', {
    product_id: prod.id,
    scope: 'product',
    scope_id: prod.id,
    var_key: 'encrypted_key',
    var_value: secretVal,
    is_secret: true,
  });
  assert.ok(createRes.status === 200 || createRes.status === 201, `Create secret var failed: ${createRes.text}`);
  const varId = createRes.json?.data?.id ?? createRes.json?.id;

  const db = new DatabaseSync(env.dbPath, { readOnly: true });
  try {
    db.exec('PRAGMA busy_timeout = 5000;');
    const row = db.prepare('SELECT id, var_key, var_value_enc, is_secret FROM runtime_variables WHERE id = ?').get(varId);
    assert.ok(row, 'runtime_variables row must exist');
    assert.strictEqual(Number(row.is_secret), 1);
    const stored = String(row.var_value_enc ?? '');
    assert.ok(stored.length > 16, 'var_value_enc must hold encrypted ciphertext envelope');
    assert.ok(!stored.includes(secretVal), 'var_value_enc MUST NOT contain plaintext secret value');
    assert.ok(!stored.includes(Buffer.from(secretVal, 'utf8').toString('base64')), 'var_value_enc must be AES-256-GCM encrypted, not plain base64');
  } finally {
    db.close();
  }
});
