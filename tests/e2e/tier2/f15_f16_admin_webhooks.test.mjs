import { test } from 'node:test';
import assert from 'node:assert/strict';
import { getTestEnv, uid, uniquePrefix, makeFingerprint, sleep } from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import { AdminClient, ClientApi, rawRequest } from '../lib/http.mjs';
import { randomNonce } from '../lib/crypto.mjs';
import { startWebhookReceiver } from '../lib/webhook-receiver.mjs';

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

function extractApiKeySecret(apiKeyObj) {
  const secret = apiKeyObj?.key ?? apiKeyObj?.apiKey ?? apiKeyObj?.api_key ?? apiKeyObj?.secret ?? apiKeyObj?.token;
  assert.ok(typeof secret === 'string' && secret.startsWith('slsk_'), `Expected slsk_ API key secret, got: ${JSON.stringify(apiKeyObj)}`);
  return secret;
}

async function createAuthedClients(baseUrlOverride = null, adminCreds = null) {
  const env = getTestEnv();
  const baseUrl = baseUrlOverride || env.baseUrl;
  const creds = adminCreds || env.admin;
  const admin = new AdminClient(baseUrl);
  const loginRes = await admin.login(creds.username, creds.password);
  assert.strictEqual(loginRes.status, 200, `Admin login failed: ${loginRes.text}`);
  const client = new ClientApi(baseUrl);
  return { env, admin, client };
}

test('T2-F15-01: Uniform 401 anti-enumeration on /admin/auth/login across unknown user, non-admin user, and wrong password', async () => {
  const { env, admin } = await createAuthedClients();

  // Dedicated throwaway admin + regular end-user (NEVER probe shared env.admin.username!).
  const throwawayAdmin = await admin.createUser({ role: 'admin' });
  const regularUser = await admin.createUser({ role: 'user' });

  const probe1 = await new AdminClient(env.baseUrl).login(`nonexistent-${uid('u')}`, 'WrongPassword!1234');
  const probe2 = await new AdminClient(env.baseUrl).login(regularUser.username, regularUser.plainPassword);
  const probe3 = await new AdminClient(env.baseUrl).login(throwawayAdmin.username, 'WrongPassword!1234');

  for (const [label, res] of [
    ['nonexistent user', probe1],
    ['role=user with correct password', probe2],
    ['admin with wrong password', probe3],
  ]) {
    assert.strictEqual(res.status, 401, `Expected 401 for ${label}, got ${res.status}: ${res.text}`);
    assert.strictEqual(res.json?.success, false);
    assert.ok(res.json?.error?.code && res.json?.error?.message, `Expected error code & message for ${label}`);
  }

  // Error code AND message MUST be identical across all 3 cases (zero role/existence enumeration!).
  assert.strictEqual(probe1.json.error.code, probe2.json.error.code, 'Error code must match between unknown user and non-admin user');
  assert.strictEqual(probe2.json.error.code, probe3.json.error.code, 'Error code must match between non-admin user and wrong password');
  assert.strictEqual(probe1.json.error.message, probe2.json.error.message, 'Error message must match between unknown user and non-admin user');
  assert.strictEqual(probe2.json.error.message, probe3.json.error.message, 'Error message must match between non-admin user and wrong password');
});

test('T2-F15-02: Atomic SQL login lockout blocks subsequent correct-password login with uniform 401', async () => {
  const { env, admin } = await createAuthedClients();
  // Dedicated throwaway admin user (NEVER trigger lockout against shared env.admin.username!).
  const lockTarget = await admin.createUser({ role: 'admin' });

  // Fire 10 concurrent wrong-password logins to verify atomic SQL login_attempts increment & lockout.
  const badAttempts = await Promise.all(
    Array.from({ length: 10 }, (_, idx) =>
      new AdminClient(env.baseUrl).login(lockTarget.username, `BadPass#${idx}!Wrong99`),
    ),
  );
  for (const res of badAttempts) {
    assert.ok(res.status === 401 || res.status === 429, `Expected 401/429 during bad login burst, got ${res.status}`);
  }

  // Subsequent login with the CORRECT password MUST be rejected during lockout with uniform 401 (no lockout disclosure!).
  const lockedRes = await new AdminClient(env.baseUrl).login(lockTarget.username, lockTarget.plainPassword);
  assert.strictEqual(lockedRes.status, 401, `Expected locked account to return uniform 401, got ${lockedRes.status}: ${lockedRes.text}`);
  assert.strictEqual(lockedRes.json?.success, false);
  assert.ok(!/locked/i.test(lockedRes.json?.error?.message ?? ''), 'Lockout response must not enumerate account lock state');
});

test('T2-F15-03: Missing or invalid X-CSRF-Token on cookie-authenticated mutation returns 403', async () => {
  const { admin } = await createAuthedClients();

  const missingCsrfSlug = uid('no-csrf');
  const missingRes = await admin.post(
    '/api/v1/admin/products',
    { slug: missingCsrfSlug, name: 'Should Fail No CSRF', key_prefix: uniquePrefix() },
    { includeCsrf: false },
  );
  assert.strictEqual(missingRes.status, 403, `Expected 403 without X-CSRF-Token, got ${missingRes.status}: ${missingRes.text}`);

  const badCsrfSlug = uid('bad-csrf');
  const badRes = await admin.post(
    '/api/v1/admin/products',
    { slug: badCsrfSlug, name: 'Should Fail Bad CSRF', key_prefix: uniquePrefix() },
    { headers: { 'x-csrf-token': 'forged-invalid-csrf-token-value' } },
  );
  assert.strictEqual(badRes.status, 403, `Expected 403 with forged X-CSRF-Token, got ${badRes.status}: ${badRes.text}`);

  // Confirm neither product was created.
  const listRes = await admin.get('/api/v1/admin/products');
  assert.strictEqual(listRes.status, 200);
  assert.ok(!listRes.text.includes(missingCsrfSlug));
  assert.ok(!listRes.text.includes(badCsrfSlug));
});

test('T2-F15-04: Untrusted CORS Origin is never reflected with Access-Control-Allow-Credentials', async () => {
  const { env, admin } = await createAuthedClients();
  const evilOrigin = 'https://evil-attacker.example';

  // Preflight OPTIONS
  const preflight = await rawRequest(env.baseUrl, 'OPTIONS', '/api/v1/admin/auth/session', {
    headers: {
      origin: evilOrigin,
      'access-control-request-method': 'POST',
      'access-control-request-headers': 'content-type,x-csrf-token',
    },
  });
  const preAcao = preflight.headers.get('access-control-allow-origin');
  const preAcac = preflight.headers.get('access-control-allow-credentials');
  assert.notStrictEqual(preAcao, evilOrigin, 'Untrusted CORS Origin must never be reflected on preflight');
  if (preAcac === 'true') {
    assert.notStrictEqual(preAcao, '*', 'Wildcard CORS origin must never pair with Allow-Credentials: true');
  }

  // Authenticated GET with evil Origin
  const getRes = await admin.get('/api/v1/admin/auth/session', {
    headers: { origin: evilOrigin },
  });
  const getAcao = getRes.headers.get('access-control-allow-origin');
  const getAcac = getRes.headers.get('access-control-allow-credentials');
  assert.notStrictEqual(getAcao, evilOrigin, 'Untrusted CORS Origin must never be reflected on credentialed GET');
  if (getAcac === 'true') {
    assert.notStrictEqual(getAcao, '*');
  }
});

test('T2-F15-05: Admin change-password rejects weak passwords (400) and revokes all concurrent sessions on success', async () => {
  const { env, admin } = await createAuthedClients();
  // Dedicated throwaway admin user (NEVER modify shared env.admin password!).
  const dedicated = await admin.createUser({ role: 'admin' });

  const sessionA = new AdminClient(env.baseUrl);
  const sessionB = new AdminClient(env.baseUrl);
  assert.strictEqual((await sessionA.login(dedicated.username, dedicated.plainPassword)).status, 200);
  assert.strictEqual((await sessionB.login(dedicated.username, dedicated.plainPassword)).status, 200);
  assert.strictEqual((await sessionB.session()).status, 200);

  // Weak passwords MUST be rejected with 400.
  for (const weakPw of ['12345', 'password', 'short1A!', 'alllowercasepassword123']) {
    const weakRes = await sessionA.post('/api/v1/admin/auth/change-password', {
      currentPassword: dedicated.plainPassword,
      newPassword: weakPw,
    });
    assert.strictEqual(weakRes.status, 400, `Expected 400 for weak password "${weakPw}", got ${weakRes.status}: ${weakRes.text}`);
  }

  // Strong password succeeds (200) and IMMEDIATELY revokes Client B's session!
  const strongNewPw = `E2e!Rotated#${randomNonce(12)}8xZ`;
  const changeRes = await sessionA.post('/api/v1/admin/auth/change-password', {
    currentPassword: dedicated.plainPassword,
    newPassword: strongNewPw,
  });
  assert.strictEqual(changeRes.status, 200, `Strong change-password failed: ${changeRes.text}`);

  const sessionBCheck = await sessionB.session();
  assert.strictEqual(sessionBCheck.status, 401, `Concurrent session B must be revoked after password change, got ${sessionBCheck.status}`);

  // New password logs in cleanly; old password is rejected.
  const newLogin = await new AdminClient(env.baseUrl).login(dedicated.username, strongNewPw);
  assert.strictEqual(newLogin.status, 200);
  const oldLogin = await new AdminClient(env.baseUrl).login(dedicated.username, dedicated.plainPassword);
  assert.strictEqual(oldLogin.status, 401);
});

test('T2-F15-06: RBAC denies auditor/support destructive mutations (403) and revoked, expired, or wrong-product API keys are rejected', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prodA = await admin.createProduct();
  const polA = await admin.createPolicy(prodA.id, { model: 'PERPETUAL' });
  const licA = await admin.createLicense({ product_id: prodA.id, policy_id: polA.id });
  const prodB = await admin.createProduct();
  const polB = await admin.createPolicy(prodB.id, { model: 'PERPETUAL' });
  const licB = await admin.createLicense({ product_id: prodB.id, policy_id: polB.id });

  // 1. RBAC: auditor & support denied destructive admin mutations -> 403
  for (const role of ['auditor', 'support']) {
    const u = await admin.createUser({ role });
    const rc = new AdminClient(env.baseUrl);
    assert.strictEqual((await rc.login(u.username, u.plainPassword)).status, 200);

    const createProd = await rc.post('/api/v1/admin/products', { slug: uid('deny'), name: 'Denied', key_prefix: uniquePrefix() });
    assert.strictEqual(createProd.status, 403, `${role} must be denied POST /admin/products`);

    const rotateKey = await rc.post('/api/v1/admin/signing-keys/rotate', { reason: 'denied' });
    assert.strictEqual(rotateKey.status, 403, `${role} must be denied POST /admin/signing-keys/rotate`);

    const delProd = await rc.delete(`/api/v1/admin/products/${prodA.id}`);
    assert.strictEqual(delProd.status, 403, `${role} must be denied DELETE /admin/products/:id`);
  }

  // 2. Revoked API key -> 401
  const revKeyObj = await admin.createApiKey({ scopes: ['licenses:verify'], product_ids: [prodA.id] });
  const revKeySecret = extractApiKeySecret(revKeyObj);
  assert.ok([200, 204].includes((await admin.delete(`/api/v1/admin/api-keys/${revKeyObj.id}`)).status));

  const useRevoked = await client.rpcPost('validate', revKeySecret, { product: prodA.slug, licenseKey: extractKey(licA) }, { skipVerify: true });
  assert.strictEqual(useRevoked.status, 401, `Revoked API key must return 401, got ${useRevoked.status}`);

  // 3. Expired API key -> 401 (short-TTL future expiry always exercises real runtime expired-key auth!)
  const expKeyObj = await admin.createApiKey({
    name: uid('exp-key'),
    scopes: ['licenses:verify'],
    product_ids: [prodA.id],
    environment: 'test',
    expires_at: new Date(Date.now() + 1500).toISOString(),
  });
  const expSecret = extractApiKeySecret(expKeyObj);
  await sleep(2600);
  const useExpired = await client.rpcPost(
    'validate',
    expSecret,
    { product: prodA.slug, licenseKey: extractKey(licA) },
    { skipVerify: true },
  );
  assert.strictEqual(useExpired.status, 401, `Expired API key must return 401, got ${useExpired.status}: ${useExpired.text}`);

  // 4. Product-scoped API key (prodA only) denied when targeting prodB -> 403
  const scopedKeyObj = await admin.createApiKey({ scopes: ['licenses:verify'], product_ids: [prodA.id] });
  const scopedSecret = extractApiKeySecret(scopedKeyObj);
  const crossProdRpc = await client.rpcPost('validate', scopedSecret, { product: prodB.slug, licenseKey: extractKey(licB) }, { skipVerify: true });
  assert.strictEqual(crossProdRpc.status, 403, `Product-scoped API key must be denied on other product (403), got ${crossProdRpc.status}: ${crossProdRpc.text}`);
});

test('T2-F16-01: SSRF strictly blocks loopback 127.0.0.1 and localhost when WEBHOOK_TEST_ALLOW_PORT is unset', async () => {
  let iso = null;
  let receiver = null;
  try {
    iso = await spawnIsolatedServer({ prefix: 'sls-t2-f16-ssrf-', disableWebhookAllowPort: true });
    receiver = await startWebhookReceiver({ host: '127.0.0.1', port: 0 });
    const admin = new AdminClient(iso.env.baseUrl);
    assert.strictEqual((await admin.login(iso.env.admin.username, iso.env.admin.password)).status, 200);

    const loopbackUrls = [
      `http://127.0.0.1:${receiver.port}/hook`,
      `https://127.0.0.1:${receiver.port}/hook`,
      `http://localhost:${receiver.port}/hook`,
      'https://127.0.0.1/hook',
    ];

    for (const url of loopbackUrls) {
      const res = await admin.post('/api/v1/admin/webhooks', {
        name: uid('ssrf-lo'),
        mode: 'outbound_event',
        url,
        events: ['license.revoked'],
      });
      assert.ok(
        res.status === 400 || res.status === 403,
        `Expected SSRF rejection (400/403) for ${url}, got ${res.status}: ${res.text}`,
      );
      assert.strictEqual(res.json?.success, false);
    }

    assert.strictEqual(receiver.received.length, 0, 'Loopback receiver must receive 0 requests when WEBHOOK_TEST_ALLOW_PORT is unset');
  } finally {
    if (receiver) {
      try {
        await receiver.close();
      } catch {
        // Best-effort cleanup so iso.stop() always executes
      }
    }
    if (iso) {
      try {
        await iso.stop();
      } catch {
        // Best-effort isolated server cleanup
      }
    }
  }
});

test('T2-F16-02: SSRF blocks AWS/cloud IMDS 169.254.169.254 and link-local addresses', async () => {
  const { admin } = await createAuthedClients();
  const imdsUrls = [
    'https://169.254.169.254/latest/meta-data/',
    'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
    'https://169.254.1.1/hook',
    'https://[fe80::1]/hook',
  ];

  for (const url of imdsUrls) {
    const res = await admin.post('/api/v1/admin/webhooks', {
      name: uid('ssrf-imds'),
      mode: 'outbound_event',
      url,
      events: ['license.created'],
    });
    assert.ok(
      res.status === 400 || res.status === 403,
      `Expected SSRF rejection (400/403) for IMDS/link-local ${url}, got ${res.status}: ${res.text}`,
    );
    assert.strictEqual(res.json?.success, false);
  }
});

test('T2-F16-03: SSRF blocks IPv4-mapped IPv6 [::ffff:127.0.0.1], [::ffff:169.254.169.254], and IPv6 loopback [::1]', async () => {
  const { admin } = await createAuthedClients();
  const ipv6Urls = [
    'https://[::ffff:127.0.0.1]/hook',
    'https://[::ffff:7f00:1]/hook',
    'https://[::ffff:169.254.169.254]/latest/meta-data/',
    'https://[::1]/hook',
    'https://[fc00::1]/hook',
  ];

  for (const url of ipv6Urls) {
    const res = await admin.post('/api/v1/admin/webhooks', {
      name: uid('ssrf-v6'),
      mode: 'outbound_event',
      url,
      events: ['license.created'],
    });
    assert.ok(
      res.status === 400 || res.status === 403,
      `Expected SSRF rejection (400/403) for IPv6 vector ${url}, got ${res.status}: ${res.text}`,
    );
    assert.strictEqual(res.json?.success, false);
  }
});

test('T2-F16-04: SSRF blocks hex/octal/integer IPs, RFC1918/CGNAT private ranges, plain HTTP, and embedded URL credentials', async () => {
  const { admin } = await createAuthedClients();
  const vectors = [
    'https://0x7f000001/hook',
    'https://0177.0.0.1/hook',
    'https://2130706433/hook',
    'https://10.0.0.1/hook',
    'https://172.16.0.1/hook',
    'https://192.168.1.1/hook',
    'https://100.64.0.1/hook',
    'https://0.0.0.0/hook',
    'https://user:pass@example.com/hook',
    'http://example.com/hook',
  ];

  for (const url of vectors) {
    const res = await admin.post('/api/v1/admin/webhooks', {
      name: uid('ssrf-vec'),
      mode: 'outbound_event',
      url,
      events: ['license.created'],
    });
    assert.ok(
      res.status === 400 || res.status === 403,
      `Expected SSRF rejection (400/403) for ${url}, got ${res.status}: ${res.text}`,
    );
    assert.strictEqual(res.json?.success, false);
  }
});

test('T2-F16-05: SSRF 302 redirect from allowed receiver to forbidden loopback target is blocked (redirect: error)', async () => {
  let iso = null;
  let redirector = null;
  let forbiddenTarget = null;
  try {
    iso = await spawnIsolatedServer({ prefix: 'sls-t2-f16-redir-' });
    redirector = await startWebhookReceiver({ host: '127.0.0.1', port: iso.env.webhookAllowPort });
    forbiddenTarget = await startWebhookReceiver({ host: '127.0.0.1', port: 0 });
    redirector.setRedirect(`${forbiddenTarget.url}/secret`, 302);

    const admin = new AdminClient(iso.env.baseUrl);
    assert.strictEqual((await admin.login(iso.env.admin.username, iso.env.admin.password)).status, 200);

    const createRes = await admin.post('/api/v1/admin/webhooks', {
      name: uid('redir-hook'),
      mode: 'outbound_event',
      url: `${redirector.url}/hook`,
      events: ['license.created'],
    });
    assert.ok(createRes.status === 200 || createRes.status === 201, `Create redirector webhook failed: ${createRes.text}`);
    const hookId = createRes.json?.data?.id ?? createRes.json?.id;
    assert.ok(hookId);

    const testRes = await admin.post(`/api/v1/admin/webhooks/${hookId}/test`, {});
    await redirector.waitForDelivery(() => true, 8000);

    // Wait briefly for any erroneous redirect follow, then assert forbiddenTarget received ZERO requests!
    await sleep(400);
    assert.strictEqual(
      forbiddenTarget.received.length,
      0,
      'Webhook delivery MUST NOT follow 302 redirects (redirect: error)',
    );

    // Delivery result must record failure (not delivered).
    const testStatus = testRes.json?.data?.status ?? testRes.json?.status;
    if (testStatus) {
      assert.notStrictEqual(testStatus, 'delivered', `302 redirect delivery must not be marked delivered: ${testRes.text}`);
    }
    const delivRes = await admin.get(`/api/v1/admin/webhooks/${hookId}/deliveries`);
    assert.strictEqual(delivRes.status, 200);
    const deliveries = Array.isArray(delivRes.json?.data) ? delivRes.json.data : delivRes.json?.data?.items ?? [];
    assert.ok(deliveries.length >= 1, 'Expected delivery attempt recorded');
    assert.notStrictEqual(deliveries[0].status, 'delivered', '302 redirect delivery must fail, never mark delivered');
  } finally {
    if (redirector) {
      try {
        await redirector.close();
      } catch {
        // Best-effort cleanup so remaining teardowns always execute
      }
    }
    if (forbiddenTarget) {
      try {
        await forbiddenTarget.close();
      } catch {
        // Best-effort cleanup so iso.stop() always executes
      }
    }
    if (iso) {
      try {
        await iso.stop();
      } catch {
        // Best-effort isolated server cleanup
      }
    }
  }
});

test('T2-F16-06: client_proxy webhook rejects missing, forged, and revoked leaseToken with 401/403 and sends 0 upstream requests', async () => {
  let iso = null;
  let receiver = null;
  try {
    iso = await spawnIsolatedServer({ prefix: 'sls-t2-f16-proxy-' });
    receiver = await startWebhookReceiver({ host: '127.0.0.1', port: iso.env.webhookAllowPort });
    const admin = new AdminClient(iso.env.baseUrl);
    assert.strictEqual((await admin.login(iso.env.admin.username, iso.env.admin.password)).status, 200);
    const client = new ClientApi(iso.env.baseUrl);

    const prod = await admin.createProduct();
    const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 1, lease_ttl_seconds: 60 });
    const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });

    const hookRes = await admin.post('/api/v1/admin/webhooks', {
      product_id: prod.id,
      name: uid('proxy-hook'),
      mode: 'client_proxy',
      url: `${receiver.url}/upstream`,
      events: [],
      headers: { 'X-Upstream-Secret': 'hidden-secret-value' },
    });
    assert.ok(hookRes.status === 200 || hookRes.status === 201, `Create proxy webhook failed: ${hookRes.text}`);
    const hookId = hookRes.json?.data?.id ?? hookRes.json?.id;
    assert.ok(hookId);

    // 1. Missing leaseToken -> 400/401/403 (Ed25519-signed)
    const missingRes = await client.proxyWebhook(hookId, { payload: { hello: 'world' } });
    assert.ok(missingRes.verified && missingRes.verified.kid);
    assert.ok([400, 401, 403].includes(missingRes.status), `Expected 400/401/403 for missing leaseToken, got ${missingRes.status}`);

    // 2. Forged leaseToken -> 401/403 (Ed25519-signed)
    const forgedRes = await client.proxyWebhook(hookId, { leaseToken: randomNonce(32), payload: { hello: 'world' } });
    assert.ok(forgedRes.verified && forgedRes.verified.kid);
    assert.ok([401, 403].includes(forgedRes.status), `Expected 401/403 for forged leaseToken, got ${forgedRes.status}`);

    // 3. Activate, revoke license, then attempt proxy -> 401/403 (Ed25519-signed)
    const act = await client.activate({
      product: prod.slug,
      licenseKey: extractKey(lic),
      fingerprint: makeFingerprint(`proxy-rev-${uid('f')}`),
    });
    assert.strictEqual(act.status, 200);
    const revokedToken = extractLeaseToken(act);
    assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${lic.id}/revoke`, { reason: 'proxy revoke' })).status, 200);

    const revokedRes = await client.proxyWebhook(hookId, { leaseToken: revokedToken, payload: { hello: 'world' } });
    assert.ok(revokedRes.verified && revokedRes.verified.kid);
    assert.ok([401, 403].includes(revokedRes.status), `Expected 401/403 for revoked leaseToken, got ${revokedRes.status}`);

    assert.strictEqual(receiver.received.length, 0, 'Unauthorized client_proxy calls must send 0 requests to upstream receiver');
  } finally {
    if (receiver) {
      try {
        await receiver.close();
      } catch {
        // Best-effort cleanup so iso.stop() always executes
      }
    }
    if (iso) {
      try {
        await iso.stop();
      } catch {
        // Best-effort isolated server cleanup
      }
    }
  }
});
