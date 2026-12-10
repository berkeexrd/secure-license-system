import test from 'node:test';
import assert from 'node:assert/strict';
import { getTestEnv, uid, makeFingerprint, sleep } from '../lib/env.mjs';
import { generateTotp, parseOtpauthUri, verifyStandardWebhook } from '../lib/crypto.mjs';
import { rawRequest, AdminClient, ClientApi } from '../lib/http.mjs';
import { startWebhookReceiver } from '../lib/webhook-receiver.mjs';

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
  assert.equal(typeof tok, 'string');
  assert.ok(tok.length >= 32);
  return tok;
}

function getList(res) {
  const data = res.json?.data ?? res.json;
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data?.rows)) return data.rows;
  if (Array.isArray(data?.deliveries)) return data.deliveries;
  if (Array.isArray(data?.webhooks)) return data.webhooks;
  if (Array.isArray(data?.apiKeys)) return data.apiKeys;
  if (Array.isArray(data?.api_keys)) return data.api_keys;
  return [];
}

async function freshTotpCode(secret, prevStep = null) {
  let now = Date.now();
  let step = Math.floor(now / 30_000);
  let remainingMs = 30_000 - (now % 30_000);

  if ((prevStep !== null && step === prevStep) || remainingMs < 4000) {
    await sleep(remainingMs + 250);
    now = Date.now();
    step = Math.floor(now / 30_000);
  }
  return { code: generateTotp(secret, now), step };
}

// ============================================================================
// F15: Admin Auth, RBAC, TOTP 2FA, Scoped API Keys & Web Security (6 tests)
// ============================================================================

test('T1-F15-01: Admin login sets HttpOnly SameSite=Strict opaque session cookie and returns csrfToken', async () => {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);

  const loginRes = await admin.login(env.admin.username, env.admin.password);
  assert.equal(loginRes.status, 200);
  assert.equal(loginRes.json?.success, true);
  assert.equal(typeof admin.csrfToken, 'string');
  assert.ok(admin.csrfToken.length >= 16, 'Expected high-entropy csrfToken');

  const cookies = admin.getCookies();
  const sessionCookie = Object.values(cookies).find(
    (c) => c.attributes?.httpOnly === true && c.value.length >= 16,
  );
  assert.ok(sessionCookie, `Expected HttpOnly session cookie, got: ${JSON.stringify(cookies)}`);
  assert.equal(sessionCookie.attributes.httpOnly, true);
  assert.equal(String(sessionCookie.attributes.sameSite || '').toLowerCase(), 'strict');
  assert.equal(sessionCookie.value.startsWith('eyJ'), false, 'Session cookie must be opaque token, not JWT');

  const sessRes = await admin.session();
  assert.equal(sessRes.status, 200);
  assert.equal(sessRes.json?.data?.user?.username ?? sessRes.json?.data?.username, env.admin.username);
});

test('T1-F15-02: GET /auth/session and POST /auth/logout revoke server DB session immediately', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);

  const preLogoutCookie = admin.getCookieHeader();
  assert.ok(preLogoutCookie.length > 0);

  const sessBefore = await admin.session();
  assert.equal(sessBefore.status, 200);

  const logoutRes = await admin.logout();
  assert.equal(logoutRes.status, 200);

  // Replaying captured cookie directly MUST fail with 401 (server-side DB revocation)
  const replayRes = await admin.request('GET', '/api/v1/admin/auth/session', {
    rawCookie: preLogoutCookie,
    includeCsrf: false,
  });
  assert.equal(replayRes.status, 401, `Logged-out session cookie must be rejected with 401, got ${replayRes.status}`);
});

test('T1-F15-03: TOTP 2FA setup, enable, backup-code & TOTP login verification, and disable succeed cleanly', async () => {
  const env = getTestEnv();
  const superAdmin = await loginAdmin(env);

  // Dedicated admin user keeps shared bootstrap admin unaffected
  const testAdminUser = await superAdmin.createUser({ role: 'admin' });
  const admin = new AdminClient(env.baseUrl);
  const initLogin = await admin.login(testAdminUser.username, testAdminUser.plainPassword);
  assert.equal(initLogin.status, 200);

  const setupRes = await admin.post('/api/v1/admin/auth/totp/setup', {});
  assert.equal(setupRes.status, 200, `TOTP setup failed: ${setupRes.status} ${setupRes.text}`);
  const otpauthUri =
    setupRes.json?.data?.otpauthUri ?? setupRes.json?.data?.otpauth_uri ?? setupRes.json?.data?.uri;
  assert.equal(typeof otpauthUri, 'string');
  const parsedOtp = parseOtpauthUri(otpauthUri);
  assert.ok(parsedOtp.secret.length >= 16);

  const t1 = await freshTotpCode(parsedOtp.secret);
  const enableRes = await admin.post('/api/v1/admin/auth/totp/enable', { code: t1.code });
  assert.equal(enableRes.status, 200, `TOTP enable failed: ${enableRes.status} ${enableRes.text}`);
  const backupCodes = enableRes.json?.data?.backupCodes ?? enableRes.json?.data?.backup_codes;
  assert.ok(Array.isArray(backupCodes) && backupCodes.length >= 4, 'Expected one-time backup recovery codes');

  // Login #1: Verify with one-time backup recovery code & confirm session regeneration
  const client1 = new AdminClient(env.baseUrl);
  const step1A = await client1.login(testAdminUser.username, testAdminUser.plainPassword);
  assert.equal(step1A.status, 200);
  assert.equal(Boolean(step1A.json?.data?.requiresTotp ?? step1A.json?.requiresTotp), true);
  const pendingCookie = client1.getCookieHeader();

  const verifyBackup = await client1.verifyTotp(backupCodes[0]);
  assert.equal(verifyBackup.status, 200, `Backup code verify-totp failed: ${verifyBackup.status} ${verifyBackup.text}`);
  assert.ok(client1.getCookieHeader().length > 0, 'Expected authenticated session cookie after TOTP verify');
  if (pendingCookie) {
    assert.notEqual(client1.getCookieHeader(), pendingCookie, 'Session cookie MUST regenerate after TOTP verify');
  }
  const sess1 = await client1.session();
  assert.equal(sess1.status, 200);

  // Login #2: Wait for fresh 30s TOTP step BEFORE login so pending challenge token never sits idle
  const t2 = await freshTotpCode(parsedOtp.secret, t1.step);
  const client2 = new AdminClient(env.baseUrl);
  const step1B = await client2.login(testAdminUser.username, testAdminUser.plainPassword);
  assert.equal(step1B.status, 200);
  assert.equal(Boolean(step1B.json?.data?.requiresTotp ?? step1B.json?.requiresTotp), true);

  const verifyLive = await client2.verifyTotp(t2.code);
  assert.equal(verifyLive.status, 200, `Live TOTP verify failed: ${verifyLive.status} ${verifyLive.text}`);
  const sess2 = await client2.session();
  assert.equal(sess2.status, 200);

  // Disable 2FA with password + fresh TOTP code
  const t3 = await freshTotpCode(parsedOtp.secret, t2.step);
  const disableRes = await client2.post('/api/v1/admin/auth/totp/disable', {
    password: testAdminUser.plainPassword,
    code: t3.code,
  });
  assert.equal(disableRes.status, 200, `TOTP disable failed: ${disableRes.status} ${disableRes.text}`);

  // Subsequent login succeeds directly without TOTP challenge
  const client3 = new AdminClient(env.baseUrl);
  const directLogin = await client3.login(testAdminUser.username, testAdminUser.plainPassword);
  assert.equal(directLogin.status, 200);
  assert.equal(Boolean(directLogin.json?.data?.requiresTotp ?? directLogin.json?.requiresTotp), false);
});

test('T1-F15-04: RBAC roles (super_admin, admin, reseller, support, auditor, user) grant authorized operations', async () => {
  const env = getTestEnv();
  const superAdmin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  // super_admin: signing-keys & settings
  assert.equal((await superAdmin.get('/api/v1/admin/signing-keys')).status, 200);
  assert.equal((await superAdmin.get('/api/v1/admin/settings')).status, 200);

  // admin: create product & policy
  const adminUser = await superAdmin.createUser({ role: 'admin' });
  const adminCli = new AdminClient(env.baseUrl);
  assert.equal((await adminCli.login(adminUser.username, adminUser.plainPassword)).status, 200);
  const prod = await adminCli.createProduct();
  const policy = await adminCli.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400, max_machines: 2 });

  // reseller: create and list licenses
  const resellerUser = await superAdmin.createUser({ role: 'reseller' });
  const resellerCli = new AdminClient(env.baseUrl);
  assert.equal((await resellerCli.login(resellerUser.username, resellerUser.plainPassword)).status, 200);
  const lic = await resellerCli.createLicense({ product_id: prod.id, policy_id: policy.id });
  assert.ok(lic.id);
  assert.equal((await resellerCli.get('/api/v1/admin/licenses')).status, 200);

  // support: inspect licenses & machines
  const supportUser = await superAdmin.createUser({ role: 'support' });
  const supportCli = new AdminClient(env.baseUrl);
  assert.equal((await supportCli.login(supportUser.username, supportUser.plainPassword)).status, 200);
  assert.equal((await supportCli.get('/api/v1/admin/licenses')).status, 200);
  assert.equal((await supportCli.get('/api/v1/admin/machines')).status, 200);

  // auditor: read & verify audit logs
  const auditorUser = await superAdmin.createUser({ role: 'auditor' });
  const auditorCli = new AdminClient(env.baseUrl);
  assert.equal((await auditorCli.login(auditorUser.username, auditorUser.plainPassword)).status, 200);
  assert.equal((await auditorCli.get('/api/v1/admin/audit-logs')).status, 200);
  const verifyRes = await auditorCli.get('/api/v1/admin/audit-logs/verify');
  assert.equal(verifyRes.status, 200);
  assert.equal(verifyRes.json?.data?.valid ?? verifyRes.json?.valid, true);

  // user: end-user client login with redeemed license
  const endLic = await superAdmin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const endUser = uid('rbac-usr');
  const endPass = `User!Pass#${uid('p')}`;
  const regRes = await client.register({
    product: prod.slug,
    licenseKey: getLicenseKey(endLic),
    username: endUser,
    email: `${endUser}@example.test`,
    password: endPass,
  });
  assert.ok(regRes.status === 201 || regRes.status === 200);
  const cliLogin = await client.login({
    product: prod.slug,
    username: endUser,
    password: endPass,
    fingerprint: makeFingerprint(),
  });
  assert.equal(cliLogin.status, 200);
  assert.equal(cliLogin.json?.valid, true);
});

test('T1-F15-05: Scoped API key (slsk_...) CRUD, scoped RPC validation, rotate, and revoke succeed cleanly', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const created = await admin.createApiKey({
    name: `scoped-rpc-${uid('ak')}`,
    scopes: ['licenses:verify'],
    product_ids: [prod.id],
    allowed_ips: ['127.0.0.1'],
    environment: 'test',
  });
  const key1 = created.key ?? created.apiKey ?? created.token;
  assert.match(key1, /^slsk_(live|test)_[A-Za-z0-9_-]+_[A-Za-z0-9_-]+$/);

  const listRes = await admin.get('/api/v1/admin/api-keys');
  assert.equal(listRes.status, 200);
  assert.equal(listRes.text.includes(key1), false, 'GET /api-keys MUST NEVER expose full secret key');
  assert.ok(getList(listRes).some((k) => k.id === created.id));

  // Use key1
  const v1 = await client.rpcPost('validate', key1, { product: prod.slug, licenseKey });
  assert.equal(v1.status, 200);
  assert.equal(v1.json?.valid, true);
  assert.equal(v1.json?.code, 'VALID');

  // Rotate key1 -> key2
  const rotRes = await admin.post(`/api/v1/admin/api-keys/${encodeURIComponent(created.id)}/rotate`, {});
  assert.equal(rotRes.status, 200);
  const key2 = rotRes.json?.data?.key ?? rotRes.json?.data?.apiKey;
  assert.match(key2, /^slsk_(live|test)_/);
  assert.notEqual(key2, key1);

  const v2 = await client.rpcPost('validate', key2, { product: prod.slug, licenseKey });
  assert.equal(v2.status, 200);
  assert.equal(v2.json?.valid, true);
  assert.equal(v2.json?.code, 'VALID');
  assert.ok(v2.verified?.kid);

  // Revoke rotated key (supports both in-place rotate and new-row rotate patterns)
  const activeKeyId = rotRes.json?.data?.id ?? created.id;
  const delRes = await admin.delete(`/api/v1/admin/api-keys/${encodeURIComponent(activeKeyId)}`);
  assert.ok(delRes.status === 200 || delRes.status === 204, `DELETE /api-keys/${activeKeyId} failed: ${delRes.status} ${delRes.text}`);

  const afterRevoke = await client.rpcPost('validate', key2, { product: prod.slug, licenseKey }, { skipVerify: true });
  assert.equal(afterRevoke.status, 401, `Revoked API key must return 401, got ${afterRevoke.status}`);
});

test('T1-F15-06: Helmet security headers and explicit CORS allowlist reflect cleanly on responses and preflight', async () => {
  const env = getTestEnv();
  const allowedOrigin = `http://127.0.0.1:${env.httpPort}`;

  const res = await rawRequest(env.baseUrl, 'GET', '/health', {
    headers: { origin: allowedOrigin },
  });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-powered-by'), null, 'X-Powered-By must be stripped');
  const csp = res.headers.get('content-security-policy') || '';
  const xfo = res.headers.get('x-frame-options') || '';
  assert.ok(csp.length > 0, 'Expected Content-Security-Policy header');
  assert.ok(xfo.length > 0 || csp.includes('frame-ancestors'), 'Expected clickjacking protection via X-Frame-Options or frame-ancestors');
  assert.equal(res.headers.get('access-control-allow-origin'), allowedOrigin);
  assert.equal(res.headers.get('access-control-allow-credentials'), 'true');

  const preflight = await rawRequest(env.baseUrl, 'OPTIONS', '/api/v1/client/validate', {
    headers: {
      origin: allowedOrigin,
      'access-control-request-method': 'POST',
      'access-control-request-headers': 'content-type,x-request-nonce,x-request-timestamp',
    },
  });
  assert.ok(preflight.status === 204 || preflight.status === 200, `Expected 204/200 preflight, got ${preflight.status}`);
  assert.equal(preflight.headers.get('access-control-allow-origin'), allowedOrigin);
});

// ============================================================================
// F16: Standard Webhooks, Proxy Webhooks & SSRF Hardening (6 tests)
// ============================================================================

test('T1-F16-01: Outbound webhook CRUD returns whsec_ secret on creation and masks secret on subsequent GET', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const receiver = await startWebhookReceiver({ port: env.webhookAllowPort });
  let webhookId = null;
  try {
    const prod = await admin.createProduct();
    const createRes = await admin.post('/api/v1/admin/webhooks', {
      name: `wh-crud-${uid('wh')}`,
      product_id: prod.id,
      mode: 'outbound_event',
      url: `${receiver.url}/crud-hook`,
      events: ['license.created', 'license.revoked'],
    });
    assert.ok(createRes.status === 201 || createRes.status === 200, `Webhook create failed: ${createRes.status} ${createRes.text}`);
    const wh = createRes.json.data;
    assert.ok(wh?.id);
    webhookId = wh.id;
    assert.equal(typeof wh.secret, 'string');
    assert.ok(wh.secret.startsWith('whsec_'), `Expected whsec_ secret prefix, got ${wh.secret}`);

    const getRes = await admin.get(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}`);
    assert.equal(getRes.status, 200);
    assert.equal(getRes.text.includes(wh.secret), false, 'GET /webhooks/:id MUST mask/omit raw whsec_ secret');

    const patchRes = await admin.patch(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}`, {
      name: 'Updated Webhook Name',
      events: ['license.revoked'],
    });
    assert.equal(patchRes.status, 200);

    const delRes = await admin.delete(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}`);
    assert.ok(delRes.status === 200 || delRes.status === 204);
    webhookId = null;
  } finally {
    try {
      if (webhookId) {
        await admin.delete(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}`);
      }
    } finally {
      await receiver.close();
    }
  }
});

test('T1-F16-02: License lifecycle event delivers Standard Webhooks payload verified via HMAC-SHA256', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const receiver = await startWebhookReceiver({ port: env.webhookAllowPort });
  let webhookId = null;
  try {
    const prod = await admin.createProduct();
    const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
    const route = `/events-${uid('ev')}`;

    const createRes = await admin.post('/api/v1/admin/webhooks', {
      name: `wh-ev-${uid('wh')}`,
      product_id: prod.id,
      mode: 'outbound_event',
      url: `${receiver.url}${route}`,
      events: ['license.revoked', 'license.created'],
    });
    assert.ok(createRes.status === 201 || createRes.status === 200);
    webhookId = createRes.json.data.id;
    const secret = createRes.json.data.secret;
    assert.ok(secret.startsWith('whsec_'));

    const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
    const revRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/revoke`, {
      reason: 'webhook-trigger-test',
    });
    assert.equal(revRes.status, 200, `License revoke failed: ${revRes.status} ${revRes.text}`);

    const hit = await receiver.waitForDelivery((e) => e.url.startsWith(route) && e.text.includes(lic.id), 10_000);
    assert.equal(hit.method, 'POST');
    assert.ok(hit.json && typeof hit.json === 'object', `Expected JSON webhook payload, got: ${hit.text}`);
    const evType = hit.json.type ?? hit.json.event ?? hit.json.event_type;
    assert.ok(
      ['license.created', 'license.revoked'].includes(evType),
      `Expected license.created or license.revoked webhook event, got: ${hit.text}`,
    );
    assert.ok(hit.text.includes(lic.id), `Expected webhook payload to reference license ${lic.id}, got: ${hit.text}`);
    const msgId = hit.headers['webhook-id'];
    const ts = hit.headers['webhook-timestamp'];
    const sig = hit.headers['webhook-signature'];
    assert.ok(typeof msgId === 'string' && msgId.startsWith('msg_'), `Expected msg_ webhook-id, got ${msgId}`);
    assert.match(String(ts || ''), /^\d+$/, `Expected Unix seconds webhook-timestamp, got ${ts}`);
    assert.ok(typeof sig === 'string' && sig.startsWith('v1,'), `Expected v1, webhook-signature, got ${sig}`);

    const check = verifyStandardWebhook({
      secret,
      id: msgId,
      timestamp: ts,
      signatureHeader: sig,
      rawBody: hit.rawBody,
    });
    assert.equal(check.valid, true, 'Standard Webhooks HMAC-SHA256 verification failed');
    assert.equal(check.matchedCount, 1);
  } finally {
    try {
      if (webhookId) await admin.delete(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}`);
    } finally {
      await receiver.close();
    }
  }
});

test('T1-F16-03: Zero-downtime rotate-secret emits dual v1,<new> v1,<old> signatures verifiable against both secrets', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const receiver = await startWebhookReceiver({ port: env.webhookAllowPort });
  let webhookId = null;
  try {
    const prod = await admin.createProduct();
    const route = `/rotate-${uid('rot')}`;
    const createRes = await admin.post('/api/v1/admin/webhooks', {
      name: `wh-rot-${uid('wh')}`,
      product_id: prod.id,
      mode: 'outbound_event',
      url: `${receiver.url}${route}`,
      events: ['license.created'],
    });
    assert.ok(createRes.status === 201 || createRes.status === 200);
    webhookId = createRes.json.data.id;
    const oldSecret = createRes.json.data.secret;

    const rotRes = await admin.post(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}/rotate-secret`, {});
    assert.equal(rotRes.status, 200, `Webhook secret rotation failed: ${rotRes.status} ${rotRes.text}`);
    const newSecret = rotRes.json?.data?.secret;
    assert.ok(typeof newSecret === 'string' && newSecret.startsWith('whsec_'));
    assert.notEqual(newSecret, oldSecret);

    const testRes = await admin.post(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}/test`, {});
    assert.equal(testRes.status, 200);

    const hit = await receiver.waitForDelivery((e) => e.url.startsWith(route), 10_000);
    const sigHeader = hit.headers['webhook-signature'];
    const common = {
      id: hit.headers['webhook-id'],
      timestamp: hit.headers['webhook-timestamp'],
      signatureHeader: sigHeader,
      rawBody: hit.rawBody,
    };

    const verifyNew = verifyStandardWebhook({ secret: newSecret, ...common });
    const verifyOld = verifyStandardWebhook({ secret: oldSecret, ...common });
    assert.ok(verifyNew.signatures.length >= 2, `Expected dual signatures in header, got: ${sigHeader}`);
    assert.equal(verifyNew.valid, true, 'New secret must validate rotated webhook signature');
    assert.equal(verifyOld.valid, true, 'Old secret must remain valid during rotation overlap window');
  } finally {
    try {
      if (webhookId) await admin.delete(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}`);
    } finally {
      await receiver.close();
    }
  }
});

test('T1-F16-04: POST /webhooks/:id/test records delivery log and POST /webhook-deliveries/:deliveryId/replay re-delivers', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const receiver = await startWebhookReceiver({ port: env.webhookAllowPort });
  let webhookId = null;
  try {
    const prod = await admin.createProduct();
    const route = `/replay-${uid('rp')}`;
    const createRes = await admin.post('/api/v1/admin/webhooks', {
      name: `wh-replay-${uid('wh')}`,
      product_id: prod.id,
      mode: 'outbound_event',
      url: `${receiver.url}${route}`,
      events: ['license.created'],
    });
    assert.ok(createRes.status === 201 || createRes.status === 200);
    webhookId = createRes.json.data.id;
    const secret = createRes.json.data.secret;

    const testRes = await admin.post(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}/test`, {});
    assert.equal(testRes.status, 200);

    const hit1 = await receiver.waitForDelivery((e) => e.url.startsWith(route), 10_000);
    assert.equal(
      verifyStandardWebhook({
        secret,
        id: hit1.headers['webhook-id'],
        timestamp: hit1.headers['webhook-timestamp'],
        signatureHeader: hit1.headers['webhook-signature'],
        rawBody: hit1.rawBody,
      }).valid,
      true,
    );

    let delivery = null;
    for (let i = 0; i < 15; i += 1) {
      const delivRes = await admin.get(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}/deliveries`);
      assert.equal(delivRes.status, 200);
      delivery = getList(delivRes).find((d) => d.status === 'delivered' && d.http_status === 200);
      if (delivery) break;
      await sleep(150);
    }
    assert.ok(delivery, 'Expected delivered record in webhook_deliveries');

    receiver.clear();
    const replayRes = await admin.post(`/api/v1/admin/webhook-deliveries/${encodeURIComponent(delivery.id)}/replay`, {});
    assert.equal(replayRes.status, 200, `Webhook replay failed: ${replayRes.status} ${replayRes.text}`);

    const hit2 = await receiver.waitForDelivery((e) => e.url.startsWith(route), 10_000);
    assert.equal(
      verifyStandardWebhook({
        secret,
        id: hit2.headers['webhook-id'],
        timestamp: hit2.headers['webhook-timestamp'],
        signatureHeader: hit2.headers['webhook-signature'],
        rawBody: hit2.rawBody,
      }).valid,
      true,
    );
  } finally {
    try {
      if (webhookId) await admin.delete(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}`);
    } finally {
      await receiver.close();
    }
  }
});

test('T1-F16-05: client_proxy webhook injects server-side secret header to upstream without leaking it to client', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);
  const receiver = await startWebhookReceiver({ port: env.webhookAllowPort });
  let webhookId = null;
  try {
    const prod = await admin.createProduct();
    const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL', max_machines: 2 });
    const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
    const licenseKey = getLicenseKey(lic);

    const upstreamSecret = `upstream_hidden_api_token_${uid('px')}`;
    const route = `/proxy-${uid('px')}`;
    receiver.setMode({
      type: 'status',
      status: 200,
      body: { upstreamAck: true, greeting: 'from-third-party' },
    });

    const createRes = await admin.post('/api/v1/admin/webhooks', {
      name: `wh-proxy-${uid('wh')}`,
      product_id: prod.id,
      mode: 'client_proxy',
      url: `${receiver.url}${route}`,
      headers: { 'X-Upstream-Secret': upstreamSecret },
    });
    assert.ok(createRes.status === 201 || createRes.status === 200, `Proxy webhook create failed: ${createRes.status} ${createRes.text}`);
    webhookId = createRes.json.data.id;

    const actRes = await client.activate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
    assert.equal(actRes.status, 200);
    const leaseToken = getLeaseToken(actRes);

    const proxyRes = await client.proxyWebhook(webhookId, {
      leaseToken,
      payload: { action: 'ping', seq: 1 },
    });
    assert.equal(proxyRes.status, 200, `Proxy webhook call failed: ${proxyRes.status} ${proxyRes.text}`);
    assert.equal(proxyRes.json?.valid, true);
    assert.ok(proxyRes.verified?.kid, 'Client proxy response must be Ed25519 signed');
    assert.equal(
      proxyRes.text.includes(upstreamSecret),
      false,
      'Server-stored upstream secret header MUST NEVER leak back to client',
    );
    const proxiedBody = proxyRes.json?.data?.body ?? proxyRes.json?.data?.response ?? proxyRes.json?.data;
    const proxiedStr = typeof proxiedBody === 'string' ? proxiedBody : JSON.stringify(proxiedBody ?? '');
    assert.ok(
      proxiedStr.includes('from-third-party') && proxiedStr.includes('upstreamAck'),
      `Expected client proxy response to forward upstream body, got: ${proxyRes.text}`,
    );

    const hit = await receiver.waitForDelivery((e) => e.url.startsWith(route), 5_000);
    assert.equal(hit.headers['x-upstream-secret'], upstreamSecret, 'Upstream receiver must receive injected secret header');
    assert.ok(hit.json && typeof hit.json === 'object', `Expected JSON payload forwarded to upstream, got: ${hit.text}`);
    const forwardedPayload = hit.json.payload ?? hit.json;
    assert.equal(forwardedPayload.action, 'ping', `Expected upstream payload.action === 'ping', got: ${hit.text}`);
    assert.equal(forwardedPayload.seq, 1, `Expected upstream payload.seq === 1, got: ${hit.text}`);
  } finally {
    try {
      if (webhookId) await admin.delete(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}`);
    } finally {
      await receiver.close();
    }
  }
});

test('T1-F16-06: Failing 500 webhook receiver records retry/backoff state in webhook_deliveries and recovers on replay', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const receiver = await startWebhookReceiver({ port: env.webhookAllowPort });
  let webhookId = null;
  try {
    const prod = await admin.createProduct();
    const route = `/fail500-${uid('f5')}`;
    receiver.setStatus(500, { error: 'simulated upstream outage' });

    const createRes = await admin.post('/api/v1/admin/webhooks', {
      name: `wh-retry-${uid('wh')}`,
      product_id: prod.id,
      mode: 'outbound_event',
      url: `${receiver.url}${route}`,
      events: ['license.created'],
    });
    assert.ok(createRes.status === 201 || createRes.status === 200);
    webhookId = createRes.json.data.id;

    const testRes = await admin.post(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}/test`, {});
    assert.ok(
      testRes.status === 200 || testRes.status === 202,
      `POST /webhooks/:id/test failed unexpectedly: ${testRes.status} ${testRes.text}`,
    );
    await receiver.waitForDelivery((e) => e.url.startsWith(route), 10_000);

    let failedDelivery = null;
    for (let i = 0; i < 15; i += 1) {
      const delivRes = await admin.get(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}/deliveries`);
      assert.equal(delivRes.status, 200);
      failedDelivery = getList(delivRes).find(
        (d) => Number(d.http_status ?? d.httpStatus) === 500 && Number(d.attempt) >= 1,
      );
      if (failedDelivery) break;
      await sleep(150);
    }
    assert.ok(failedDelivery, 'Expected recorded 500 delivery attempt in webhook_deliveries');
    assert.ok(
      ['retrying', 'failed', 'dead_letter'].includes(failedDelivery.status),
      `Unexpected status for 500 delivery: ${failedDelivery.status}`,
    );
    if (failedDelivery.status === 'retrying') {
      assert.ok(
        failedDelivery.next_retry_at ?? failedDelivery.nextRetryAt,
        'Retrying delivery must schedule next_retry_at',
      );
    }

    // Recover receiver and replay delivery cleanly
    receiver.setStatus(200, { received: true });
    receiver.clear();
    const replayRes = await admin.post(
      `/api/v1/admin/webhook-deliveries/${encodeURIComponent(failedDelivery.id)}/replay`,
      {},
    );
    assert.equal(replayRes.status, 200);
    await receiver.waitForDelivery((e) => e.url.startsWith(route), 10_000);

    let recovered = null;
    for (let i = 0; i < 15; i += 1) {
      const delivRes = await admin.get(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}/deliveries`);
      assert.equal(delivRes.status, 200, `GET /deliveries failed: ${delivRes.status} ${delivRes.text}`);
      recovered = getList(delivRes).find((d) => d.status === 'delivered' && Number(d.http_status ?? d.httpStatus) === 200);
      if (recovered) break;
      await sleep(150);
    }
    assert.ok(recovered, 'Replayed delivery should succeed with status=delivered and http_status=200');
  } finally {
    try {
      if (webhookId) await admin.delete(`/api/v1/admin/webhooks/${encodeURIComponent(webhookId)}`);
    } finally {
      await receiver.close();
    }
  }
});
