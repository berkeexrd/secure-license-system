import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { getTestEnv, uid, uniquePrefix, sleep } from '../lib/env.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import { generateTotp, parseOtpauthUri, randomNonce, verifySignedResponse } from '../lib/crypto.mjs';

function pick(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

async function waitSafeTotpWindow(minRemainingMs = 2_500) {
  const now = Date.now();
  const remainingMs = 30_000 - (now % 30_000);
  if (remainingMs < minRemainingMs) {
    await sleep(remainingMs + 300);
  }
  const ts = Date.now();
  return { ts, step: Math.floor(ts / 30_000) };
}

function pickWrongTotpCode(secret, nowMs = Date.now()) {
  const forbidden = new Set([
    generateTotp(secret, nowMs - 30_000),
    generateTotp(secret, nowMs),
    generateTotp(secret, nowMs + 30_000),
  ]);
  for (const candidate of ['000000', '999999', '123456', '654321']) {
    if (!forbidden.has(candidate)) return candidate;
  }
  return String((Number(generateTotp(secret, nowMs)) + 123_457) % 1_000_000).padStart(6, '0');
}

test('T4-08: Admin RBAC matrix (6 roles), TOTP 2FA enrollment/backup-code/disable, password-change revocation & scoped API keys', async (t) => {
  const env = getTestEnv();
  const superAdmin = new AdminClient(env.baseUrl);
  const client = new ClientApi(env.baseUrl);

  const superLogin = await superAdmin.login(env.admin.username, env.admin.password);
  assert.strictEqual(superLogin.status, 200, `super_admin login failed: ${superLogin.text}`);
  await client.fetchJwks(true);

  const prodA = await superAdmin.createProduct({ description: 'RBAC & API Key Product A' });
  const prodB = await superAdmin.createProduct({ description: 'RBAC & API Key Product B' });
  const polA = await superAdmin.createPolicy(prodA.id, { name: `PolA-${uid('p')}` });
  const polB = await superAdmin.createPolicy(prodB.id, { name: `PolB-${uid('p')}` });

  const adminUser = await superAdmin.createUser({ role: 'admin' });
  const resellerUser = await superAdmin.createUser({ role: 'reseller' });
  const supportUser = await superAdmin.createUser({ role: 'support' });
  const auditorUser = await superAdmin.createUser({ role: 'auditor' });
  const endUser = await superAdmin.createUser({ role: 'user' });

  await t.test('Part A: Full RBAC matrix across super_admin, admin, reseller, support, auditor & user', async () => {
    // role: user cannot log in to admin plane (uniform 401)
    const userClient = new AdminClient(env.baseUrl);
    const userLogin = await userClient.login(endUser.username, endUser.plainPassword);
    assert.strictEqual(userLogin.status, 401, `role:user admin login must fail 401, got ${userLogin.status}`);

    // role: auditor -> read-only audit/licenses allowed; mutations denied 403
    const auditorClient = new AdminClient(env.baseUrl);
    assert.strictEqual((await auditorClient.login(auditorUser.username, auditorUser.plainPassword)).status, 200);
    assert.strictEqual((await auditorClient.get('/api/v1/admin/audit-logs')).status, 200);
    assert.strictEqual((await auditorClient.get('/api/v1/admin/audit-logs/verify')).status, 200);
    assert.strictEqual((await auditorClient.get('/api/v1/admin/licenses')).status, 200);
    assert.strictEqual(
      (await auditorClient.post('/api/v1/admin/products', { slug: uid('aud'), name: 'Aud', key_prefix: uniquePrefix() })).status,
      403,
      'auditor must be denied POST /admin/products',
    );
    assert.strictEqual(
      (await auditorClient.post('/api/v1/admin/licenses', { product_id: prodA.id, policy_id: polA.id })).status,
      403,
      'auditor must be denied POST /admin/licenses',
    );
    assert.strictEqual(
      (await auditorClient.delete(`/api/v1/admin/users/${encodeURIComponent(endUser.id)}`)).status,
      403,
      'auditor must be denied DELETE /admin/users',
    );
    assert.strictEqual(
      (await auditorClient.patch('/api/v1/admin/settings', { settings: { test_key: '1' } })).status,
      403,
      'auditor must be denied PATCH /admin/settings',
    );

    // role: support -> read licenses/machines/users allowed; destructive/system actions denied 403
    const supportClient = new AdminClient(env.baseUrl);
    assert.strictEqual((await supportClient.login(supportUser.username, supportUser.plainPassword)).status, 200);
    assert.strictEqual((await supportClient.get('/api/v1/admin/licenses')).status, 200);
    assert.strictEqual((await supportClient.get('/api/v1/admin/machines')).status, 200);
    assert.strictEqual((await supportClient.get('/api/v1/admin/users')).status, 200);
    assert.strictEqual(
      (await supportClient.delete(`/api/v1/admin/products/${encodeURIComponent(prodA.id)}`)).status,
      403,
      'support must be denied DELETE /admin/products',
    );
    assert.strictEqual(
      (await supportClient.post('/api/v1/admin/signing-keys/rotate', {})).status,
      403,
      'support must be denied signing key rotation',
    );
    assert.strictEqual(
      (await supportClient.patch('/api/v1/admin/settings', { settings: { test_key: '2' } })).status,
      403,
      'support must be denied PATCH /admin/settings',
    );

    // role: reseller -> can read & issue licenses; denied system-critical mutations 403
    const resellerClient = new AdminClient(env.baseUrl);
    assert.strictEqual((await resellerClient.login(resellerUser.username, resellerUser.plainPassword)).status, 200);
    assert.strictEqual((await resellerClient.get('/api/v1/admin/licenses')).status, 200);
    const resellerLicRes = await resellerClient.post('/api/v1/admin/licenses', {
      product_id: prodA.id,
      policy_id: polA.id,
    });
    assert.ok(
      resellerLicRes.status === 200 || resellerLicRes.status === 201,
      `reseller must be allowed to issue licenses, got ${resellerLicRes.status} ${resellerLicRes.text}`,
    );
    assert.strictEqual(
      (await resellerClient.post('/api/v1/admin/signing-keys/rotate', {})).status,
      403,
      'reseller must be denied signing key rotation',
    );
    assert.strictEqual(
      (await resellerClient.delete(`/api/v1/admin/users/${encodeURIComponent(endUser.id)}`)).status,
      403,
      'reseller must be denied deleting users',
    );
    assert.strictEqual(
      (await resellerClient.patch('/api/v1/admin/settings', { settings: { test_key: '3' } })).status,
      403,
      'reseller must be denied PATCH /admin/settings',
    );

    // role: admin -> manages products & licenses
    const adminClient = new AdminClient(env.baseUrl);
    assert.strictEqual((await adminClient.login(adminUser.username, adminUser.plainPassword)).status, 200);
    const adminProdRes = await adminClient.post('/api/v1/admin/products', {
      slug: uid('admprod'),
      name: 'Admin Created Product',
      key_prefix: uniquePrefix(),
    });
    assert.ok(adminProdRes.status === 200 || adminProdRes.status === 201, `admin create product failed: ${adminProdRes.status}`);

    // role: super_admin -> full access including settings & signing-keys
    assert.strictEqual((await superAdmin.get('/api/v1/admin/settings')).status, 200);
    assert.strictEqual((await superAdmin.get('/api/v1/admin/signing-keys')).status, 200);
  });

  await t.test('Part B: TOTP 2FA full lifecycle (setup, enable, requiresTotp, regen cookie, single-use backup code, disable)', async () => {
    const actor = new AdminClient(env.baseUrl);
    assert.strictEqual((await actor.login(adminUser.username, adminUser.plainPassword)).status, 200);

    // 1. Setup TOTP
    const setupRes = await actor.post('/api/v1/admin/auth/totp/setup', {});
    assert.strictEqual(setupRes.status, 200, `totp/setup failed: ${setupRes.status} ${setupRes.text}`);
    const setupData = setupRes.json?.data ?? setupRes.json;
    const otpauthUri = pick(setupData, 'otpauthUri', 'otpauth_uri', 'uri');
    assert.ok(typeof otpauthUri === 'string' && otpauthUri.startsWith('otpauth://totp/'), `invalid otpauth URI: ${otpauthUri}`);
    const parsedUri = parseOtpauthUri(otpauthUri);
    const secret = pick(setupData, 'secret') ?? parsedUri.secret;
    assert.strictEqual(secret.replace(/\s+/g, '').toUpperCase(), parsedUri.secret.toUpperCase(), 'setup secret must match otpauth URI secret');

    // 2. Enable TOTP & capture backup codes
    const enableWin = await waitSafeTotpWindow(2_500);
    const enableCode = generateTotp(secret, enableWin.ts);
    const enableRes = await actor.post('/api/v1/admin/auth/totp/enable', { code: enableCode });
    assert.strictEqual(enableRes.status, 200, `totp/enable failed: ${enableRes.status} ${enableRes.text}`);
    const enableData = enableRes.json?.data ?? enableRes.json;
    const backupCodes = pick(enableData, 'backupCodes', 'backup_codes');
    assert.ok(Array.isArray(backupCodes) && backupCodes.length >= 4, `expected >= 4 backup codes, got ${JSON.stringify(backupCodes)}`);

    // 3. Logout & re-login -> requiresTotp & protected routes blocked pre-verify
    assert.strictEqual((await actor.logout()).status, 200);
    const login2 = await actor.login(adminUser.username, adminUser.plainPassword);
    assert.strictEqual(login2.status, 200, `2FA login step 1 failed: ${login2.status} ${login2.text}`);
    const reqTotp = pick(login2.json?.data ?? login2.json, 'requiresTotp', 'requires_totp');
    assert.strictEqual(reqTotp, true, 'login with TOTP enabled must return requiresTotp: true');

    let preVerifyCookie = actor.getCookieHeader();
    const blockedBeforeVerify = await actor.get('/api/v1/admin/products');
    assert.ok(
      blockedBeforeVerify.status === 401 || blockedBeforeVerify.status === 403,
      `protected route BEFORE TOTP verify must be denied 401/403, got ${blockedBeforeVerify.status}`,
    );

    // 4. Wrong TOTP code rejected (distinct from prev, current, and next 30s steps)
    const wrongCode = pickWrongTotpCode(secret);
    const badVerify = await actor.verifyTotp(wrongCode);
    assert.ok(
      badVerify.status === 400 || badVerify.status === 401,
      `wrong TOTP code must fail 400/401, got ${badVerify.status}`,
    );

    // 5. Valid TOTP completes login & regenerates session cookie
    let verifyWin = await waitSafeTotpWindow(2_500);
    let goodVerify = await actor.verifyTotp(generateTotp(secret, verifyWin.ts));
    if (goodVerify.status !== 200 && verifyWin.step === enableWin.step) {
      // Server enforces RFC 6238 §5.2 single-use per 30s step; advance cleanly into next window
      const waitMs = (enableWin.step + 1) * 30_000 - Date.now() + 300;
      if (waitMs > 0) await sleep(waitMs);
      const relogin = await actor.login(adminUser.username, adminUser.plainPassword);
      assert.strictEqual(relogin.status, 200, `2FA re-login for next TOTP step failed: ${relogin.status} ${relogin.text}`);
      preVerifyCookie = actor.getCookieHeader();
      verifyWin = await waitSafeTotpWindow(2_500);
      goodVerify = await actor.verifyTotp(generateTotp(secret, verifyWin.ts));
    }
    assert.strictEqual(goodVerify.status, 200, `valid TOTP verify failed: ${goodVerify.status} ${goodVerify.text}`);
    const lastUsedTotpStep = verifyWin.step;
    const postVerifyCookie = actor.getCookieHeader();
    assert.ok(postVerifyCookie.length > 0, 'verified 2FA session must set cookie');
    assert.notStrictEqual(postVerifyCookie, preVerifyCookie, '2FA verification MUST regenerate session cookie');
    const sessRes = await actor.session();
    assert.strictEqual(sessRes.status, 200);
    assert.ok(actor.csrfToken, 'verified session must issue CSRF token');
    assert.strictEqual((await actor.get('/api/v1/admin/products')).status, 200);

    // 6. Backup code #1 succeeds once
    assert.strictEqual((await actor.logout()).status, 200);
    assert.strictEqual((await actor.login(adminUser.username, adminUser.plainPassword)).status, 200);
    const backupOk = await actor.verifyTotp(backupCodes[0]);
    assert.strictEqual(backupOk.status, 200, `first use of backup code #1 must succeed, got ${backupOk.status} ${backupOk.text}`);
    assert.strictEqual((await actor.session()).status, 200, 'session refresh after backup code #1 must return 200');
    assert.ok(actor.csrfToken, 'session after backup code #1 must refresh CSRF token');
    assert.strictEqual((await actor.get('/api/v1/admin/products')).status, 200);

    // 7. Reusing backup code #1 MUST fail
    assert.strictEqual((await actor.logout()).status, 200);
    assert.strictEqual((await actor.login(adminUser.username, adminUser.plainPassword)).status, 200);
    const backupReuse = await actor.verifyTotp(backupCodes[0]);
    assert.ok(
      backupReuse.status === 400 || backupReuse.status === 401,
      `reusing consumed backup code #1 MUST fail 400/401, got ${backupReuse.status}`,
    );

    // Complete login via backup code #2 so we can disable 2FA cleanly
    const backup2Ok = await actor.verifyTotp(backupCodes[1]);
    assert.strictEqual(backup2Ok.status, 200, `backup code #2 login failed: ${backup2Ok.status}`);
    assert.strictEqual((await actor.session()).status, 200, 'session refresh after backup code #2 must return 200');
    assert.ok(actor.csrfToken, 'session after backup code #2 must refresh CSRF token');

    // 8. Disable 2FA & confirm direct login restored
    let disableWin = await waitSafeTotpWindow(2_500);
    let disableRes = await actor.post('/api/v1/admin/auth/totp/disable', {
      password: adminUser.plainPassword,
      code: generateTotp(secret, disableWin.ts),
    });
    if (disableRes.status !== 200 && disableWin.step === lastUsedTotpStep) {
      const waitMs = (lastUsedTotpStep + 1) * 30_000 - Date.now() + 300;
      if (waitMs > 0) await sleep(waitMs);
      disableWin = await waitSafeTotpWindow(2_500);
      disableRes = await actor.post('/api/v1/admin/auth/totp/disable', {
        password: adminUser.plainPassword,
        code: generateTotp(secret, disableWin.ts),
      });
    }
    assert.strictEqual(disableRes.status, 200, `totp/disable failed: ${disableRes.status} ${disableRes.text}`);

    assert.strictEqual((await actor.logout()).status, 200);
    const directLogin = await actor.login(adminUser.username, adminUser.plainPassword);
    assert.strictEqual(directLogin.status, 200);
    assert.notStrictEqual(
      pick(directLogin.json?.data ?? directLogin.json, 'requiresTotp', 'requires_totp'),
      true,
      'after disabling 2FA, login must succeed directly without requiresTotp',
    );
    assert.strictEqual((await actor.get('/api/v1/admin/products')).status, 200);
  });

  await t.test('Part C: Password change rejects weak password (400) & revokes independent session immediately (401)', async () => {
    const clientA = new AdminClient(env.baseUrl);
    const clientB = new AdminClient(env.baseUrl);

    assert.strictEqual((await clientA.login(adminUser.username, adminUser.plainPassword)).status, 200);
    assert.strictEqual((await clientB.login(adminUser.username, adminUser.plainPassword)).status, 200);
    assert.strictEqual((await clientB.session()).status, 200);

    // Weak password rejected 400
    const weakRes = await clientA.post('/api/v1/admin/auth/change-password', {
      currentPassword: adminUser.plainPassword,
      newPassword: '123',
    });
    assert.strictEqual(weakRes.status, 400, `weak password change MUST return 400, got ${weakRes.status}`);

    // Strong password succeeds
    const newPassword = `New!Adm#${crypto.randomBytes(10).toString('base64url')}9zK`;
    const okRes = await clientA.post('/api/v1/admin/auth/change-password', {
      currentPassword: adminUser.plainPassword,
      newPassword,
    });
    assert.strictEqual(okRes.status, 200, `strong password change failed: ${okRes.status} ${okRes.text}`);

    // Independent session clientB MUST immediately get 401
    const bSess = await clientB.session();
    assert.strictEqual(bSess.status, 401, `clientB session MUST be revoked (401) after password change, got ${bSess.status}`);
    const bProds = await clientB.get('/api/v1/admin/products');
    assert.strictEqual(bProds.status, 401, `clientB protected route MUST return 401 after password change, got ${bProds.status}`);

    // Old password rejected, new password accepted
    assert.strictEqual((await new AdminClient(env.baseUrl).login(adminUser.username, adminUser.plainPassword)).status, 401);
    assert.strictEqual((await new AdminClient(env.baseUrl).login(adminUser.username, newPassword)).status, 200);
  });

  await t.test('Part D: Scoped API key create, product/admin scope enforcement, rotate & revoke', async () => {
    const licA = await superAdmin.createLicense({ product_id: prodA.id, policy_id: polA.id });
    const licB = await superAdmin.createLicense({ product_id: prodB.id, policy_id: polB.id });
    const keyA = pick(licA, 'key', 'licenseKey', 'license_key');
    const keyB = pick(licB, 'key', 'licenseKey', 'license_key');

    const createdKey = await superAdmin.createApiKey({
      name: `ScopedRpc-${uid('ak')}`,
      environment: 'test',
      scopes: ['licenses:verify'],
      product_ids: [prodA.id],
    });
    const apiKeyId = pick(createdKey, 'id');
    const rawKeyV1 = pick(createdKey, 'key', 'apiKey', 'rawKey', 'token', 'secret');
    assert.ok(apiKeyId, 'API key creation must return id');
    assert.match(String(rawKeyV1), /^slsk_(live|test)_[A-Za-z0-9_-]+_[A-Za-z0-9_-]+$/, `unexpected API key format: ${rawKeyV1}`);

    // GET /admin/api-keys NEVER exposes raw key
    const listRes = await superAdmin.get('/api/v1/admin/api-keys');
    assert.strictEqual(listRes.status, 200);
    assert.ok(!listRes.text.includes(rawKeyV1), 'raw API key secret MUST NEVER appear in GET /admin/api-keys');

    // Allowed product RPC validate -> 200 VALID (Ed25519 verified)
    const rpcOk = await client.rpcPost('validate', rawKeyV1, {
      product: prodA.slug,
      licenseKey: keyA,
    });
    assert.strictEqual(rpcOk.status, 200, `scoped RPC validate failed: ${rpcOk.status} ${rpcOk.text}`);
    assert.strictEqual(rpcOk.json?.valid, true);
    assert.strictEqual(rpcOk.json?.code, 'VALID');
    assert.ok(rpcOk.verified?.kid, 'RPC validate response must be Ed25519 verified');

    // Disallowed admin route -> 403
    const apiAdminClient = new AdminClient(env.baseUrl, { apiKey: rawKeyV1 });
    const deniedAdmin = await apiAdminClient.get('/api/v1/admin/users');
    assert.strictEqual(deniedAdmin.status, 403, `licenses:verify API key MUST be denied /admin/users (403), got ${deniedAdmin.status}`);

    // Disallowed productB -> 403 (middleware) or signed RPC 200 valid:false PRODUCT_SCOPE_MISMATCH
    const prodBNonce = randomNonce(24);
    const deniedProdB = await client.rpcPost(
      'validate',
      rawKeyV1,
      { product: prodB.slug, licenseKey: keyB },
      { nonce: prodBNonce, skipVerify: true },
    );
    assert.ok(
      deniedProdB.status === 403 || (deniedProdB.status === 200 && deniedProdB.json?.valid === false),
      `API key restricted to prodA MUST reject prodB, got ${deniedProdB.status} ${deniedProdB.text}`,
    );
    if (deniedProdB.status === 200 || deniedProdB.headers.get('x-license-signature')) {
      const verifiedProdB = verifySignedResponse({
        method: 'POST',
        pathAndQuery: deniedProdB.pathAndQuery,
        host: deniedProdB.host,
        status: deniedProdB.status,
        headers: deniedProdB.headers,
        rawBody: deniedProdB.rawBody,
        expectedNonce: prodBNonce,
        jwks: await client.fetchJwks(),
        allowSkewMs: client.allowSkewMs,
      });
      assert.ok(verifiedProdB?.kid, 'signed prodB rejection must verify cleanly against JWKS');
    }

    // Rotate -> old key immediately 401, new key 200 VALID
    const rotRes = await superAdmin.post(`/api/v1/admin/api-keys/${encodeURIComponent(apiKeyId)}/rotate`, {});
    assert.strictEqual(rotRes.status, 200, `API key rotate failed: ${rotRes.status} ${rotRes.text}`);
    const rotData = rotRes.json?.data ?? rotRes.json;
    const activeKeyId = pick(rotData, 'id') ?? pick(rotData?.apiKey, 'id') ?? apiKeyId;
    const rawKeyV2 = pick(rotData, 'key', 'apiKey', 'rawKey', 'token', 'secret');
    assert.ok(typeof rawKeyV2 === 'string' && rawKeyV2 !== rawKeyV1, 'rotate must return distinct new API key');
    assert.match(rawKeyV2, /^slsk_(live|test)_[A-Za-z0-9_-]+_[A-Za-z0-9_-]+$/, `unexpected rotated API key format: ${rawKeyV2}`);

    const oldAfterRot = await client.rpcPost(
      'validate',
      rawKeyV1,
      { product: prodA.slug, licenseKey: keyA },
      { skipVerify: true },
    );
    assert.strictEqual(oldAfterRot.status, 401, `old API key MUST fail 401 immediately after rotation, got ${oldAfterRot.status}`);

    const newAfterRot = await client.rpcPost('validate', rawKeyV2, {
      product: prodA.slug,
      licenseKey: keyA,
    });
    assert.strictEqual(newAfterRot.status, 200);
    assert.strictEqual(newAfterRot.json?.valid, true);
    assert.strictEqual(newAfterRot.json?.code, 'VALID');
    assert.ok(newAfterRot.verified?.kid);

    // Revoke -> new key immediately 401
    const revokeRes = await superAdmin.delete(`/api/v1/admin/api-keys/${encodeURIComponent(activeKeyId)}`);
    assert.ok(
      revokeRes.status === 200 || revokeRes.status === 204,
      `API key revoke failed: ${revokeRes.status} ${revokeRes.text}`,
    );

    const afterRevoke = await client.rpcPost(
      'validate',
      rawKeyV2,
      { product: prodA.slug, licenseKey: keyA },
      { skipVerify: true },
    );
    assert.strictEqual(afterRevoke.status, 401, `revoked API key MUST fail 401 immediately, got ${afterRevoke.status}`);
  });
});
