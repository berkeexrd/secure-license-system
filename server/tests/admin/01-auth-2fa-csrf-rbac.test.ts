import { afterEach, describe, expect, it } from 'vitest';
import { generateTotp } from '@sls/core';
import {
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
} from '../helpers/test-server.js';
import {
  adminRequest,
  createStaffUser,
  extractSessionCookie,
  extractSetCookieHeader,
  loginAdmin,
  STRONG_TEST_PASSWORD,
} from './admin-test-helpers.js';

describe('M3 Admin Auth, 2FA, CSRF, RBAC & Scoped API Keys', () => {
  const servers: TestServerHandle[] = [];

  async function spawn(): Promise<TestServerHandle> {
    const s = await createTestServer({ tlsEnabled: false });
    servers.push(s);
    return s;
  }

  afterEach(async () => {
    while (servers.length > 0) {
      await servers.pop()!.cleanup();
    }
  });

  it('enforces uniform anti-enumeration 401 on login, atomic lockout, cookie security, and deterministic CSRF', async () => {
    const srv = await spawn();
    const superAdmin = await createStaffUser(srv.core, {
      username: 'rootadmin',
      role: 'super_admin',
    });
    const bannedAdmin = await createStaffUser(srv.core, {
      username: 'bannedadmin',
      role: 'admin',
    });
    srv.core.users.ban(bannedAdmin.id, 'policy violation', superAdmin.id);

    const endUser = await createStaffUser(srv.core, {
      username: 'regularuser',
      role: 'user',
    });

    // Configure low lockout threshold (3 attempts) to verify lockout enforcement
    srv.core.telemetryAndSettings.setSetting('max_login_attempts', 3);

    const unknownResp = await rawHttpRequest(srv.httpPort, '/api/v1/admin/auth/login', {
      method: 'POST',
      body: { username: 'doesnotexist', password: STRONG_TEST_PASSWORD },
    });
    const badPwResp = await rawHttpRequest(srv.httpPort, '/api/v1/admin/auth/login', {
      method: 'POST',
      body: { username: 'rootadmin', password: 'WrongPassword!123' },
    });
    const bannedResp = await rawHttpRequest(srv.httpPort, '/api/v1/admin/auth/login', {
      method: 'POST',
      body: { username: 'bannedadmin', password: STRONG_TEST_PASSWORD },
    });
    const userRoleResp = await rawHttpRequest(srv.httpPort, '/api/v1/admin/auth/login', {
      method: 'POST',
      body: { username: endUser.username, password: STRONG_TEST_PASSWORD },
    });

    for (const r of [unknownResp, badPwResp, bannedResp, userRoleResp]) {
      expect(r.statusCode).toBe(401);
      expect(r.headers['cache-control']).toContain('no-store');
      const body = r.json<{ success: false; error: { code: string; message: string } }>();
      expect(body.success).toBe(false);
      expect(body.error.code).toBe('UNAUTHORIZED');
      expect(body.error.message).toBe('Invalid credentials');
    }

    // Trigger lockout on a separate staff account
    await createStaffUser(srv.core, { username: 'locktarget', role: 'admin' });
    for (let i = 0; i < 3; i++) {
      const fail = await rawHttpRequest(srv.httpPort, '/api/v1/admin/auth/login', {
        method: 'POST',
        body: { username: 'locktarget', password: 'BadPassword#999' },
      });
      expect(fail.statusCode).toBe(401);
    }
    const lockedAttempt = await rawHttpRequest(srv.httpPort, '/api/v1/admin/auth/login', {
      method: 'POST',
      body: { username: 'locktarget', password: STRONG_TEST_PASSWORD },
    });
    expect(lockedAttempt.statusCode).toBe(401);
    expect(lockedAttempt.json<{ error: { message: string } }>().error.message).toBe(
      'Invalid credentials',
    );

    // Valid login
    const login = await loginAdmin(srv.httpPort, 'rootadmin');
    expect(login.resp.statusCode).toBe(200);
    expect(login.requiresTotp).toBe(false);
    expect(login.cookie).toBeTruthy();
    expect(login.csrfToken).toBeTruthy();

    const setCookie = extractSetCookieHeader(login.resp.headers);
    expect(setCookie).toMatch(/HttpOnly/i);
    expect(setCookie).toMatch(/SameSite=Strict/i);
    expect(setCookie).toMatch(/Path=\//i);

    // Deterministic idempotent GET /auth/session across reloads/tabs
    const sess1 = await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', {
      cookie: login.cookie,
    });
    const sess2 = await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', {
      cookie: login.cookie,
    });
    expect(sess1.statusCode).toBe(200);
    expect(sess2.statusCode).toBe(200);
    const csrf1 = sess1.json<{ data: { csrfToken: string; authenticated: boolean } }>().data;
    const csrf2 = sess2.json<{ data: { csrfToken: string } }>().data;
    expect(csrf1.authenticated).toBe(true);
    expect(csrf1.csrfToken).toBe(login.csrfToken);
    expect(csrf2.csrfToken).toBe(login.csrfToken);

    // CSRF rejection without header and with invalid header
    const noCsrf = await adminRequest(srv.httpPort, '/api/v1/admin/products', {
      method: 'POST',
      cookie: login.cookie,
      body: { slug: 'csrf-test', name: 'CSRF Test', keyPrefix: 'CSRF' },
    });
    expect(noCsrf.statusCode).toBe(403);
    expect(noCsrf.json<{ error: { code: string } }>().error.code).toBe('CSRF_INVALID');

    const badCsrf = await adminRequest(srv.httpPort, '/api/v1/admin/products', {
      method: 'POST',
      cookie: login.cookie,
      csrfToken: 'wrong-csrf-token-value',
      body: { slug: 'csrf-test', name: 'CSRF Test', keyPrefix: 'CSRF' },
    });
    expect(badCsrf.statusCode).toBe(403);
    expect(badCsrf.json<{ error: { code: string } }>().error.code).toBe('CSRF_INVALID');

    const okCreate = await adminRequest(srv.httpPort, '/api/v1/admin/products', {
      method: 'POST',
      cookie: login.cookie,
      csrfToken: login.csrfToken,
      body: { slug: 'csrf-test', name: 'CSRF Test', keyPrefix: 'CSRF' },
    });
    expect(okCreate.statusCode).toBe(201);

    // Logout clears cookie & revokes DB session
    const logoutResp = await adminRequest(srv.httpPort, '/api/v1/admin/auth/logout', {
      method: 'POST',
      cookie: login.cookie,
      csrfToken: login.csrfToken,
    });
    expect(logoutResp.statusCode).toBe(200);
    const afterLogout = await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', {
      cookie: login.cookie,
    });
    expect(afterLogout.statusCode).toBe(401);
  });

  it('implements TOTP 2FA setup/enable (with session regeneration), pending challenge, backup code verify, fixation prevention, and change-password revocation', async () => {
    const srv = await spawn();
    await createStaffUser(srv.core, { username: 'totpadmin', role: 'super_admin' });

    const login1 = await loginAdmin(srv.httpPort, 'totpadmin');
    expect(login1.cookie).toBeTruthy();

    // Setup TOTP
    const setupResp = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/setup', {
      method: 'POST',
      cookie: login1.cookie,
      csrfToken: login1.csrfToken,
    });
    expect(setupResp.statusCode).toBe(200);
    const { secretBase32, otpauthUri } = setupResp.json<{
      data: { secretBase32: string; otpauthUri: string };
    }>().data;
    expect(secretBase32.length).toBeGreaterThanOrEqual(16);
    expect(otpauthUri).toMatch(/^otpauth:\/\/totp\//);

    // Enable TOTP -> MUST regenerate session so next call is NOT locked out by TOTP_REQUIRED!
    const { code: validCode } = generateTotp(secretBase32, { timestampMs: Date.now() });
    const enableResp = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/enable', {
      method: 'POST',
      cookie: login1.cookie,
      csrfToken: login1.csrfToken,
      body: { code: validCode },
    });
    expect(enableResp.statusCode).toBe(200);
    const enableData = enableResp.json<{
      data: { enabled: boolean; backupCodes: string[]; csrfToken: string };
    }>().data;
    expect(enableData.enabled).toBe(true);
    expect(enableData.backupCodes).toHaveLength(10);

    const postEnableCookie = extractSessionCookie(enableResp.headers);
    expect(postEnableCookie).toBeTruthy();
    expect(postEnableCookie).not.toBe(login1.cookie);

    // Old pre-enable cookie must now be revoked (401)
    const staleOld = await adminRequest(srv.httpPort, '/api/v1/admin/products', {
      cookie: login1.cookie,
    });
    expect(staleOld.statusCode).toBe(401);

    // New post-enable cookie works immediately (200)
    const activeNew = await adminRequest(srv.httpPort, '/api/v1/admin/products', {
      cookie: postEnableCookie,
    });
    expect(activeNew.statusCode).toBe(200);

    // Fresh login now requires TOTP challenge
    const login2 = await loginAdmin(srv.httpPort, 'totpadmin');
    expect(login2.resp.statusCode).toBe(200);
    expect(login2.requiresTotp).toBe(true);
    expect(login2.cookie).toBeTruthy();

    // Pending TOTP session cannot access operational routes (403 TOTP_REQUIRED)
    const blockedPending = await adminRequest(srv.httpPort, '/api/v1/admin/products', {
      cookie: login2.cookie,
    });
    expect(blockedPending.statusCode).toBe(403);
    expect(blockedPending.json<{ error: { code: string } }>().error.code).toBe('TOTP_REQUIRED');

    // Verify using single-use backup code -> rotates session cookie (S18 fixation prevention)
    const backupCode1 = enableData.backupCodes[0];
    const verifyResp = await adminRequest(srv.httpPort, '/api/v1/admin/auth/verify-totp', {
      method: 'POST',
      cookie: login2.cookie,
      csrfToken: login2.csrfToken,
      body: { code: backupCode1 },
    });
    expect(verifyResp.statusCode).toBe(200);
    const verifyBody = verifyResp.json<{
      data: { verified: boolean; method: string; csrfToken: string };
    }>().data;
    expect(verifyBody.verified).toBe(true);
    expect(verifyBody.method).toBe('backup_code');

    const fullCookie = extractSessionCookie(verifyResp.headers);
    expect(fullCookie).toBeTruthy();
    expect(fullCookie).not.toBe(login2.cookie);

    // Old pending cookie is permanently revoked
    const oldPendingCheck = await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', {
      cookie: login2.cookie,
    });
    expect(oldPendingCheck.statusCode).toBe(401);

    // Rotated full cookie accesses products cleanly
    const okProducts = await adminRequest(srv.httpPort, '/api/v1/admin/products', {
      cookie: fullCookie,
    });
    expect(okProducts.statusCode).toBe(200);

    // Reusing the exact same backup code on a new login fails (401)
    const login3 = await loginAdmin(srv.httpPort, 'totpadmin');
    const replayBackup = await adminRequest(srv.httpPort, '/api/v1/admin/auth/verify-totp', {
      method: 'POST',
      cookie: login3.cookie,
      csrfToken: login3.csrfToken,
      body: { code: backupCode1 },
    });
    expect(replayBackup.statusCode).toBe(401);

    // Disable TOTP with currentPassword + unused backup code
    const disableResp = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/disable', {
      method: 'POST',
      cookie: fullCookie,
      csrfToken: verifyBody.csrfToken,
      body: { currentPassword: STRONG_TEST_PASSWORD, code: enableData.backupCodes[1] },
    });
    expect(disableResp.statusCode).toBe(200);

    // Change password with keepCurrentSession=false revokes all sessions including fullCookie & postEnableCookie
    const newPassword = 'N3w!SuperStrong#Password2027';
    const chgResp = await adminRequest(srv.httpPort, '/api/v1/admin/auth/change-password', {
      method: 'POST',
      cookie: fullCookie,
      csrfToken: verifyBody.csrfToken,
      body: { currentPassword: STRONG_TEST_PASSWORD, newPassword },
    });
    expect(chgResp.statusCode).toBe(200);
    expect(chgResp.json<{ data: { reauthRequired: boolean } }>().data.reauthRequired).toBe(true);

    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products', { cookie: fullCookie }))
        .statusCode,
    ).toBe(401);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products', { cookie: postEnableCookie }))
        .statusCode,
    ).toBe(401);

    // Can log back in with new password
    const loginAfterChg = await loginAdmin(srv.httpPort, 'totpadmin', newPassword);
    expect(loginAfterChg.resp.statusCode).toBe(200);
    expect(loginAfterChg.requiresTotp).toBe(false);
  });

  it('enforces complete RBAC matrix across all 6 roles, super_admin barriers, self/last-super-admin guards, and scoped API key isolation', async () => {
    const srv = await spawn();
    const fixA = seedBasicFixture(srv.core, { product: { slug: 'prod-a', keyPrefix: 'PRDA' } });
    const fixB = seedBasicFixture(srv.core, { product: { slug: 'prod-b', keyPrefix: 'PRDB' } });

    const secretVar = srv.core.variables.upsert({
      productId: fixA.product.id,
      scope: 'product',
      scopeId: fixA.product.id,
      varKey: 'API_TOKEN',
      value: 'super-secret-value',
      isSecret: true,
    });

    const superAdmin = await createStaffUser(srv.core, { username: 'sa1', role: 'super_admin' });
    const adminUser = await createStaffUser(srv.core, { username: 'adm1', role: 'admin' });
    const resellerUser = await createStaffUser(srv.core, { username: 'res1', role: 'reseller' });
    const supportUser = await createStaffUser(srv.core, { username: 'sup1', role: 'support' });
    const auditorUser = await createStaffUser(srv.core, { username: 'aud1', role: 'auditor' });
    const normalUser = await createStaffUser(srv.core, { username: 'usr1', role: 'user' });

    const sa = await loginAdmin(srv.httpPort, superAdmin.username);
    const adm = await loginAdmin(srv.httpPort, adminUser.username);
    const res = await loginAdmin(srv.httpPort, resellerUser.username);
    const sup = await loginAdmin(srv.httpPort, supportUser.username);
    const aud = await loginAdmin(srv.httpPort, auditorUser.username);

    // Role `user` denied even if a session row exists directly in DB
    const directUserSess = srv.core.adminSessions.createSession({
      userId: normalUser.id,
      tokenVersion: normalUser.tokenVersion,
      totpVerified: true,
    });
    const userOnAdmin = await adminRequest(srv.httpPort, '/api/v1/admin/products', {
      cookie: directUserSess.sessionToken,
    });
    expect(userOnAdmin.statusCode).toBe(403);

    // AUDITOR: read-only, 403 on all mutations & secret reveals & backup & checkpoint
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products', { cookie: aud.cookie }))
        .statusCode,
    ).toBe(200);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/audit-logs', { cookie: aud.cookie }))
        .statusCode,
    ).toBe(200);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/variables/${secretVar.id}/reveal`, {
          method: 'POST',
          cookie: aud.cookie,
          csrfToken: aud.csrfToken,
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/backup', {
          method: 'POST',
          cookie: aud.cookie,
          csrfToken: aud.csrfToken,
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/audit-logs/checkpoint', {
          method: 'POST',
          cookie: aud.cookie,
          csrfToken: aud.csrfToken,
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/products', {
          method: 'POST',
          cookie: aud.cookie,
          csrfToken: aud.csrfToken,
          body: { slug: 'aud-blocked', name: 'No', keyPrefix: 'NO' },
        })
      ).statusCode,
    ).toBe(403);

    // SUPPORT: can suspend/reinstate/reset-hwid/kick role=user; 403 on create license, revoke, signing-keys, api-keys, settings, backup, kicking admin
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${fixA.license.id}/suspend`, {
          method: 'POST',
          cookie: sup.cookie,
          csrfToken: sup.csrfToken,
          body: { reason: 'Support check' },
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${fixA.license.id}/reinstate`, {
          method: 'POST',
          cookie: sup.cookie,
          csrfToken: sup.csrfToken,
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${normalUser.id}/kick-sessions`, {
          method: 'POST',
          cookie: sup.cookie,
          csrfToken: sup.csrfToken,
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${adminUser.id}/kick-sessions`, {
          method: 'POST',
          cookie: sup.cookie,
          csrfToken: sup.csrfToken,
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/licenses', {
          method: 'POST',
          cookie: sup.cookie,
          csrfToken: sup.csrfToken,
          body: { productId: fixA.product.id, policyId: fixA.policy.id },
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${fixA.license.id}/revoke`, {
          method: 'POST',
          cookie: sup.cookie,
          csrfToken: sup.csrfToken,
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/signing-keys', { cookie: sup.cookie }))
        .statusCode,
    ).toBe(403);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/api-keys', { cookie: sup.cookie }))
        .statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/variables/${secretVar.id}/reveal`, {
          method: 'POST',
          cookie: sup.cookie,
          csrfToken: sup.csrfToken,
        })
      ).statusCode,
    ).toBe(403);

    // RESELLER: can generate/manage licenses; 403 on products write, settings, users, audit-logs, signing-keys, api-keys, webhooks, blacklists, backup, revoke
    const resLic = await adminRequest(srv.httpPort, '/api/v1/admin/licenses', {
      method: 'POST',
      cookie: res.cookie,
      csrfToken: res.csrfToken,
      body: { productId: fixA.product.id, policyId: fixA.policy.id },
    });
    expect(resLic.statusCode).toBe(201);
    const createdLicId = resLic.json<{ data: { license: { id: string } } }>().data.license.id;

    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${createdLicId}/extend`, {
          method: 'POST',
          cookie: res.cookie,
          csrfToken: res.csrfToken,
          body: { addSeconds: 86_400 },
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${createdLicId}/revoke`, {
          method: 'POST',
          cookie: res.cookie,
          csrfToken: res.csrfToken,
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/settings', { cookie: res.cookie }))
        .statusCode,
    ).toBe(403);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/users', { cookie: res.cookie })).statusCode,
    ).toBe(403);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/audit-logs', { cookie: res.cookie }))
        .statusCode,
    ).toBe(403);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/blacklists', { cookie: res.cookie }))
        .statusCode,
    ).toBe(403);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/webhooks', { cookie: res.cookie }))
        .statusCode,
    ).toBe(403);

    // ADMIN cannot create, promote, modify, ban, delete, reset-password, or kick super_admin!
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/users', {
          method: 'POST',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
          body: {
            username: 'roguesa',
            email: 'roguesa@example.test',
            password: STRONG_TEST_PASSWORD,
            role: 'super_admin',
          },
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${superAdmin.id}`, {
          method: 'PATCH',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
          body: { role: 'user' },
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${superAdmin.id}/ban`, {
          method: 'POST',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${superAdmin.id}`, {
          method: 'DELETE',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${superAdmin.id}/kick-sessions`, {
          method: 'POST',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(403);

    // SUPER_ADMIN self-protection & last-active-super-admin protection
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${superAdmin.id}`, {
          method: 'DELETE',
          cookie: sa.cookie,
          csrfToken: sa.csrfToken,
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${superAdmin.id}/ban`, {
          method: 'POST',
          cookie: sa.cookie,
          csrfToken: sa.csrfToken,
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${superAdmin.id}`, {
          method: 'PATCH',
          cookie: sa.cookie,
          csrfToken: sa.csrfToken,
          body: { role: 'admin' },
        })
      ).statusCode,
    ).toBe(403);

    // Create second super_admin, then verify we cannot leave 0 active super_admins when disabling the last one
    const superAdmin2 = await createStaffUser(srv.core, { username: 'sa2', role: 'super_admin' });
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${superAdmin2.id}/ban`, {
          method: 'POST',
          cookie: sa.cookie,
          csrfToken: sa.csrfToken,
        })
      ).statusCode,
    ).toBe(200);
    // Now superAdmin is again the ONLY active super_admin; unbanning superAdmin2 works, then banning superAdmin2 leaves 1 active.
    // Let's also verify directly via a second active super_admin trying to demote after banning first:
    await adminRequest(srv.httpPort, `/api/v1/admin/users/${superAdmin2.id}/unban`, {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
    });
    const sa2Login = await loginAdmin(srv.httpPort, superAdmin2.username);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${superAdmin.id}`, {
          method: 'DELETE',
          cookie: sa2Login.cookie,
          csrfToken: sa2Login.csrfToken,
        })
      ).statusCode,
    ).toBe(200);
    // Now superAdmin2 is the last active super_admin -> trying to ban self blocked (403)
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${superAdmin2.id}/ban`, {
          method: 'POST',
          cookie: sa2Login.cookie,
          csrfToken: sa2Login.csrfToken,
        })
      ).statusCode,
    ).toBe(403);

    // SCOPED API KEY PRODUCT ISOLATION
    const { rawKey: scopedKey } = srv.core.apiKeys.create({
      name: 'Product A Key',
      scopes: ['products:read', 'licenses:read', 'licenses:write'],
      productIds: [fixA.product.id],
    });

    // Authorized for Product A
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/products/${fixA.product.id}`, {
          bearer: scopedKey,
        })
      ).statusCode,
    ).toBe(200);
    // Denied for Product B
    const crossProd = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/products/${fixB.product.id}`,
      { bearer: scopedKey },
    );
    expect(crossProd.statusCode).toBe(403);
    expect(crossProd.json<{ error: { code: string } }>().error.code).toBe('PRODUCT_DENIED');

    // Listing products with product-scoped API key returns ONLY Product A
    const scopedList = await adminRequest(srv.httpPort, '/api/v1/admin/products', {
      bearer: scopedKey,
    });
    expect(scopedList.statusCode).toBe(200);
    const scopedProducts = scopedList.json<{ data: Array<{ id: string }> }>().data;
    expect(scopedProducts.map((p) => p.id)).toEqual([fixA.product.id]);

    // Listing licenses without productId returns ONLY Product A licenses
    const scopedLics = await adminRequest(srv.httpPort, '/api/v1/admin/licenses', {
      bearer: scopedKey,
    });
    expect(scopedLics.statusCode).toBe(200);
    const licIds = scopedLics.json<{ data: Array<{ productId: string }> }>().data;
    expect(licIds.length).toBeGreaterThan(0);
    expect(licIds.every((l) => l.productId === fixA.product.id)).toBe(true);

    // API keys strictly forbidden on session-only endpoints (/auth/session, /signing-keys/rotate, /backup, PATCH /settings)
    const { rawKey: fullApiKey } = srv.core.apiKeys.create({
      name: 'Full Key',
      scopes: ['admin:full'],
    });
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { bearer: fullApiKey }))
        .statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/signing-keys/rotate', {
          method: 'POST',
          bearer: fullApiKey,
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/backup', {
          method: 'POST',
          bearer: fullApiKey,
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
          method: 'PATCH',
          bearer: fullApiKey,
          body: { maintenance_mode: true },
        })
      ).statusCode,
    ).toBe(403);
  });
});
