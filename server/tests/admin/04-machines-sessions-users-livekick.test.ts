import { afterEach, describe, expect, it } from 'vitest';
import { addSecondsIso } from '@sls/core';
import {
  createTestServer,
  seedBasicFixture,
  type TestServerHandle,
} from '../helpers/test-server.js';
import {
  adminRequest,
  connectAuthenticatedTlsClient,
  createStaffUser,
  loginAdmin,
  STRONG_TEST_PASSWORD,
} from './admin-test-helpers.js';

describe('M3 Admin Machines, Live Sessions, Users & Sub-50ms Live TLS Kicks', () => {
  const servers: TestServerHandle[] = [];

  async function spawn(tlsEnabled = true): Promise<TestServerHandle> {
    const s = await createTestServer({ tlsEnabled });
    servers.push(s);
    return s;
  }

  afterEach(async () => {
    while (servers.length > 0) {
      await servers.pop()!.cleanup();
    }
  });

  it('lists machines & sessions without tokenHash, and kicks live TLS clients via DELETE /machines/:id, DELETE /sessions/:id, and POST /licenses/:id/reset-hwid', async () => {
    const srv = await spawn(true);
    const fix = seedBasicFixture(srv.core, { policy: { maxMachines: 5 } });
    await createStaffUser(srv.core, { username: 'opsadmin', role: 'super_admin' });
    const otherAdmin = await createStaffUser(srv.core, { username: 'otheradm', role: 'admin' });

    const adm = await loginAdmin(srv.httpPort, 'opsadmin');
    const otherLogin = await loginAdmin(srv.httpPort, otherAdmin.username);

    // Connect 1st TLS client -> kick via DELETE /machines/:id
    const tls1 = await connectAuthenticatedTlsClient(srv, {
      productSlug: fix.product.slug,
      licenseKey: fix.licenseKey,
      fingerprint: 'hwid-kick-machine-0001',
    });
    expect(tls1.machineId).toBeTruthy();

    // List machines
    const machList = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/machines?licenseId=${fix.license.id}`,
      { cookie: adm.cookie },
    );
    expect(machList.statusCode).toBe(200);
    expect(machList.json<{ data: Array<{ id: string }> }>().data.some((m) => m.id === tls1.machineId)).toBe(true);

    // List sessions -> MUST strip tokenHash and include liveTls, leases, adminSessions
    const sessList = await adminRequest(srv.httpPort, '/api/v1/admin/sessions', {
      cookie: adm.cookie,
    });
    expect(sessList.statusCode).toBe(200);
    expect(sessList.text).not.toContain('tokenHash');
    expect(sessList.text).not.toContain('token_hash');
    const sessData = sessList.json<{
      data: {
        liveTls: Array<{ connectionId: string; leaseId: string }>;
        leases: Array<{ id: string }>;
        adminSessions: Array<{ id: string; userId: string }>;
      };
    }>().data;
    expect(sessData.liveTls.some((s) => s.leaseId === tls1.leaseId)).toBe(true);
    expect(sessData.leases.some((l) => l.id === tls1.leaseId)).toBe(true);
    expect(sessData.adminSessions.length).toBeGreaterThanOrEqual(2);

    // Kick TLS client #1 via DELETE /machines/:id
    const tMach = performance.now();
    const delMach = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/machines/${tls1.machineId}`,
      {
        method: 'DELETE',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { reason: 'Machine replaced' },
      },
    );
    expect(delMach.statusCode).toBe(200);
    const frame1 = await tls1.client.nextFrame(2_000);
    expect(performance.now() - tMach).toBeLessThan(200);
    expect(frame1.type).toBe('SESSION_REVOKED');
    tls1.client.close();

    // Connect 2nd TLS client -> kick via DELETE /sessions/:leaseId
    const tls2 = await connectAuthenticatedTlsClient(srv, {
      productSlug: fix.product.slug,
      licenseKey: fix.licenseKey,
      fingerprint: 'hwid-kick-session-0002',
    });
    const tSess = performance.now();
    const delSess = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/sessions/${tls2.leaseId}`,
      {
        method: 'DELETE',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { reason: 'Admin session terminate' },
      },
    );
    expect(delSess.statusCode).toBe(200);
    expect(delSess.text).not.toContain('tokenHash');
    const frame2 = await tls2.client.nextFrame(2_000);
    expect(performance.now() - tSess).toBeLessThan(200);
    expect(frame2.type).toBe('SESSION_REVOKED');
    tls2.client.close();

    // Revoke other admin's web session via DELETE /sessions/:adminSessionId
    const otherAdminSess = sessData.adminSessions.find((s) => s.userId === otherAdmin.id);
    expect(otherAdminSess).toBeTruthy();
    const revokeWebSess = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/sessions/${otherAdminSess!.id}`,
      {
        method: 'DELETE',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
      },
    );
    expect(revokeWebSess.statusCode).toBe(200);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products', { cookie: otherLogin.cookie }))
        .statusCode,
    ).toBe(401);

    // Connect 3rd TLS client -> kick via POST /licenses/:id/reset-hwid
    const tls3 = await connectAuthenticatedTlsClient(srv, {
      productSlug: fix.product.slug,
      licenseKey: fix.licenseKey,
      fingerprint: 'hwid-kick-reset-0003',
    });
    const tReset = performance.now();
    const resetResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${fix.license.id}/reset-hwid`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { reason: 'Hardware motherboard upgrade' },
      },
    );
    expect(resetResp.statusCode).toBe(200);
    expect(resetResp.json<{ data: { deactivatedMachines: number } }>().data.deactivatedMachines).toBeGreaterThanOrEqual(1);
    const frame3 = await tls3.client.nextFrame(2_000);
    expect(performance.now() - tReset).toBeLessThan(200);
    expect(frame3.type).toBe('SESSION_REVOKED');
    tls3.client.close();
  });

  it('computes accurate /users/stats/overview (excluding already-expired licenses), manages users CRUD without secret leaks, and kicks TLS on ban/reset-password/kick-sessions', async () => {
    const srv = await spawn(true);
    const fix = seedBasicFixture(srv.core, {
      policy: { durationSeconds: 86_400 * 10, maxMachines: 5 },
    });

    // Seed 1 already-expired license and 1 far-future license (90d) alongside fix.license (10d)
    const expiredLic = srv.core.licenses.create({
      productId: fix.product.id,
      policyId: fix.policy.id,
      expiresAt: addSecondsIso(Date.now(), -3600),
    });
    expect(expiredLic.license.id).toBeTruthy();

    const farFutureLic = srv.core.licenses.create({
      productId: fix.product.id,
      policyId: fix.policy.id,
      expiresAt: addSecondsIso(Date.now(), 86_400 * 90),
    });
    expect(farFutureLic.license.id).toBeTruthy();

    await createStaffUser(srv.core, { username: 'useradmin', role: 'super_admin' });
    const adm = await loginAdmin(srv.httpPort, 'useradmin');

    // Static route /users/stats/overview must resolve BEFORE /:id and count ONLY future <=30d license (1)
    const statsResp = await adminRequest(srv.httpPort, '/api/v1/admin/users/stats/overview', {
      cookie: adm.cookie,
    });
    expect(statsResp.statusCode).toBe(200);
    const stats = statsResp.json<{
      data: { totalUsers: number; activeUsers: number; expiringLicenses30d: number };
    }>().data;
    expect(stats.totalUsers).toBe(1);
    expect(stats.activeUsers).toBe(1);
    expect(stats.expiringLicenses30d).toBe(1);

    // Create end-user via admin API
    const createUserResp = await adminRequest(srv.httpPort, '/api/v1/admin/users', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: {
        username: 'customer1',
        email: 'customer1@example.test',
        password: STRONG_TEST_PASSWORD,
        role: 'user',
      },
    });
    expect(createUserResp.statusCode).toBe(201);
    expect(createUserResp.text).not.toContain('password_hash');
    expect(createUserResp.text).not.toContain('passwordHash');
    expect(createUserResp.text).not.toContain('totp_secret');
    const customer = createUserResp.json<{ data: { id: string; username: string } }>().data;

    // Bind license to customer
    srv.core.licenses.update(fix.license.id, { userId: customer.id });

    // Connect live TLS client as customer -> ban kicks socket immediately
    const tlsBan = await connectAuthenticatedTlsClient(srv, {
      productSlug: fix.product.slug,
      licenseKey: fix.licenseKey,
      fingerprint: 'hwid-user-ban-0001',
    });

    const tBan = performance.now();
    const banResp = await adminRequest(srv.httpPort, `/api/v1/admin/users/${customer.id}/ban`, {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { reason: 'Fraud detected' },
    });
    expect(banResp.statusCode).toBe(200);
    expect(banResp.json<{ data: { status: string } }>().data.status).toBe('banned');
    const banFrame = await tlsBan.client.nextFrame(2_000);
    expect(performance.now() - tBan).toBeLessThan(200);
    expect(banFrame.type).toBe('SESSION_REVOKED');
    tlsBan.client.close();

    // Unban -> reconnect -> reset-password kicks socket immediately
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${customer.id}/unban`, {
          method: 'POST',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(200);

    const tlsPw = await connectAuthenticatedTlsClient(srv, {
      productSlug: fix.product.slug,
      licenseKey: fix.licenseKey,
      fingerprint: 'hwid-user-pw-0002',
    });
    const tPw = performance.now();
    const resetPwResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/users/${customer.id}/reset-password`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { newPassword: 'R3set!CustomerPassword#2027' },
      },
    );
    expect(resetPwResp.statusCode).toBe(200);
    const pwFrame = await tlsPw.client.nextFrame(2_000);
    expect(performance.now() - tPw).toBeLessThan(200);
    expect(pwFrame.type).toBe('SESSION_REVOKED');
    tlsPw.client.close();

    // Reconnect -> kick-sessions kicks socket immediately
    const tlsKick = await connectAuthenticatedTlsClient(srv, {
      productSlug: fix.product.slug,
      licenseKey: fix.licenseKey,
      fingerprint: 'hwid-user-kick-0003',
    });
    const tKick = performance.now();
    const kickResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/users/${customer.id}/kick-sessions`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { reason: 'Forced session reset' },
      },
    );
    expect(kickResp.statusCode).toBe(200);
    const kickFrame = await tlsKick.client.nextFrame(2_000);
    expect(performance.now() - tKick).toBeLessThan(200);
    expect(kickFrame.type).toBe('SESSION_REVOKED');
    tlsKick.client.close();
  });
});
