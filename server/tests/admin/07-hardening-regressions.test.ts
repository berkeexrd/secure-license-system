import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import { afterEach, describe, expect, it } from 'vitest';
import {
  ed25519PublicKeyFromRaw,
  generateTotp,
  nowIso,
  parseIsoMs,
  verifyOfflineCert,
} from '@sls/core';
import {
  createTestServer,
  seedBasicFixture,
  type TestServerHandle,
} from '../helpers/test-server.js';
import {
  adminRequest,
  buildMultipartPayload,
  createStaffUser,
  extractSessionCookie,
  extractSetCookieHeader,
  loginAdmin,
  openSseStream,
  STRONG_TEST_PASSWORD,
} from './admin-test-helpers.js';

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe('M3 Iteration 2 Hardening Regressions (M3-B01..M3-B19)', () => {
  const servers: TestServerHandle[] = [];

  async function spawn(opts?: {
    tlsEnabled?: boolean;
    env?: Record<string, string | undefined>;
  }): Promise<TestServerHandle> {
    const s = await createTestServer(opts);
    servers.push(s);
    return s;
  }

  afterEach(async () => {
    while (servers.length > 0) {
      await servers.pop()!.cleanup();
    }
  });

  it('M3-B01: server.stop() completes in < 1500ms while 3 SSE streams are actively open', async () => {
    const srv = await spawn({ tlsEnabled: false });
    await createStaffUser(srv.core, { username: 'stopadmin', role: 'super_admin' });
    const adm = await loginAdmin(srv.httpPort, 'stopadmin');

    const streams = [];
    for (let i = 0; i < 3; i++) {
      const s = await openSseStream(srv.httpPort, { cookie: adm.cookie });
      expect(s.statusCode).toBe(200);
      await s.waitForEvent((e) => e.event === 'connected');
      streams.push(s);
    }

    // Remove from servers[] so afterEach does not double-cleanup after we stop directly
    servers.pop();

    const t0 = performance.now();
    await Promise.race([
      srv.built.stop(),
      sleep(3_000).then(() => {
        throw new Error('server.stop() deadlocked with open SSE streams');
      }),
    ]);
    const elapsedMs = performance.now() - t0;
    expect(elapsedMs).toBeLessThan(1_500);

    // Every stream should receive `disconnected` and close cleanly without manual destroy
    await Promise.all(streams.map((s) => s.waitForClose(1_000)));
    for (const s of streams) {
      expect(s.events.some((e) => e.event === 'disconnected')).toBe(true);
    }

    await srv.cleanup();
  });

  it('M3-B02: enforces API key scope allowlist and super_admin-only admin:full / super_admin key management', async () => {
    const srv = await spawn({ tlsEnabled: false });
    const fix = seedBasicFixture(srv.core);
    await createStaffUser(srv.core, { username: 'sa_keys', role: 'super_admin' });
    await createStaffUser(srv.core, { username: 'adm_keys', role: 'admin' });
    const sa = await loginAdmin(srv.httpPort, 'sa_keys');
    const adm = await loginAdmin(srv.httpPort, 'adm_keys');

    // Wildcard '*' and unknown scopes rejected 400
    for (const badScopes of [['*'], ['nonexistent:scope'], ['products:read', '*']]) {
      const resp = await adminRequest(srv.httpPort, '/api/v1/admin/api-keys', {
        method: 'POST',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: { name: 'Bad Scope Key', scopes: badScopes },
      });
      expect(resp.statusCode).toBe(400);
    }

    // Non-super_admin (admin) CANNOT mint admin:full API key (403)
    const admMintFull = await adminRequest(srv.httpPort, '/api/v1/admin/api-keys', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { name: 'Admin Full Escalation', scopes: ['admin:full'] },
    });
    expect(admMintFull.statusCode).toBe(403);

    // super_admin CAN mint admin:full and low-privilege API keys
    const saFullKeyResp = await adminRequest(srv.httpPort, '/api/v1/admin/api-keys', {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { name: 'SA Full Key', scopes: ['admin:full'] },
    });
    expect(saFullKeyResp.statusCode).toBe(201);
    const saFullKey = saFullKeyResp.json<{ data: { apiKey: { id: string }; rawKey: string } }>().data;

    const saLowKeyResp = await adminRequest(srv.httpPort, '/api/v1/admin/api-keys', {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { name: 'SA Scoped Key', scopes: ['products:read'], productIds: [fix.product.id] },
    });
    expect(saLowKeyResp.statusCode).toBe(201);
    const saLowKey = saLowKeyResp.json<{ data: { apiKey: { id: string } } }>().data;

    // Even an admin:full API key CANNOT mint another admin:full API key (requires super_admin SESSION)
    const apiKeyMintFull = await adminRequest(srv.httpPort, '/api/v1/admin/api-keys', {
      method: 'POST',
      bearer: saFullKey.rawKey,
      body: { name: 'Key Minted Full', scopes: ['admin:full'] },
    });
    expect(apiKeyMintFull.statusCode).toBe(403);

    // Non-super_admin CANNOT rotate or revoke super_admin's full OR low-privilege API keys
    for (const targetId of [saFullKey.apiKey.id, saLowKey.apiKey.id]) {
      expect(
        (
          await adminRequest(srv.httpPort, `/api/v1/admin/api-keys/${targetId}/rotate`, {
            method: 'POST',
            cookie: adm.cookie,
            csrfToken: adm.csrfToken,
          })
        ).statusCode,
      ).toBe(403);
      expect(
        (
          await adminRequest(srv.httpPort, `/api/v1/admin/api-keys/${targetId}`, {
            method: 'DELETE',
            cookie: adm.cookie,
            csrfToken: adm.csrfToken,
          })
        ).statusCode,
      ).toBe(403);
    }

    // Legacy '*' key (even with createdBy=null) cannot be rotated/revoked by regular admin
    const legacyStarKey = srv.core.apiKeys.create({
      name: 'Legacy Star',
      scopes: ['*'],
    });
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/api-keys/${legacyStarKey.apiKey.id}/rotate`, {
          method: 'POST',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/api-keys/${legacyStarKey.apiKey.id}`, {
          method: 'DELETE',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(403);

    // Regular admin CAN create, rotate, and revoke their own non-privileged API key
    const admOwnKeyResp = await adminRequest(srv.httpPort, '/api/v1/admin/api-keys', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { name: 'Admin Read Key', scopes: ['products:read'] },
    });
    expect(admOwnKeyResp.statusCode).toBe(201);
    const admOwnKeyId = admOwnKeyResp.json<{ data: { apiKey: { id: string } } }>().data.apiKey.id;
    const rotOwn = await adminRequest(srv.httpPort, `/api/v1/admin/api-keys/${admOwnKeyId}/rotate`, {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
    });
    expect(rotOwn.statusCode).toBe(200);
    const rotatedId = rotOwn.json<{ data: { apiKey: { id: string } } }>().data.apiKey.id;
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/api-keys/${rotatedId}`, {
          method: 'DELETE',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(200);
  });

  it('M3-B03 & M3-B05(SSE): enforces SSE RBAC filtering, own-product audit scoping, credential expiry disconnect, and change-password keepCurrentSession SSE preservation', async () => {
    const srv = await spawn({ tlsEnabled: false });
    const fixA = seedBasicFixture(srv.core, { product: { slug: 'sse-rbac-a', keyPrefix: 'SRA' } });
    const fixB = seedBasicFixture(srv.core, { product: { slug: 'sse-rbac-b', keyPrefix: 'SRB' } });

    await createStaffUser(srv.core, { username: 'sa_sse', role: 'super_admin' });
    await createStaffUser(srv.core, { username: 'res_sse', role: 'reseller' });
    await createStaffUser(srv.core, { username: 'sup_sse', role: 'support' });
    await createStaffUser(srv.core, { username: 'exp_sse', role: 'auditor' });

    const sa = await loginAdmin(srv.httpPort, 'sa_sse');
    const reseller = await loginAdmin(srv.httpPort, 'res_sse');
    const support = await loginAdmin(srv.httpPort, 'sup_sse');
    const expUser = await loginAdmin(srv.httpPort, 'exp_sse');

    // Product-A API key WITH audit:read + realtime:read
    const keyAAudit = srv.core.apiKeys.create({
      name: 'Key A Audit SSE',
      scopes: ['realtime:read', 'audit:read'],
      productIds: [fixA.product.id],
    });
    // Product-A API key with ONLY realtime:read (NO audit:read)
    const keyARealtimeOnly = srv.core.apiKeys.create({
      name: 'Key A Realtime Only SSE',
      scopes: ['realtime:read'],
      productIds: [fixA.product.id],
    });

    const sseReseller = await openSseStream(srv.httpPort, { cookie: reseller.cookie });
    const sseSupport = await openSseStream(srv.httpPort, { cookie: support.cookie });
    const sseKeyA = await openSseStream(srv.httpPort, { bearer: keyAAudit.rawKey });
    const sseKeyARealtimeOnly = await openSseStream(srv.httpPort, {
      bearer: keyARealtimeOnly.rawKey,
    });
    const sseExp = await openSseStream(srv.httpPort, { cookie: expUser.cookie });

    await Promise.all([
      sseReseller.waitForEvent((e) => e.event === 'connected'),
      sseSupport.waitForEvent((e) => e.event === 'connected'),
      sseKeyA.waitForEvent((e) => e.event === 'connected'),
      sseKeyARealtimeOnly.waitForEvent((e) => e.event === 'connected'),
      sseExp.waitForEvent((e) => e.event === 'connected'),
    ]);

    // 1. Global signing key rotation, global blacklist, global settings update, anomaly on prodB, license revoke on prodB & prodA
    await adminRequest(srv.httpPort, '/api/v1/admin/signing-keys/rotate', {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { overlapSeconds: 3600 },
    });
    await adminRequest(srv.httpPort, '/api/v1/admin/blacklists', {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { type: 'ip', value: '203.0.113.42', reason: 'SSE RBAC test' },
    });
    await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { max_login_attempts: 6 },
    });
    srv.core.anomalies.configure({ ipHoppingThreshold1h: 1, defaultAction: 'FLAG_ALERT' });
    srv.core.anomalies.observe({ productId: fixB.product.id, licenseId: fixB.license.id, clientIp: '198.51.100.10' });
    srv.core.anomalies.observe({ productId: fixB.product.id, licenseId: fixB.license.id, clientIp: '198.51.100.11' });

    await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${fixB.license.id}/revoke`, {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { reason: 'Revoke B' },
    });
    await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${fixA.license.id}/revoke`, {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { reason: 'Revoke A' },
    });

    // Wait for final prodA revocation & audit events to arrive on eligible streams
    await sseReseller.waitForEvent(
      (e) =>
        e.event === 'revocation' &&
        e.json<{ licenseId?: string }>().licenseId === fixA.license.id,
    );
    await sseSupport.waitForEvent((e) => e.event === 'blacklist');
    await sseSupport.waitForEvent((e) => e.event === 'anomaly');
    await sseKeyA.waitForEvent(
      (e) =>
        e.event === 'audit' &&
        e.json<{ summary?: { resourceId?: string } }>().summary?.resourceId === fixA.license.id,
    );
    await sleep(50);

    // Reseller MUST receive 0 audit, signing_key, blacklist, anomaly, or USER_* events
    expect(sseReseller.events.filter((e) => e.event === 'audit')).toHaveLength(0);
    expect(sseReseller.events.filter((e) => e.event === 'signing_key')).toHaveLength(0);
    expect(sseReseller.events.filter((e) => e.event === 'blacklist')).toHaveLength(0);
    expect(sseReseller.events.filter((e) => e.event === 'anomaly')).toHaveLength(0);
    expect(
      sseReseller.events.filter((e) =>
        String(e.json<{ type?: string }>().type ?? '').startsWith('USER_'),
      ),
    ).toHaveLength(0);

    // Support MUST receive blacklist & anomaly, but 0 audit or signing_key events
    expect(sseSupport.events.filter((e) => e.event === 'audit')).toHaveLength(0);
    expect(sseSupport.events.filter((e) => e.event === 'signing_key')).toHaveLength(0);
    expect(sseSupport.events.some((e) => e.event === 'blacklist')).toBe(true);
    expect(sseSupport.events.some((e) => e.event === 'anomaly')).toBe(true);

    // Product-A API key with audit:read MUST receive prodA audit events & ZERO prodB or global audit events
    const keyAAuditEvents = sseKeyA.events.filter((e) => e.event === 'audit');
    expect(keyAAuditEvents.length).toBeGreaterThanOrEqual(1);
    expect(
      keyAAuditEvents.some(
        (e) => e.json<{ summary?: { resourceId?: string } }>().summary?.resourceId === fixA.license.id,
      ),
    ).toBe(true);
    expect(
      keyAAuditEvents.some(
        (e) => e.json<{ summary?: { resourceId?: string } }>().summary?.resourceId === fixB.license.id,
      ),
    ).toBe(false);
    expect(
      keyAAuditEvents.some(
        (e) => e.json<{ summary?: { action?: string } }>().summary?.action === 'settings.updated',
      ),
    ).toBe(false);

    // Product-A API key with ONLY realtime:read MUST receive prodA revocation & ZERO audit events
    expect(
      sseKeyARealtimeOnly.events.some(
        (e) =>
          e.event === 'revocation' &&
          e.json<{ licenseId?: string }>().licenseId === fixA.license.id,
      ),
    ).toBe(true);
    expect(sseKeyARealtimeOnly.events.filter((e) => e.event === 'audit')).toHaveLength(0);
    sseKeyARealtimeOnly.close();

    // 2. Expired SSE session disconnects immediately on next event / check
    const expSessionId = (
      srv.core.db
        .prepare('SELECT id FROM admin_sessions WHERE user_id = ? AND revoked_at IS NULL LIMIT 1')
        .get(expUser.user!.id) as { id: string }
    ).id;
    srv.core.db
      .prepare('UPDATE admin_sessions SET expires_at = ? WHERE id = ?')
      .run(nowIso(Date.now() - 5_000), expSessionId);

    // Trigger an event -> expired SSE stream disconnects cleanly instead of receiving it
    await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { max_login_attempts: 7 },
    });
    await sseExp.waitForClose(2_000);
    expect(sseExp.events.some((e) => e.event === 'disconnected')).toBe(true);

    // 3. change-password with keepCurrentSession: true preserves caller's SSE stream & drops other sessions' SSE
    await createStaffUser(srv.core, { username: 'chg_sse', role: 'admin' });
    const chgSessA = await loginAdmin(srv.httpPort, 'chg_sse');
    const chgSessB = await loginAdmin(srv.httpPort, 'chg_sse');
    const sseChgA = await openSseStream(srv.httpPort, { cookie: chgSessA.cookie });
    const sseChgB = await openSseStream(srv.httpPort, { cookie: chgSessB.cookie });
    await Promise.all([
      sseChgA.waitForEvent((e) => e.event === 'connected'),
      sseChgB.waitForEvent((e) => e.event === 'connected'),
    ]);

    const chgResp = await adminRequest(srv.httpPort, '/api/v1/admin/auth/change-password', {
      method: 'POST',
      cookie: chgSessA.cookie,
      csrfToken: chgSessA.csrfToken,
      body: {
        currentPassword: STRONG_TEST_PASSWORD,
        newPassword: 'Str0ng!NewPassword#2028',
        keepCurrentSession: true,
      },
    });
    expect(chgResp.statusCode).toBe(200);
    const newCookieA = extractSessionCookie(chgResp.headers);
    const newCsrfA = chgResp.json<{ data: { csrfToken: string } }>().data.csrfToken;
    expect(newCookieA).toBeTruthy();

    // Other session SSE MUST disconnect immediately
    await sseChgB.waitForClose(2_000);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products', { cookie: chgSessB.cookie }))
        .statusCode,
    ).toBe(401);

    // Preserved caller SSE MUST stay open and receive subsequent live events
    await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { max_login_attempts: 8 },
    });
    const postChgEvent = await sseChgA.waitForEvent(
      (e) =>
        e.event === 'audit' &&
        e.json<{ summary?: { action?: string } }>().summary?.action === 'settings.updated',
    );
    expect(postChgEvent).toBeTruthy();

    // Logout using the MIGRATED newCookieA MUST disconnect sseChgA (proving session ID migration!)
    const logoutMigrated = await adminRequest(srv.httpPort, '/api/v1/admin/auth/logout', {
      method: 'POST',
      cookie: newCookieA,
      csrfToken: newCsrfA,
    });
    expect(logoutMigrated.statusCode).toBe(200);
    await sseChgA.waitForClose(2_000);

    sseReseller.close();
    sseSupport.close();
    sseKeyA.close();
  });

  it('M3-B04: prevents secret runtime variable exfiltration via offline-cert while supporting audited encrypted includeSecrets for admins', async () => {
    const srv = await spawn({ tlsEnabled: false });
    const fix = seedBasicFixture(srv.core);
    await createStaffUser(srv.core, { username: 'cert_sa', role: 'super_admin' });
    await createStaffUser(srv.core, { username: 'cert_reseller', role: 'reseller' });
    const sa = await loginAdmin(srv.httpPort, 'cert_sa');
    const reseller = await loginAdmin(srv.httpPort, 'cert_reseller');

    // Create one public variable and one secret variable on product
    await adminRequest(srv.httpPort, '/api/v1/admin/variables', {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: {
        productId: fix.product.id,
        scope: 'product',
        scopeId: fix.product.id,
        varKey: 'PUBLIC_ENDPOINT',
        value: 'https://api.public.example',
        isSecret: false,
      },
    });
    await adminRequest(srv.httpPort, '/api/v1/admin/variables', {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: {
        productId: fix.product.id,
        scope: 'product',
        scopeId: fix.product.id,
        varKey: 'TOP_SECRET_API_KEY',
        value: 'sk_live_NEVER_LEAK_THIS_987654',
        isSecret: true,
      },
    });

    // Low-privilege licenses:write-only API key (no variables:* scope)
    const licWriteKey = srv.core.apiKeys.create({
      name: 'Licenses Write Only',
      scopes: ['licenses:write'],
      productIds: [fix.product.id],
    });

    // 1. Reseller & licenses:write-only API key requesting includeVariables=true (default includeSecrets=false)
    //    MUST get ONLY non-secret variables and ZERO secret values!
    const resellerCert = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${fix.license.id}/offline-cert`,
      {
        method: 'POST',
        cookie: reseller.cookie,
        csrfToken: reseller.csrfToken,
        body: { domain: 'license', alg: 'base64+ed25519', includeVariables: true, format: 'json' },
      },
    );
    expect(resellerCert.statusCode).toBe(200);
    expect(resellerCert.text).not.toContain('sk_live_NEVER_LEAK_THIS_987654');
    const resellerVars = resellerCert.json<{ data: { payload: { variables: Record<string, unknown> } } }>()
      .data.payload.variables;
    expect(resellerVars.PUBLIC_ENDPOINT).toBe('https://api.public.example');
    expect(resellerVars.TOP_SECRET_API_KEY).toBeUndefined();

    const apiKeyCert = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${fix.license.id}/offline-cert`,
      {
        method: 'POST',
        bearer: licWriteKey.rawKey,
        body: { domain: 'license', alg: 'base64+ed25519', includeVariables: true, format: 'json' },
      },
    );
    expect(apiKeyCert.statusCode).toBe(200);
    expect(apiKeyCert.text).not.toContain('sk_live_NEVER_LEAK_THIS_987654');
    expect(
      apiKeyCert.json<{ data: { payload: { variables: Record<string, unknown> } } }>().data.payload
        .variables,
    ).toEqual({ PUBLIC_ENDPOINT: 'https://api.public.example' });

    // 2. Reseller & licenses:write-only API key requesting includeSecrets=true MUST be rejected 403
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${fix.license.id}/offline-cert`, {
          method: 'POST',
          cookie: reseller.cookie,
          csrfToken: reseller.csrfToken,
          body: {
            domain: 'license',
            alg: 'aes-256-gcm+ed25519',
            licenseKey: fix.licenseKey,
            includeVariables: true,
            includeSecrets: true,
          },
        })
      ).statusCode,
    ).toBe(403);

    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${fix.license.id}/offline-cert`, {
          method: 'POST',
          bearer: licWriteKey.rawKey,
          body: {
            domain: 'license',
            alg: 'aes-256-gcm+ed25519',
            licenseKey: fix.licenseKey,
            includeVariables: true,
            includeSecrets: true,
          },
        })
      ).statusCode,
    ).toBe(403);

    // 3. Admin requesting includeSecrets=true with unencrypted base64+ed25519 MUST be rejected 400
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${fix.license.id}/offline-cert`, {
          method: 'POST',
          cookie: sa.cookie,
          csrfToken: sa.csrfToken,
          body: {
            domain: 'license',
            alg: 'base64+ed25519',
            includeVariables: true,
            includeSecrets: true,
          },
        })
      ).statusCode,
    ).toBe(400);

    // 4. Admin requesting includeSecrets=true with encrypted aes-256-gcm+ed25519 succeeds:
    //    - Cache-Control: no-store
    //    - JSON payload masks secret as '••••••••' (ZERO plaintext echo outside encrypted PEM!)
    //    - Decrypting PEM with licenseKey yields the actual secret for the authorized offline client
    //    - Synchronous high-severity variable.revealed audit entry recorded with varKeys (and NO value!)
    const adminEncryptedCert = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${fix.license.id}/offline-cert`,
      {
        method: 'POST',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: {
          domain: 'license',
          alg: 'aes-256-gcm+ed25519',
          licenseKey: fix.licenseKey,
          includeVariables: true,
          includeSecrets: true,
          format: 'json',
        },
      },
    );
    expect(adminEncryptedCert.statusCode).toBe(200);
    expect(adminEncryptedCert.headers['cache-control']).toContain('no-store');
    expect(adminEncryptedCert.text).not.toContain('sk_live_NEVER_LEAK_THIS_987654');

    const certBody = adminEncryptedCert.json<{
      data: { pem: string; payload: { variables: Record<string, unknown> } };
    }>().data;
    expect(certBody.payload.variables.PUBLIC_ENDPOINT).toBe('https://api.public.example');
    expect(certBody.payload.variables.TOP_SECRET_API_KEY).toBe('••••••••');

    const jwks = srv.core.signingKeys.getJwks();
    const decrypted = verifyOfflineCert(
      certBody.pem,
      (kid) => {
        const k = jwks.keys.find((x) => x.kid === kid);
        return k ? ed25519PublicKeyFromRaw(k.x) : null;
      },
      { canonicalLicenseKey: fix.licenseKey, expectedDomain: 'license' },
    );
    expect(decrypted.valid).toBe(true);
    expect(decrypted.payload?.variables.TOP_SECRET_API_KEY).toBe('sk_live_NEVER_LEAK_THIS_987654');

    const revealAudits = srv.core.auditLogs.list({ action: 'variable.revealed' });
    const matchAudit = revealAudits.items.find((a) => a.resourceId === fix.license.id);
    expect(matchAudit).toBeTruthy();
    expect(matchAudit!.severity).toBe('high');
    expect(JSON.stringify(matchAudit!.metadata)).toContain('TOP_SECRET_API_KEY');
    expect(JSON.stringify(matchAudit!.metadata)).not.toContain('sk_live_NEVER_LEAK_THIS_987654');
  });

  it('M3-B05: locks pending session after 5 failed verify-totp attempts and revokes concurrent pre-2FA sessions on totp/enable', async () => {
    const srv = await spawn({ tlsEnabled: false });
    await createStaffUser(srv.core, { username: 'totp_harden', role: 'super_admin' });

    // Login TWO concurrent sessions BEFORE enabling TOTP
    const sessA = await loginAdmin(srv.httpPort, 'totp_harden');
    const sessB = await loginAdmin(srv.httpPort, 'totp_harden');
    const sseA = await openSseStream(srv.httpPort, { cookie: sessA.cookie });
    const sseB = await openSseStream(srv.httpPort, { cookie: sessB.cookie });
    await Promise.all([
      sseA.waitForEvent((e) => e.event === 'connected'),
      sseB.waitForEvent((e) => e.event === 'connected'),
    ]);

    // Calling verify-totp on an already-verified (non-2FA) session returns 400
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/auth/verify-totp', {
          method: 'POST',
          cookie: sessA.cookie,
          csrfToken: sessA.csrfToken,
          body: { code: '123456' },
        })
      ).statusCode,
    ).toBe(400);

    // Setup & enable TOTP on sessA
    const setupResp = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/setup', {
      method: 'POST',
      cookie: sessA.cookie,
      csrfToken: sessA.csrfToken,
    });
    expect(setupResp.statusCode).toBe(200);
    const { secretBase32 } = setupResp.json<{ data: { secretBase32: string } }>().data;

    const { code: totpCode } = generateTotp(secretBase32, { timestampMs: Date.now() });
    const enableResp = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/enable', {
      method: 'POST',
      cookie: sessA.cookie,
      csrfToken: sessA.csrfToken,
      body: { code: totpCode },
    });
    expect(enableResp.statusCode).toBe(200);
    const postEnableCookie = extractSessionCookie(enableResp.headers);
    expect(postEnableCookie).toBeTruthy();

    // Pre-existing concurrent session B MUST be revoked immediately (401) and BOTH old SSE streams closed!
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products', { cookie: sessB.cookie }))
        .statusCode,
    ).toBe(401);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: sessB.cookie }))
        .statusCode,
    ).toBe(401);
    await Promise.all([sseA.waitForClose(2_000), sseB.waitForClose(2_000)]);

    // Fresh login creates pending TOTP session -> 5 failed attempts MUST revoke pending session, clear cookie, and log admin.totp_locked
    const pending1 = await loginAdmin(srv.httpPort, 'totp_harden');
    expect(pending1.requiresTotp).toBe(true);

    for (let i = 1; i <= 4; i++) {
      const fail = await adminRequest(srv.httpPort, '/api/v1/admin/auth/verify-totp', {
        method: 'POST',
        cookie: pending1.cookie,
        csrfToken: pending1.csrfToken,
        body: { code: `00000${i}` },
      });
      expect(fail.statusCode).toBe(401);
      // Still valid pending session until 5th failure (fails closed with 403 TOTP_REQUIRED on /auth/session)
      const pendingSess = await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', {
        cookie: pending1.cookie,
      });
      expect(pendingSess.statusCode).toBe(403);
      expect(pendingSess.json<{ error: { code: string } }>().error.code).toBe('TOTP_REQUIRED');
    }

    const fifthFail = await adminRequest(srv.httpPort, '/api/v1/admin/auth/verify-totp', {
      method: 'POST',
      cookie: pending1.cookie,
      csrfToken: pending1.csrfToken,
      body: { code: '000005' },
    });
    expect(fifthFail.statusCode).toBe(401);
    expect(extractSetCookieHeader(fifthFail.headers)).toMatch(/Max-Age=0/i);

    // Pending session MUST now be revoked (401 on /auth/session)
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: pending1.cookie }))
        .statusCode,
    ).toBe(401);

    // Synchronous high-severity admin.totp_locked audit entry recorded
    const lockedAudits = srv.core.auditLogs.list({ action: 'admin.totp_locked' });
    expect(lockedAudits.items.length).toBeGreaterThanOrEqual(1);
    expect(lockedAudits.items[0].severity).toBe('high');

    // Per-user throttle: 5 more wrong attempts on pending2 -> locks pending2 (total 10/10 user quota);
    // 11th attempt on pending3 MUST return 429 RATE_LIMITED!
    const pending2 = await loginAdmin(srv.httpPort, 'totp_harden');
    for (let i = 1; i <= 5; i++) {
      const f = await adminRequest(srv.httpPort, '/api/v1/admin/auth/verify-totp', {
        method: 'POST',
        cookie: pending2.cookie,
        csrfToken: pending2.csrfToken,
        body: { code: `11111${i}` },
      });
      expect(f.statusCode).toBe(401);
    }
    const pending3 = await loginAdmin(srv.httpPort, 'totp_harden');
    const eleventh = await adminRequest(srv.httpPort, '/api/v1/admin/auth/verify-totp', {
      method: 'POST',
      cookie: pending3.cookie,
      csrfToken: pending3.csrfToken,
      body: { code: '999999' },
    });
    expect(eleventh.statusCode).toBe(429);
    expect(eleventh.json<{ error: { code: string } }>().error.code).toBe('RATE_LIMITED');
  });

  it('M3-B06: blocks sessions:write-only API keys from revoking admin web sessions or kicking staff users while still allowing client lease & end-user kicks', async () => {
    const srv = await spawn({ tlsEnabled: false });
    const fix = seedBasicFixture(srv.core);
    const staffAdmin = await createStaffUser(srv.core, { username: 'staff_target', role: 'admin' });
    const endUser = await createStaffUser(srv.core, { username: 'enduser_target', role: 'user' });
    const staffLogin = await loginAdmin(srv.httpPort, 'staff_target');

    const staffSessRow = srv.core.db
      .prepare('SELECT id FROM admin_sessions WHERE user_id = ? AND revoked_at IS NULL LIMIT 1')
      .get(staffAdmin.id) as { id: string };

    // Activate a real client lease on the license
    const act = srv.core.machinesAndLeases.activate({
      licenseId: fix.license.id,
      fingerprint: 'hwid-scope-esc-test-001',
      machineName: 'ClientBox',
    });
    expect(act.valid).toBe(true);
    const leaseId = act.lease!.id;

    // Create a sessions:write-only API key (NO admin:full)
    const sessionsOnlyKey = srv.core.apiKeys.create({
      name: 'Client Sessions Ops Key',
      scopes: ['sessions:read', 'sessions:write'],
    });

    // 1. Rejected 403 on DELETE /sessions/:adminSessionId
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/sessions/${staffSessRow.id}`, {
          method: 'DELETE',
          bearer: sessionsOnlyKey.rawKey,
        })
      ).statusCode,
    ).toBe(403);

    // 2. Rejected 403 on POST /users/:staffId/kick-sessions
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${staffAdmin.id}/kick-sessions`, {
          method: 'POST',
          bearer: sessionsOnlyKey.rawKey,
          body: { reason: 'Attempted staff kick' },
        })
      ).statusCode,
    ).toBe(403);

    // Staff session MUST still be active (200)
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: staffLogin.cookie }))
        .statusCode,
    ).toBe(200);

    // 3. Still ALLOWED 200 on client lease kick & end-user (role=user) kick
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/sessions/${leaseId}`, {
          method: 'DELETE',
          bearer: sessionsOnlyKey.rawKey,
          body: { reason: 'Client lease kick' },
        })
      ).statusCode,
    ).toBe(200);

    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/users/${endUser.id}/kick-sessions`, {
          method: 'POST',
          bearer: sessionsOnlyKey.rawKey,
          body: { reason: 'End-user kick' },
        })
      ).statusCode,
    ).toBe(200);
  });

  it('M3-B07 & M3-B08: multi-product API keys return exact un-truncated results past 200 global rows and are blocked (403 PRODUCT_DENIED) on global dashboard endpoints', async () => {
    const srv = await spawn({ tlsEnabled: false });
    const fixA = seedBasicFixture(srv.core, { product: { slug: 'mp-prod-a', keyPrefix: 'MPA' } });
    const fixB = seedBasicFixture(srv.core, { product: { slug: 'mp-prod-b', keyPrefix: 'MPB' } });
    const fixC = seedBasicFixture(srv.core, { product: { slug: 'mp-prod-c', keyPrefix: 'MPC' } });

    // Create 1 extra license in prodA (total 2 in prodA, 1 in prodC), then 210 newer licenses in prodB!
    srv.core.licenses.create({ productId: fixA.product.id, policyId: fixA.policy.id });
    srv.core.licenses.createBulk({
      productId: fixB.product.id,
      policyId: fixB.policy.id,
      count: 210,
    });

    // Also create >205 global audit logs AFTER prodA's initial audit logs
    const batchAudits = Array.from({ length: 210 }, (_, idx) => ({
      actorType: 'system' as const,
      actorId: 'system',
      action: 'test.noise',
      resourceType: 'license',
      resourceId: `noise-${idx}`,
      productId: fixB.product.id,
      severity: 'low' as const,
    }));
    srv.core.auditLogs.appendBatch(batchAudits);

    // Seed 1 resource per remaining scoped list domain across prodA and prodB so ALL 11 SQL paths are verified
    srv.core.machinesAndLeases.activate({
      licenseId: fixA.license.id,
      fingerprint: 'hwid-mp-prod-a-001',
    });
    srv.core.machinesAndLeases.activate({
      licenseId: fixB.license.id,
      fingerprint: 'hwid-mp-prod-b-001',
    });
    srv.core.variables.upsert({
      productId: fixA.product.id,
      scope: 'product',
      scopeId: fixA.product.id,
      varKey: 'MP_SECRET_A',
      value: 'should_remain_masked_in_scoped_list',
      isSecret: true,
    });
    srv.core.variables.upsert({
      productId: fixB.product.id,
      scope: 'product',
      scopeId: fixB.product.id,
      varKey: 'MP_VAR_B',
      value: 'b_only',
      isSecret: false,
    });
    srv.core.blacklists.add({ productId: fixA.product.id, type: 'ip', value: '198.51.100.77' });
    srv.core.blacklists.add({ productId: fixB.product.id, type: 'ip', value: '198.51.100.88' });
    srv.core.blacklists.add({ productId: null, type: 'ip', value: '198.51.100.99' });
    srv.core.anomalies.configure({ ipHoppingThreshold1h: 1, defaultAction: 'FLAG_ALERT' });
    srv.core.anomalies.observe({ productId: fixA.product.id, licenseId: fixA.license.id, clientIp: '203.0.113.1' });
    srv.core.anomalies.observe({ productId: fixA.product.id, licenseId: fixA.license.id, clientIp: '203.0.113.2' });
    srv.core.anomalies.observe({ productId: fixB.product.id, licenseId: fixB.license.id, clientIp: '203.0.113.3' });
    srv.core.anomalies.observe({ productId: fixB.product.id, licenseId: fixB.license.id, clientIp: '203.0.113.4' });
    srv.core.webhooks.create({
      productId: fixA.product.id,
      name: 'Hook A',
      url: 'https://hooks.example.com/a',
      events: ['license.revoked'],
    });
    srv.core.webhooks.create({
      productId: fixB.product.id,
      name: 'Hook B',
      url: 'https://hooks.example.com/b',
      events: ['license.revoked'],
    });
    const saMp = await createStaffUser(srv.core, { username: 'mp_sa', role: 'super_admin' });
    const saMpLogin = await loginAdmin(srv.httpPort, saMp.username);
    for (const [pid, fid] of [
      [fixA.product.id, 'mp-file-a'],
      [fixB.product.id, 'mp-file-b'],
    ] as const) {
      const mpFile = buildMultipartPayload([
        { name: 'productId', value: pid },
        { name: 'fileid', value: fid },
        { name: 'file', filename: `${fid}.txt`, contentType: 'text/plain', data: Buffer.from(`content-${fid}`) },
      ]);
      expect(
        (
          await adminRequest(srv.httpPort, '/api/v1/admin/files/upload', {
            method: 'POST',
            cookie: saMpLogin.cookie,
            csrfToken: saMpLogin.csrfToken,
            headers: { 'content-type': mpFile.contentType },
            body: mpFile.body,
          })
        ).statusCode,
      ).toBe(201);
    }

    const keyAC = srv.core.apiKeys.create({
      name: 'Multi-Product AC Key',
      scopes: [
        'products:read',
        'policies:read',
        'licenses:read',
        'machines:read',
        'sessions:read',
        'files:read',
        'variables:read',
        'blacklists:read',
        'anomalies:read',
        'webhooks:read',
        'audit:read',
        'dashboard:read',
      ],
      productIds: [fixA.product.id, fixC.product.id],
    });

    // M3-B07: /licenses returns ALL 3 licenses across [prodA, prodC] with exact meta.total=3 (ZERO 200-row truncation!)
    const licList = await adminRequest(srv.httpPort, '/api/v1/admin/licenses?page=1&limit=25', {
      bearer: keyAC.rawKey,
    });
    expect(licList.statusCode).toBe(200);
    expect(licList.text).not.toContain('keyHash');
    expect(licList.text).not.toContain('pepperVersion');
    const licParsed = licList.json<{
      data: Array<{ id: string; productId: string }>;
      meta: { total: number; totalPages: number };
    }>();
    expect(licParsed.meta.total).toBe(3);
    expect(licParsed.data).toHaveLength(3);
    expect(licParsed.data.every((l) => l.productId !== fixB.product.id)).toBe(true);
    expect(licParsed.data.some((l) => l.id === fixA.license.id)).toBe(true);

    // M3-B07: /products returns exact [prodA, prodC]
    const prodList = await adminRequest(srv.httpPort, '/api/v1/admin/products?page=1&limit=25', {
      bearer: keyAC.rawKey,
    });
    expect(prodList.statusCode).toBe(200);
    const prodParsed = prodList.json<{ data: Array<{ id: string }>; meta: { total: number } }>();
    expect(prodParsed.meta.total).toBe(2);
    expect(prodParsed.data.map((p) => p.id).sort()).toEqual(
      [fixA.product.id, fixC.product.id].sort(),
    );

    // M3-B07: verify remaining 8 multi-product SQL list paths + zero secret column leakage
    const polList = await adminRequest(srv.httpPort, '/api/v1/admin/policies', { bearer: keyAC.rawKey });
    expect(polList.statusCode).toBe(200);
    expect(polList.json<{ meta: { total: number } }>().meta.total).toBe(2);

    const machList = await adminRequest(srv.httpPort, '/api/v1/admin/machines', { bearer: keyAC.rawKey });
    expect(machList.statusCode).toBe(200);
    expect(machList.json<{ data: Array<{ productId: string }>; meta: { total: number } }>().meta.total).toBe(1);
    expect(machList.json<{ data: Array<{ productId: string }> }>().data[0].productId).toBe(fixA.product.id);

    const sessList = await adminRequest(srv.httpPort, '/api/v1/admin/sessions', { bearer: keyAC.rawKey });
    expect(sessList.statusCode).toBe(200);
    expect(sessList.text).not.toContain('tokenHash');
    expect(sessList.json<{ data: { leases: Array<{ productId: string }>; leasesMeta: { total: number } } }>().data.leasesMeta.total).toBe(1);

    const fileList = await adminRequest(srv.httpPort, '/api/v1/admin/files', { bearer: keyAC.rawKey });
    expect(fileList.statusCode).toBe(200);
    expect(fileList.text).not.toContain('dek_wrapped');
    expect(fileList.text).not.toContain('storage_name');
    expect(fileList.json<{ data: Array<{ fileid: string }>; meta: { total: number } }>().meta.total).toBe(1);
    expect(fileList.json<{ data: Array<{ fileid: string }> }>().data[0].fileid).toBe('mp-file-a');

    const varList = await adminRequest(srv.httpPort, '/api/v1/admin/variables', { bearer: keyAC.rawKey });
    expect(varList.statusCode).toBe(200);
    expect(varList.text).not.toContain('should_remain_masked_in_scoped_list');
    expect(varList.json<{ data: Array<{ varKey: string; value: string }>; meta: { total: number } }>().meta.total).toBe(1);
    expect(varList.json<{ data: Array<{ value: string }> }>().data[0].value).toBe('••••••••');

    const blList = await adminRequest(srv.httpPort, '/api/v1/admin/blacklists', { bearer: keyAC.rawKey });
    expect(blList.statusCode).toBe(200);
    expect(blList.json<{ data: Array<{ productId: string | null }>; meta: { total: number } }>().meta.total).toBe(1);
    expect(blList.json<{ data: Array<{ productId: string | null }> }>().data[0].productId).toBe(fixA.product.id);

    const anomList = await adminRequest(srv.httpPort, '/api/v1/admin/anomalies', { bearer: keyAC.rawKey });
    expect(anomList.statusCode).toBe(200);
    expect(anomList.json<{ data: Array<{ productId: string | null }>; meta: { total: number } }>().meta.total).toBe(1);
    expect(anomList.json<{ data: Array<{ productId: string | null }> }>().data[0].productId).toBe(fixA.product.id);

    const whList = await adminRequest(srv.httpPort, '/api/v1/admin/webhooks', { bearer: keyAC.rawKey });
    expect(whList.statusCode).toBe(200);
    expect(whList.text).not.toContain('secret_enc');
    expect(whList.text).not.toContain('whsec_');
    expect(whList.json<{ data: Array<{ productId: string | null }>; meta: { total: number } }>().meta.total).toBe(1);
    expect(whList.json<{ data: Array<{ productId: string | null }> }>().data[0].productId).toBe(fixA.product.id);

    // M3-B07: /audit-logs returns prodA/prodC audit logs despite >210 newer prodB logs!
    const auditList = await adminRequest(srv.httpPort, '/api/v1/admin/audit-logs?page=1&limit=25', {
      bearer: keyAC.rawKey,
    });
    expect(auditList.statusCode).toBe(200);
    const auditParsed = auditList.json<{
      data: Array<{ productId: string | null }>;
      meta: { total: number };
    }>();
    expect(auditParsed.meta.total).toBeGreaterThanOrEqual(2);
    expect(
      auditParsed.data.every(
        (a) => a.productId === fixA.product.id || a.productId === fixC.product.id,
      ),
    ).toBe(true);

    // SQLi sort injection still rejected 400 on scoped queries
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/licenses?sort=id;DROP+TABLE+licenses', {
          bearer: keyAC.rawKey,
        })
      ).statusCode,
    ).toBe(400);

    // M3-B08: All 3 global dashboard endpoints MUST reject product-scoped API keys with 403 PRODUCT_DENIED
    for (const dashPath of [
      '/api/v1/admin/dashboard/overview',
      '/api/v1/admin/dashboard/charts/validations?range=7d',
      '/api/v1/admin/dashboard/system-status',
    ]) {
      const resp = await adminRequest(srv.httpPort, dashPath, { bearer: keyAC.rawKey });
      expect(resp.statusCode).toBe(403);
      expect(resp.json<{ error: { code: string } }>().error.code).toBe('PRODUCT_DENIED');
    }
  });

  it('M3-B09, M3-B10, M3-B11, M3-B12, M3-B13, M3-B14, M3-B15, M3-B16, M3-B17, M3-B18, M3-B19: enforces all operational, state, RBAC, atomicity, temp-dir, audit & validation invariants', async () => {
    const srv = await spawn({ tlsEnabled: false });
    const fixA = seedBasicFixture(srv.core, { product: { slug: 'hard-a', keyPrefix: 'HDA' } });
    const fixB = seedBasicFixture(srv.core, { product: { slug: 'hard-b', keyPrefix: 'HDB' } });

    const saUser = await createStaffUser(srv.core, { username: 'hard_sa', role: 'super_admin' });
    const regularUser = await createStaffUser(srv.core, { username: 'hard_user', role: 'user' });
    await createStaffUser(srv.core, { username: 'hard_reseller', role: 'reseller' });
    const sa = await loginAdmin(srv.httpPort, 'hard_sa');
    const reseller = await loginAdmin(srv.httpPort, 'hard_reseller');

    // --- M3-B09: Strict operational setting type validation ---
    for (const invalidSettings of [
      { maintenance_mode: 'false' },
      { maintenance_mode: 'true' },
      { max_login_attempts: '5' },
      { max_login_attempts: 0 },
      { max_login_attempts: 1.5 },
      { lockout_duration_seconds: 5 },
      { max_concurrent_admin_sessions: 101 },
      { admin_session_ttl_seconds: 60 },
      { anomaly_ip_hopping_threshold_1h: '10' },
      { anomaly_default_action: 'INVALID_ACTION' },
    ]) {
      const resp = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
        method: 'PATCH',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: invalidSettings,
      });
      expect(resp.statusCode).toBe(400);
    }
    expect(srv.built.ctx.isMaintenanceMode()).toBe(false);

    // --- M3-B10: Complete frozen_remaining_sec coherence across extend(newExpiresAt), bulk-action(extend), and PATCH(expiresAt) ---
    const makeFrozen30d = () => {
      const expiresAt = nowIso(Date.now() + 30 * 86_400_000);
      const created = srv.core.licenses.create({
        productId: fixA.product.id,
        policyId: fixA.policy.id,
        expiresAt,
      });
      srv.core.licenses.freeze(created.license.id, 'Freeze test', saUser.id);
      return created.license.id;
    };

    // 10a. Single extend with newExpiresAt (+90d)
    const frzNewExpId = makeFrozen30d();
    const target90dIso = nowIso(Date.now() + 90 * 86_400_000);
    const extNewExp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${frzNewExpId}/extend`,
      {
        method: 'POST',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: { newExpiresAt: target90dIso },
      },
    );
    expect(extNewExp.statusCode).toBe(200);
    const unfrz1 = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${frzNewExpId}/unfreeze`,
      {
        method: 'POST',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: {},
      },
    );
    expect(unfrz1.statusCode).toBe(200);
    const rem1Sec = (parseIsoMs(unfrz1.json<{ data: { expiresAt: string } }>().data.expiresAt) - Date.now()) / 1000;
    expect(rem1Sec).toBeGreaterThan(85 * 86_400);

    // 10b. Bulk-action extend (+30d -> ~60d total)
    const frzBulkId = makeFrozen30d();
    const bulkExt = await adminRequest(srv.httpPort, '/api/v1/admin/licenses/bulk-action', {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { ids: [frzBulkId], action: 'extend', addSeconds: 30 * 86_400 },
    });
    expect(bulkExt.statusCode).toBe(200);
    const unfrz2 = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${frzBulkId}/unfreeze`,
      {
        method: 'POST',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: {},
      },
    );
    expect(unfrz2.statusCode).toBe(200);
    const rem2Sec = (parseIsoMs(unfrz2.json<{ data: { expiresAt: string } }>().data.expiresAt) - Date.now()) / 1000;
    expect(rem2Sec).toBeGreaterThan(55 * 86_400);

    // 10c. PATCH expiresAt (+90d)
    const frzPatchId = makeFrozen30d();
    const patchExp = await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${frzPatchId}`, {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { expiresAt: nowIso(Date.now() + 90 * 86_400_000) },
    });
    expect(patchExp.statusCode).toBe(200);
    const unfrz3 = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${frzPatchId}/unfreeze`,
      {
        method: 'POST',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: {},
      },
    );
    expect(unfrz3.statusCode).toBe(200);
    const rem3Sec = (parseIsoMs(unfrz3.json<{ data: { expiresAt: string } }>().data.expiresAt) - Date.now()) / 1000;
    expect(rem3Sec).toBeGreaterThan(85 * 86_400);

    // --- M3-B11: Atomic PATCH /policies/:id entitlement validation (missing & foreign-product) ---
    const originalPolicyName = fixA.policy.name;
    const entB = srv.core.entitlements.create(fixB.product.id, { slug: 'feat-b', name: 'Feat B' });
    for (const badEnts of [['nonexistent-ent-id'], [entB.id]]) {
      const badPolicyPatch = await adminRequest(
        srv.httpPort,
        `/api/v1/admin/policies/${fixA.policy.id}`,
        {
          method: 'PATCH',
          cookie: sa.cookie,
          csrfToken: sa.csrfToken,
          body: { name: 'MUST_NOT_PERSIST', entitlementIds: badEnts },
        },
      );
      expect(badPolicyPatch.statusCode).toBe(400);
      expect(srv.core.policies.getById(fixA.policy.id)?.name).toBe(originalPolicyName);
    }

    // --- M3-B12: Reject usage & entitlement mutations on revoked licenses (409) ---
    const entA = srv.core.entitlements.create(fixA.product.id, { slug: 'feat-x', name: 'Feat X' });
    const revLic = srv.core.licenses.create({ productId: fixA.product.id, policyId: fixA.policy.id });
    srv.core.licenses.revoke(revLic.license.id, 'Permanent revoke', saUser.id);

    for (const reqSpec of [
      {
        path: `/api/v1/admin/licenses/${revLic.license.id}/usage`,
        method: 'POST',
        body: { action: 'increment', amount: 1 },
      },
      {
        path: `/api/v1/admin/licenses/${revLic.license.id}/entitlements`,
        method: 'POST',
        body: { entitlementId: entA.id },
      },
      {
        path: `/api/v1/admin/licenses/${revLic.license.id}/entitlements/${entA.id}`,
        method: 'DELETE',
        body: undefined,
      },
    ]) {
      const r = await adminRequest(srv.httpPort, reqSpec.path, {
        method: reqSpec.method,
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: reqSpec.body,
      });
      expect(r.statusCode).toBe(409);
      expect(r.json<{ error: { code: string } }>().error.code).toBe('INVALID_STATE_TRANSITION');
    }

    // --- M3-B13: Block reseller userId/policyId reassignment via PATCH /licenses/:id ---
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${fixA.license.id}`, {
          method: 'PATCH',
          cookie: reseller.cookie,
          csrfToken: reseller.csrfToken,
          body: { userId: regularUser.id },
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${fixA.license.id}`, {
          method: 'PATCH',
          cookie: reseller.cookie,
          csrfToken: reseller.csrfToken,
          body: { userId: 'nonexistent-user-id-probe' },
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${fixA.license.id}`, {
          method: 'PATCH',
          cookie: reseller.cookie,
          csrfToken: reseller.csrfToken,
          body: { policyId: fixA.policy.id },
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${fixA.license.id}`, {
          method: 'PATCH',
          cookie: reseller.cookie,
          csrfToken: reseller.csrfToken,
          body: { note: 'Reseller note allowed' },
        })
      ).statusCode,
    ).toBe(200);

    // --- M3-B14: Block silent secret downgrade on PATCH /variables/:id ---
    const secretVarResp = await adminRequest(srv.httpPort, '/api/v1/admin/variables', {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: {
        productId: fixA.product.id,
        scope: 'product',
        scopeId: fixA.product.id,
        varKey: 'DOWNGRADE_SECRET',
        value: 'ultra_secret_do_not_expose',
        isSecret: true,
      },
    });
    expect(secretVarResp.statusCode).toBe(201);
    const secretVarId = secretVarResp.json<{ data: { id: string } }>().data.id;

    const silentDowngrade = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/variables/${secretVarId}`,
      {
        method: 'PATCH',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: { isSecret: false },
      },
    );
    expect(silentDowngrade.statusCode).toBe(400);
    expect(silentDowngrade.text).not.toContain('ultra_secret_do_not_expose');
    expect(srv.core.variables.getById(secretVarId)?.isSecret).toBe(true);

    // Supplying explicit replacement value IS allowed
    const explicitReplace = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/variables/${secretVarId}`,
      {
        method: 'PATCH',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: { isSecret: false, value: 'replacement_public_value' },
      },
    );
    expect(explicitReplace.statusCode).toBe(200);
    expect(explicitReplace.json<{ data: { value: string; isSecret: boolean } }>().data).toMatchObject({
      isSecret: false,
      value: 'replacement_public_value',
    });

    // --- M3-B15: Private mkdtemp staging & backup dirs work cleanly ---
    const uploadPayload = buildMultipartPayload([
      { name: 'productId', value: fixA.product.id },
      { name: 'fileid', value: 'mkdtemp-check' },
      { name: 'file', filename: 'ok.txt', contentType: 'text/plain', data: Buffer.from('hello mkdtemp') },
    ]);
    const upResp = await adminRequest(srv.httpPort, '/api/v1/admin/files/upload', {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      headers: { 'content-type': uploadPayload.contentType },
      body: uploadPayload.body,
    });
    expect(upResp.statusCode).toBe(201);

    const bkResp = await adminRequest(srv.httpPort, '/api/v1/admin/backup', {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
    });
    expect(bkResp.statusCode).toBe(200);
    expect(bkResp.rawBody.subarray(0, 6).toString('ascii')).toBe('SLSBK1');
    const actualSha = crypto.createHash('sha256').update(bkResp.rawBody).digest('hex');
    expect(bkResp.headers['x-content-sha256']).toBe(actualSha);

    // --- M3-B16: Block self password-reset on POST /users/:id/reset-password ---
    const selfReset = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/users/${saUser.id}/reset-password`,
      {
        method: 'POST',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: { newPassword: 'An0ther!StrongPassword#2029' },
      },
    );
    expect(selfReset.statusCode).toBe(403);

    // --- M3-B17: Single-machine reset-hwid w/ resetQuota=true writes history + audit even if already deactivated ---
    const actM = srv.core.machinesAndLeases.activate({
      licenseId: fixA.license.id,
      fingerprint: 'hwid-single-quota-reset-001',
    });
    expect(actM.valid).toBe(true);
    const machId = actM.machine!.id;
    // Deactivate first so subsequent reset-hwid runs on an already-deactivated machine with 0 leases
    srv.core.machinesAndLeases.deactivate({
      licenseId: fixA.license.id,
      machineId: machId,
      isAdminOverride: true,
      reason: 'Pre-deactivate',
    });
    srv.core.db
      .prepare('UPDATE licenses SET hwid_resets_used = 3 WHERE id = ?')
      .run(fixA.license.id);

    const singleResetResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${fixA.license.id}/reset-hwid`,
      {
        method: 'POST',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: { machineId: machId, resetQuota: true, reason: 'Quota restore after hardware RMA' },
      },
    );
    expect(singleResetResp.statusCode).toBe(200);
    expect(srv.core.licenses.getById(fixA.license.id)?.hwidResetsUsed).toBe(0);

    const hist = srv.core.licenses.getHistory(fixA.license.id);
    expect(hist.items.some((h) => h.action === 'hwid_reset')).toBe(true);
    const hwidAudits = srv.core.auditLogs.list({ action: 'license.hwid_reset_admin' });
    expect(hwidAudits.items.some((a) => a.resourceId === fixA.license.id)).toBe(true);

    // --- M3-B18: Validate scopeId ownership on POST /variables ---
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/variables', {
          method: 'POST',
          cookie: sa.cookie,
          csrfToken: sa.csrfToken,
          body: {
            productId: fixA.product.id,
            scope: 'product',
            scopeId: fixB.product.id,
            varKey: 'BAD_PROD_SCOPE',
            value: 'x',
          },
        })
      ).statusCode,
    ).toBe(400);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/variables', {
          method: 'POST',
          cookie: sa.cookie,
          csrfToken: sa.csrfToken,
          body: {
            productId: fixA.product.id,
            scope: 'policy',
            scopeId: fixB.policy.id,
            varKey: 'BAD_POL_SCOPE',
            value: 'x',
          },
        })
      ).statusCode,
    ).toBe(400);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/variables', {
          method: 'POST',
          cookie: sa.cookie,
          csrfToken: sa.csrfToken,
          body: {
            productId: fixA.product.id,
            scope: 'license',
            scopeId: fixB.license.id,
            varKey: 'BAD_LIC_SCOPE',
            value: 'x',
          },
        })
      ).statusCode,
    ).toBe(400);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/variables', {
          method: 'POST',
          cookie: sa.cookie,
          csrfToken: sa.csrfToken,
          body: {
            productId: fixA.product.id,
            scope: 'user',
            scopeId: 'nonexistent-user-xyz',
            varKey: 'BAD_USR_SCOPE',
            value: 'x',
          },
        })
      ).statusCode,
    ).toBe(404);

    // --- M3-B19: Reject impossible calendar ISO dates while accepting valid leap dates ---
    for (const badDate of [
      '2026-02-30T00:00:00Z',
      '2025-02-29T00:00:00Z',
      '2026-04-31T00:00:00Z',
      '2026-12-09T24:00:00Z',
    ]) {
      const badDateResp = await adminRequest(srv.httpPort, '/api/v1/admin/licenses', {
        method: 'POST',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: {
          productId: fixA.product.id,
          policyId: fixA.policy.id,
          expiresAt: badDate,
        },
      });
      expect(badDateResp.statusCode).toBe(400);
    }

    const validLeapResp = await adminRequest(srv.httpPort, '/api/v1/admin/licenses', {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: {
        productId: fixA.product.id,
        policyId: fixA.policy.id,
        expiresAt: '2028-02-29T12:00:00Z',
      },
    });
    expect(validLeapResp.statusCode).toBe(201);
  });
});

describe('M3 Iteration 3 Surgical Hardening Regressions (M3-C01..M3-C04)', () => {
  const servers: TestServerHandle[] = [];

  async function spawn(opts?: {
    tlsEnabled?: boolean;
    env?: Record<string, string | undefined>;
  }): Promise<TestServerHandle> {
    const s = await createTestServer(opts);
    servers.push(s);
    return s;
  }

  afterEach(async () => {
    while (servers.length > 0) {
      await servers.pop()!.cleanup();
    }
  });

  it('M3-C01: mid-Argon2id single-session revocation aborts change-password & totp/disable with 401 while keeping legitimate sibling sessions active', async () => {
    const srv = await spawn({
      tlsEnabled: false,
      env: { RATE_LIMIT_AUTH_RPM: '500' },
    });
    await createStaffUser(srv.core, { username: 'sa_c01', role: 'super_admin' });
    await createStaffUser(srv.core, { username: 'adm_c01_a', role: 'admin' });
    await createStaffUser(srv.core, { username: 'adm_c01_b', role: 'admin' });
    const admC = await createStaffUser(srv.core, { username: 'adm_c01_c', role: 'admin' });
    const admD = await createStaffUser(srv.core, { username: 'adm_c01_d', role: 'admin' });

    const sa = await loginAdmin(srv.httpPort, 'sa_c01');

    const getSessionId = async (cookie: string | null): Promise<string> => {
      expect(cookie).toBeTruthy();
      const r = await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie });
      expect(r.statusCode).toBe(200);
      return r.json<{ data: { session: { id: string } } }>().data.session.id;
    };

    // 1. change-password (keepCurrentSession: false) raced against DELETE /sessions/:id
    const sessVictimA = await loginAdmin(srv.httpPort, 'adm_c01_a');
    const sessSiblingA = await loginAdmin(srv.httpPort, 'adm_c01_a');
    const siblingSseA = await openSseStream(srv.httpPort, { cookie: sessSiblingA.cookie });
    await siblingSseA.waitForEvent((e) => e.event === 'connected');
    const victimSessIdA = await getSessionId(sessVictimA.cookie);

    const chgFalsePromise = adminRequest(srv.httpPort, '/api/v1/admin/auth/change-password', {
      method: 'POST',
      cookie: sessVictimA.cookie,
      csrfToken: sessVictimA.csrfToken,
      body: {
        currentPassword: STRONG_TEST_PASSWORD,
        newPassword: 'HijackedFalse!2026#Zz',
        keepCurrentSession: false,
      },
    });
    await sleep(4);
    const delA = await adminRequest(srv.httpPort, `/api/v1/admin/sessions/${victimSessIdA}`, {
      method: 'DELETE',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { reason: 'Revoke compromised session mid-Argon2id' },
    });
    expect(delA.statusCode).toBe(200);

    const chgFalseResp = await chgFalsePromise;
    expect(chgFalseResp.statusCode).toBe(401);

    // Password MUST be unchanged: old password still logs in (200), hijacked password fails (401)
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/auth/login', {
          method: 'POST',
          body: { username: 'adm_c01_a', password: 'HijackedFalse!2026#Zz' },
        })
      ).statusCode,
    ).toBe(401);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/auth/login', {
          method: 'POST',
          body: { username: 'adm_c01_a', password: STRONG_TEST_PASSWORD },
        })
      ).statusCode,
    ).toBe(200);

    // Legitimate sibling session MUST remain 100% valid on HTTP + SSE
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: sessSiblingA.cookie }))
        .statusCode,
    ).toBe(200);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products', { cookie: sessSiblingA.cookie }))
        .statusCode,
    ).toBe(200);
    await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { max_login_attempts: 6 },
    });
    await siblingSseA.waitForEvent(
      (e) =>
        e.event === 'audit' &&
        e.json<{ summary?: { action?: string } }>().summary?.action === 'settings.updated',
    );
    expect(siblingSseA.events.some((e) => e.event === 'disconnected')).toBe(false);
    siblingSseA.close();

    // 2a. change-password (keepCurrentSession: true) raced against POST /auth/logout
    const sessB1 = await loginAdmin(srv.httpPort, 'adm_c01_b');
    const sessB2 = await loginAdmin(srv.httpPort, 'adm_c01_b');
    const chgLogoutPromise = adminRequest(srv.httpPort, '/api/v1/admin/auth/change-password', {
      method: 'POST',
      cookie: sessB1.cookie,
      csrfToken: sessB1.csrfToken,
      body: {
        currentPassword: STRONG_TEST_PASSWORD,
        newPassword: 'HijackedLogout!2026#Zz',
        keepCurrentSession: true,
      },
    });
    await sleep(4);
    const logoutB1 = await adminRequest(srv.httpPort, '/api/v1/admin/auth/logout', {
      method: 'POST',
      cookie: sessB1.cookie,
      csrfToken: sessB1.csrfToken,
    });
    expect(logoutB1.statusCode).toBe(200);
    expect((await chgLogoutPromise).statusCode).toBe(401);

    // Password unchanged + sibling sessB2 still 200
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/auth/login', {
          method: 'POST',
          body: { username: 'adm_c01_b', password: 'HijackedLogout!2026#Zz' },
        })
      ).statusCode,
    ).toBe(401);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: sessB2.cookie }))
        .statusCode,
    ).toBe(200);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products', { cookie: sessB2.cookie }))
        .statusCode,
    ).toBe(200);

    // 2b. change-password (keepCurrentSession: true) raced against DELETE /sessions/:id
    const sessB2Id = await getSessionId(sessB2.cookie);
    const chgKeepDelPromise = adminRequest(srv.httpPort, '/api/v1/admin/auth/change-password', {
      method: 'POST',
      cookie: sessB2.cookie,
      csrfToken: sessB2.csrfToken,
      body: {
        currentPassword: STRONG_TEST_PASSWORD,
        newPassword: 'HijackedDeleteKeep!2026#Zz',
        keepCurrentSession: true,
      },
    });
    await sleep(4);
    const delB2 = await adminRequest(srv.httpPort, `/api/v1/admin/sessions/${sessB2Id}`, {
      method: 'DELETE',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { reason: 'Revoke keepCurrentSession mid-Argon2id' },
    });
    expect(delB2.statusCode).toBe(200);
    expect((await chgKeepDelPromise).statusCode).toBe(401);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/auth/login', {
          method: 'POST',
          body: { username: 'adm_c01_b', password: 'HijackedDeleteKeep!2026#Zz' },
        })
      ).statusCode,
    ).toBe(401);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/auth/login', {
          method: 'POST',
          body: { username: 'adm_c01_b', password: STRONG_TEST_PASSWORD },
        })
      ).statusCode,
    ).toBe(200);

    // 3. totp/disable raced against DELETE /sessions/:id
    const sessCInit = await loginAdmin(srv.httpPort, 'adm_c01_c');
    const setupC = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/setup', {
      method: 'POST',
      cookie: sessCInit.cookie,
      csrfToken: sessCInit.csrfToken,
    });
    expect(setupC.statusCode).toBe(200);
    const { secretBase32: secretC } = setupC.json<{ data: { secretBase32: string } }>().data;
    const enableCodeC = generateTotp(secretC, { timestampMs: Date.now() }).code;
    const enableC = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/enable', {
      method: 'POST',
      cookie: sessCInit.cookie,
      csrfToken: sessCInit.csrfToken,
      body: { code: enableCodeC },
    });
    expect(enableC.statusCode).toBe(200);
    const cookieC1 = extractSessionCookie(enableC.headers);
    const csrfC1 = enableC.json<{ data: { csrfToken: string } }>().data.csrfToken;
    const backupCodesC = enableC.json<{ data: { backupCodes: string[] } }>().data.backupCodes;
    expect(cookieC1).toBeTruthy();

    // Open a legitimate 2FA-verified sibling session using a backup code
    const pendingC2 = await loginAdmin(srv.httpPort, 'adm_c01_c');
    expect(pendingC2.requiresTotp).toBe(true);
    const verifyC2 = await adminRequest(srv.httpPort, '/api/v1/admin/auth/verify-totp', {
      method: 'POST',
      cookie: pendingC2.cookie,
      csrfToken: pendingC2.csrfToken,
      body: { code: backupCodesC[0] },
    });
    expect(verifyC2.statusCode).toBe(200);
    const cookieC2 = extractSessionCookie(verifyC2.headers);
    expect(cookieC2).toBeTruthy();

    const sessC1Id = await getSessionId(cookieC1);
    const disablePromise = adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/disable', {
      method: 'POST',
      cookie: cookieC1,
      csrfToken: csrfC1,
      body: {
        currentPassword: STRONG_TEST_PASSWORD,
        code: backupCodesC[1],
      },
    });
    await sleep(4);
    const delC1 = await adminRequest(srv.httpPort, `/api/v1/admin/sessions/${sessC1Id}`, {
      method: 'DELETE',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { reason: 'Revoke before totp/disable commits' },
    });
    expect(delC1.statusCode).toBe(200);
    expect((await disablePromise).statusCode).toBe(401);

    // TOTP MUST remain enabled and sibling 2FA session MUST remain valid
    expect(srv.core.users.getById(admC.id)?.totpEnabled).toBe(true);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: cookieC2 }))
        .statusCode,
    ).toBe(200);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products', { cookie: cookieC2 })).statusCode,
    ).toBe(200);

    // 4. totp/enable bumps token_version so in-flight change-password on pre-2FA sibling aborts with 401
    const preD1 = await loginAdmin(srv.httpPort, 'adm_c01_d');
    const preD2 = await loginAdmin(srv.httpPort, 'adm_c01_d');
    const setupD = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/setup', {
      method: 'POST',
      cookie: preD1.cookie,
      csrfToken: preD1.csrfToken,
    });
    expect(setupD.statusCode).toBe(200);
    const { secretBase32: secretD } = setupD.json<{ data: { secretBase32: string } }>().data;

    const chgPre2faPromise = adminRequest(srv.httpPort, '/api/v1/admin/auth/change-password', {
      method: 'POST',
      cookie: preD2.cookie,
      csrfToken: preD2.csrfToken,
      body: {
        currentPassword: STRONG_TEST_PASSWORD,
        newPassword: 'HijackedPre2fa!2026#Zz',
        keepCurrentSession: false,
      },
    });
    await sleep(4);
    const enableD = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/enable', {
      method: 'POST',
      cookie: preD1.cookie,
      csrfToken: preD1.csrfToken,
      body: { code: generateTotp(secretD, { timestampMs: Date.now() }).code },
    });
    expect(enableD.statusCode).toBe(200);
    const newCookieD = extractSessionCookie(enableD.headers);
    expect((await chgPre2faPromise).statusCode).toBe(401);
    expect(srv.core.users.getById(admD.id)?.totpEnabled).toBe(true);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: newCookieD }))
        .statusCode,
    ).toBe(200);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/auth/login', {
          method: 'POST',
          body: { username: 'adm_c01_d', password: 'HijackedPre2fa!2026#Zz' },
        })
      ).statusCode,
    ).toBe(401);
  });

  it('M3-C02: validates all 18 operational settings strictly and enforces cross-field file chunk bounds', async () => {
    const srv = await spawn({ tlsEnabled: false });
    await createStaffUser(srv.core, { username: 'sa_c02', role: 'super_admin' });
    const sa = await loginAdmin(srv.httpPort, 'sa_c02');

    // All invalid types & out-of-range values for the 9 newly guarded operational settings MUST return 400 VALIDATION_ERROR
    const invalidPayloads: Array<Record<string, unknown>> = [
      { allow_registration: 'false' },
      { allow_registration: 'true' },
      { allow_registration: 1 },
      { allow_registration: 0 },
      { file_chunk_size_min: 'notanumber' },
      { file_chunk_size_min: 4095 },
      { file_chunk_size_min: 262_145 },
      { file_chunk_size_min: 4096.5 },
      { file_chunk_size_max: 0 },
      { file_chunk_size_max: 4095 },
      { file_chunk_size_max: 300_000 },
      { file_chunk_size_default: 'bad' },
      { file_chunk_size_default: 1024 },
      { default_offline_cert_ttl_seconds: 'bad' },
      { default_offline_cert_ttl_seconds: 59 },
      { audit_checkpoint_interval: 0 },
      { audit_checkpoint_interval: 'bad' },
      { clock_skew_ms: 'bad' },
      { clock_skew_ms: 999 },
      { default_lease_ttl_seconds: 1 },
      { default_lease_ttl_seconds: 'bad' },
      { default_heartbeat_interval_seconds: 1 },
      { default_heartbeat_interval_seconds: 'bad' },
      // Whitespace-padded bypass & duplicate trimmed key attempts
      { ' allow_registration ': 'false' },
      { ' file_chunk_size_max ': 0 },
      { file_chunk_size_min: 4096, ' file_chunk_size_min ': 8192 },
    ];

    for (const payload of invalidPayloads) {
      const resp = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
        method: 'PATCH',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: payload,
      });
      expect(resp.statusCode).toBe(400);
      expect(resp.json<{ error: { code: string } }>().error.code).toBe('VALIDATION_ERROR');
    }

    // Cross-field chunk violations against defaults (min=4096, default=65536, max=262144)
    const crossFieldInvalid: Array<Record<string, unknown>> = [
      { file_chunk_size_min: 131_072, file_chunk_size_max: 65_536 },
      { file_chunk_size_default: 4_096, file_chunk_size_min: 8_192 },
      { file_chunk_size_max: 32_768 }, // existing default is 65536 > 32768
      { file_chunk_size_min: 131_072 }, // existing default is 65536 < 131072
    ];
    for (const payload of crossFieldInvalid) {
      const resp = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
        method: 'PATCH',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        body: payload,
      });
      expect(resp.statusCode).toBe(400);
      expect(resp.json<{ error: { code: string } }>().error.code).toBe('VALIDATION_ERROR');
    }

    // Valid coordinated chunk update succeeds (200)
    const validChunks = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: {
        file_chunk_size_min: 8_192,
        file_chunk_size_default: 16_384,
        file_chunk_size_max: 32_768,
      },
    });
    expect(validChunks.statusCode).toBe(200);

    // Subsequent single-field updates that violate the newly persisted bounds MUST fail 400
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
          method: 'PATCH',
          cookie: sa.cookie,
          csrfToken: sa.csrfToken,
          body: { file_chunk_size_default: 4_096 },
        })
      ).statusCode,
    ).toBe(400);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
          method: 'PATCH',
          cookie: sa.cookie,
          csrfToken: sa.csrfToken,
          body: { file_chunk_size_default: 65_536 },
        })
      ).statusCode,
    ).toBe(400);

    // Valid boolean allow_registration: false + remaining 5 operational settings succeed (200)
    const validOps = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: {
        allow_registration: false,
        default_offline_cert_ttl_seconds: 86_400,
        audit_checkpoint_interval: 500,
        clock_skew_ms: 120_000,
        default_lease_ttl_seconds: 300,
        default_heartbeat_interval_seconds: 60,
      },
    });
    expect(validOps.statusCode).toBe(200);
    expect(srv.core.telemetryAndSettings.getTypedSetting<boolean>('allow_registration', true)).toBe(
      false,
    );
  });

  it('M3-C03: concurrent change-password (keepCurrentSession: true) ref-counts SSE preservation so a failing overlap never drops the preserved stream', async () => {
    const srv = await spawn({
      tlsEnabled: false,
      env: { RATE_LIMIT_AUTH_RPM: '500' },
    });
    await createStaffUser(srv.core, { username: 'sa_c03', role: 'super_admin' });
    await createStaffUser(srv.core, { username: 'adm_c03', role: 'admin' });
    const sa = await loginAdmin(srv.httpPort, 'sa_c03');
    const adm = await loginAdmin(srv.httpPort, 'adm_c03');

    const sseAdm = await openSseStream(srv.httpPort, { cookie: adm.cookie });
    await sseAdm.waitForEvent((e) => e.event === 'connected');

    // Concurrently fire a failing wrong-password request (401) and a succeeding keepCurrentSession=true request (200)
    const [wrongResp, validResp] = await Promise.all([
      adminRequest(srv.httpPort, '/api/v1/admin/auth/change-password', {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: {
          currentPassword: 'WrongPassword!123#Aa',
          newPassword: 'RaceStrong!2026#Cc',
          keepCurrentSession: true,
        },
      }),
      adminRequest(srv.httpPort, '/api/v1/admin/auth/change-password', {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: {
          currentPassword: STRONG_TEST_PASSWORD,
          newPassword: 'RaceStrong!2026#Cc',
          keepCurrentSession: true,
        },
      }),
    ]);

    expect(wrongResp.statusCode).toBe(401);
    expect(validResp.statusCode).toBe(200);
    const rotatedCookie = extractSessionCookie(validResp.headers);
    const rotatedCsrf = validResp.json<{ data: { csrfToken: string } }>().data.csrfToken;
    expect(rotatedCookie).toBeTruthy();

    // Preserved SSE stream MUST stay open and receive subsequent live events
    await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { max_login_attempts: 9 },
    });
    const postEvent = await sseAdm.waitForEvent(
      (e) =>
        e.event === 'audit' &&
        e.json<{ summary?: { action?: string } }>().summary?.action === 'settings.updated',
    );
    expect(postEvent).toBeTruthy();
    expect(sseAdm.events.some((e) => e.event === 'disconnected')).toBe(false);

    // Subsequent logout with rotated cookie + CSRF MUST cleanly disconnect the migrated SSE stream
    const logoutResp = await adminRequest(srv.httpPort, '/api/v1/admin/auth/logout', {
      method: 'POST',
      cookie: rotatedCookie,
      csrfToken: rotatedCsrf,
    });
    expect(logoutResp.statusCode).toBe(200);
    await sseAdm.waitForClose(2_000);
    expect(sseAdm.events.some((e) => e.event === 'disconnected')).toBe(true);
  });

  it('M3-C04: upload staging directory cleanup finishes strictly before HTTP 201 is flushed', async () => {
    const srv = await spawn({ tlsEnabled: false });
    const fix = seedBasicFixture(srv.core, { product: { slug: 'c04-up', keyPrefix: 'C04' } });
    await createStaffUser(srv.core, { username: 'sa_c04', role: 'super_admin' });
    const sa = await loginAdmin(srv.httpPort, 'sa_c04');

    const beforeDirs = new Set(
      fs.readdirSync(os.tmpdir()).filter((name) => name.startsWith('sls-upload-')),
    );

    const payload = buildMultipartPayload([
      { name: 'productId', value: fix.product.id },
      { name: 'fileid', value: 'c04-clean-flush' },
      {
        name: 'file',
        filename: 'clean.txt',
        contentType: 'text/plain',
        data: Buffer.from('strictly cleaned before 201 flush'),
      },
    ]);

    const resp = await adminRequest(srv.httpPort, '/api/v1/admin/files/upload', {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      headers: { 'content-type': payload.contentType },
      body: payload.body,
    });
    expect(resp.statusCode).toBe(201);

    // Zero sleep: staging dir MUST already be gone the instant HTTP 201 arrives
    const leftoverDirs = fs
      .readdirSync(os.tmpdir())
      .filter((name) => name.startsWith('sls-upload-') && !beforeDirs.has(name));
    expect(leftoverDirs).toEqual([]);
  });
});

describe('M3 Iteration 4 Surgical Hardening Regressions (M3-D01..M3-D03)', () => {
  const servers: TestServerHandle[] = [];

  async function spawn(opts?: {
    tlsEnabled?: boolean;
    env?: Record<string, string | undefined>;
  }): Promise<TestServerHandle> {
    const s = await createTestServer(opts);
    servers.push(s);
    return s;
  }

  afterEach(async () => {
    while (servers.length > 0) {
      await servers.pop()!.cleanup();
    }
  });

  it('M3-D01: POST /auth/totp/disable atomically revokes pre-existing pending-TOTP sessions while keeping verified sessions and SSE active', async () => {
    const srv = await spawn({
      tlsEnabled: false,
      env: { RATE_LIMIT_AUTH_RPM: '500' },
    });
    const admUser = await createStaffUser(srv.core, { username: 'adm_d01', role: 'admin' });

    // Enroll TOTP on adm_d01 to establish verified legitSess
    const initLogin = await loginAdmin(srv.httpPort, 'adm_d01');
    const setupResp = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/setup', {
      method: 'POST',
      cookie: initLogin.cookie,
      csrfToken: initLogin.csrfToken,
    });
    expect(setupResp.statusCode).toBe(200);
    const { secretBase32 } = setupResp.json<{ data: { secretBase32: string } }>().data;

    const enableResp = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/enable', {
      method: 'POST',
      cookie: initLogin.cookie,
      csrfToken: initLogin.csrfToken,
      body: { code: generateTotp(secretBase32, { timestampMs: Date.now() }).code },
    });
    expect(enableResp.statusCode).toBe(200);
    const legitCookie = extractSessionCookie(enableResp.headers);
    const enableData = enableResp.json<{
      data: { csrfToken: string; backupCodes: string[] };
    }>().data;
    expect(legitCookie).toBeTruthy();

    // Establish a second 2FA-verified sibling session and open live SSE on BOTH verified sessions
    const sibPending = await loginAdmin(srv.httpPort, 'adm_d01');
    expect(sibPending.requiresTotp).toBe(true);
    const sibVerify = await adminRequest(srv.httpPort, '/api/v1/admin/auth/verify-totp', {
      method: 'POST',
      cookie: sibPending.cookie,
      csrfToken: sibPending.csrfToken,
      body: { code: enableData.backupCodes[0] },
    });
    expect(sibVerify.statusCode).toBe(200);
    const sibCookie = extractSessionCookie(sibVerify.headers);
    expect(sibCookie).toBeTruthy();

    const sseLegit = await openSseStream(srv.httpPort, { cookie: legitCookie });
    const sseSibling = await openSseStream(srv.httpPort, { cookie: sibCookie });
    await Promise.all([
      sseLegit.waitForEvent((e) => e.event === 'connected'),
      sseSibling.waitForEvent((e) => e.event === 'connected'),
    ]);

    // Attacker with stolen password only obtains a pending-TOTP session (totp_verified = 0)
    const attackerPending = await loginAdmin(srv.httpPort, 'adm_d01');
    expect(attackerPending.resp.statusCode).toBe(200);
    expect(attackerPending.requiresTotp).toBe(true);
    expect(attackerPending.cookie).toBeTruthy();

    // Pre-disable: attackerPending MUST be blocked 403 TOTP_REQUIRED on protected endpoints
    const preGet = await adminRequest(srv.httpPort, '/api/v1/admin/products', {
      cookie: attackerPending.cookie,
    });
    expect(preGet.statusCode).toBe(403);
    expect(preGet.json<{ error: { code: string } }>().error.code).toBe('TOTP_REQUIRED');

    const prePost = await adminRequest(srv.httpPort, '/api/v1/admin/products', {
      method: 'POST',
      cookie: attackerPending.cookie,
      csrfToken: attackerPending.csrfToken,
      body: { name: 'PreDisableAttempt', slug: 'pre-disable-attempt', keyPrefix: 'PDA' },
    });
    expect(prePost.statusCode).toBe(403);
    expect(prePost.json<{ error: { code: string } }>().error.code).toBe('TOTP_REQUIRED');

    // Legitimate admin disables TOTP 2FA -> MUST atomically revoke attackerPending
    const disableResp = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/disable', {
      method: 'POST',
      cookie: legitCookie,
      csrfToken: enableData.csrfToken,
      body: {
        currentPassword: STRONG_TEST_PASSWORD,
        code: enableData.backupCodes[1],
      },
    });
    expect(disableResp.statusCode).toBe(200);
    expect(disableResp.json<{ data: { enabled: boolean } }>().data.enabled).toBe(false);
    expect(srv.core.users.getById(admUser.id)?.totpEnabled).toBe(false);

    // Post-disable: attackerPending MUST immediately receive 401 on ALL endpoints (ZERO silent promotion)
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', {
          cookie: attackerPending.cookie,
        })
      ).statusCode,
    ).toBe(401);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/products', {
          cookie: attackerPending.cookie,
        })
      ).statusCode,
    ).toBe(401);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/products', {
          method: 'POST',
          cookie: attackerPending.cookie,
          csrfToken: attackerPending.csrfToken,
          body: { name: 'HijackedProd', slug: 'hijacked-prod', keyPrefix: 'HJK' },
        })
      ).statusCode,
    ).toBe(401);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/setup', {
          method: 'POST',
          cookie: attackerPending.cookie,
          csrfToken: attackerPending.csrfToken,
        })
      ).statusCode,
    ).toBe(401);

    // Legitimate verified sessions (caller + sibling) MUST remain 100% active on HTTP, CSRF, and live SSE
    const legitSessCheck = await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', {
      cookie: legitCookie,
    });
    expect(legitSessCheck.statusCode).toBe(200);
    expect(legitSessCheck.json<{ data: { authenticated: boolean } }>().data.authenticated).toBe(
      true,
    );

    const sibSessCheck = await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', {
      cookie: sibCookie,
    });
    expect(sibSessCheck.statusCode).toBe(200);
    expect(sibSessCheck.json<{ data: { authenticated: boolean } }>().data.authenticated).toBe(true);

    const legitMutate = await adminRequest(srv.httpPort, '/api/v1/admin/products', {
      method: 'POST',
      cookie: legitCookie,
      csrfToken: enableData.csrfToken,
      body: { name: 'PostDisableLegit', slug: 'post-disable-legit', keyPrefix: 'PDL' },
    });
    expect(legitMutate.statusCode).toBe(201);

    await Promise.all([
      sseLegit.waitForEvent(
        (e) =>
          e.event === 'audit' &&
          e.json<{ summary?: { action?: string } }>().summary?.action === 'product.created',
      ),
      sseSibling.waitForEvent(
        (e) =>
          e.event === 'audit' &&
          e.json<{ summary?: { action?: string } }>().summary?.action === 'product.created',
      ),
    ]);
    expect(sseLegit.events.some((e) => e.event === 'disconnected')).toBe(false);
    expect(sseSibling.events.some((e) => e.event === 'disconnected')).toBe(false);

    sseLegit.close();
    sseSibling.close();
  });

  it('M3-D02: max_concurrent_admin_sessions eviction bumps token_version & disconnects SSE so mid-Argon2id change-password and totp/disable abort cleanly with 401', async () => {
    const srv = await spawn({
      tlsEnabled: false,
      env: { RATE_LIMIT_AUTH_RPM: '500' },
    });
    await createStaffUser(srv.core, { username: 'sa_d02', role: 'super_admin' });
    await createStaffUser(srv.core, { username: 'adm_d02_a', role: 'admin' });
    await createStaffUser(srv.core, { username: 'adm_d02_b', role: 'admin' });
    const admC = await createStaffUser(srv.core, { username: 'adm_d02_c', role: 'admin' });

    const sa = await loginAdmin(srv.httpPort, 'sa_d02');
    const setMax = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { max_concurrent_admin_sessions: 2 },
    });
    expect(setMax.statusCode).toBe(200);

    // Vector (a): S1 mid-Argon2id change-password (keepCurrentSession: false) evicted by S3 login
    const s1a = await loginAdmin(srv.httpPort, 'adm_d02_a');
    await sleep(5);
    const s2a = await loginAdmin(srv.httpPort, 'adm_d02_a');
    const sseS1a = await openSseStream(srv.httpPort, { cookie: s1a.cookie });
    const sseS2a = await openSseStream(srv.httpPort, { cookie: s2a.cookie });
    await Promise.all([
      sseS1a.waitForEvent((e) => e.event === 'connected'),
      sseS2a.waitForEvent((e) => e.event === 'connected'),
    ]);

    const chgFalsePromise = adminRequest(srv.httpPort, '/api/v1/admin/auth/change-password', {
      method: 'POST',
      cookie: s1a.cookie,
      csrfToken: s1a.csrfToken,
      body: {
        currentPassword: STRONG_TEST_PASSWORD,
        newPassword: 'EvictedFalse!2026#Zz',
        keepCurrentSession: false,
      },
    });
    await sleep(4);
    const s3a = await loginAdmin(srv.httpPort, 'adm_d02_a');
    expect(s3a.resp.statusCode).toBe(200);

    const chgFalseResp = await chgFalsePromise;
    expect(chgFalseResp.statusCode).toBe(401);
    await sseS1a.waitForClose(2_000);
    expect(sseS1a.events.some((e) => e.event === 'disconnected')).toBe(true);

    // S1a revoked, S2a & S3a remain 200 active, password unchanged
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: s1a.cookie }))
        .statusCode,
    ).toBe(401);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: s2a.cookie }))
        .statusCode,
    ).toBe(200);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: s3a.cookie }))
        .statusCode,
    ).toBe(200);
    expect(sseS2a.events.some((e) => e.event === 'disconnected')).toBe(false);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/auth/login', {
          method: 'POST',
          body: { username: 'adm_d02_a', password: 'EvictedFalse!2026#Zz' },
        })
      ).statusCode,
    ).toBe(401);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/auth/login', {
          method: 'POST',
          body: { username: 'adm_d02_a', password: STRONG_TEST_PASSWORD },
        })
      ).statusCode,
    ).toBe(200);
    await sseS2a.waitForClose(2_000);
    expect(sseS2a.events.some((e) => e.event === 'disconnected')).toBe(true);
    sseS2a.close();

    // Vector (b): S1 mid-Argon2id change-password (keepCurrentSession: true) evicted by S3 login
    const s1b = await loginAdmin(srv.httpPort, 'adm_d02_b');
    await sleep(5);
    const s2b = await loginAdmin(srv.httpPort, 'adm_d02_b');
    const sseS1b = await openSseStream(srv.httpPort, { cookie: s1b.cookie });
    await sseS1b.waitForEvent((e) => e.event === 'connected');

    const chgKeepPromise = adminRequest(srv.httpPort, '/api/v1/admin/auth/change-password', {
      method: 'POST',
      cookie: s1b.cookie,
      csrfToken: s1b.csrfToken,
      body: {
        currentPassword: STRONG_TEST_PASSWORD,
        newPassword: 'EvictedKeep!2026#Zz',
        keepCurrentSession: true,
      },
    });
    await sleep(4);
    const s3b = await loginAdmin(srv.httpPort, 'adm_d02_b');
    expect(s3b.resp.statusCode).toBe(200);

    const chgKeepResp = await chgKeepPromise;
    expect(chgKeepResp.statusCode).toBe(401);
    await sseS1b.waitForClose(2_000);
    expect(sseS1b.events.some((e) => e.event === 'disconnected')).toBe(true);

    // S2b & S3b MUST still be 200 active and password MUST be completely unchanged
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: s1b.cookie }))
        .statusCode,
    ).toBe(401);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: s2b.cookie }))
        .statusCode,
    ).toBe(200);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: s3b.cookie }))
        .statusCode,
    ).toBe(200);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/auth/login', {
          method: 'POST',
          body: { username: 'adm_d02_b', password: 'EvictedKeep!2026#Zz' },
        })
      ).statusCode,
    ).toBe(401);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/auth/login', {
          method: 'POST',
          body: { username: 'adm_d02_b', password: STRONG_TEST_PASSWORD },
        })
      ).statusCode,
    ).toBe(200);

    // Vector (c): 2FA-enabled S1 mid-Argon2id totp/disable evicted by pending-TOTP S3 login
    const initC = await loginAdmin(srv.httpPort, 'adm_d02_c');
    const setupC = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/setup', {
      method: 'POST',
      cookie: initC.cookie,
      csrfToken: initC.csrfToken,
    });
    expect(setupC.statusCode).toBe(200);
    const { secretBase32: secretC } = setupC.json<{ data: { secretBase32: string } }>().data;
    const enableC = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/enable', {
      method: 'POST',
      cookie: initC.cookie,
      csrfToken: initC.csrfToken,
      body: { code: generateTotp(secretC, { timestampMs: Date.now() }).code },
    });
    expect(enableC.statusCode).toBe(200);
    const cookieC1 = extractSessionCookie(enableC.headers);
    const enableCData = enableC.json<{
      data: { csrfToken: string; backupCodes: string[] };
    }>().data;
    expect(cookieC1).toBeTruthy();

    await sleep(5);
    const tCalib0 = performance.now();
    const pendingC2 = await loginAdmin(srv.httpPort, 'adm_d02_c');
    const argonMs = performance.now() - tCalib0;
    expect(pendingC2.requiresTotp).toBe(true);

    const verifyC2 = await adminRequest(srv.httpPort, '/api/v1/admin/auth/verify-totp', {
      method: 'POST',
      cookie: pendingC2.cookie,
      csrfToken: pendingC2.csrfToken,
      body: { code: enableCData.backupCodes[0] },
    });
    expect(verifyC2.statusCode).toBe(200);
    const cookieC2 = extractSessionCookie(verifyC2.headers);
    expect(cookieC2).toBeTruthy();

    const sseC1 = await openSseStream(srv.httpPort, { cookie: cookieC1 });
    const sseC2 = await openSseStream(srv.httpPort, { cookie: cookieC2 });
    await Promise.all([
      sseC1.waitForEvent((e) => e.event === 'connected'),
      sseC2.waitForEvent((e) => e.event === 'connected'),
    ]);

    // Launch pending-TOTP S3 login first, wait ~65% of one Argon2id cycle so S1 enters
    // disableTotp() before S3 commits and finishes Argon2id strictly AFTER S3 evicts S1.
    const s3cPromise = loginAdmin(srv.httpPort, 'adm_d02_c');
    await sleep(Math.max(15, Math.min(180, Math.floor(argonMs * 0.65))));
    const disableC1Promise = adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/disable', {
      method: 'POST',
      cookie: cookieC1,
      csrfToken: enableCData.csrfToken,
      body: {
        currentPassword: STRONG_TEST_PASSWORD,
        code: enableCData.backupCodes[1],
      },
    });

    const [s3c, disableC1Resp] = await Promise.all([s3cPromise, disableC1Promise]);
    expect(s3c.resp.statusCode).toBe(200);
    expect(s3c.requiresTotp).toBe(true);
    expect(disableC1Resp.statusCode).toBe(401);

    await sseC1.waitForClose(2_000);
    expect(sseC1.events.some((e) => e.event === 'disconnected')).toBe(true);

    // TOTP MUST remain enabled, S2 remains active on HTTP & SSE, S1 is 401
    expect(srv.core.users.getById(admC.id)?.totpEnabled).toBe(true);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: cookieC1 }))
        .statusCode,
    ).toBe(401);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', { cookie: cookieC2 }))
        .statusCode,
    ).toBe(200);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products', { cookie: cookieC2 })).statusCode,
    ).toBe(200);
    expect(sseC2.events.some((e) => e.event === 'disconnected')).toBe(false);
    sseC2.close();
  });

  it('M3-D03: PATCH /api/v1/admin/settings rejects trimmed prototype keys, NUL/space keys, and >128-char keys with 400 VALIDATION_ERROR while accepting valid custom keys', async () => {
    const srv = await spawn({ tlsEnabled: false });
    await createStaffUser(srv.core, { username: 'sa_d03', role: 'super_admin' });
    const sa = await loginAdmin(srv.httpPort, 'sa_d03');

    const beforeKeys = new Set(
      (
        srv.core.db.prepare('SELECT setting_key FROM system_settings').all() as Array<{
          setting_key: string;
        }>
      ).map((r) => r.setting_key),
    );

    const overlongKey = 'k'.repeat(129);
    const maliciousRawJsonPayloads = [
      '{" __proto__ ": {"polluted": true}}',
      '{" constructor ": {"prototype": {"polluted": true}}}',
      '{" prototype ": "bad"}',
      '{"allow_registration\\u0000": false}',
      '{"bad key with space": 1}',
      JSON.stringify({ [overlongKey]: 'too-long' }),
    ];

    for (const rawJson of maliciousRawJsonPayloads) {
      const resp = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
        method: 'PATCH',
        cookie: sa.cookie,
        csrfToken: sa.csrfToken,
        headers: { 'content-type': 'application/json' },
        body: rawJson,
      });
      expect(resp.statusCode).toBe(400);
      expect(resp.json<{ error: { code: string } }>().error.code).toBe('VALIDATION_ERROR');
    }

    // Verify 0 unauthorized rows were persisted in system_settings
    const afterRejectKeys = (
      srv.core.db.prepare('SELECT setting_key FROM system_settings').all() as Array<{
        setting_key: string;
      }>
    ).map((r) => r.setting_key);
    expect(afterRejectKeys.filter((k) => !beforeKeys.has(k))).toEqual([]);

    // Valid custom key matching /^[a-zA-Z0-9._-]{1,128}$/ MUST succeed (200)
    const validCustom = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { 'custom.flag-1_ok': true },
    });
    expect(validCustom.statusCode).toBe(200);
    expect(srv.core.telemetryAndSettings.getTypedSetting<boolean>('custom.flag-1_ok', false)).toBe(
      true,
    );
  });

  it('M6-C1-03: PATCH /api/v1/admin/settings syncs anomaly_action <-> anomaly_default_action, rejects conflicts (400), and live-updates AnomalyService', async () => {
    const srv = await spawn({ tlsEnabled: false });
    await createStaffUser(srv.core, { username: 'sa_c103', role: 'super_admin' });
    const sa = await loginAdmin(srv.httpPort, 'sa_c103');
    const fixture = seedBasicFixture(srv.core);

    // 1. Conflicting alias values in same PATCH MUST return 400 VALIDATION_ERROR
    const conflictRes = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: {
        anomaly_action: 'AUTO_BAN',
        anomaly_default_action: 'FLAG_ALERT',
      },
    });
    expect(conflictRes.statusCode).toBe(400);
    expect(conflictRes.json<{ error: { code: string } }>().error.code).toBe('VALIDATION_ERROR');

    // 2. Setting anomaly_action: AUTO_BAN syncs anomaly_default_action and live-configures AUTO_BAN
    const setBan = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { anomaly_action: 'AUTO_BAN', anomaly_replay_spike_threshold_10m: 2 },
    });
    expect(setBan.statusCode).toBe(200);
    expect(srv.core.telemetryAndSettings.getTypedSetting<string>('anomaly_action', '')).toBe(
      'AUTO_BAN',
    );
    expect(
      srv.core.telemetryAndSettings.getTypedSetting<string>('anomaly_default_action', ''),
    ).toBe('AUTO_BAN');

    const { license: lic1 } = srv.core.licenses.create({
      productId: fixture.product.id,
      policyId: fixture.policy.id,
    });
    const now1 = Date.now();
    for (let i = 0; i < 2; i++) {
      srv.core.anomalies.observe({
        productId: fixture.product.id,
        licenseId: lic1.id,
        clientIp: '198.51.100.11',
        replayOrSkewError: true,
        nowMs: now1 + i * 10,
      });
    }
    const banAlerts = srv.core.anomalies.observe({
      productId: fixture.product.id,
      licenseId: lic1.id,
      clientIp: '198.51.100.11',
      replayOrSkewError: true,
      nowMs: now1 + 100,
    });
    expect(banAlerts.length).toBeGreaterThanOrEqual(1);
    expect(banAlerts[0]!.actionTaken).toBe('AUTO_BAN');
    expect(srv.core.licenses.getById(lic1.id)?.status).toBe('banned');

    // 3. Updating canonical anomaly_default_action: FLAG_ALERT MUST override previous anomaly_action immediately
    const setFlag = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { anomaly_default_action: 'FLAG_ALERT' },
    });
    expect(setFlag.statusCode).toBe(200);
    expect(srv.core.telemetryAndSettings.getTypedSetting<string>('anomaly_action', '')).toBe(
      'FLAG_ALERT',
    );
    expect(
      srv.core.telemetryAndSettings.getTypedSetting<string>('anomaly_default_action', ''),
    ).toBe('FLAG_ALERT');

    const { license: lic2 } = srv.core.licenses.create({
      productId: fixture.product.id,
      policyId: fixture.policy.id,
    });
    const now2 = now1 + 1000;
    for (let i = 0; i < 2; i++) {
      srv.core.anomalies.observe({
        productId: fixture.product.id,
        licenseId: lic2.id,
        clientIp: '198.51.100.12',
        replayOrSkewError: true,
        nowMs: now2 + i * 10,
      });
    }
    const flagAlerts = srv.core.anomalies.observe({
      productId: fixture.product.id,
      licenseId: lic2.id,
      clientIp: '198.51.100.12',
      replayOrSkewError: true,
      nowMs: now2 + 100,
    });
    expect(flagAlerts.length).toBeGreaterThanOrEqual(1);
    expect(flagAlerts[0]!.actionTaken).toBe('FLAG_ALERT');
    expect(srv.core.licenses.getById(lic2.id)?.status).not.toBe('banned');
  });

  it('M6-C1-04: PATCH /api/v1/admin/webhooks/:id rejects events: [] on outbound_event (400) while allowing it on client_proxy (200)', async () => {
    const srv = await spawn({ tlsEnabled: false });
    await createStaffUser(srv.core, { username: 'sa_c104', role: 'super_admin' });
    const sa = await loginAdmin(srv.httpPort, 'sa_c104');
    const fixture = seedBasicFixture(srv.core);

    const createOutbound = await adminRequest(srv.httpPort, '/api/v1/admin/webhooks', {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: {
        productId: fixture.product.id,
        name: 'Outbound Hook',
        url: 'https://hooks.example.com/outbound',
        mode: 'outbound_event',
        events: ['license.created'],
      },
    });
    expect(createOutbound.statusCode).toBe(201);
    const outboundId = createOutbound.json<{ data: { webhook: { id: string } } }>().data.webhook.id;

    const clearOutbound = await adminRequest(srv.httpPort, `/api/v1/admin/webhooks/${outboundId}`, {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { events: [] },
    });
    expect(clearOutbound.statusCode).toBe(400);
    expect(clearOutbound.json<{ error: { code: string } }>().error.code).toBe('VALIDATION_ERROR');

    const createProxy = await adminRequest(srv.httpPort, '/api/v1/admin/webhooks', {
      method: 'POST',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: {
        productId: fixture.product.id,
        name: 'Client Proxy Hook',
        url: 'https://hooks.example.com/proxy',
        mode: 'client_proxy',
        events: [],
      },
    });
    expect(createProxy.statusCode).toBe(201);
    const proxyId = createProxy.json<{ data: { webhook: { id: string } } }>().data.webhook.id;

    const clearProxy = await adminRequest(srv.httpPort, `/api/v1/admin/webhooks/${proxyId}`, {
      method: 'PATCH',
      cookie: sa.cookie,
      csrfToken: sa.csrfToken,
      body: { events: [] },
    });
    expect(clearProxy.statusCode).toBe(200);
  });

  it('M6-R2-02: sls_session_hint transitions pending -> active on 2FA verify-totp and clears with Max-Age=0 on logout', async () => {
    const srv = await spawn({ tlsEnabled: false });
    const admin = await createStaffUser(srv.core, { username: 'totp_hint_admin', role: 'admin' });
    const initial = await loginAdmin(srv.httpPort, 'totp_hint_admin');

    // Non-2FA login emits sls_session (HttpOnly) + sls_session_hint=active (non-HttpOnly, SameSite=Strict)
    const loginNon2fa = await adminRequest(srv.httpPort, '/api/v1/admin/auth/login', {
      method: 'POST',
      body: { identifier: 'totp_hint_admin', password: STRONG_TEST_PASSWORD },
    });
    expect(loginNon2fa.statusCode).toBe(200);
    const non2faSetCookies = loginNon2fa.headers['set-cookie'];
    const non2faList = Array.isArray(non2faSetCookies)
      ? non2faSetCookies
      : non2faSetCookies
        ? [non2faSetCookies]
        : [];
    const non2faHint = non2faList.find((c) => c.startsWith('sls_session_hint='));
    expect(non2faHint).toBeDefined();
    expect(non2faHint).toContain('sls_session_hint=active');
    expect(non2faHint).not.toContain('HttpOnly');
    expect(non2faHint).toContain('SameSite=Strict');

    // Enable 2FA for this admin
    const setupRes = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/setup', {
      method: 'POST',
      cookie: initial.cookie,
      csrfToken: initial.csrfToken,
      body: {},
    });
    expect(setupRes.statusCode).toBe(200);
    const secret = setupRes.json<{ data: { secretBase32: string } }>().data.secretBase32;
    const enableRes = await adminRequest(srv.httpPort, '/api/v1/admin/auth/totp/enable', {
      method: 'POST',
      cookie: initial.cookie,
      csrfToken: initial.csrfToken,
      body: { code: generateTotp(secret, { timestampMs: Date.now() }).code },
    });
    expect(enableRes.statusCode).toBe(200);
    const backupCodes = enableRes.json<{ data: { backupCodes: string[] } }>().data.backupCodes;
    expect(srv.core.users.getById(admin.id)?.totpEnabled).toBe(true);

    // Step 1 login with 2FA enabled emits sls_session_hint=pending
    const step1 = await adminRequest(srv.httpPort, '/api/v1/admin/auth/login', {
      method: 'POST',
      body: { identifier: 'totp_hint_admin', password: STRONG_TEST_PASSWORD },
    });
    expect(step1.statusCode).toBe(200);
    const step1Cookies = Array.isArray(step1.headers['set-cookie'])
      ? step1.headers['set-cookie']
      : step1.headers['set-cookie']
        ? [step1.headers['set-cookie']]
        : [];
    const pendingHint = step1Cookies.find((c) => c.startsWith('sls_session_hint='));
    expect(pendingHint).toBeDefined();
    expect(pendingHint).toContain('sls_session_hint=pending');
    expect(pendingHint).not.toContain('HttpOnly');

    const step1SessionCookie = extractSessionCookie(step1.headers)!;
    const step1Csrf = step1.json<{ data: { csrfToken: string } }>().data.csrfToken;

    // Pre-2FA pending session MUST fail closed with 403 TOTP_REQUIRED on /auth/session
    const preVerifySess = await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', {
      cookie: step1SessionCookie,
    });
    expect(preVerifySess.statusCode).toBe(403);
    expect(preVerifySess.json<{ error: { code: string } }>().error.code).toBe('TOTP_REQUIRED');

    // Step 2 verify-totp transitions sls_session_hint from pending -> active
    const step2 = await adminRequest(srv.httpPort, '/api/v1/admin/auth/verify-totp', {
      method: 'POST',
      cookie: step1SessionCookie,
      csrfToken: step1Csrf,
      body: { code: backupCodes[0] },
    });
    expect(step2.statusCode).toBe(200);
    const step2Cookies = Array.isArray(step2.headers['set-cookie'])
      ? step2.headers['set-cookie']
      : step2.headers['set-cookie']
        ? [step2.headers['set-cookie']]
        : [];
    const activeHint = step2Cookies.find((c) => c.startsWith('sls_session_hint='));
    expect(activeHint).toBeDefined();
    expect(activeHint).toContain('sls_session_hint=active');

    const step2SessionCookie = extractSessionCookie(step2.headers)!;
    const step2Csrf = step2.json<{ data: { csrfToken: string } }>().data.csrfToken;

    // Verified session succeeds with 200; old pending cookie is revoked (401)
    const verifiedSess = await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', {
      cookie: step2SessionCookie,
    });
    expect(verifiedSess.statusCode).toBe(200);
    const replayedPending = await adminRequest(srv.httpPort, '/api/v1/admin/auth/session', {
      cookie: step1SessionCookie,
    });
    expect(replayedPending.statusCode).toBe(401);

    // Logout clears both sls_session and sls_session_hint (Max-Age=0 or Expires in past)
    const logoutRes = await adminRequest(srv.httpPort, '/api/v1/admin/auth/logout', {
      method: 'POST',
      cookie: step2SessionCookie,
      csrfToken: step2Csrf,
      body: {},
    });
    expect(logoutRes.statusCode).toBe(200);
    const logoutCookies = Array.isArray(logoutRes.headers['set-cookie'])
      ? logoutRes.headers['set-cookie']
      : logoutRes.headers['set-cookie']
        ? [logoutRes.headers['set-cookie']]
        : [];
    const clearedHint = logoutCookies.find((c) => c.startsWith('sls_session_hint='));
    expect(clearedHint).toBeDefined();
    expect(clearedHint).toMatch(/Max-Age=0|Expires=Thu, 01 Jan 1970/i);
  });
});
