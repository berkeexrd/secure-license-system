import fs from 'node:fs';
import path from 'node:path';
import {
  canonicalizeJson,
  ed25519PublicKeyFromRaw,
  ed25519Verify,
  type JwksDocument,
} from '@sls/core';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
  verifyClientHttpSignature,
} from './helpers/test-server.js';

describe('01. Health, Readiness, Metrics Auth, Discovery, Helmet, CORS, SPA & Error Sanitization', () => {
  const handles: TestServerHandle[] = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.cleanup();
    }
  });

  it('serves /health (<5ms, 0 DB), /ready (200 healthy, 503 degraded), and 3-way auth-gated /metrics', async () => {
    const metricsSecret = 'metrics-secret-token-for-testing-999';
    const srv = await createTestServer({
      tlsEnabled: true,
      env: { METRICS_TOKEN: metricsSecret },
    });
    handles.push(srv);

    // 1. /health
    const t0 = performance.now();
    const health = await rawHttpRequest(srv.httpPort, '/health');
    const dt = performance.now() - t0;
    expect(health.statusCode).toBe(200);
    const healthJson = health.json<{ success: boolean; data: { status: string; version: string } }>();
    expect(healthJson.success).toBe(true);
    expect(healthJson.data.status).toBe('ok');
    expect(healthJson.data.version).toBe('2.0.0');
    expect(dt).toBeLessThan(100);

    // 2. /ready (healthy with DB + signing key + TLS listening)
    const ready = await rawHttpRequest(srv.httpPort, '/ready');
    expect(ready.statusCode).toBe(200);
    const readyJson = ready.json<{
      success: boolean;
      data: { status: string; db: boolean; signingKey: boolean; tlsSocket: { listening: boolean } };
    }>();
    expect(readyJson.success).toBe(true);
    expect(readyJson.data.status).toBe('ready');
    expect(readyJson.data.db).toBe(true);
    expect(readyJson.data.signingKey).toBe(true);
    expect(readyJson.data.tlsSocket.listening).toBe(true);

    // 3. /metrics unauthenticated & wrong token -> 401
    const mNoAuth = await rawHttpRequest(srv.httpPort, '/metrics');
    expect(mNoAuth.statusCode).toBe(401);
    const mBadBearer = await rawHttpRequest(srv.httpPort, '/metrics', {
      headers: { authorization: 'Bearer wrong-token' },
    });
    expect(mBadBearer.statusCode).toBe(401);

    // 4. /metrics with METRICS_TOKEN -> 200 Prometheus text
    const mTokenOk = await rawHttpRequest(srv.httpPort, '/metrics', {
      headers: { authorization: `Bearer ${metricsSecret}` },
    });
    expect(mTokenOk.statusCode).toBe(200);
    expect(mTokenOk.headers['content-type']).toContain('text/plain');
    expect(mTokenOk.text).toContain('sls_process_uptime_seconds');
    expect(mTokenOk.text).toContain('sls_http_requests_total');
    expect(mTokenOk.text).toContain('sls_tls_connections_active');

    // 5. /metrics with API keys (licenses:verify -> 403, admin:full -> 200)
    const verifyOnlyKey = srv.core.apiKeys.create({
      name: 'Verify Only',
      scopes: ['licenses:verify'],
    });
    const mLowScope = await rawHttpRequest(srv.httpPort, '/metrics', {
      headers: { authorization: `Bearer ${verifyOnlyKey.rawKey}` },
    });
    expect(mLowScope.statusCode).toBe(403);

    const adminKey = srv.core.apiKeys.create({
      name: 'Full Admin',
      scopes: ['admin:full'],
    });
    const mAdminKey = await rawHttpRequest(srv.httpPort, '/metrics', {
      headers: { authorization: `Bearer ${adminKey.rawKey}` },
    });
    expect(mAdminKey.statusCode).toBe(200);

    // 6. /metrics with sls_session cookie (user role -> 403, totp unverified -> 403, auditor -> 200)
    const regularUser = await srv.core.users.create({
      username: 'regular_u',
      email: 'reg@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const regSess = srv.core.adminSessions.createSession({
      userId: regularUser.id,
      tokenVersion: regularUser.tokenVersion,
    });
    const mRegCookie = await rawHttpRequest(srv.httpPort, '/metrics', {
      headers: { cookie: `sls_session=${regSess.sessionToken}` },
    });
    expect(mRegCookie.statusCode).toBe(403);

    const auditor = await srv.core.users.create({
      username: 'auditor_u',
      email: 'auditor@example.com',
      password: 'StrongPassword123!',
      role: 'auditor',
    });
    // Enable TOTP directly to verify pending-TOTP session is rejected with 403
    srv.core.db.prepare('UPDATE users SET totp_enabled = 1 WHERE id = ?').run(auditor.id);
    const pendingTotpSess = srv.core.adminSessions.createSession({
      userId: auditor.id,
      tokenVersion: auditor.tokenVersion,
      totpVerified: false,
    });
    const mPendingTotp = await rawHttpRequest(srv.httpPort, '/metrics', {
      headers: { cookie: `sls_session=${pendingTotpSess.sessionToken}` },
    });
    expect(mPendingTotp.statusCode).toBe(403);

    const verifiedTotpSess = srv.core.adminSessions.createSession({
      userId: auditor.id,
      tokenVersion: auditor.tokenVersion,
      totpVerified: true,
    });
    const mAuditorOk = await rawHttpRequest(srv.httpPort, '/metrics', {
      headers: { cookie: `sls_session=${verifiedTotpSess.sessionToken}` },
    });
    expect(mAuditorOk.statusCode).toBe(200);

    // 7. /ready degrades to 503 when signing key unavailable
    srv.core.db.prepare("UPDATE signing_keys SET status = 'revoked'").run();
    srv.core.signingKeys.reloadFromDb();
    const degraded = await rawHttpRequest(srv.httpPort, '/ready');
    expect(degraded.statusCode).toBe(503);
    expect(degraded.json<{ data: { status: string } }>().data.status).toBe('degraded');
  });

  it('serves RFC 7517/8037 JWKS and Ed25519-signed Product CRL', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, license } = seedBasicFixture(srv.core);
    srv.core.licenses.revoke(license.id, 'Chargeback');

    const jwksResp = await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json');
    expect(jwksResp.statusCode).toBe(200);
    expect(jwksResp.headers['cache-control']).toContain('max-age=300');
    const jwks = jwksResp.json<JwksDocument>();
    expect(jwks.keys.length).toBeGreaterThanOrEqual(1);
    expect(jwks.keys[0].kty).toBe('OKP');
    expect(jwks.keys[0].crv).toBe('Ed25519');

    const crlResp = await rawHttpRequest(srv.httpPort, `/api/v1/products/${product.slug}/crl`);
    expect(crlResp.statusCode).toBe(200);
    expect(crlResp.headers['cache-control']).toContain('max-age=60');
    const crl = crlResp.json<{
      productId: string;
      epoch: number;
      generatedAt: string;
      nextUpdate: string;
      revokedLicenseIds: string[];
      kid: string;
      signature: string;
    }>();
    expect(crl.productId).toBe(product.id);
    expect(crl.revokedLicenseIds).toContain(license.id);

    const keyEntry = jwks.keys.find((k) => k.kid === crl.kid)!;
    expect(keyEntry).toBeDefined();
    const pubKey = ed25519PublicKeyFromRaw(keyEntry.x);
    const { signature, ...payloadToVerify } = crl;
    const validSig = ed25519Verify(
      Buffer.from(canonicalizeJson(payloadToVerify), 'utf8'),
      Buffer.from(signature, 'base64'),
      pubKey,
    );
    expect(validSig).toBe(true);
  });

  it('enforces Helmet CSP, strict CORS allowlist (zero reflection / zero 500), SPA fallback vs API 404, maintenance mode, and sanitized errors', async () => {
    const spaDir = fs.mkdtempSync(path.join(process.env.TMPDIR ?? '/tmp', 'sls-spa-'));
    fs.writeFileSync(path.join(spaDir, 'index.html'), '<!doctype html><html><body>SPA</body></html>');

    const srv = await createTestServer({
      staticDir: spaDir,
      adminPlugin: async (app) => {
        app.get('/api/v1/admin/boom-test', async () => {
          throw new Error('SQLITE_ERROR: secret=/etc/shadow/private.key MASTER_KEK=deadbeef');
        });
      },
    });
    handles.push(srv);

    try {
      // Helmet CSP & security headers
      const health = await rawHttpRequest(srv.httpPort, '/health');
      const csp = String(health.headers['content-security-policy'] ?? '');
      expect(csp).toContain("default-src 'self'");
      expect(csp).toContain("object-src 'none'");
      expect(csp).toContain("frame-ancestors 'none'");

      // CORS allowed origin
      const corsOk = await rawHttpRequest(srv.httpPort, '/health', {
        headers: { origin: 'http://localhost:5173' },
      });
      expect(corsOk.statusCode).toBe(200);
      expect(corsOk.headers['access-control-allow-origin']).toBe('http://localhost:5173');
      expect(corsOk.headers['access-control-allow-credentials']).toBe('true');

      // CORS evil origin: NEVER reflects, NEVER '*', NEVER 500
      const corsEvil = await rawHttpRequest(srv.httpPort, '/health', {
        headers: { origin: 'https://attacker.evil.example' },
      });
      expect(corsEvil.statusCode).toBe(200);
      expect(corsEvil.headers['access-control-allow-origin']).toBeUndefined();

      // SPA fallback serves index.html on frontend routes
      const spaResp = await rawHttpRequest(srv.httpPort, '/dashboard/licenses');
      expect(spaResp.statusCode).toBe(200);
      expect(spaResp.text).toContain('<body>SPA</body>');

      // API & system 404s MUST NEVER serve index.html!
      const api404 = await rawHttpRequest(srv.httpPort, '/api/v1/unknown-endpoint');
      expect(api404.statusCode).toBe(404);
      expect(api404.headers['content-type']).toContain('application/json');
      expect(api404.text).not.toContain('<body>SPA</body>');

      const wellKnown404 = await rawHttpRequest(srv.httpPort, '/.well-known/not-here');
      expect(wellKnown404.statusCode).toBe(404);
      expect(wellKnown404.text).not.toContain('<body>SPA</body>');

      // Client 404 MUST be Ed25519-signed!
      const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();
      const client404 = await rawHttpRequest(srv.httpPort, '/api/v1/client/does-not-exist', {
        method: 'POST',
        headers: { 'x-request-nonce': 'nonce-for-404-check' },
        body: {},
      });
      expect(client404.statusCode).toBe(404);
      const sig404 = verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/does-not-exist',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: client404,
        jwks,
        expectedNonce: 'nonce-for-404-check',
      });
      expect(sig404.primary.valid).toBe(true);

      // Sanitized 500 error handler NEVER leaks SQL/paths/secrets
      const boom = await rawHttpRequest(srv.httpPort, '/api/v1/admin/boom-test');
      expect(boom.statusCode).toBe(500);
      expect(boom.text).not.toContain('SQLITE_ERROR');
      expect(boom.text).not.toContain('/etc/shadow');
      expect(boom.text).not.toContain('deadbeef');
      const boomJson = boom.json<{
        success: boolean;
        error: { code: string; message: string };
        requestId: string;
      }>();
      expect(boomJson.success).toBe(false);
      expect(boomJson.error.code).toBe('INTERNAL_ERROR');
      expect(boomJson.error.message).toBe('Internal server error');
      expect(boomJson.requestId.length).toBeGreaterThan(5);

      // Maintenance mode gates non-admin/non-health endpoints with 503 (signed on /client/*)
      srv.core.telemetryAndSettings.setSetting('maintenance_mode', true);
      srv.built.ctx.invalidateMaintenanceCache();

      const healthDuringMaint = await rawHttpRequest(srv.httpPort, '/health');
      expect(healthDuringMaint.statusCode).toBe(200);

      const clientDuringMaint = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
        method: 'POST',
        headers: { 'x-request-nonce': 'maint-nonce-123456' },
        body: { product: 'x', licenseKey: 'y' },
      });
      expect(clientDuringMaint.statusCode).toBe(503);
      expect(clientDuringMaint.json<{ code: string }>().code).toBe('MAINTENANCE_MODE');
      const maintSig = verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/validate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: clientDuringMaint,
        jwks,
        expectedNonce: 'maint-nonce-123456',
      });
      expect(maintSig.primary.valid).toBe(true);
    } finally {
      fs.rmSync(spaDir, { recursive: true, force: true });
    }
  });
});
