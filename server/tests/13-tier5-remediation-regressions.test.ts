import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  generateX25519KeyPair,
  type JwksDocument,
  randomBase64Url,
  verifyOfflineCert,
} from '@sls/core';
import { afterEach, describe, expect, it } from 'vitest';
import {
  adminRequest,
  buildMultipartPayload,
  createStaffUser,
  loginAdmin,
} from './admin/admin-test-helpers.js';
import {
  buildKeyResolverFromJwks,
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
  TestTlsV2Client,
  verifyClientHttpSignature,
  verifyTlsServerFrameSignature,
} from './helpers/test-server.js';

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, '..', '..');

function decodeBase64OfflineCertPayload(pem: string): Record<string, unknown> {
  const b64Lines = pem
    .trim()
    .split(/\r?\n/)
    .filter((l) => !l.startsWith('-----'))
    .join('');
  const env = JSON.parse(Buffer.from(b64Lines, 'base64').toString('utf8')) as {
    alg: string;
    enc: string;
  };
  expect(env.alg).toBe('base64+ed25519');
  return JSON.parse(Buffer.from(env.enc, 'base64').toString('utf8')) as Record<string, unknown>;
}

describe('13. Tier 5 White-Box Adversarial Remediation Regressions (@sls/server)', () => {
  const handles: TestServerHandle[] = [];
  const extraTempDirs: string[] = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.cleanup();
    }
    while (extraTempDirs.length > 0) {
      const dir = extraTempDirs.pop()!;
      try {
        fs.chmodSync(dir, 0o700);
      } catch {
        // ignore
      }
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('T5-C1-01: unencrypted base64+ed25519 offline certs exclude is_secret=1 runtime variables on portal & offline/activate, while encrypted certs include them + write audit logs', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, license, licenseKey } = seedBasicFixture(srv.core, {
      policy: {
        model: 'NODE_LOCKED',
        maxMachines: 2,
        allowOffline: true,
        offlineCertTtlSeconds: 86_400,
      },
    });
    srv.core.variables.upsert({
      productId: product.id,
      scope: 'product',
      scopeId: product.id,
      varKey: 'PUBLIC_ENDPOINT',
      value: 'https://public.example.test',
      isSecret: false,
    });
    srv.core.variables.upsert({
      productId: product.id,
      scope: 'product',
      scopeId: product.id,
      varKey: 'STRIPE_SECRET_TOKEN',
      value: 'sk_live_SUPER_SECRET_99999',
      isSecret: true,
    });

    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    // 1. Portal base64+ed25519 (both omitted licenseKey/alg and explicit alg='base64+ed25519')
    const ps = await rawHttpRequest(srv.httpPort, '/api/v1/portal/session', {
      method: 'POST',
      body: { product: product.slug, licenseKey },
    });
    expect(ps.statusCode).toBe(200);
    const portalToken = ps.json<{ data: { portalToken: string } }>().data.portalToken;

    const plainPortal = await rawHttpRequest(srv.httpPort, '/api/v1/portal/offline-cert', {
      method: 'POST',
      headers: { authorization: `Bearer ${portalToken}` },
      body: { domain: 'license', alg: 'base64+ed25519' },
    });
    expect(plainPortal.statusCode).toBe(200);
    const plainPortalPem = plainPortal.json<{ data: { certPem: string } }>().data.certPem;
    const plainPortalPayload = decodeBase64OfflineCertPayload(plainPortalPem);
    expect(plainPortalPayload.variables).toEqual({ PUBLIC_ENDPOINT: 'https://public.example.test' });
    expect(JSON.stringify(plainPortalPayload)).not.toContain('sk_live_SUPER_SECRET_99999');

    // 2. Portal aes-256-gcm+ed25519 encrypts secrets & records offline_cert.issued audit without secret value
    const encPortal = await rawHttpRequest(srv.httpPort, '/api/v1/portal/offline-cert', {
      method: 'POST',
      headers: { authorization: `Bearer ${portalToken}` },
      body: { domain: 'license', alg: 'aes-256-gcm+ed25519', licenseKey },
    });
    expect(encPortal.statusCode).toBe(200);
    expect(encPortal.text).not.toContain('sk_live_SUPER_SECRET_99999');
    const encPortalPem = encPortal.json<{ data: { certPem: string } }>().data.certPem;
    const encVerified = verifyOfflineCert(encPortalPem, buildKeyResolverFromJwks(jwks), {
      canonicalLicenseKey: licenseKey,
      expectedDomain: 'license',
    });
    expect(encVerified.valid).toBe(true);
    expect(encVerified.payload?.variables).toEqual({
      PUBLIC_ENDPOINT: 'https://public.example.test',
      STRIPE_SECRET_TOKEN: 'sk_live_SUPER_SECRET_99999',
    });

    const portalAudits = srv.core.auditLogs.list({ action: 'offline_cert.issued' }).items;
    expect(portalAudits.length).toBeGreaterThanOrEqual(2);
    const encAudit = portalAudits.find((a) => a.metadata?.alg === 'aes-256-gcm+ed25519');
    expect(encAudit).toBeDefined();
    expect(encAudit!.metadata?.embeddedSecretCount).toBe(1);
    expect(JSON.stringify(encAudit!.metadata)).not.toContain('sk_live_SUPER_SECRET_99999');

    // 3. POST /api/v1/client/offline/activate with alg='base64+ed25519' MUST also exclude secrets
    const airgapPlain = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: 'airgap-plain-fp-12345678',
        alg: 'base64+ed25519',
        nonce: randomBase64Url(24),
        timestamp: Date.now(),
      },
    });
    expect(airgapPlain.statusCode).toBe(200);
    const airgapPem = airgapPlain.json<{ data: { certPem: string } }>().data.certPem;
    const airgapPayload = decodeBase64OfflineCertPayload(airgapPem);
    expect(airgapPayload.variables).toEqual({ PUBLIC_ENDPOINT: 'https://public.example.test' });
    expect(JSON.stringify(airgapPayload)).not.toContain('sk_live_SUPER_SECRET_99999');
    expect(srv.core.licenses.getById(license.id)).not.toBeNull();
  });

  it('T5-C1-02: portal/offline-cert enforces active machine binding across all domains and triggers atomic lazy expiry for trial policies', async () => {
    const srv = await createTestServer();
    handles.push(srv);

    // Part A: revoked & unactivated machine binding rejected on machine, refresh, AND license domains
    const fix = seedBasicFixture(srv.core, {
      policy: {
        model: 'NODE_LOCKED',
        maxMachines: 1,
        allowOffline: true,
        offlineCertTtlSeconds: 86_400,
      },
    });
    const fpActive = 'portal-active-fp-12345678';
    const fpRevoked = 'portal-revoked-fp-98765432';
    const fpUnactivated = 'portal-unact-fp-55555555';

    const actRes = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: fix.product.slug, licenseKey: fix.licenseKey, fingerprint: fpActive },
    });
    expect(actRes.statusCode).toBe(200);

    // Insert a revoked machine row on the same license
    const revokedHash = srv.core.machinesAndLeases.hashFingerprint(fpRevoked);
    srv.core.db
      .prepare(
        `INSERT INTO machines (
          id, license_id, product_id, policy_id, fingerprint_hash, status, activated_at, last_seen_at
        ) VALUES ('00000000-0000-4000-8000-000000000099', ?, ?, ?, ?, 'revoked', datetime('now'), datetime('now'))`,
      )
      .run(fix.license.id, fix.product.id, fix.policy.id, revokedHash);

    const ps = await rawHttpRequest(srv.httpPort, '/api/v1/portal/session', {
      method: 'POST',
      body: { product: fix.product.slug, licenseKey: fix.licenseKey },
    });
    const portalToken = ps.json<{ data: { portalToken: string } }>().data.portalToken;

    for (const domain of ['machine', 'refresh', 'license'] as const) {
      const revResp = await rawHttpRequest(srv.httpPort, '/api/v1/portal/offline-cert', {
        method: 'POST',
        headers: { authorization: `Bearer ${portalToken}` },
        body: { domain, alg: 'aes-256-gcm+ed25519', licenseKey: fix.licenseKey, fingerprint: fpRevoked },
      });
      expect(revResp.statusCode).toBe(403);
      expect(revResp.json<{ error: { code: string } }>().error.code).toBe('REVOKED');

      const unactResp = await rawHttpRequest(srv.httpPort, '/api/v1/portal/offline-cert', {
        method: 'POST',
        headers: { authorization: `Bearer ${portalToken}` },
        body: {
          domain,
          alg: 'aes-256-gcm+ed25519',
          licenseKey: fix.licenseKey,
          fingerprint: fpUnactivated,
        },
      });
      expect(unactResp.statusCode).toBe(403);
      expect(unactResp.json<{ error: { code: string } }>().error.code).toBe('FINGERPRINT_MISMATCH');

      // Active machine succeeds across all 3 domains
      const okResp = await rawHttpRequest(srv.httpPort, '/api/v1/portal/offline-cert', {
        method: 'POST',
        headers: { authorization: `Bearer ${portalToken}` },
        body: { domain, alg: 'aes-256-gcm+ed25519', licenseKey: fix.licenseKey, fingerprint: fpActive },
      });
      expect(okResp.statusCode).toBe(200);
    }

    // Part B: Lazy-expiry TRIAL policy (FROM_FIRST_ACTIVATION & FROM_FIRST_VALIDATION) starts expiry on portal cert issuance
    for (const basis of ['FROM_FIRST_ACTIVATION', 'FROM_FIRST_VALIDATION'] as const) {
      const trialFix = seedBasicFixture(srv.core, {
        product: { slug: `trial-${basis.toLowerCase()}`, keyPrefix: basis === 'FROM_FIRST_ACTIVATION' ? 'TFA' : 'TFV' },
        policy: {
          model: 'TRIAL',
          durationSeconds: 86_400,
          expirationBasis: basis,
          allowOffline: true,
          offlineCertTtlSeconds: 259_200,
        },
      });
      expect(trialFix.license.status).toBe('inactive');
      expect(trialFix.license.expiresAt).toBeNull();

      const tps = await rawHttpRequest(srv.httpPort, '/api/v1/portal/session', {
        method: 'POST',
        body: { product: trialFix.product.slug, licenseKey: trialFix.licenseKey },
      });
      expect(tps.statusCode).toBe(200);
      const tToken = tps.json<{ data: { portalToken: string } }>().data.portalToken;

      const tCert = await rawHttpRequest(srv.httpPort, '/api/v1/portal/offline-cert', {
        method: 'POST',
        headers: { authorization: `Bearer ${tToken}` },
        body: { domain: 'license', alg: 'base64+ed25519' },
      });
      expect(tCert.statusCode).toBe(200);
      const payload = decodeBase64OfflineCertPayload(
        tCert.json<{ data: { certPem: string } }>().data.certPem,
      );
      expect(typeof payload.expires_at).toBe('string');

      const refreshedLic = srv.core.licenses.getById(trialFix.license.id)!;
      expect(refreshedLic.status).toBe('active');
      expect(refreshedLic.expiresAt).not.toBeNull();

      // Backdate expires_at past now -> subsequent portal offline-cert issuance MUST be rejected
      srv.core.db
        .prepare('UPDATE licenses SET expires_at = ? WHERE id = ?')
        .run(new Date(Date.now() - 60_000).toISOString(), trialFix.license.id);
      srv.core.hotCache.invalidateLicense(trialFix.license.id);

      const expiredCert = await rawHttpRequest(srv.httpPort, '/api/v1/portal/offline-cert', {
        method: 'POST',
        headers: { authorization: `Bearer ${tToken}` },
        body: { domain: 'license', alg: 'base64+ed25519' },
      });
      expect(expiredCert.statusCode).toBe(403);
    }
  });

  it('T5-C1-03: POST /api/v1/client/offline/activate strictly caps consumableUntil against policy.offlineResponseTtlSeconds', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, licenseKey } = seedBasicFixture(srv.core, {
      policy: {
        model: 'NODE_LOCKED',
        maxMachines: 2,
        allowOffline: true,
        offlineCertTtlSeconds: 3600,
        offlineResponseTtlSeconds: 3600,
      },
    });

    const tBefore = Date.now();
    const resp = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: 'offline-ttl-cap-fp-12345678',
        consumableHours: 720,
        nonce: randomBase64Url(24),
        timestamp: Date.now(),
      },
    });
    expect(resp.statusCode).toBe(200);
    const consumableUntilIso = resp.json<{ data: { consumableUntil: string } }>().data.consumableUntil;
    const deltaMs = Date.parse(consumableUntilIso) - tBefore;
    expect(deltaMs).toBeLessThanOrEqual(3_605_000);
    expect(deltaMs).toBeGreaterThanOrEqual(3_590_000);
  });

  it('T5-C1-04: TLS Protocol v2 AUTH_REQUEST accepts valid multi-byte UTF-8 passwords (<= 128 chars, <= 1024 bytes) and rejects > 1024 bytes', async () => {
    const srv = await createTestServer({ tlsEnabled: true });
    handles.push(srv);
    const { product, licenseKey } = seedBasicFixture(srv.core, {
      policy: { model: 'NODE_LOCKED', maxMachines: 4 },
    });
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    const uniPassword = `Ab1!${'Ж'.repeat(65)}`; // 69 chars, 134 UTF-8 bytes
    expect(uniPassword.length).toBe(69);
    expect(Buffer.byteLength(uniPassword, 'utf8')).toBe(134);

    // 1. Register via HTTP
    const reg = await rawHttpRequest(srv.httpPort, '/api/v1/client/register', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        username: 'uniuser_t5',
        email: 'uniuser_t5@example.test',
        password: uniPassword,
        fingerprint: 'uni-fp-http-12345678',
        nonce: randomBase64Url(24),
        timestamp: Date.now(),
      },
    });
    expect(reg.statusCode).toBe(201);

    // 2. Login via HTTP
    const login = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
      method: 'POST',
      body: {
        product: product.slug,
        username: 'uniuser_t5',
        password: uniPassword,
        fingerprint: 'uni-fp-http-12345678',
        nonce: randomBase64Url(24),
        timestamp: Date.now(),
      },
    });
    expect(login.statusCode).toBe(200);
    expect(login.json<{ valid: boolean }>().valid).toBe(true);

    // 3. Authenticate via TLS Protocol v2 using the exact same multi-byte UTF-8 password -> VALID!
    const ca = fs.readFileSync(srv.certPath);
    const tlsClient = await TestTlsV2Client.connect(srv.tlsPort!, { ca });
    try {
      const hello = await tlsClient.nextFrame();
      expect(hello.type).toBe('SERVER_HELLO');
      expect(verifyTlsServerFrameSignature(hello, jwks)).toBe(true);

      const clientKp = generateX25519KeyPair();
      tlsClient.sendFrame({
        type: 'AUTH_REQUEST',
        seq: 1,
        nonce: randomBase64Url(24),
        payload: {
          product: product.slug,
          username: 'uniuser_t5',
          password: uniPassword,
          fingerprint: 'uni-fp-tls-12345678',
          client_x25519_pub: clientKp.publicKeyB64Url,
        },
      });
      const authResp = await tlsClient.nextFrame();
      expect(authResp.type).toBe('AUTH_RESPONSE');
      expect(verifyTlsServerFrameSignature(authResp, jwks)).toBe(true);
      expect(authResp.payload.valid).toBe(true);
    } finally {
      tlsClient.close();
    }

    // 4. Oversized > 1024-byte password still rejected with MALFORMED_REQUEST before Argon2id
    const hugeClient = await TestTlsV2Client.connect(srv.tlsPort!, { ca });
    try {
      await hugeClient.nextFrame(); // SERVER_HELLO
      hugeClient.sendFrame({
        type: 'AUTH_REQUEST',
        seq: 1,
        nonce: randomBase64Url(24),
        payload: {
          product: product.slug,
          username: 'uniuser_t5',
          password: 'A'.repeat(200),
          fingerprint: 'uni-fp-huge-12345678',
        },
      });
      const errFrame = await hugeClient.nextFrame();
      expect(errFrame.type).toBe('ERROR');
      expect(errFrame.payload.code).toBe('MALFORMED_REQUEST');
    } finally {
      hugeClient.close();
    }
  });

  it('T5-C1-07: POST /api/v1/licenses/deactivate enforces blacklist on self-service (isAdminOverride: false) while permitting admin override', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, license, licenseKey } = seedBasicFixture(srv.core, {
      policy: {
        model: 'NODE_LOCKED',
        maxMachines: 2,
        protected: false,
        maxHwidResets: 5,
        hwidResetCooldownHours: 0,
      },
    });
    const rpcVerifyKey = srv.core.apiKeys.create({
      name: 'RPC Verify Key',
      scopes: ['licenses:verify'],
      productIds: [product.id],
    }).rawKey;
    const rpcWriteKey = srv.core.apiKeys.create({
      name: 'RPC Write Key',
      scopes: ['licenses:write'],
      productIds: [product.id],
    }).rawKey;

    const fp = 'blacklisted-rpc-fp-12345678';
    const act = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: fp },
    });
    expect(act.statusCode).toBe(200);
    const leaseToken = act.json<{ data: { leaseToken: string } }>().data.leaseToken;

    // Blacklist raw HWID
    const bl = srv.core.blacklists.add({
      productId: product.id,
      type: 'hwid',
      value: fp,
      reason: 'Blacklisted RPC HWID',
    });

    // Self-service RPC deactivate MUST reject with code: 'BLACKLISTED' and leave machine active
    const blocked = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/deactivate', {
      method: 'POST',
      headers: { authorization: `Bearer ${rpcVerifyKey}` },
      body: { leaseToken, isAdminOverride: false },
    });
    expect(blocked.statusCode).toBe(200);
    expect(blocked.json<{ valid: boolean; code: string }>().valid).toBe(false);
    expect(blocked.json<{ valid: boolean; code: string }>().code).toBe('BLACKLISTED');
    expect(srv.core.machinesAndLeases.listMachines({ licenseId: license.id }).items[0].status).toBe(
      'active',
    );

    // Admin override with licenses:write MUST still succeed for admin cleanup
    const overrideOk = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/deactivate', {
      method: 'POST',
      headers: { authorization: `Bearer ${rpcWriteKey}` },
      body: { leaseToken, isAdminOverride: true, reason: 'Admin cleanup' },
    });
    expect(overrideOk.statusCode).toBe(200);
    expect(overrideOk.json<{ valid: boolean; code: string }>().valid).toBe(true);
    srv.core.blacklists.remove(bl.id);
  });

  it('T5-C2-01 & T5-C2-02: maintenance mode preserves Admin Console SPA + JWKS while blocking client/portal/RPC APIs; /metrics rejects product-scoped admin:full keys', async () => {
    const staticDir = path.join(REPO_ROOT, 'admin-panel', 'dist');
    const srv = await createTestServer({
      staticDir,
      env: { METRICS_TOKEN: 'metrics-secret-t5' },
    });
    handles.push(srv);

    const adminUser = await createStaffUser(srv.core, {
      username: 't5_super_maint',
      role: 'super_admin',
    });
    const session = await loginAdmin(srv.httpPort, adminUser.username);
    expect(session.cookie).toBeTruthy();

    const prodA = srv.core.products.create({ slug: 't5-metrics-a', name: 'Prod A', keyPrefix: 'TMA' });

    // T5-C2-02: product-scoped admin:full API key MUST get 403 PRODUCT_DENIED on GET /metrics
    const scopedAdminKey = srv.core.apiKeys.create({
      name: 'Scoped Admin Key',
      scopes: ['admin:full'],
      productIds: [prodA.id],
      actorId: adminUser.id,
    }).rawKey;
    const globalAdminKey = srv.core.apiKeys.create({
      name: 'Global Admin Key',
      scopes: ['admin:full'],
      productIds: null,
      actorId: adminUser.id,
    }).rawKey;

    const scopedMetrics = await rawHttpRequest(srv.httpPort, '/metrics', {
      headers: { authorization: `Bearer ${scopedAdminKey}` },
    });
    expect(scopedMetrics.statusCode).toBe(403);
    expect(scopedMetrics.json<{ error: { code: string } }>().error.code).toBe('PRODUCT_DENIED');

    const globalMetrics = await rawHttpRequest(srv.httpPort, '/metrics', {
      headers: { authorization: `Bearer ${globalAdminKey}` },
    });
    expect(globalMetrics.statusCode).toBe(200);
    expect(globalMetrics.text).toContain('sls_');

    const tokenMetrics = await rawHttpRequest(srv.httpPort, '/metrics', {
      headers: { authorization: 'Bearer metrics-secret-t5' },
    });
    expect(tokenMetrics.statusCode).toBe(200);

    // T5-C2-01: Enable maintenance_mode = true
    const maintOn = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: session.cookie,
      csrfToken: session.csrfToken,
      body: { settings: { maintenance_mode: true } },
    });
    expect(maintOn.statusCode).toBe(200);
    expect(srv.built.ctx.isMaintenanceMode()).toBe(true);

    // JWKS stays 200 and yields valid keys for verifying signed 503 responses
    const jwksResp = await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json');
    expect(jwksResp.statusCode).toBe(200);
    const jwks = jwksResp.json<JwksDocument>();
    expect(jwks.keys.length).toBeGreaterThanOrEqual(1);

    // Client, Portal, and Licenses RPC return 503 MAINTENANCE_MODE (signed on signed paths)
    const clientVal = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      body: { product: prodA.slug, licenseKey: 'TMA-00000-00000-00000-00000-00000-00', nonce: randomBase64Url(16), timestamp: Date.now() },
    });
    expect(clientVal.statusCode).toBe(503);
    expect(clientVal.json<{ code: string }>().code).toBe('MAINTENANCE_MODE');
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/validate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: clientVal,
        jwks,
      }).primary.valid,
    ).toBe(true);

    const portalMaint = await rawHttpRequest(srv.httpPort, '/api/v1/portal/session', {
      method: 'POST',
      body: { product: prodA.slug, licenseKey: 'TMA-00000-00000-00000-00000-00000-00' },
    });
    expect(portalMaint.statusCode).toBe(503);
    expect(portalMaint.json<{ error: { code: string } }>().error.code).toBe('MAINTENANCE_MODE');

    const rpcMaint = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/validate', {
      method: 'POST',
      headers: { authorization: `Bearer ${globalAdminKey}` },
      body: { product: prodA.slug, licenseKey: 'TMA-00000-00000-00000-00000-00000-00' },
    });
    expect(rpcMaint.statusCode).toBe(503);
    expect(rpcMaint.json<{ code: string }>().code).toBe('MAINTENANCE_MODE');

    // Admin API + Admin Console SPA routes + static assets stay 200!
    const adminSettings = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      cookie: session.cookie,
    });
    expect(adminSettings.statusCode).toBe(200);

    for (const spaPath of ['/', '/login', '/settings']) {
      const spaResp = await rawHttpRequest(srv.httpPort, spaPath);
      expect(spaResp.statusCode).toBe(200);
      expect(spaResp.text).toContain('<!doctype html>');
    }
    const assetsDir = path.join(staticDir, 'assets');
    const jsAsset = fs.readdirSync(assetsDir).find((f) => f.endsWith('.js'));
    expect(jsAsset).toBeDefined();
    const assetResp = await rawHttpRequest(srv.httpPort, `/assets/${jsAsset}`);
    expect(assetResp.statusCode).toBe(200);

    // Disable maintenance mode -> unknown /api/* still returns JSON 404
    const maintOff = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: session.cookie,
      csrfToken: session.csrfToken,
      body: { settings: { maintenance_mode: false } },
    });
    expect(maintOff.statusCode).toBe(200);
    expect(srv.built.ctx.isMaintenanceMode()).toBe(false);
    const unknownApi = await rawHttpRequest(srv.httpPort, '/api/v1/does-not-exist');
    expect(unknownApi.statusCode).toBe(404);
    expect(unknownApi.json<{ error: { code: string } }>().error.code).toBe('NOT_FOUND');
  });

  it('T5-C2-03 & T5-C2-04: admin file upload/PATCH reject unsafe mimeTypes & magic-byte rename bypasses, and download sanitizes legacy bad mime_type rows without 500 or ticket burn', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const adminUser = await createStaffUser(srv.core, {
      username: 't5_vault_admin',
      role: 'super_admin',
    });
    const session = await loginAdmin(srv.httpPort, adminUser.username);
    const { product, licenseKey } = seedBasicFixture(srv.core, {
      policy: { model: 'NODE_LOCKED', maxMachines: 2 },
    });

    // 1. Reject CRLF and text/html mimeType on upload with 400
    for (const badMime of ['application/octet-stream\r\nX-Injected: pwned', 'text/html', 'image/svg+xml']) {
      const mp = buildMultipartPayload([
        { name: 'productId', value: product.id },
        { name: 'fileid', value: 'bad-mime-f1' },
        { name: 'mimeType', value: badMime },
        { name: 'file', filename: 'ok.bin', contentType: 'application/octet-stream', data: Buffer.from('hello') },
      ]);
      const up = await adminRequest(srv.httpPort, '/api/v1/admin/files/upload', {
        method: 'POST',
        cookie: session.cookie,
        csrfToken: session.csrfToken,
        headers: { 'content-type': mp.contentType },
        body: mp.body,
      });
      expect(up.statusCode).toBe(400);
    }

    // 2. Upload polyglot payload as decoy.bin (201) -> PATCH mimeType & filename bypasses MUST fail 400
    const polyglot = Buffer.from('\x00<html><script>alert(1)</script></html>', 'utf8');
    const mpDecoy = buildMultipartPayload([
      { name: 'productId', value: product.id },
      { name: 'fileid', value: 'decoy-polyglot' },
      { name: 'file', filename: 'decoy.bin', contentType: 'application/octet-stream', data: polyglot },
    ]);
    const upDecoy = await adminRequest(srv.httpPort, '/api/v1/admin/files/upload', {
      method: 'POST',
      cookie: session.cookie,
      csrfToken: session.csrfToken,
      headers: { 'content-type': mpDecoy.contentType },
      body: mpDecoy.body,
    });
    expect(upDecoy.statusCode).toBe(201);
    const decoyId = upDecoy.json<{ data: { id: string } }>().data.id;

    for (const badPatch of [
      { mimeType: 'text/html' },
      { mimeType: 'application/octet-stream\r\nX-Evil: 1' },
      { filename: 'fake.exe' },
      { filename: 'fake.png' },
      { filename: 'evil.txt' },
    ]) {
      const patchRes = await adminRequest(srv.httpPort, `/api/v1/admin/files/${decoyId}`, {
        method: 'PATCH',
        cookie: session.cookie,
        csrfToken: session.csrfToken,
        body: badPatch,
      });
      expect(patchRes.statusCode).toBe(400);
    }
    expect(srv.core.fileVault.getFileById(decoyId)!.filename).toBe('decoy.bin');

    // 3. Legacy corrupted DB row with CRLF mime_type streams cleanly as application/octet-stream (200, completed)
    srv.core.db
      .prepare('UPDATE files SET mime_type = ? WHERE id = ?')
      .run('application/octet-stream\r\nX-Injected: legacy', decoyId);

    const act = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'vault-legacy-fp-12345678' },
    });
    const leaseToken = act.json<{ data: { leaseToken: string } }>().data.leaseToken;

    const ticketResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/files/decoy-polyglot/ticket', {
      method: 'POST',
      body: { leaseToken },
    });
    expect(ticketResp.statusCode).toBe(200);
    const ticket = ticketResp.json<{ data: { ticket: string } }>().data.ticket;

    const dlResp = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/decoy-polyglot/download?ticket=${encodeURIComponent(ticket)}`,
    );
    expect(dlResp.statusCode).toBe(200);
    expect(dlResp.headers['content-type']).toBe('application/octet-stream');
    expect(dlResp.rawBody.equals(polyglot)).toBe(true);
    const logs = srv.core.fileVault.listDownloadLogs(decoyId).items;
    expect(logs[0].status).toBe('completed');
  });

  it('T5-C2-06: scripts/restore-db.mjs --verify-only succeeds on 0555 read-only backup directory', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-t5-ro-bk-'));
    extraTempDirs.push(tmpDir);
    const dbPath = path.join(tmpDir, 'live.db');
    const roDir = path.join(tmpDir, 'ro-backups');
    fs.mkdirSync(roDir, { mode: 0o700 });
    const backupOut = path.join(roDir, 'live.slsbk');

    const testKek = crypto.randomBytes(32).toString('hex');
    const srv = await createTestServer({
      env: {
        DB_PATH: dbPath,
        MASTER_KEK: testKek,
      },
    });
    handles.push(srv);
    seedBasicFixture(srv.core);

    const backupRaw = execFileSync(
      process.execPath,
      [path.join(REPO_ROOT, 'scripts', 'backup-db.mjs'), '--db', dbPath, '--out', backupOut, '--json'],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, NODE_ENV: 'test', MASTER_KEK: testKek },
        encoding: 'utf8',
      },
    );
    expect(JSON.parse(backupRaw).ok).toBe(true);

    // Make backup directory read-only (0555)
    fs.chmodSync(roDir, 0o555);
    try {
      const verifyRaw = execFileSync(
        process.execPath,
        [path.join(REPO_ROOT, 'scripts', 'restore-db.mjs'), '--in', backupOut, '--verify-only', '--json'],
        {
          cwd: REPO_ROOT,
          env: { ...process.env, NODE_ENV: 'test', MASTER_KEK: testKek },
          encoding: 'utf8',
        },
      );
      const parsed = JSON.parse(verifyRaw) as { ok: boolean; integrityCheck: string; mode: string };
      expect(parsed.ok).toBe(true);
      expect(parsed.mode).toBe('verify-only');
      expect(parsed.integrityCheck).toBe('ok');
      expect(fs.readdirSync(roDir)).toEqual(['live.slsbk']);
    } finally {
      fs.chmodSync(roDir, 0o700);
    }
  });

  it('T5-C2-07 & T5-C2-08: multi-product scoped webhooks parse malformed events_json identically to WebhookService, and inactive webhooks terminate immediately without retries or failure_count inflation', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const adminUser = await createStaffUser(srv.core, {
      username: 't5_wh_admin',
      role: 'super_admin',
    });
    const session = await loginAdmin(srv.httpPort, adminUser.username);

    const prodA = srv.core.products.create({ slug: 't5-wh-a', name: 'WH A', keyPrefix: 'WHA' });
    const prodB = srv.core.products.create({ slug: 't5-wh-b', name: 'WH B', keyPrefix: 'WHB' });

    const wh1 = srv.core.webhooks.create({
      productId: prodA.id,
      name: 'Hook Obj Events',
      url: 'https://example.com/hook-obj',
      events: ['license.created'],
      isActive: true,
    }).webhook;
    const wh2 = srv.core.webhooks.create({
      productId: prodA.id,
      name: 'Hook Mixed Events',
      url: 'https://example.com/hook-mixed',
      events: ['license.created'],
      isActive: false,
    }).webhook;

    // Directly set valid-JSON non-array & mixed-type events_json values allowed by SQLite json_valid()
    srv.core.db.prepare("UPDATE webhooks SET events_json = '{}' WHERE id = ?").run(wh1.id);
    srv.core.db
      .prepare('UPDATE webhooks SET events_json = \'[123, "license.created"]\' WHERE id = ?')
      .run(wh2.id);

    const multiKey = srv.core.apiKeys.create({
      name: 'Multi-Product Webhook Reader',
      scopes: ['webhooks:read'],
      productIds: [prodA.id, prodB.id],
      actorId: adminUser.id,
    }).rawKey;

    const adminList = await adminRequest(srv.httpPort, '/api/v1/admin/webhooks', {
      cookie: session.cookie,
    });
    const scopedList = await adminRequest(srv.httpPort, '/api/v1/admin/webhooks', {
      bearer: multiKey,
    });
    expect(adminList.statusCode).toBe(200);
    expect(scopedList.statusCode).toBe(200);

    const adminItems = adminList.json<{ data: Array<{ id: string; events: unknown }> }>().data;
    const scopedItems = scopedList.json<{ data: Array<{ id: string; events: unknown }> }>().data;

    const adminWh1 = adminItems.find((w) => w.id === wh1.id)!;
    const scopedWh1 = scopedItems.find((w) => w.id === wh1.id)!;
    expect(adminWh1.events).toEqual([]);
    expect(scopedWh1.events).toEqual([]);

    const adminWh2 = adminItems.find((w) => w.id === wh2.id)!;
    const scopedWh2 = scopedItems.find((w) => w.id === wh2.id)!;
    expect(adminWh2.events).toEqual(['license.created']);
    expect(scopedWh2.events).toEqual(['license.created']);

    // T5-C2-08: Inactive webhook test delivery terminates immediately without retry or failure_count bump
    const testResp = await adminRequest(srv.httpPort, `/api/v1/admin/webhooks/${wh2.id}/test`, {
      method: 'POST',
      cookie: session.cookie,
      csrfToken: session.csrfToken,
      body: {},
    });
    expect(testResp.statusCode).toBe(200);
    const delivery = testResp.json<{
      data: { delivery: { id: string; status: string; nextRetryAt: string | null } };
    }>().data.delivery;
    expect(delivery.status).toBe('failed');
    expect(delivery.nextRetryAt).toBeNull();
    expect(srv.core.webhooks.getById(wh2.id)!.failureCount).toBe(0);

    // Enqueued delivery whose webhook is deactivated before worker tick also terminates immediately
    const queued = srv.core.webhooks.enqueueForWebhook(wh2.id, 'license.created', { id: 'x' });
    const processed = await srv.built.ctx.webhookWorker.processDueOnce();
    expect(processed.claimed).toBeGreaterThanOrEqual(1);
    expect(processed.failed).toBeGreaterThanOrEqual(1);
    const afterTick = srv.core.webhooks.getDeliveryById(queued.id)!;
    expect(afterTick.status).toBe('failed');
    expect(afterTick.nextRetryAt).toBeNull();
    expect(srv.core.webhooks.getById(wh2.id)!.failureCount).toBe(0);

    // Next worker tick MUST NOT re-claim either failed delivery
    expect((await srv.built.ctx.webhookWorker.processDueOnce()).claimed).toBe(0);
  });
});
