import { type JwksDocument, randomBase64Url, verifyOfflineCert } from '@sls/core';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildKeyResolverFromJwks,
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
  verifyClientHttpSignature,
} from './helpers/test-server.js';

describe('06. Server-to-Server License RPC (/api/v1/licenses/*) & Customer Self-Service Portal (/api/v1/portal/*)', () => {
  const handles: TestServerHandle[] = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.cleanup();
    }
  });

  it('enforces Bearer slsk_... auth, scopes, product UUID isolation, and HTTP 200 domain verdicts + Ed25519 signatures on /api/v1/licenses/*', async () => {
    const srv = await createTestServer();
    handles.push(srv);

    const f1 = seedBasicFixture(srv.core, {
      product: { slug: 'rpc-prod-a', keyPrefix: 'RPCA' },
      policy: { model: 'FLOATING', maxMachines: 1 },
    });
    const f2 = seedBasicFixture(srv.core, {
      product: { slug: 'rpc-prod-b', keyPrefix: 'RPCB' },
      policy: { model: 'PERPETUAL', maxMachines: null },
    });

    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    // Missing Bearer -> 401
    const noAuth = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/validate', {
      method: 'POST',
      body: { product: f1.product.slug, licenseKey: f1.licenseKey },
    });
    expect(noAuth.statusCode).toBe(401);

    // Scoped API key restricted to prod-a ONLY with licenses:verify
    const keyA = srv.core.apiKeys.create({
      name: 'RPC Key A',
      scopes: ['licenses:verify'],
      productIds: [f1.product.id],
    });
    const wrongScopeKey = srv.core.apiKeys.create({
      name: 'Audit Only Key',
      scopes: ['audit:read'],
    });

    // Wrong scope -> 403
    const badScope = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/validate', {
      method: 'POST',
      headers: { authorization: `Bearer ${wrongScopeKey.rawKey}` },
      body: { product: f1.product.slug, licenseKey: f1.licenseKey },
    });
    expect(badScope.statusCode).toBe(403);

    // Cross-product attempt -> 403 PRODUCT_DENIED
    const wrongProd = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/validate', {
      method: 'POST',
      headers: { authorization: `Bearer ${keyA.rawKey}` },
      body: { product: f2.product.slug, licenseKey: f2.licenseKey },
    });
    expect(wrongProd.statusCode).toBe(403);
    expect(wrongProd.json<{ code: string }>().code).toBe('PRODUCT_DENIED');

    // Transport error (CLOCK_SKEW) stays 400 + signed
    const skew = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/validate', {
      method: 'POST',
      headers: { authorization: `Bearer ${keyA.rawKey}` },
      body: {
        product: f1.product.slug,
        licenseKey: f1.licenseKey,
        timestamp: Date.now() - 600_000,
      },
    });
    expect(skew.statusCode).toBe(400);
    expect(skew.json<{ code: string }>().code).toBe('CLOCK_SKEW');

    // Activate via RPC -> 200 VALID + Ed25519 signed
    const nonce = randomBase64Url(24);
    const rpcAct = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/activate', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${keyA.rawKey}`,
        'x-request-nonce': nonce,
      },
      body: {
        product: f1.product.slug,
        licenseKey: f1.licenseKey,
        fingerprint: 'rpc-node-hwid-0001',
      },
    });
    expect(rpcAct.statusCode).toBe(200);
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/licenses/activate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: rpcAct,
        jwks,
        expectedNonce: nonce,
      }).primary.valid,
    ).toBe(true);
    const leaseToken = rpcAct.json<{ data: { leaseToken: string } }>().data.leaseToken;

    // Second machine exceeds maxMachines=1 -> Server RPC returns HTTP 200 with code TOO_MANY_MACHINES!
    const rpcCap = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/activate', {
      method: 'POST',
      headers: { authorization: `Bearer ${keyA.rawKey}` },
      body: {
        product: f1.product.slug,
        licenseKey: f1.licenseKey,
        fingerprint: 'rpc-node-hwid-0002',
      },
    });
    expect(rpcCap.statusCode).toBe(200);
    expect(rpcCap.json<{ valid: boolean; code: string }>().valid).toBe(false);
    expect(rpcCap.json<{ valid: boolean; code: string }>().code).toBe('TOO_MANY_MACHINES');

    // Heartbeat via RPC -> 200 VALID
    const rpcHb = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/heartbeat', {
      method: 'POST',
      headers: { authorization: `Bearer ${keyA.rawKey}` },
      body: { leaseToken },
    });
    expect(rpcHb.statusCode).toBe(200);
    expect(rpcHb.json<{ valid: boolean }>().valid).toBe(true);

    // Deactivate via RPC -> 200 VALID
    const rpcDeact = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/deactivate', {
      method: 'POST',
      headers: { authorization: `Bearer ${keyA.rawKey}` },
      body: { leaseToken },
    });
    expect(rpcDeact.statusCode).toBe(200);
    expect(rpcDeact.json<{ valid: boolean }>().valid).toBe(true);

    // Revoked license validate via RPC -> HTTP 200 with code REVOKED (signed!)
    srv.core.licenses.revoke(f1.license.id, 'Revoked in RPC test');
    const rpcRevoked = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/validate', {
      method: 'POST',
      headers: { authorization: `Bearer ${keyA.rawKey}` },
      body: { product: f1.product.slug, licenseKey: f1.licenseKey, fingerprint: 'rpc-node-hwid-0001' },
    });
    expect(rpcRevoked.statusCode).toBe(200);
    expect(rpcRevoked.json<{ valid: boolean; code: string }>().code).toBe('REVOKED');
  });

  it('supports customer portal session without Step 17 trap, domain-separated token, self-deactivate rules, and offline cert download', async () => {
    const srv = await createTestServer();
    handles.push(srv);

    const { product, license, licenseKey } = seedBasicFixture(srv.core, {
      policy: {
        model: 'NODE_LOCKED',
        maxMachines: 2,
        protected: false,
        maxHwidResets: 1,
        hwidResetCooldownHours: 24,
        allowOffline: true,
      },
    });

    // 1. Exchange licenseKey + product for portalToken WITHOUT fingerprint (must NOT hit Step 17 FINGERPRINT_SCOPE_REQUIRED!)
    const s1 = await rawHttpRequest(srv.httpPort, '/api/v1/portal/session', {
      method: 'POST',
      body: { product: product.slug, licenseKey },
    });
    expect(s1.statusCode).toBe(200);
    const token1 = s1.json<{ data: { portalToken: string } }>().data.portalToken;

    // Must NOT have mutated first_validated_at
    expect(srv.core.licenses.getById(license.id)?.firstValidatedAt).toBeNull();

    // Issuing a second portal session revokes token1
    const s2 = await rawHttpRequest(srv.httpPort, '/api/v1/portal/session', {
      method: 'POST',
      body: { product: product.slug, licenseKey },
    });
    expect(s2.statusCode).toBe(200);
    const token2 = s2.json<{ data: { portalToken: string } }>().data.portalToken;

    const staleSummary = await rawHttpRequest(srv.httpPort, '/api/v1/portal/license', {
      headers: { authorization: `Bearer ${token1}` },
    });
    expect(staleSummary.statusCode).toBe(401);

    // Portal token MUST NOT work on client endpoints (domain separation)
    const crossUse = await rawHttpRequest(srv.httpPort, '/api/v1/client/variables', {
      method: 'POST',
      body: { leaseToken: token2 },
    });
    expect(crossUse.statusCode).toBe(401);

    // Activate a machine so portal summary lists it
    const act = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'portal-machine-hwid-01' },
    });
    const machineId = act.json<{ data: { machine: { id: string } } }>().data.machine.id;

    // 2. GET /api/v1/portal/license — redacted summary (never leaks keyHash!)
    const summaryResp = await rawHttpRequest(srv.httpPort, '/api/v1/portal/license', {
      headers: { authorization: `Bearer ${token2}` },
    });
    expect(summaryResp.statusCode).toBe(200);
    expect(summaryResp.text).not.toContain(license.keyHash);
    const summary = summaryResp.json<{
      data: {
        allowOffline: boolean;
        hwidResetQuota: { used: number; max: number; remaining: number };
        machines: Array<{ id: string }>;
      };
    }>().data;
    expect(summary.allowOffline).toBe(true);
    expect(summary.hwidResetQuota.max).toBe(1);
    expect(summary.machines.some((m) => m.id === machineId)).toBe(true);

    // 3. POST /api/v1/portal/offline-cert -> valid verifiable .lic cert
    const certResp = await rawHttpRequest(srv.httpPort, '/api/v1/portal/offline-cert', {
      method: 'POST',
      headers: { authorization: `Bearer ${token2}` },
      body: { domain: 'license', licenseKey },
    });
    expect(certResp.statusCode).toBe(200);
    const certPem = certResp.json<{ data: { certPem: string } }>().data.certPem;
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();
    const certCheck = verifyOfflineCert(certPem, buildKeyResolverFromJwks(jwks), {
      canonicalLicenseKey: licenseKey,
      expectedDomain: 'license',
    });
    expect(certCheck.valid).toBe(true);

    // 4. Protected license blocks self-deactivate (403 PROTECTED_LICENSE), unprotected allows it!
    srv.core.licenses.update(license.id, { protected: true });
    const blockedDeact = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/portal/machines/${machineId}/deactivate`,
      {
        method: 'POST',
        headers: { authorization: `Bearer ${token2}` },
        body: {},
      },
    );
    expect(blockedDeact.statusCode).toBe(403);
    expect(blockedDeact.json<{ error: { code: string } }>().error.code).toBe('PROTECTED_LICENSE');

    srv.core.licenses.update(license.id, { protected: false });
    const okDeact = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/portal/machines/${machineId}/deactivate`,
      {
        method: 'POST',
        headers: { authorization: `Bearer ${token2}` },
        body: {},
      },
    );
    expect(okDeact.statusCode).toBe(200);
    expect(okDeact.json<{ data: { deactivated: boolean } }>().data.deactivated).toBe(true);
  });
});
