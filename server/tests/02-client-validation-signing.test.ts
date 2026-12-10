import { type JwksDocument, randomBase64Url } from '@sls/core';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
  verifyClientHttpSignature,
} from './helpers/test-server.js';

describe('02. Client Validation Pipeline, Ed25519 & RFC 9421 Signing, Anti-Enumeration & Anti-Replay', () => {
  const handles: TestServerHandle[] = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.cleanup();
    }
  });

  it('verifies Ed25519 + RFC 9421 signatures across 200/4xx/5xx even with Accept-Encoding: gzip, br on >1KB bodies and hostile nonces', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, license, licenseKey } = seedBasicFixture(srv.core, {
      policy: { model: 'PERPETUAL', maxMachines: null },
    });

    // Attach large metadata (>2 KB) so response exceeds @fastify/compress 1024B threshold!
    srv.core.licenses.update(license.id, {
      metadata: {
        tier: 'enterprise',
        blob: 'X'.repeat(2400),
      },
    });

    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();
    const nonce = randomBase64Url(24);
    const resp = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      headers: {
        'accept-encoding': 'gzip, br, deflate',
        'accept-signature': 'sig1',
        'x-request-nonce': nonce,
        'x-request-timestamp': String(Date.now()),
      },
      body: {
        product: product.slug,
        licenseKey,
      },
    });

    expect(resp.statusCode).toBe(200);
    expect(resp.rawBody.byteLength).toBeGreaterThan(2000);
    // MUST NOT be compressed on signed endpoint so wire Digest matches byte-for-byte!
    expect(resp.headers['content-encoding']).toBeUndefined();
    expect(resp.headers['x-response-time']).toMatch(/^\d+\.\d{2}ms$/);

    const verified = verifyClientHttpSignature({
      method: 'POST',
      url: '/api/v1/client/validate',
      host: `127.0.0.1:${srv.httpPort}`,
      resp,
      jwks,
      expectedNonce: nonce,
      verifyRfc9421: true,
    });
    expect(verified.primary.valid).toBe(true);
    expect(verified.rfc9421?.valid).toBe(true);

    // Ensure keyHash is NEVER leaked
    expect(resp.text).not.toContain(license.keyHash);

    // Hostile header-injection nonce in body/header MUST NOT crash with HEADER_INJECTION
    const hostileResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey: 'BAD-KEY',
        nonce: 'bad";\r\ninjected=1',
      },
    });
    expect(hostileResp.statusCode).toBe(400);
    expect(hostileResp.headers['x-response-nonce']).toBe('none');
    const hostileSig = verifyClientHttpSignature({
      method: 'POST',
      url: '/api/v1/client/validate',
      host: `127.0.0.1:${srv.httpPort}`,
      resp: hostileResp,
      jwks,
      expectedNonce: 'none',
    });
    expect(hostileSig.primary.valid).toBe(true);
  });

  it('enforces 2-step challenge consumption, clock skew (400), replay detection (409), and rate limit (429 + Retry-After)', async () => {
    const srv = await createTestServer({
      env: { RATE_LIMIT_VALIDATE_RPM: '6', RATE_LIMIT_GLOBAL_RPM: '100' },
    });
    handles.push(srv);
    const { product, licenseKey } = seedBasicFixture(srv.core, {
      policy: { model: 'PERPETUAL', maxMachines: null },
    });
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    // 1. Challenge endpoint
    const chResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/challenge', {
      method: 'POST',
      body: {},
    });
    expect(chResp.statusCode).toBe(200);
    const challenge = chResp.json<{ data: { challenge: string } }>().data.challenge;
    expect(challenge.length).toBeGreaterThanOrEqual(32);

    // 2. Consume challenge once -> 200
    const n1 = randomBase64Url(24);
    const ok1 = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        challengeNonce: challenge,
        nonce: n1,
        timestamp: Date.now(),
      },
    });
    expect(ok1.statusCode).toBe(200);

    // 3. Reusing same challenge -> 409 REPLAY_DETECTED
    const replayCh = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        challengeNonce: challenge,
        nonce: randomBase64Url(24),
        timestamp: Date.now(),
      },
    });
    expect(replayCh.statusCode).toBe(409);
    expect(replayCh.json<{ code: string }>().code).toBe('REPLAY_DETECTED');

    // 4. Reusing request nonce -> 409 REPLAY_DETECTED
    const replayNonce = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        nonce: n1,
        timestamp: Date.now(),
      },
    });
    expect(replayNonce.statusCode).toBe(409);
    expect(replayNonce.json<{ code: string }>().code).toBe('REPLAY_DETECTED');

    // 5. Clock skew > 5 min -> 400 CLOCK_SKEW
    const skewResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        nonce: randomBase64Url(24),
        timestamp: Date.now() - 600_000,
      },
    });
    expect(skewResp.statusCode).toBe(400);
    expect(skewResp.json<{ code: string }>().code).toBe('CLOCK_SKEW');
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/validate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: skewResp,
        jwks,
      }).primary.valid,
    ).toBe(true);

    // 6. Rate limit hit -> 429 RATE_LIMITED + Retry-After header (signed!)
    let hit429 = false;
    for (let i = 0; i < 10; i++) {
      const r = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
        method: 'POST',
        body: {
          product: product.slug,
          licenseKey,
          nonce: randomBase64Url(24),
          timestamp: Date.now(),
        },
      });
      if (r.statusCode === 429) {
        hit429 = true;
        expect(r.json<{ code: string }>().code).toBe('RATE_LIMITED');
        expect(Number(r.headers['retry-after'])).toBeGreaterThanOrEqual(1);
        expect(
          verifyClientHttpSignature({
            method: 'POST',
            url: '/api/v1/client/validate',
            host: `127.0.0.1:${srv.httpPort}`,
            resp: r,
            jwks,
          }).primary.valid,
        ).toBe(true);
        break;
      }
    }
    expect(hit429).toBe(true);
  });

  it('enforces STRICT anti-enumeration collapse (404 INVALID_LICENSE, data: null) while logging granular internal codes', async () => {
    const srv = await createTestServer();
    handles.push(srv);

    const strictFixture = seedBasicFixture(srv.core, {
      product: { slug: 'strict-app', keyPrefix: 'STRC', enumerationProtection: 'STRICT' },
      policy: { model: 'PERPETUAL', maxMachines: null },
    });
    const otherFixture = seedBasicFixture(srv.core, {
      product: { slug: 'other-app', keyPrefix: 'OTHR' },
      policy: { model: 'PERPETUAL', maxMachines: null },
    });

    // Revoke strict license
    srv.core.licenses.revoke(strictFixture.license.id, 'Compromised');

    const cases = [
      { key: 'INVALID-FORMAT-KEY', expectedInternal: 'KEY_FORMAT_INVALID' },
      { key: strictFixture.licenseKey, expectedInternal: 'REVOKED' },
      { key: otherFixture.licenseKey, expectedInternal: 'PRODUCT_SCOPE_MISMATCH' },
    ];

    for (const c of cases) {
      const r = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
        method: 'POST',
        body: {
          product: strictFixture.product.slug,
          licenseKey: c.key,
          nonce: randomBase64Url(24),
          timestamp: Date.now(),
        },
      });
      expect(r.statusCode).toBe(404);
      const body = r.json<{ valid: boolean; code: string; data: unknown }>();
      expect(body.valid).toBe(false);
      expect(body.code).toBe('INVALID_LICENSE');
      expect(body.data).toBeNull();
    }

    // Flush telemetry batcher and confirm internal validation_logs captured exact granular codes!
    srv.built.ctx.telemetryBatcher.flush();
    const rows = srv.core.db
      .prepare('SELECT code FROM validation_logs ORDER BY rowid ASC')
      .all() as Array<{ code: string }>;
    const loggedCodes = rows.map((r) => r.code);
    expect(loggedCodes).toContain('KEY_FORMAT_INVALID');
    expect(loggedCodes).toContain('REVOKED');
    expect(loggedCodes).toContain('PRODUCT_SCOPE_MISMATCH');
  });

  it('enforces kill-switch (503), version gate (426), binary checksum gate (403), entitlements (403), and usage quota (400)', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const allowedHash = 'a'.repeat(64);
    const { product, licenseKey } = seedBasicFixture(srv.core, {
      product: {
        minClientVersion: '2.0.0',
        latestClientVersion: '2.1.0',
        enforceBinaryHash: true,
        allowedBinaryHashes: [allowedHash],
      },
      policy: { model: 'METERED', maxMachines: null, maxUses: 2 },
      entitlementSlugs: ['pro-export'],
    });

    // Version outdated -> 426
    const vOld = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        clientVersion: '1.9.0',
        binarySha256: allowedHash,
        nonce: randomBase64Url(24),
      },
    });
    expect(vOld.statusCode).toBe(426);
    expect(vOld.json<{ code: string }>().code).toBe('VERSION_OUTDATED');

    // Checksum mismatch -> 403
    const badHash = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        clientVersion: '2.0.0',
        binarySha256: 'b'.repeat(64),
        nonce: randomBase64Url(24),
      },
    });
    expect(badHash.statusCode).toBe(403);
    expect(badHash.json<{ code: string }>().code).toBe('CHECKSUM_MISMATCH');

    // Entitlement missing -> 403
    const badEnt = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
        entitlements: ['enterprise-ai'],
        nonce: randomBase64Url(24),
      },
    });
    expect(badEnt.statusCode).toBe(403);
    expect(badEnt.json<{ code: string }>().code).toBe('ENTITLEMENT_MISSING');

    // Usage increment 2 -> 200 VALID, then +1 -> 400 QUOTA_EXCEEDED
    const okUse = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
        entitlements: ['pro-export'],
        incrementUsage: 2,
        nonce: randomBase64Url(24),
      },
    });
    expect(okUse.statusCode).toBe(200);

    const overQuota = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
        incrementUsage: 1,
        nonce: randomBase64Url(24),
      },
    });
    expect(overQuota.statusCode).toBe(400);
    expect(overQuota.json<{ code: string }>().code).toBe('QUOTA_EXCEEDED');

    // Kill-switch -> 503 KILL_SWITCH_ACTIVE
    srv.core.products.toggleKillSwitch(product.id, true, 'Emergency halt');
    const ksResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
        nonce: randomBase64Url(24),
      },
    });
    expect(ksResp.statusCode).toBe(503);
    expect(ksResp.json<{ code: string }>().code).toBe('KILL_SWITCH_ACTIVE');
  });
});
