import { type JwksDocument, randomBase64Url } from '@sls/core';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
  verifyClientHttpSignature,
} from './helpers/test-server.js';

describe('12. Tier 2 Remediation Regressions (@sls/server)', () => {
  const handles: TestServerHandle[] = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.cleanup();
    }
  });

  it('enforces mandatory nonce on /api/v1/client/validate (T2-F05-06), chl_ challenge expiry/forgery (T2-F05-05), and REPLAY_SPIKE product_id attribution', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, licenseKey } = seedBasicFixture(srv.core, {
      policy: { model: 'PERPETUAL', maxMachines: null },
    });
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    // Omitted nonce on /api/v1/client/validate -> signed 400 MALFORMED_REQUEST with x-response-nonce: none
    const omitRes = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      body: { product: product.slug, licenseKey },
    });
    expect(omitRes.statusCode).toBe(400);
    expect(omitRes.headers['x-response-nonce']).toBe('none');
    expect(omitRes.json<{ code: string; valid: boolean }>().code).toBe('MALFORMED_REQUEST');
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/validate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: omitRes,
        jwks,
        expectedNonce: 'none',
      }).primary.valid,
    ).toBe(true);

    // 2-step /challenge returns chl_-prefixed nonce; valid once via X-Request-Nonce, rejected on replay & forgery
    const chRes = await rawHttpRequest(srv.httpPort, '/api/v1/client/challenge', {
      method: 'POST',
      body: {},
    });
    expect(chRes.statusCode).toBe(200);
    const chNonce = chRes.json<{ data: { challenge: string } }>().data.challenge;
    expect(chNonce.startsWith('chl_')).toBe(true);

    const okCh = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      headers: { 'x-request-nonce': chNonce },
      body: { product: product.slug, licenseKey, timestamp: Date.now() },
    });
    expect(okCh.statusCode).toBe(200);

    const replayCh = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      headers: { 'x-request-nonce': chNonce },
      body: { product: product.slug, licenseKey, timestamp: Date.now() },
    });
    expect(replayCh.statusCode).toBe(409);
    expect(replayCh.json<{ code: string }>().code).toBe('REPLAY_DETECTED');

    const forgedCh = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      headers: { 'x-request-nonce': `chl_${randomBase64Url(24)}` },
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: 'forged-chl-hwid-0001',
        timestamp: Date.now(),
      },
    });
    expect(forgedCh.statusCode).toBe(409);
    expect(forgedCh.json<{ code: string }>().code).toBe('REPLAY_DETECTED');

    // Trigger REPLAY_SPIKE and verify product_id is attributed in anomaly_alerts
    const spikeNonce = randomBase64Url(24);
    const first = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      headers: { 'x-request-nonce': spikeNonce },
      body: { product: product.slug, licenseKey, timestamp: Date.now() },
    });
    expect(first.statusCode).toBe(200);
    for (let i = 0; i < 12; i++) {
      await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
        method: 'POST',
        headers: { 'x-request-nonce': spikeNonce },
        body: { product: product.slug, licenseKey, timestamp: Date.now() },
      });
    }
    const alerts = srv.core.anomalies.listAlerts({ productId: product.id, rule: 'REPLAY_SPIKE' });
    expect(alerts.items.length).toBeGreaterThanOrEqual(1);
    expect(alerts.items[0].productId).toBe(product.id);
  });

  it('returns 400 FINGERPRINT_SCOPE_REQUIRED on /client/activate & /licenses/activate missing fingerprint (T2-F07-02), accepts X-Request-Nonce on /offline/activate (T2-F12-04), enforces 64 KiB bodyLimit (T2-F18-03), and live signing_keys check on /ready (T2-F17-06)', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, licenseKey } = seedBasicFixture(srv.core, {
      policy: {
        model: 'NODE_LOCKED',
        maxMachines: 1,
        allowOffline: false,
      },
    });
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    // Missing fingerprint on /api/v1/client/activate -> signed 400 FINGERPRINT_SCOPE_REQUIRED
    const missFp = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      headers: { 'x-request-nonce': randomBase64Url(24) },
      body: { product: product.slug, licenseKey },
    });
    expect(missFp.statusCode).toBe(400);
    expect(missFp.json<{ code: string }>().code).toBe('FINGERPRINT_SCOPE_REQUIRED');

    // Missing fingerprint on RPC /api/v1/licenses/activate -> HTTP 200 FINGERPRINT_SCOPE_REQUIRED
    const adminUser = srv.core.users.list().items[0];
    const createdKey = srv.core.apiKeys.create({
      name: 'rpc-t2-key',
      environment: 'test',
      scopes: ['licenses:verify', 'licenses:write'],
      productIds: [product.id],
      actorId: adminUser?.id ?? null,
    });
    const rpcMiss = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/activate', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${createdKey.rawKey}`,
        'x-request-nonce': randomBase64Url(24),
      },
      body: { product: product.slug, licenseKey, fingerprint: '   ' },
    });
    expect(rpcMiss.statusCode).toBe(200);
    expect(rpcMiss.json<{ code: string }>().code).toBe('FINGERPRINT_SCOPE_REQUIRED');

    // /api/v1/client/offline/activate with X-Request-Nonce header (no body.nonce) reaches allowOffline: false -> 403
    const offRes = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      headers: { 'x-request-nonce': randomBase64Url(24) },
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: 'offline-hwid-box-0001',
      },
    });
    expect(offRes.statusCode).toBe(403);
    expect(offRes.json<{ valid: boolean }>().valid).toBe(false);

    // Oversized > 64 KiB JSON body on hot-path /api/v1/client/validate -> signed 413 PAYLOAD_TOO_LARGE
    const bigNonce = randomBase64Url(24);
    const bigRes = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      headers: { 'x-request-nonce': bigNonce },
      body: {
        product: product.slug,
        licenseKey,
        conditions: { pad: 'x'.repeat(100_000) },
      },
    });
    expect(bigRes.statusCode).toBe(413);
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/validate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: bigRes,
        jwks,
        expectedNonce: bigNonce,
      }).primary.valid,
    ).toBe(true);

    // /ready checks signing_keys table live -> 503 after DROP TABLE signing_keys, while /health remains 200
    const readyBefore = await rawHttpRequest(srv.httpPort, '/ready');
    expect(readyBefore.statusCode).toBe(200);

    srv.core.db.exec('DROP TABLE signing_keys;');
    const readyDegraded = await rawHttpRequest(srv.httpPort, '/ready');
    expect(readyDegraded.statusCode).toBe(503);
    expect(readyDegraded.json<{ data: { status: string; signingKey: boolean } }>().data.status).toBe(
      'degraded',
    );
    expect(readyDegraded.json<{ data: { signingKey: boolean } }>().data.signingKey).toBe(false);

    const healthStillOk = await rawHttpRequest(srv.httpPort, '/health');
    expect(healthStillOk.statusCode).toBe(200);
  });

  it('CHAL-ACT-NONCE-01: /api/v1/client/activate with body.challengeNonce ONLY echoes X-Response-Nonce & body.nonce with valid Ed25519 signature across 400 CLOCK_SKEW (non-burning), 400 FINGERPRINT_SCOPE_REQUIRED, 200 VALID, and 409 REPLAY_DETECTED', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, licenseKey } = seedBasicFixture(srv.core, {
      policy: { model: 'NODE_LOCKED', maxMachines: 2 },
    });
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    const issueChallenge = async (): Promise<string> => {
      const res = await rawHttpRequest(srv.httpPort, '/api/v1/client/challenge', {
        method: 'POST',
        body: {},
      });
      expect(res.statusCode).toBe(200);
      const nonce = res.json<{ data: { challenge: string } }>().data.challenge;
      expect(nonce.startsWith('chl_')).toBe(true);
      return nonce;
    };

    // 1. 400 CLOCK_SKEW with body.challengeNonce ONLY -> echoes challengeNonce, Ed25519 verified, and does NOT burn challenge
    const ch1 = await issueChallenge();
    const skewRes = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: 'chal-act-hwid-0001',
        challengeNonce: ch1,
        timestamp: Date.now() - 600_000,
      },
    });
    expect(skewRes.statusCode).toBe(400);
    expect(skewRes.headers['x-response-nonce']).toBe(ch1);
    const skewJson = skewRes.json<{ code: string; nonce: string }>();
    expect(skewJson.code).toBe('CLOCK_SKEW');
    expect(skewJson.nonce).toBe(ch1);
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/activate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: skewRes,
        jwks,
        expectedNonce: ch1,
      }).primary.valid,
    ).toBe(true);

    // 2. Reuse the unburned ch1 on valid timestamp -> 200 VALID with matching X-Response-Nonce & body.nonce & Ed25519 signature
    const okRes = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: 'chal-act-hwid-0001',
        challengeNonce: ch1,
        timestamp: Date.now(),
      },
    });
    expect(okRes.statusCode).toBe(200);
    expect(okRes.headers['x-response-nonce']).toBe(ch1);
    const okJson = okRes.json<{ code: string; valid: boolean; nonce: string }>();
    expect(okJson.valid).toBe(true);
    expect(okJson.code).toBe('VALID');
    expect(okJson.nonce).toBe(ch1);
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/activate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: okRes,
        jwks,
        expectedNonce: ch1,
      }).primary.valid,
    ).toBe(true);

    // 3. Replaying consumed ch1 -> signed 409 REPLAY_DETECTED echoing ch1
    const replayRes = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: 'chal-act-hwid-0002',
        challengeNonce: ch1,
        timestamp: Date.now(),
      },
    });
    expect(replayRes.statusCode).toBe(409);
    expect(replayRes.headers['x-response-nonce']).toBe(ch1);
    expect(replayRes.json<{ code: string; nonce: string }>().code).toBe('REPLAY_DETECTED');
    expect(replayRes.json<{ nonce: string }>().nonce).toBe(ch1);
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/activate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: replayRes,
        jwks,
        expectedNonce: ch1,
      }).primary.valid,
    ).toBe(true);

    // 4. 400 FINGERPRINT_SCOPE_REQUIRED with body.challengeNonce ONLY -> echoes ch2 & passes Ed25519 verification
    const ch2 = await issueChallenge();
    const fpErrRes = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        challengeNonce: ch2,
        timestamp: Date.now(),
      },
    });
    expect(fpErrRes.statusCode).toBe(400);
    expect(fpErrRes.headers['x-response-nonce']).toBe(ch2);
    const fpErrJson = fpErrRes.json<{ code: string; nonce: string }>();
    expect(fpErrJson.code).toBe('FINGERPRINT_SCOPE_REQUIRED');
    expect(fpErrJson.nonce).toBe(ch2);
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/activate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: fpErrRes,
        jwks,
        expectedNonce: ch2,
      }).primary.valid,
    ).toBe(true);

    // 5. Unsafe CRLF characters in body.challengeNonce sanitize to 'none' (no 500 HEADER_INJECTION)
    const crlfRes = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: 'chal-act-hwid-0003',
        challengeNonce: 'chl_bad\r\nX-Injected: 123456',
        timestamp: Date.now(),
      },
    });
    expect(crlfRes.statusCode).toBe(409);
    expect(crlfRes.headers['x-response-nonce']).toBe('none');
    expect(crlfRes.json<{ code: string; nonce: string }>().code).toBe('REPLAY_DETECTED');
    expect(crlfRes.json<{ nonce: string }>().nonce).toBe('none');
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/activate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: crlfRes,
        jwks,
        expectedNonce: 'none',
      }).primary.valid,
    ).toBe(true);
  });

  it('Advisory #2: /api/v1/client/offline/activate rejects forged/replayed chl_ nonces with signed 409 REPLAY_DETECTED while preserving CLOCK_SKEW precedence and valid chl_ / regular .req flows', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, licenseKey } = seedBasicFixture(srv.core, {
      policy: {
        model: 'NODE_LOCKED',
        maxMachines: 2,
        allowOffline: true,
        offlineCertTtlSeconds: 3600,
      },
    });
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    // 1. Forged chl_ via X-Request-Nonce header -> signed 409 REPLAY_DETECTED
    const forgedHdr = `chl_${randomBase64Url(32)}`;
    const forgedHdrRes = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      headers: { 'x-request-nonce': forgedHdr },
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: 'offline-chl-hwid-0001',
        timestamp: Date.now(),
      },
    });
    expect(forgedHdrRes.statusCode).toBe(409);
    expect(forgedHdrRes.headers['x-response-nonce']).toBe(forgedHdr);
    expect(forgedHdrRes.json<{ code: string }>().code).toBe('REPLAY_DETECTED');
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/offline/activate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: forgedHdrRes,
        jwks,
        expectedNonce: forgedHdr,
      }).primary.valid,
    ).toBe(true);

    // 2. Forged chl_ inside base64 { req } inner nonce -> signed 409 REPLAY_DETECTED
    const forgedBody = `chl_${randomBase64Url(32)}`;
    const encodedReq = Buffer.from(
      JSON.stringify({
        product: product.slug,
        licenseKey,
        fingerprint: 'offline-chl-hwid-0001',
        nonce: forgedBody,
        timestamp: Date.now(),
      }),
      'utf8',
    ).toString('base64');
    const forgedBodyRes = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      body: { req: encodedReq },
    });
    expect(forgedBodyRes.statusCode).toBe(409);
    expect(forgedBodyRes.headers['x-response-nonce']).toBe(forgedBody);
    expect(forgedBodyRes.json<{ code: string }>().code).toBe('REPLAY_DETECTED');
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/offline/activate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: forgedBodyRes,
        jwks,
        expectedNonce: forgedBody,
      }).primary.valid,
    ).toBe(true);

    // 3. Valid server-issued chl_ with +600s CLOCK_SKEW -> 400 CLOCK_SKEW (does NOT burn chl_), then succeeds once, then replays 409
    const chRes = await rawHttpRequest(srv.httpPort, '/api/v1/client/challenge', {
      method: 'POST',
      body: {},
    });
    const validCh = chRes.json<{ data: { challenge: string } }>().data.challenge;

    const skewedOff = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      headers: { 'x-request-nonce': validCh },
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: 'offline-chl-hwid-0001',
        timestamp: Date.now() + 600_000,
      },
    });
    expect(skewedOff.statusCode).toBe(400);
    expect(skewedOff.json<{ code: string }>().code).toBe('CLOCK_SKEW');

    const okOff = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      headers: { 'x-request-nonce': validCh },
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: 'offline-chl-hwid-0001',
        timestamp: Date.now(),
      },
    });
    expect(okOff.statusCode).toBe(200);
    expect(okOff.headers['x-response-nonce']).toBe(validCh);
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/offline/activate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: okOff,
        jwks,
        expectedNonce: validCh,
      }).primary.valid,
    ).toBe(true);

    const replayOff = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      headers: { 'x-request-nonce': validCh },
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: 'offline-chl-hwid-0001',
        timestamp: Date.now(),
      },
    });
    expect(replayOff.statusCode).toBe(409);
    expect(replayOff.json<{ code: string }>().code).toBe('REPLAY_DETECTED');
  });
});
