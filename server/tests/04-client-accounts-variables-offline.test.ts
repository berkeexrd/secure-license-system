import {
  computeX25519SharedSecret,
  decryptAesGcm,
  deriveV2SessionKey,
  generateX25519KeyPair,
  type JwksDocument,
  randomBase64Url,
  verifyOfflineCert,
} from '@sls/core';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildKeyResolverFromJwks,
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
} from './helpers/test-server.js';

describe('04. Client Accounts (Register/Login/Upgrade), Scoped Variables & Air-Gapped Offline Activation', () => {
  const handles: TestServerHandle[] = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.cleanup();
    }
  });

  it('handles atomic key-based registration (including concurrent race), constant-time login, and account upgrade', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const f1 = seedBasicFixture(srv.core, {
      policy: { model: 'FLOATING', maxMachines: 2 },
    });
    const lic2 = srv.core.licenses.create({
      productId: f1.product.id,
      policyId: f1.policy.id,
    });

    // Race two concurrent registrations for the EXACT same unused license key!
    const [r1, r2] = await Promise.all([
      rawHttpRequest(srv.httpPort, '/api/v1/client/register', {
        method: 'POST',
        body: {
          product: f1.product.slug,
          licenseKey: f1.licenseKey,
          username: 'alice_race',
          email: 'alice@example.com',
          password: 'ValidPassword123!',
          fingerprint: 'alice-machine-fp-11111111',
        },
      }),
      rawHttpRequest(srv.httpPort, '/api/v1/client/register', {
        method: 'POST',
        body: {
          product: f1.product.slug,
          licenseKey: f1.licenseKey,
          username: 'bob_race',
          email: 'bob@example.com',
          password: 'ValidPassword123!',
          fingerprint: 'bob-machine-fp-22222222',
        },
      }),
    ]);

    const codes = [r1.statusCode, r2.statusCode].sort();
    expect(codes).toEqual([201, 409]);

    const winner = r1.statusCode === 201 ? r1 : r2;
    const winnerUsername = winner.json<{ data: { user: { username: string } } }>().data.user.username;

    // Compensating delete must have left strictly 1 user (no orphan loser user!)
    const totalUsers = (srv.core.db.prepare('SELECT COUNT(*) AS c FROM users').get() as { c: number }).c;
    expect(totalUsers).toBe(1);

    // Login with winner credentials -> 200 + leaseToken
    const loginOk = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
      method: 'POST',
      body: {
        product: f1.product.slug,
        username: winnerUsername,
        password: 'ValidPassword123!',
        fingerprint: 'winner-login-fp-33333333',
      },
    });
    expect(loginOk.statusCode).toBe(200);
    const leaseToken = loginOk.json<{ data: { leaseToken: string } }>().data.leaseToken;
    expect(leaseToken.length).toBeGreaterThan(20);

    // Login failure anti-enumeration: nonexistent user & bad password return identical 401 message
    const badPass = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
      method: 'POST',
      body: {
        product: f1.product.slug,
        username: winnerUsername,
        password: 'WrongPassword999!',
        fingerprint: 'winner-login-fp-33333333',
      },
    });
    const noUser = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
      method: 'POST',
      body: {
        product: f1.product.slug,
        username: 'does_not_exist_999',
        password: 'WrongPassword999!',
        fingerprint: 'winner-login-fp-33333333',
      },
    });
    expect(badPass.statusCode).toBe(401);
    expect(noUser.statusCode).toBe(401);
    expect(badPass.json<{ message: string }>().message).toBe(noUser.json<{ message: string }>().message);

    // Upgrade account with second unused license key via leaseToken
    const upgResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/upgrade', {
      method: 'POST',
      body: {
        product: f1.product.slug,
        licenseKey: lic2.plaintextKey,
        leaseToken,
      },
    });
    expect(upgResp.statusCode).toBe(200);
    expect(srv.core.licenses.getById(lic2.license.id)?.userId).toBe(
      srv.core.licenses.getById(f1.license.id)?.userId,
    );
  });

  it('resolves entitlement-gated runtime variables (plain + X25519 wrapped) and blocks revoked leases immediately', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, license, licenseKey } = seedBasicFixture(srv.core, {
      entitlementSlugs: ['pro-tier'],
    });

    srv.core.variables.upsert({
      productId: product.id,
      scope: 'product',
      scopeId: product.id,
      varKey: 'public_endpoint',
      value: 'https://api.example.com',
      isSecret: false,
    });
    srv.core.variables.upsert({
      productId: product.id,
      scope: 'license',
      scopeId: license.id,
      varKey: 'pro_secret_key',
      value: 's3cr3t-pro-value',
      isSecret: true,
      requiredEntitlement: 'pro-tier',
    });
    srv.core.variables.upsert({
      productId: product.id,
      scope: 'product',
      scopeId: product.id,
      varKey: 'enterprise_only',
      value: 'should-not-appear',
      isSecret: true,
      requiredEntitlement: 'enterprise-tier',
    });

    const act = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'vars-machine-fp-123456' },
    });
    const leaseToken = act.json<{ data: { leaseToken: string } }>().data.leaseToken;

    // Plain resolution
    const varsPlain = await rawHttpRequest(srv.httpPort, '/api/v1/client/variables', {
      method: 'POST',
      body: { leaseToken },
    });
    expect(varsPlain.statusCode).toBe(200);
    const resolved = varsPlain.json<{ data: { variables: Record<string, string> } }>().data.variables;
    expect(resolved.public_endpoint).toBe('https://api.example.com');
    expect(resolved.pro_secret_key).toBe('s3cr3t-pro-value');
    expect(resolved.enterprise_only).toBeUndefined();

    // X25519 encrypted resolution
    const clientKp = generateX25519KeyPair();
    const varsEnc = await rawHttpRequest(srv.httpPort, '/api/v1/client/variables', {
      method: 'POST',
      body: { leaseToken, clientX25519Pub: clientKp.publicKeyB64Url },
    });
    expect(varsEnc.statusCode).toBe(200);
    expect(varsEnc.text).not.toContain('s3cr3t-pro-value');
    const encPayload = varsEnc.json<{
      data: {
        encrypted: boolean;
        encryptedPayload: {
          serverX25519Pub: string;
          serverNonce: string;
          clientNonce: string;
          aad: string;
          iv: string;
          authTag: string;
          ciphertext: string;
        };
      };
    }>().data.encryptedPayload;
    const shared = computeX25519SharedSecret(clientKp.privateKey, encPayload.serverX25519Pub);
    const key = deriveV2SessionKey(
      shared,
      Buffer.from(encPayload.serverNonce, 'base64url'),
      Buffer.from(encPayload.clientNonce, 'base64url'),
    );
    const dec = JSON.parse(
      decryptAesGcm(
        Buffer.from(encPayload.ciphertext, 'base64'),
        key,
        Buffer.from(encPayload.iv, 'base64'),
        Buffer.from(encPayload.authTag, 'base64'),
        encPayload.aad,
      ).toString('utf8'),
    ) as Record<string, string>;
    expect(dec.pro_secret_key).toBe('s3cr3t-pro-value');

    // Revoking license immediately blocks /variables!
    srv.core.licenses.revoke(license.id, 'Abuse');
    const varsAfterRevoke = await rawHttpRequest(srv.httpPort, '/api/v1/client/variables', {
      method: 'POST',
      body: { leaseToken },
    });
    expect(varsAfterRevoke.statusCode).toBe(401);
  });

  it('processes air-gapped base64 .req offline activation into consumable .lic and blocks replay & disallowed offline policies', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const allowed = seedBasicFixture(srv.core, {
      policy: { allowOffline: true, offlineCertTtlSeconds: 86_400 },
    });
    const disallowed = seedBasicFixture(srv.core, {
      product: { slug: 'no-offline-app', keyPrefix: 'NOFF' },
      policy: { allowOffline: false },
    });

    const rawFp = 'airgapped-hwid-workstation-42';
    const reqNonce = randomBase64Url(24);
    const reqJson = JSON.stringify({
      product: allowed.product.slug,
      licenseKey: allowed.licenseKey,
      fingerprint: rawFp,
      nonce: reqNonce,
      machineName: 'airgap-box',
      alg: 'aes-256-gcm+ed25519',
    });
    const reqB64 = Buffer.from(reqJson, 'utf8').toString('base64');

    const offResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      body: { req: reqB64 },
    });
    expect(offResp.statusCode).toBe(200);
    const certPem = offResp.json<{ data: { certPem: string } }>().data.certPem;

    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();
    const verifyRes = verifyOfflineCert(certPem, buildKeyResolverFromJwks(jwks), {
      canonicalLicenseKey: allowed.licenseKey,
      fingerprint: rawFp,
      expectedDomain: 'machine',
    });
    expect(verifyRes.valid).toBe(true);
    expect(verifyRes.payload?.license_id).toBe(allowed.license.id);
    expect(verifyRes.payload?.consumable_until).toBeGreaterThan(Date.now());

    // Replaying exact same .req nonce -> 409 REPLAY_DETECTED
    const replayResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      body: { req: reqB64 },
    });
    expect(replayResp.statusCode).toBe(409);
    expect(replayResp.json<{ code: string }>().code).toBe('REPLAY_DETECTED');

    // Disallowed offline policy -> 403
    const deniedResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      body: {
        product: disallowed.product.slug,
        licenseKey: disallowed.licenseKey,
        fingerprint: rawFp,
        nonce: randomBase64Url(24),
      },
    });
    expect(deniedResp.statusCode).toBe(403);
  });
});
