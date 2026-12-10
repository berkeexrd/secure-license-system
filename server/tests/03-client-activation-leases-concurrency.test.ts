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

describe('03. Atomic Activation Concurrency (50-way TOCTOU), Leases, Heartbeat, Borrow, Release & Deactivate', () => {
  const handles: TestServerHandle[] = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.cleanup();
    }
  });

  it('prevents seat TOCTOU under 50 parallel HTTP /activate calls against max_machines=1 (strictly 1 succeeds, 49 fail 409)', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, license, licenseKey } = seedBasicFixture(srv.core, {
      policy: {
        model: 'FLOATING',
        maxMachines: 1,
        overageStrategy: 'NO_OVERAGE',
        expirationBasis: 'FROM_FIRST_ACTIVATION',
      },
    });

    const requests = Array.from({ length: 50 }, (_, idx) =>
      rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
        method: 'POST',
        body: {
          product: product.slug,
          licenseKey,
          fingerprint: `machine-fp-concurrent-${String(idx).padStart(4, '0')}-abcdef`,
          machineName: `worker-${idx}`,
          nonce: randomBase64Url(24),
          timestamp: Date.now(),
        },
      }),
    );

    const results = await Promise.all(requests);
    const succeeded = results.filter((r) => r.statusCode === 200);
    const rejected409 = results.filter(
      (r) => r.statusCode === 409 && r.json<{ code: string }>().code === 'TOO_MANY_MACHINES',
    );

    expect(succeeded).toHaveLength(1);
    expect(rejected409).toHaveLength(49);

    // Verify DB has strictly 1 active machine
    const machines = srv.core.machinesAndLeases.listMachines({
      licenseId: license.id,
      status: 'active',
    });
    expect(machines.items).toHaveLength(1);

    // Verify same-machine parallel retry is idempotent (still 1 seat!)
    const winnerBody = succeeded[0].json<{ data: { machine: { name: string } } }>();
    const winnerIdx = Number(winnerBody.data.machine.name.replace('worker-', ''));
    const winnerFp = `machine-fp-concurrent-${String(winnerIdx).padStart(4, '0')}-abcdef`;

    const retries = await Promise.all(
      Array.from({ length: 5 }, () =>
        rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
          method: 'POST',
          body: {
            product: product.slug,
            licenseKey,
            fingerprint: winnerFp,
            nonce: randomBase64Url(24),
            timestamp: Date.now(),
          },
        }),
      ),
    );
    expect(retries.every((r) => r.statusCode === 200)).toBe(true);
    expect(
      srv.core.machinesAndLeases.listMachines({ licenseId: license.id, status: 'active' }).items,
    ).toHaveLength(1);
  });

  it('does NOT mutate status/first_validated_at when /activate fails pre-check or VM check (lazy expiry safety)', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, license, licenseKey } = seedBasicFixture(srv.core, {
      policy: {
        model: 'NODE_LOCKED',
        maxMachines: 1,
        blockVms: true,
        expirationBasis: 'FROM_FIRST_ACTIVATION',
        durationSeconds: 3600,
      },
    });

    expect(license.status).toBe('inactive');
    expect(license.expiresAt).toBeNull();

    const failVm = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: 'vm-machine-fingerprint-12345',
        isVm: true,
      },
    });
    expect(failVm.statusCode).toBe(403);
    expect(failVm.json<{ code: string }>().code).toBe('VM_NOT_ALLOWED');

    const afterFail = srv.core.licenses.getById(license.id)!;
    expect(afterFail.status).toBe('inactive');
    expect(afterFail.firstValidatedAt).toBeNull();
    expect(afterFail.firstActivatedAt).toBeNull();
    expect(afterFail.expiresAt).toBeNull();
  });

  it('supports X25519 variable wrapping on /activate, heartbeat rotation, borrow with messy key normalization, release bus event, and protected/cooldown deactivate', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, license, licenseKey } = seedBasicFixture(srv.core, {
      policy: {
        model: 'FLOATING',
        maxMachines: 2,
        leaseTtlSeconds: 600,
        allowBorrow: true,
        maxBorrowSeconds: 7200,
        protected: false,
        maxHwidResets: 2,
        hwidResetCooldownHours: 12,
      },
    });

    srv.core.variables.upsert({
      productId: product.id,
      scope: 'product',
      scopeId: product.id,
      varKey: 'api_secret',
      value: 'super-hidden-runtime-value',
      isSecret: true,
    });

    const clientKp = generateX25519KeyPair();
    const rawFp = 'dev-workstation-hwid-99887766';
    const actResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: rawFp,
        clientX25519Pub: clientKp.publicKeyB64Url,
      },
    });
    expect(actResp.statusCode).toBe(200);
    const actData = actResp.json<{
      data: {
        leaseToken: string;
        leaseId: string;
        encryptedVariables: {
          serverX25519Pub: string;
          serverNonce: string;
          clientNonce: string;
          aad: string;
          iv: string;
          authTag: string;
          ciphertext: string;
        };
      };
    }>().data;

    // Verify client can decrypt X25519-wrapped variables
    const shared = computeX25519SharedSecret(clientKp.privateKey, actData.encryptedVariables.serverX25519Pub);
    const key = deriveV2SessionKey(
      shared,
      Buffer.from(actData.encryptedVariables.serverNonce, 'base64url'),
      Buffer.from(actData.encryptedVariables.clientNonce, 'base64url'),
    );
    const plainVars = JSON.parse(
      decryptAesGcm(
        Buffer.from(actData.encryptedVariables.ciphertext, 'base64'),
        key,
        Buffer.from(actData.encryptedVariables.iv, 'base64'),
        Buffer.from(actData.encryptedVariables.authTag, 'base64'),
        actData.encryptedVariables.aad,
      ).toString('utf8'),
    ) as Record<string, string>;
    expect(plainVars.api_secret).toBe('super-hidden-runtime-value');

    // Heartbeat with token rotation
    const hbResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/heartbeat', {
      method: 'POST',
      body: { leaseToken: actData.leaseToken, rotateToken: true },
    });
    expect(hbResp.statusCode).toBe(200);
    const rotatedToken = hbResp.json<{ data: { leaseToken: string } }>().data.leaseToken;
    expect(rotatedToken).not.toBe(actData.leaseToken);

    // Old token must fail now
    const oldHb = await rawHttpRequest(srv.httpPort, '/api/v1/client/heartbeat', {
      method: 'POST',
      body: { leaseToken: actData.leaseToken },
    });
    expect(oldHb.statusCode).toBe(403);

    // Borrow with lowercase/unhyphenated licenseKey -> normalized before calling core borrow()!
    const messyKey = licenseKey.toLowerCase().replace(/-/g, '');
    const borrowResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/borrow', {
      method: 'POST',
      body: {
        leaseToken: rotatedToken,
        durationSeconds: 3600,
        licenseKey: messyKey,
        fingerprint: rawFp,
      },
    });
    expect(borrowResp.statusCode).toBe(200);
    const borrowPem = borrowResp.json<{ data: { borrowCertPem: string } }>().data.borrowCertPem;
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();
    const certVerify = verifyOfflineCert(borrowPem, buildKeyResolverFromJwks(jwks), {
      canonicalLicenseKey: licenseKey,
      fingerprint: rawFp,
      expectedDomain: 'borrow',
    });
    expect(certVerify.valid).toBe(true);
    expect(certVerify.payload?.license_id).toBe(license.id);

    // Early lease release MUST emit LEASE_REVOKED on core.bus!
    const busEvents: string[] = [];
    const unsub = srv.core.bus.onAny((ev) => {
      if (ev.type === 'LEASE_REVOKED') {
        busEvents.push(ev.leaseId);
      }
    });
    const relResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/leases/release', {
      method: 'POST',
      body: { leaseToken: rotatedToken },
    });
    unsub();
    expect(relResp.statusCode).toBe(200);
    expect(busEvents).toContain(actData.leaseId);

    // Activate two machines and verify deactivation cooldown (429 HWID_RESET_COOLDOWN)
    const a1 = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'cooldown-hwid-machine-0001' },
    });
    const a2 = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'cooldown-hwid-machine-0002' },
    });
    expect(a1.statusCode).toBe(200);
    expect(a2.statusCode).toBe(200);

    const d1 = await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
      method: 'POST',
      body: { leaseToken: a1.json<{ data: { leaseToken: string } }>().data.leaseToken },
    });
    expect(d1.statusCode).toBe(200);

    const d2 = await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
      method: 'POST',
      body: { leaseToken: a2.json<{ data: { leaseToken: string } }>().data.leaseToken },
    });
    expect(d2.statusCode).toBe(429);
    expect(d2.json<{ code: string }>().code).toBe('HWID_RESET_COOLDOWN');
  });
});
