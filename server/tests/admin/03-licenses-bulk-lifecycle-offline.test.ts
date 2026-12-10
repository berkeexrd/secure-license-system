import { afterEach, describe, expect, it } from 'vitest';
import {
  ed25519PublicKeyFromRaw,
  verifyOfflineCert,
} from '@sls/core';
import {
  createTestServer,
  seedBasicFixture,
  type TestServerHandle,
} from '../helpers/test-server.js';
import {
  adminRequest,
  createStaffUser,
  loginAdmin,
} from './admin-test-helpers.js';

describe('M3 Admin Licenses Vault, Bulk Generation, Lifecycle Transitions & Offline Certs', () => {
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

  it('creates single & bulk (JSON/CSV) licenses without leaking keyHash and runs bulk-action', async () => {
    const srv = await spawn();
    const fix = seedBasicFixture(srv.core);
    await createStaffUser(srv.core, { username: 'licadmin', role: 'super_admin' });
    const adm = await loginAdmin(srv.httpPort, 'licadmin');

    // Single create
    const singleResp = await adminRequest(srv.httpPort, '/api/v1/admin/licenses', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: {
        productId: fix.product.id,
        policyId: fix.policy.id,
        note: 'VIP customer',
      },
    });
    expect(singleResp.statusCode).toBe(201);
    expect(singleResp.headers['cache-control']).toContain('no-store');
    expect(singleResp.text).not.toContain('keyHash');
    expect(singleResp.text).not.toContain('pepperVersion');
    const singleData = singleResp.json<{
      data: { license: { id: string; keyMasked: string }; licenseKey: string };
    }>().data;
    expect(singleData.licenseKey).toMatch(/^DEMO-/);
    expect(singleData.license.keyMasked).toContain('••••');

    // Bulk JSON (55 keys)
    const bulkJsonResp = await adminRequest(srv.httpPort, '/api/v1/admin/licenses/bulk', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { productId: fix.product.id, policyId: fix.policy.id, count: 55, format: 'json' },
    });
    expect(bulkJsonResp.statusCode).toBe(201);
    expect(bulkJsonResp.text).not.toContain('keyHash');
    const bulkData = bulkJsonResp.json<{
      data: {
        batchId: string;
        count: number;
        items: Array<{ license: { id: string }; licenseKey: string }>;
      };
    }>().data;
    expect(bulkData.count).toBe(55);
    expect(bulkData.items).toHaveLength(55);

    // Bulk CSV (10 keys)
    const bulkCsvResp = await adminRequest(srv.httpPort, '/api/v1/admin/licenses/bulk', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { productId: fix.product.id, policyId: fix.policy.id, count: 10, format: 'csv' },
    });
    expect(bulkCsvResp.statusCode).toBe(201);
    expect(bulkCsvResp.headers['content-type']).toContain('text/csv');
    expect(bulkCsvResp.headers['x-batch-id']).toBeTruthy();
    const csvLines = bulkCsvResp.text.trim().split('\n');
    expect(csvLines).toHaveLength(11); // header + 10 rows
    expect(csvLines[0]).toContain('license_key');

    // List licenses never leaks keyHash
    const listResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses?batchId=${bulkData.batchId}&limit=10`,
      { cookie: adm.cookie },
    );
    expect(listResp.statusCode).toBe(200);
    expect(listResp.text).not.toContain('keyHash');
    expect(listResp.json<{ meta: { total: number } }>().meta.total).toBe(55);

    // Bulk action: suspend first 5 keys
    const targetIds = bulkData.items.slice(0, 5).map((i) => i.license.id);
    const bulkActResp = await adminRequest(srv.httpPort, '/api/v1/admin/licenses/bulk-action', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { ids: targetIds, action: 'suspend', reason: 'Batch hold' },
    });
    expect(bulkActResp.statusCode).toBe(200);
    expect(bulkActResp.json<{ data: { succeeded: number } }>().data.succeeded).toBe(5);
  });

  it('executes full license lifecycle transitions, usage metering, entitlement overrides, history, and verifiable offline certificates', async () => {
    const srv = await spawn();
    const fix = seedBasicFixture(srv.core, {
      policy: { maxUses: 10, allowOffline: true, allowBorrow: true },
      entitlementSlugs: ['base-feat'],
    });
    const extraEnt = srv.core.entitlements.create(fix.product.id, {
      slug: 'addon-ai',
      name: 'AI Addon',
    });
    const endUser = await createStaffUser(srv.core, { username: 'owner1', role: 'user' });
    await createStaffUser(srv.core, { username: 'lifeadmin', role: 'super_admin' });
    const adm = await loginAdmin(srv.httpPort, 'lifeadmin');

    const licId = fix.license.id;

    // PATCH with invalid ISO date rejected 400; empty PATCH rejected 400; unknown userId 404
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}`, {
          method: 'PATCH',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
          body: {},
        })
      ).statusCode,
    ).toBe(400);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}`, {
          method: 'PATCH',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
          body: { expiresAt: 'not-a-date' },
        })
      ).statusCode,
    ).toBe(400);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}`, {
          method: 'PATCH',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
          body: { userId: 'nonexistent-user-id' },
        })
      ).statusCode,
    ).toBe(404);

    // Suspend -> Reinstate
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}/suspend`, {
          method: 'POST',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
          body: { reason: 'Billing review' },
        })
      ).json<{ data: { status: string } }>().data.status,
    ).toBe('suspended');

    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}/reinstate`, {
          method: 'POST',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
          body: { reason: 'Resolved' },
        })
      ).statusCode,
    ).toBe(200);

    // Ban -> Unban
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}/ban`, {
          method: 'POST',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
          body: { reason: 'Abuse' },
        })
      ).json<{ data: { status: string } }>().data.status,
    ).toBe('banned');
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}/unban`, {
          method: 'POST',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(200);

    // Freeze -> Extend -> Unfreeze
    const freezeResp = await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}/freeze`, {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { reason: 'Vacation pause' },
    });
    expect(freezeResp.statusCode).toBe(200);
    expect(freezeResp.json<{ data: { status: string } }>().data.status).toBe('frozen');

    const extendResp = await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}/extend`, {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { addSeconds: 86_400 * 7, reason: 'Bonus week' },
    });
    expect(extendResp.statusCode).toBe(200);

    const unfreezeResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${licId}/unfreeze`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
      },
    );
    expect(unfreezeResp.statusCode).toBe(200);
    expect(unfreezeResp.json<{ data: { status: string } }>().data.status).not.toBe('frozen');

    // Transfer to endUser
    const transferResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${licId}/transfer`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { newUserId: endUser.id, clearMachines: true, reason: 'Owner reassignment' },
      },
    );
    expect(transferResp.statusCode).toBe(200);
    expect(transferResp.json<{ data: { userId: string } }>().data.userId).toBe(endUser.id);

    // Rotate key -> returns fresh plaintext key once & never leaks keyHash
    const rotateResp = await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}/rotate`, {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { reason: 'Customer leaked key' },
    });
    expect(rotateResp.statusCode).toBe(200);
    expect(rotateResp.text).not.toContain('keyHash');
    const rotatedKey = rotateResp.json<{ data: { licenseKey: string } }>().data.licenseKey;
    expect(rotatedKey).not.toBe(fix.licenseKey);

    // Usage metering: increment within cap, overflow -> 400 QUOTA_EXCEEDED, decrement, reset
    const inc1 = await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}/usage`, {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { action: 'increment', amount: 8 },
    });
    expect(inc1.statusCode).toBe(200);
    expect(inc1.json<{ data: { uses: number; remaining: number } }>().data).toMatchObject({
      uses: 8,
      remaining: 2,
    });

    const incOverflow = await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}/usage`, {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { action: 'increment', amount: 5 },
    });
    expect(incOverflow.statusCode).toBe(400);
    expect(incOverflow.json<{ error: { code: string } }>().error.code).toBe('QUOTA_EXCEEDED');

    const dec1 = await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}/usage`, {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { action: 'decrement', amount: 3 },
    });
    expect(dec1.statusCode).toBe(200);
    expect(dec1.json<{ data: { uses: number } }>().data.uses).toBe(5);

    const resetUse = await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}/usage`, {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { action: 'reset' },
    });
    expect(resetUse.statusCode).toBe(200);
    expect(resetUse.json<{ data: { uses: number } }>().data.uses).toBe(0);

    // Attach & remove license entitlement override
    const attachEnt = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${licId}/entitlements`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { entitlementId: extraEnt.id, maxUses: 100 },
      },
    );
    expect(attachEnt.statusCode).toBe(200);
    expect(
      attachEnt
        .json<{ data: { entitlements: Array<{ slug: string }> } }>()
        .data.entitlements.some((e) => e.slug === 'addon-ai'),
    ).toBe(true);

    // Generate & cryptographically verify offline certificates (license, machine, refresh)
    const jwks = srv.core.signingKeys.getJwks();
    const keyResolver = (kid: string) => {
      const k = jwks.keys.find((x) => x.kid === kid);
      return k ? ed25519PublicKeyFromRaw(k.x) : null;
    };

    const certLicResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${licId}/offline-cert`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: {
          domain: 'license',
          alg: 'aes-256-gcm+ed25519',
          licenseKey: rotatedKey,
        },
      },
    );
    expect(certLicResp.statusCode).toBe(200);
    const certLic = certLicResp.json<{ data: { pem: string; kid: string } }>().data;
    const verifiedLic = verifyOfflineCert(certLic.pem, keyResolver, {
      canonicalLicenseKey: rotatedKey,
      expectedDomain: 'license',
    });
    expect(verifiedLic.valid).toBe(true);
    expect(verifiedLic.payload?.entitlements).toContain('addon-ai');

    const certMachResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${licId}/offline-cert`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: {
          domain: 'machine',
          alg: 'aes-256-gcm+ed25519',
          licenseKey: rotatedKey,
          fingerprint: 'machine-hwid-offline-cert-001',
        },
      },
    );
    expect(certMachResp.statusCode).toBe(200);
    const verifiedMach = verifyOfflineCert(
      certMachResp.json<{ data: { pem: string } }>().data.pem,
      keyResolver,
      {
        canonicalLicenseKey: rotatedKey,
        fingerprint: 'machine-hwid-offline-cert-001',
        expectedDomain: 'machine',
      },
    );
    expect(verifiedMach.valid).toBe(true);

    const certRefreshResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${licId}/offline-cert`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { domain: 'refresh', alg: 'base64+ed25519' },
      },
    );
    expect(certRefreshResp.statusCode).toBe(200);
    const verifiedRefresh = verifyOfflineCert(
      certRefreshResp.json<{ data: { pem: string } }>().data.pem,
      keyResolver,
      {
        expectedDomain: 'refresh',
      },
    );
    expect(verifiedRefresh.valid).toBe(true);
    expect(verifiedRefresh.payload?.refresh_seq).toBeGreaterThanOrEqual(1);

    // Delete entitlement override
    expect(
      (
        await adminRequest(
          srv.httpPort,
          `/api/v1/admin/licenses/${licId}/entitlements/${extraEnt.id}`,
          {
            method: 'DELETE',
            cookie: adm.cookie,
            csrfToken: adm.csrfToken,
          },
        )
      ).statusCode,
    ).toBe(200);

    // Irreversible revoke -> reinstate MUST fail with 409 INVALID_STATE_TRANSITION
    const revokeResp = await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${licId}/revoke`, {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { reason: 'Chargeback' },
    });
    expect(revokeResp.statusCode).toBe(200);
    expect(revokeResp.json<{ data: { status: string } }>().data.status).toBe('revoked');

    const badReinstate = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${licId}/reinstate`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
      },
    );
    expect(badReinstate.statusCode).toBe(409);
    expect(badReinstate.json<{ error: { code: string } }>().error.code).toBe(
      'INVALID_STATE_TRANSITION',
    );

    // History trail recorded all lifecycle actions
    const histResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/licenses/${licId}/history?limit=50`,
      { cookie: adm.cookie },
    );
    expect(histResp.statusCode).toBe(200);
    const actions = histResp.json<{ data: Array<{ action: string }> }>().data.map((h) => h.action);
    expect(actions).toEqual(
      expect.arrayContaining([
        'created',
        'suspended',
        'reinstated',
        'banned',
        'unbanned',
        'frozen',
        'extended',
        'unfrozen',
        'transferred',
        'rotated',
        'revoked',
      ]),
    );
  });
});
