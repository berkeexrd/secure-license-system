import { afterEach, describe, expect, it } from 'vitest';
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
} from './admin-test-helpers.js';

describe('M3 Admin Products, Kill-Switch, Entitlements & Policies', () => {
  const servers: TestServerHandle[] = [];

  async function spawn(tlsEnabled = false): Promise<TestServerHandle> {
    const s = await createTestServer({ tlsEnabled });
    servers.push(s);
    return s;
  }

  afterEach(async () => {
    while (servers.length > 0) {
      await servers.pop()!.cleanup();
    }
  });

  it('supports products CRUD, default createdAt DESC ordering, strict validation, and 409 conflict when licenses exist', async () => {
    const srv = await spawn(false);
    await createStaffUser(srv.core, { username: 'prodadmin', role: 'super_admin' });
    const adm = await loginAdmin(srv.httpPort, 'prodadmin');

    // Create 3 products with slight timestamp spacing
    const p1Resp = await adminRequest(srv.httpPort, '/api/v1/admin/products', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: {
        slug: 'alpha-app',
        name: 'Alpha App',
        keyPrefix: 'ALPH',
        minClientVersion: '1.0.0',
        latestClientVersion: '1.2.0',
        updateUrl: 'https://updates.example.com/alpha',
        allowedBinaryHashes: ['a'.repeat(64)],
        enforceBinaryHash: true,
      },
    });
    expect(p1Resp.statusCode).toBe(201);
    const p1 = p1Resp.json<{ data: { id: string; slug: string } }>().data;

    await new Promise((r) => setTimeout(r, 15));
    const p2Resp = await adminRequest(srv.httpPort, '/api/v1/admin/products', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { slug: 'beta-app', name: 'Beta App', keyPrefix: 'BETA' },
    });
    expect(p2Resp.statusCode).toBe(201);
    const p2 = p2Resp.json<{ data: { id: string; slug: string } }>().data;

    // Default sort is createdAt DESC -> newest product (beta-app) is first on page 1
    const listResp = await adminRequest(srv.httpPort, '/api/v1/admin/products?page=1&limit=1', {
      cookie: adm.cookie,
    });
    expect(listResp.statusCode).toBe(200);
    const listed = listResp.json<{
      data: Array<{ id: string; slug: string }>;
      meta: { total: number; page: number; limit: number; totalPages: number };
    }>();
    expect(listed.data[0].id).toBe(p2.id);
    expect(listed.meta.total).toBe(2);
    expect(listed.meta.totalPages).toBe(2);

    // Reject bad pagination, SQLi sort, bad binary hash, unknown signingKid, empty PATCH
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products?page=abc', { cookie: adm.cookie }))
        .statusCode,
    ).toBe(400);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/products?sort=name;DROP+TABLE+products', {
          cookie: adm.cookie,
        })
      ).statusCode,
    ).toBe(400);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/products', {
          method: 'POST',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
          body: {
            slug: 'bad-hash',
            name: 'Bad Hash',
            keyPrefix: 'BADH',
            allowedBinaryHashes: ['not-64-hex'],
          },
        })
      ).statusCode,
    ).toBe(400);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/products', {
          method: 'POST',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
          body: {
            slug: 'bad-kid',
            name: 'Bad Kid',
            keyPrefix: 'BADK',
            signingKid: 'nonexistent-kid-123',
          },
        })
      ).statusCode,
    ).toBe(404);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/products/${p1.id}`, {
          method: 'PATCH',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
          body: {},
        })
      ).statusCode,
    ).toBe(400);

    // Valid PATCH
    const patchResp = await adminRequest(srv.httpPort, `/api/v1/admin/products/${p1.id}`, {
      method: 'PATCH',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { name: 'Alpha App v2', enumerationProtection: 'STRICT' },
    });
    expect(patchResp.statusCode).toBe(200);
    expect(patchResp.json<{ data: { name: string; enumerationProtection: string } }>().data).toMatchObject({
      name: 'Alpha App v2',
      enumerationProtection: 'STRICT',
    });

    // Entitlements CRUD + 404 for unknown product
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/products/missing-id/entitlements', {
          cookie: adm.cookie,
        })
      ).statusCode,
    ).toBe(404);

    const ent1Resp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/products/${p1.id}/entitlements`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { slug: 'pro-analytics', name: 'Pro Analytics' },
      },
    );
    expect(ent1Resp.statusCode).toBe(201);
    const ent1 = ent1Resp.json<{ data: { id: string; slug: string } }>().data;

    const ent2Resp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/products/${p1.id}/entitlements`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { slug: 'cloud-sync', name: 'Cloud Sync' },
      },
    );
    expect(ent2Resp.statusCode).toBe(201);
    const ent2 = ent2Resp.json<{ data: { id: string } }>().data;

    // Policy CRUD with rich entitlements & PATCH updates
    const polResp = await adminRequest(srv.httpPort, '/api/v1/admin/policies', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: {
        productId: p1.id,
        name: 'Enterprise Floating',
        model: 'FLOATING',
        durationSeconds: 86_400 * 30,
        maxMachines: 5,
        entitlements: [{ entitlementId: ent1.id, defaultMaxUses: 500 }],
      },
    });
    expect(polResp.statusCode).toBe(201);
    const pol = polResp.json<{
      data: { id: string; entitlements: Array<{ entitlementId: string; defaultMaxUses: number }> };
    }>().data;
    expect(pol.entitlements).toHaveLength(1);
    expect(pol.entitlements[0].defaultMaxUses).toBe(500);

    // Empty policy PATCH rejected 400
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/policies/${pol.id}`, {
          method: 'PATCH',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
          body: {},
        })
      ).statusCode,
    ).toBe(400);

    // Update policy entitlements & scalar fields
    const polPatch = await adminRequest(srv.httpPort, `/api/v1/admin/policies/${pol.id}`, {
      method: 'PATCH',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { maxMachines: 10, entitlementIds: [ent1.id, ent2.id] },
    });
    expect(polPatch.statusCode).toBe(200);
    expect(
      polPatch.json<{ data: { maxMachines: number; entitlements: unknown[] } }>().data,
    ).toMatchObject({ maxMachines: 10 });
    expect(polPatch.json<{ data: { entitlements: unknown[] } }>().data.entitlements).toHaveLength(2);

    // Attach a license -> deleting policy or product must fail with 409 CONFLICT
    srv.core.licenses.create({ productId: p1.id, policyId: pol.id });
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/policies/${pol.id}`, {
          method: 'DELETE',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(409);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/products/${p1.id}`, {
          method: 'DELETE',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(409);

    // Unused product p2 and entitlement ent2 can be deleted cleanly
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/entitlements/${ent2.id}`, {
          method: 'DELETE',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/products/${p2.id}`, {
          method: 'DELETE',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(200);
  });

  it('kicks live TLS v2 clients synchronously when product kill-switch is enabled', async () => {
    const srv = await spawn(true);
    const fix = seedBasicFixture(srv.core);
    await createStaffUser(srv.core, { username: 'ksadmin', role: 'super_admin' });
    const adm = await loginAdmin(srv.httpPort, 'ksadmin');

    const { client } = await connectAuthenticatedTlsClient(srv, {
      productSlug: fix.product.slug,
      licenseKey: fix.licenseKey,
      fingerprint: 'hwid-killswitch-test-0001',
    });

    const t0 = performance.now();
    const ksResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/products/${fix.product.id}/kill-switch`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { enabled: true, message: 'Emergency security freeze' },
      },
    );
    expect(ksResp.statusCode).toBe(200);
    const ksData = ksResp.json<{
      data: { product: { killSwitchEnabled: boolean }; liveSocketsKicked: number };
    }>().data;
    expect(ksData.product.killSwitchEnabled).toBe(true);
    expect(ksData.liveSocketsKicked).toBeGreaterThanOrEqual(1);

    const revokedFrame = await client.nextFrame(2_000);
    const elapsedMs = performance.now() - t0;
    expect(revokedFrame.type).toBe('SESSION_REVOKED');
    expect(revokedFrame.payload.code).toBe('KILL_SWITCH_ACTIVE');
    expect(elapsedMs).toBeLessThan(200);
    client.close();
  });
});
