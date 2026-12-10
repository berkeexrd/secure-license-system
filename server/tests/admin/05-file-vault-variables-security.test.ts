import { afterEach, describe, expect, it } from 'vitest';
import {
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
} from '../helpers/test-server.js';
import {
  adminRequest,
  buildMultipartPayload,
  connectAuthenticatedTlsClient,
  createStaffUser,
  loginAdmin,
} from './admin-test-helpers.js';

describe('M3 Admin File Vault, Runtime Variables, Blacklists, Anomalies, API Keys & Signing Keys', () => {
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

  it('handles encrypted multipart file vault uploads (trailing fields, traversal/polyglot/size blocks, soft-delete re-upload, SQLi sort rejection, and download logs)', async () => {
    const srv = await spawn({
      tlsEnabled: false,
      env: { MAX_UPLOAD_BYTES: '4096' },
    });
    const fix = seedBasicFixture(srv.core);
    await createStaffUser(srv.core, { username: 'vaultadmin', role: 'super_admin' });
    const adm = await loginAdmin(srv.httpPort, 'vaultadmin');

    // SQLi sort parameter MUST be rejected with 400 VALIDATION_ERROR
    const sqliSort = await adminRequest(
      srv.httpPort,
      '/api/v1/admin/files?sort=filename;DROP+TABLE+files',
      { cookie: adm.cookie },
    );
    expect(sqliSort.statusCode).toBe(400);

    // Path traversal filename (`../../etc/passwd`) MUST trigger 400 PATH_TRAVERSAL
    const traversalPayload = buildMultipartPayload([
      { name: 'productId', value: fix.product.id },
      { name: 'fileid', value: 'evil-file' },
      { name: 'file', filename: '../../etc/passwd', data: Buffer.from('hello world') },
    ]);
    const traversalResp = await adminRequest(srv.httpPort, '/api/v1/admin/files/upload', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      headers: { 'content-type': traversalPayload.contentType },
      body: traversalPayload.body,
    });
    expect(traversalResp.statusCode).toBe(400);
    expect(traversalResp.json<{ error: { code: string } }>().error.code).toBe('PATH_TRAVERSAL');

    // Forbidden `.html` file rejected 400 FILE_TYPE_FORBIDDEN
    const htmlPayload = buildMultipartPayload([
      { name: 'productId', value: fix.product.id },
      { name: 'fileid', value: 'xss-file' },
      { name: 'file', filename: 'evil.html', data: Buffer.from('<html><script>alert(1)</script></html>') },
    ]);
    const htmlResp = await adminRequest(srv.httpPort, '/api/v1/admin/files/upload', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      headers: { 'content-type': htmlPayload.contentType },
      body: htmlPayload.body,
    });
    expect(htmlResp.statusCode).toBe(400);
    expect(htmlResp.json<{ error: { code: string } }>().error.code).toBe('FILE_TYPE_FORBIDDEN');

    // Oversized file (> 4096 bytes) rejected 413 BEFORE committing
    const bigPayload = buildMultipartPayload([
      { name: 'productId', value: fix.product.id },
      { name: 'fileid', value: 'too-big' },
      { name: 'file', filename: 'big.bin', data: Buffer.alloc(6000, 0x41) },
    ]);
    const bigResp = await adminRequest(srv.httpPort, '/api/v1/admin/files/upload', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      headers: { 'content-type': bigPayload.contentType },
      body: bigPayload.body,
    });
    expect(bigResp.statusCode).toBe(413);

    // Valid streaming upload where ALL form fields arrive AFTER the file part!
    const validContent = Buffer.from('Encrypted payload bytes v1.0.0\n', 'utf8');
    const validPayload = buildMultipartPayload([
      { name: 'file', filename: 'release-v1.txt', contentType: 'text/plain', data: validContent },
      { name: 'product_id', value: fix.product.id },
      { name: 'file_id', value: 'sdk-release' },
      { name: 'description', value: 'Release notes artifact' },
      { name: 'version', value: '1.0.0' },
      { name: 'allowed_roles', value: 'admin,user' },
    ]);
    const uploadResp = await adminRequest(srv.httpPort, '/api/v1/admin/files/upload', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      headers: { 'content-type': validPayload.contentType },
      body: validPayload.body,
    });
    expect(uploadResp.statusCode).toBe(201);
    expect(uploadResp.text).not.toContain('dek_wrapped');
    expect(uploadResp.text).not.toContain('iv_hex');
    expect(uploadResp.text).not.toContain('auth_tag_hex');
    expect(uploadResp.text).not.toContain('storage_name');
    const uploaded = uploadResp.json<{
      data: {
        id: string;
        fileid: string;
        fileSize: number;
        version: string;
        allowedRoles: string[];
      };
    }>().data;
    expect(uploaded.fileid).toBe('sdk-release');
    expect(uploaded.fileSize).toBe(validContent.byteLength);
    expect(uploaded.version).toBe('1.0.0');
    expect(uploaded.allowedRoles).toEqual(['admin', 'user']);

    // /files/stats/overview registered BEFORE /:id
    const statsResp = await adminRequest(srv.httpPort, '/api/v1/admin/files/stats/overview', {
      cookie: adm.cookie,
    });
    expect(statsResp.statusCode).toBe(200);
    expect(
      statsResp.json<{ data: { totalActiveFiles: number; totalStorageBytes: number } }>().data,
    ).toMatchObject({
      totalActiveFiles: 1,
      totalStorageBytes: validContent.byteLength,
    });

    // Empty PATCH rejected 400; valid PATCH succeeds
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/files/${uploaded.id}`, {
          method: 'PATCH',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
          body: {},
        })
      ).statusCode,
    ).toBe(400);

    const patchResp = await adminRequest(srv.httpPort, `/api/v1/admin/files/${uploaded.id}`, {
      method: 'PATCH',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { version: '1.0.1', description: 'Updated desc' },
    });
    expect(patchResp.statusCode).toBe(200);
    expect(patchResp.json<{ data: { version: string } }>().data.version).toBe('1.0.1');

    // Downloads log (verify 404 on unknown file and clean DTO on real file)
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/files/nonexistent-id/downloads', {
          cookie: adm.cookie,
        })
      ).statusCode,
    ).toBe(404);
    const dlLogId = srv.core.fileVault.startDownloadLog({
      fileId: uploaded.id,
      fileSize: uploaded.fileSize,
      clientIp: '127.0.0.1',
    });
    srv.core.fileVault.completeDownloadLog(dlLogId, uploaded.fileSize);
    const dlLogsResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/files/${uploaded.id}/downloads`,
      { cookie: adm.cookie },
    );
    expect(dlLogsResp.statusCode).toBe(200);
    expect(dlLogsResp.text).not.toContain('token_hash');
    expect(dlLogsResp.json<{ data: Array<{ status: string }> }>().data[0].status).toBe('completed');

    // Soft-delete permits immediate re-upload of the exact same fileid
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/files/${uploaded.id}`, {
          method: 'DELETE',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(200);

    const reuploadResp = await adminRequest(srv.httpPort, '/api/v1/admin/files/upload', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      headers: { 'content-type': validPayload.contentType },
      body: validPayload.body,
    });
    expect(reuploadResp.statusCode).toBe(201);
    expect(reuploadResp.json<{ data: { id: string } }>().data.id).not.toBe(uploaded.id);
  });

  it('manages masked/revealed variables, blacklists (with live TLS kick), anomalies, API keys, and Ed25519 signing key rotation/revocation', async () => {
    const srv = await spawn({ tlsEnabled: true });
    const fix = seedBasicFixture(srv.core);
    await createStaffUser(srv.core, { username: 'secadmin', role: 'super_admin' });
    const adm = await loginAdmin(srv.httpPort, 'secadmin');

    // Runtime Variables: secret masked on create/list/patch, decrypted ONLY via audited POST /:id/reveal
    const createVar = await adminRequest(srv.httpPort, '/api/v1/admin/variables', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: {
        productId: fix.product.id,
        scope: 'product',
        scopeId: fix.product.id,
        varKey: 'STRIPE_SECRET',
        value: 'sk_live_topsecret_999',
        isSecret: true,
      },
    });
    expect(createVar.statusCode).toBe(201);
    const varDto = createVar.json<{ data: { id: string; value: string; isSecret: boolean } }>().data;
    expect(varDto.isSecret).toBe(true);
    expect(varDto.value).toBe('••••••••');
    expect(createVar.text).not.toContain('sk_live_topsecret_999');

    const revealResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/variables/${varDto.id}/reveal`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
      },
    );
    expect(revealResp.statusCode).toBe(200);
    expect(revealResp.headers['cache-control']).toContain('no-store');
    expect(revealResp.json<{ data: { value: string } }>().data.value).toBe('sk_live_topsecret_999');

    // Verify synchronous variable.revealed audit entry was recorded
    const revealAudits = srv.core.auditLogs.list({ action: 'variable.revealed' });
    expect(revealAudits.items.some((a) => a.resourceId === varDto.id)).toBe(true);

    // Blacklist addition synchronously kicks live TLS client (<200ms)
    const tlsBl = await connectAuthenticatedTlsClient(srv, {
      productSlug: fix.product.slug,
      licenseKey: fix.licenseKey,
      fingerprint: 'hwid-blacklist-live-001',
    });

    const tBl = performance.now();
    const addBl = await adminRequest(srv.httpPort, '/api/v1/admin/blacklists', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: {
        productId: fix.product.id,
        type: 'hwid',
        value: 'hwid-blacklist-live-001',
        reason: 'Compromised machine',
      },
    });
    expect(addBl.statusCode).toBe(201);
    const blFrame = await tlsBl.client.nextFrame(2_000);
    expect(performance.now() - tBl).toBeLessThan(200);
    expect(blFrame.type).toBe('SESSION_REVOKED');
    expect(blFrame.payload.code).toBe('BLACKLISTED');
    tlsBl.client.close();

    const blId = addBl.json<{ data: { id: string } }>().data.id;
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/blacklists/${blId}`, {
          method: 'DELETE',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(200);

    // Anomalies: trigger an alert & resolve via API
    srv.core.anomalies.configure({ ipHoppingThreshold1h: 1, defaultAction: 'FLAG_ALERT' });
    srv.core.anomalies.observe({
      productId: fix.product.id,
      licenseId: fix.license.id,
      clientIp: '198.51.100.1',
    });
    const alerts = srv.core.anomalies.observe({
      productId: fix.product.id,
      licenseId: fix.license.id,
      clientIp: '198.51.100.2',
    });
    expect(alerts.length).toBeGreaterThanOrEqual(1);

    const anomList = await adminRequest(
      srv.httpPort,
      '/api/v1/admin/anomalies?unresolvedOnly=true',
      { cookie: adm.cookie },
    );
    expect(anomList.statusCode).toBe(200);
    expect(anomList.json<{ data: Array<{ id: string }> }>().data[0].id).toBe(alerts[0].id);

    const resolveResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/anomalies/${alerts[0].id}/resolve`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
      },
    );
    expect(resolveResp.statusCode).toBe(200);
    expect(resolveResp.json<{ data: { resolvedAt: string | null } }>().data.resolvedAt).toBeTruthy();

    // Scoped API keys: create (one-time rawKey), rotate, revoke
    const createKey = await adminRequest(srv.httpPort, '/api/v1/admin/api-keys', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: {
        name: 'CI Automation',
        environment: 'test',
        scopes: ['products:read'],
        productIds: [fix.product.id],
      },
    });
    expect(createKey.statusCode).toBe(201);
    expect(createKey.headers['cache-control']).toContain('no-store');
    const keyCreated = createKey.json<{ data: { apiKey: { id: string }; rawKey: string } }>().data;
    expect(keyCreated.rawKey).toMatch(/^slsk_test_/);

    // Key works on authorized endpoint
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products', { bearer: keyCreated.rawKey }))
        .statusCode,
    ).toBe(200);

    // Rotate -> old rawKey fails 401, new rawKey succeeds 200
    const rotKey = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/api-keys/${keyCreated.apiKey.id}/rotate`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
      },
    );
    expect(rotKey.statusCode).toBe(200);
    const rotated = rotKey.json<{ data: { apiKey: { id: string }; rawKey: string } }>().data;
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products', { bearer: keyCreated.rawKey }))
        .statusCode,
    ).toBe(401);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products', { bearer: rotated.rawKey }))
        .statusCode,
    ).toBe(200);

    // Revoke rotated key -> fails 401
    expect(
      (
        await adminRequest(srv.httpPort, `/api/v1/admin/api-keys/${rotated.apiKey.id}`, {
          method: 'DELETE',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/products', { bearer: rotated.rawKey }))
        .statusCode,
    ).toBe(401);

    // Signing keys: list (no private keys), rotate (JWKS updated), revoke (replacement created & revoked kid dropped from JWKS)
    const keysBefore = await adminRequest(srv.httpPort, '/api/v1/admin/signing-keys', {
      cookie: adm.cookie,
    });
    expect(keysBefore.statusCode).toBe(200);
    expect(keysBefore.text).not.toContain('privateKey');
    expect(keysBefore.text).not.toContain('private_key_enc');
    const firstKid = keysBefore.json<{ data: Array<{ kid: string }> }>().data[0].kid;

    const rotSk = await adminRequest(srv.httpPort, '/api/v1/admin/signing-keys/rotate', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { overlapSeconds: 3600 },
    });
    expect(rotSk.statusCode).toBe(200);
    const secondKid = rotSk.json<{ data: { kid: string; status: string } }>().data.kid;
    expect(secondKid).not.toBe(firstKid);

    const jwksAfterRot = await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json');
    const jwksKids1 = jwksAfterRot.json<{ keys: Array<{ kid: string }> }>().keys.map((k) => k.kid);
    expect(jwksKids1).toEqual(expect.arrayContaining([firstKid, secondKid]));

    // Revoke active secondKid -> replacement generated & secondKid removed from JWKS
    const revSk = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/signing-keys/${secondKid}/revoke`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { reason: 'Routine compromise drill' },
      },
    );
    expect(revSk.statusCode).toBe(200);
    const revData = revSk.json<{
      data: { revoked: { kid: string; status: string }; replacement?: { kid: string } };
    }>().data;
    expect(revData.revoked.status).toBe('revoked');
    expect(revData.replacement?.kid).toBeTruthy();

    const jwksAfterRev = await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json');
    const jwksKids2 = jwksAfterRev.json<{ keys: Array<{ kid: string }> }>().keys.map((k) => k.kid);
    expect(jwksKids2).not.toContain(secondKid);
    expect(jwksKids2).toContain(revData.replacement!.kid);
  });
});
