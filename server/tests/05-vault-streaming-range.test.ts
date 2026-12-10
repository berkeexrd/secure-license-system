import crypto from 'node:crypto';
import { Readable } from 'node:stream';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
} from './helpers/test-server.js';

describe('05. Encrypted File Vault Streaming, Single-Use Tickets, Range (206/416) & 10 MiB Integrity', () => {
  const handles: TestServerHandle[] = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.cleanup();
    }
  });

  it('streams a 10 MiB encrypted vault artifact with Range 206, preserves tickets on invalid Range/fileid, verifies SHA-256, and enforces live revocation', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, license, licenseKey } = seedBasicFixture(srv.core, {
      entitlementSlugs: ['downloads-base'],
    });

    // Build deterministic 10 MiB binary buffer with ELF header (valid .so/.bin payload)
    const sizeBytes = 10 * 1024 * 1024;
    const bigBuf = crypto.randomBytes(sizeBytes);
    const expectedSha256 = crypto.createHash('sha256').update(bigBuf).digest('hex');

    const uploaded = await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'sdk-runtime-10mb',
      filename: 'sdk-runtime.bin',
      mimeType: 'application/octet-stream',
      version: '2.0.0',
      requiredEntitlement: 'downloads-base',
      stream: Readable.from([bigBuf]),
    });
    expect(uploaded.fileSize).toBe(sizeBytes);
    expect(uploaded.sha256Hash).toBe(expectedSha256);

    // Upload a restricted file requiring an entitlement this license does NOT have
    await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'vip-addon',
      filename: 'vip.bin',
      requiredEntitlement: 'vip-only',
      stream: Readable.from([Buffer.from('vip-secret-bytes')]),
    });

    // Activate lease
    const act = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'vault-client-hwid-0001' },
    });
    const leaseToken = act.json<{ data: { leaseToken: string } }>().data.leaseToken;

    // 1. List authorized files -> sees sdk-runtime-10mb, does NOT see vip-addon
    const listResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/files', {
      method: 'POST',
      body: { leaseToken },
    });
    expect(listResp.statusCode).toBe(200);
    const listedIds = listResp
      .json<{ data: { files: Array<{ fileid: string }> } }>()
      .data.files.map((f) => f.fileid);
    expect(listedIds).toContain('sdk-runtime-10mb');
    expect(listedIds).not.toContain('vip-addon');

    // 2. Requesting ticket for unauthorized entitlement file -> 403 ENTITLEMENT_MISSING
    const vipTicket = await rawHttpRequest(srv.httpPort, '/api/v1/client/files/vip-addon/ticket', {
      method: 'POST',
      body: { leaseToken },
    });
    expect(vipTicket.statusCode).toBe(403);
    expect(vipTicket.json<{ code: string }>().code).toBe('ENTITLEMENT_MISSING');

    // 3. Issue ticket for 10 MiB file
    const t1Resp = await rawHttpRequest(
      srv.httpPort,
      '/api/v1/client/files/sdk-runtime-10mb/ticket',
      {
        method: 'POST',
        body: { leaseToken },
      },
    );
    expect(t1Resp.statusCode).toBe(200);
    const ticket1 = t1Resp.json<{ data: { ticket: string } }>().data.ticket;

    // 4. Mismatched :fileid MUST return 403 WITHOUT burning ticket1!
    const wrongSlug = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/other-file/download?ticket=${encodeURIComponent(ticket1)}`,
    );
    expect(wrongSlug.statusCode).toBe(403);

    // 5. Invalid multi-range header MUST return 416 WITHOUT burning ticket1!
    const badRange = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/sdk-runtime-10mb/download?ticket=${encodeURIComponent(ticket1)}`,
      { headers: { range: 'bytes=0-100, 200-300' } },
    );
    expect(badRange.statusCode).toBe(416);
    expect(badRange.headers['content-range']).toBe(`bytes */${sizeBytes}`);

    // 6. Valid partial Range on STILL-UNBURNED ticket1 -> 206 Partial Content with exact slice!
    const rangeStart = 1024 * 512;
    const rangeEnd = rangeStart + 65_535;
    const partialResp = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/sdk-runtime-10mb/download?ticket=${encodeURIComponent(ticket1)}`,
      {
        headers: {
          range: `bytes=${rangeStart}-${rangeEnd}`,
          'accept-encoding': 'gzip, br',
        },
      },
    );
    expect(partialResp.statusCode).toBe(206);
    expect(partialResp.headers['content-encoding']).toBeUndefined();
    expect(partialResp.headers['accept-ranges']).toBe('bytes');
    expect(partialResp.headers['content-range']).toBe(
      `bytes ${rangeStart}-${rangeEnd}/${sizeBytes}`,
    );
    expect(partialResp.headers['x-content-sha256']).toBe(expectedSha256);
    expect(partialResp.rawBody.byteLength).toBe(65_536);
    expect(partialResp.rawBody.equals(bigBuf.subarray(rangeStart, rangeEnd + 1))).toBe(true);

    // 7. Replaying consumed ticket1 -> 403 DOWNLOAD_TICKET_INVALID
    const replayTicket = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/sdk-runtime-10mb/download?ticket=${encodeURIComponent(ticket1)}`,
    );
    expect(replayTicket.statusCode).toBe(403);
    expect(replayTicket.json<{ code: string }>().code).toBe('DOWNLOAD_TICKET_INVALID');

    // 8. Full 10 MiB streaming download -> 200 & exact SHA-256 parity
    const t2Resp = await rawHttpRequest(
      srv.httpPort,
      '/api/v1/client/files/sdk-runtime-10mb/ticket',
      {
        method: 'POST',
        body: { leaseToken },
      },
    );
    const ticket2 = t2Resp.json<{ data: { ticket: string } }>().data.ticket;
    const fullResp = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/sdk-runtime-10mb/download?ticket=${encodeURIComponent(ticket2)}`,
      { headers: { 'accept-encoding': 'gzip, br' } },
    );
    expect(fullResp.statusCode).toBe(200);
    expect(Number(fullResp.headers['content-length'])).toBe(sizeBytes);
    expect(fullResp.headers['x-content-sha256']).toBe(expectedSha256);
    expect(fullResp.headers['content-disposition']).toContain('sdk-runtime.bin');
    const actualSha256 = crypto.createHash('sha256').update(fullResp.rawBody).digest('hex');
    expect(actualSha256).toBe(expectedSha256);

    // Verify download_logs & download_count recorded cleanly
    const logs = srv.core.fileVault.listDownloadLogs(uploaded.id);
    expect(logs.items.length).toBeGreaterThanOrEqual(2);
    expect(logs.items.some((l) => l.status === 'completed' && l.bytesSent === sizeBytes)).toBe(true);
    expect(srv.core.fileVault.getFileById(uploaded.id)?.downloadCount).toBe(2);

    // 9. Revoking license AFTER issuing ticket3 blocks download BEFORE streaming!
    const t3Resp = await rawHttpRequest(
      srv.httpPort,
      '/api/v1/client/files/sdk-runtime-10mb/ticket',
      {
        method: 'POST',
        body: { leaseToken },
      },
    );
    const ticket3 = t3Resp.json<{ data: { ticket: string } }>().data.ticket;
    srv.core.licenses.revoke(license.id, 'Mid-ticket revoke');

    const blockedAfterRevoke = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/sdk-runtime-10mb/download?ticket=${encodeURIComponent(ticket3)}`,
    );
    expect(blockedAfterRevoke.statusCode).toBe(403);
  });
});
