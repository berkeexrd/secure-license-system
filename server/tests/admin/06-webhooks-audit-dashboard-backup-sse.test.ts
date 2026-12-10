import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { verifyStandardWebhook } from '@sls/core';
import {
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
} from '../helpers/test-server.js';
import {
  adminRequest,
  createStaffUser,
  loginAdmin,
  openSseStream,
} from './admin-test-helpers.js';

describe('M3 Admin Webhooks, Audit Chain, Dashboard, Settings, Encrypted Backup & Realtime SSE', () => {
  const servers: TestServerHandle[] = [];
  const receiverServers: http.Server[] = [];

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
    while (receiverServers.length > 0) {
      const r = receiverServers.pop()!;
      await new Promise<void>((res) => r.close(() => res()));
    }
  });

  it('enforces SSRF protection, secret rotation, and signed Standard Webhooks test + replay delivery', async () => {
    // Start a real local receiver HTTP server on an ephemeral port
    const received: Array<{ headers: http.IncomingHttpHeaders; rawBody: string }> = [];
    const receiver = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });
    receiverServers.push(receiver);
    await new Promise<void>((res) => receiver.listen(0, '127.0.0.1', () => res()));
    const receiverPort = (receiver.address() as { port: number }).port;

    const srv = await spawn({
      tlsEnabled: false,
      env: { WEBHOOK_TEST_ALLOW_PORT: String(receiverPort) },
    });
    const fix = seedBasicFixture(srv.core);
    await createStaffUser(srv.core, { username: 'whadmin', role: 'super_admin' });
    const adm = await loginAdmin(srv.httpPort, 'whadmin');

    // SSRF blocks private IP, IMDS 169.254.169.254, non-HTTPS, and arbitrary localhost port
    for (const badUrl of [
      'http://169.254.169.254/latest/meta-data/',
      'https://10.0.0.1/hook',
      'http://example.com/insecure',
      'http://127.0.0.1:9999/not-allowed',
    ]) {
      const blocked = await adminRequest(srv.httpPort, '/api/v1/admin/webhooks', {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { name: 'Bad Hook', url: badUrl, events: ['license.revoked'] },
      });
      expect(blocked.statusCode).toBe(400);
      expect(blocked.json<{ error: { code: string } }>().error.code).toBe('SSRF_BLOCKED');
    }

    // Create allowed test webhook -> returns secret ONCE
    const createWh = await adminRequest(srv.httpPort, '/api/v1/admin/webhooks', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: {
        productId: fix.product.id,
        name: 'Receiver Hook',
        url: `http://127.0.0.1:${receiverPort}/hook`,
        events: ['license.revoked', 'webhook.test'],
      },
    });
    expect(createWh.statusCode).toBe(201);
    expect(createWh.headers['cache-control']).toContain('no-store');
    const createdWh = createWh.json<{
      data: { webhook: { id: string }; secret: string };
    }>().data;
    expect(createdWh.secret).toMatch(/^whsec_/);

    // GET never leaks secret
    const getWh = await adminRequest(srv.httpPort, `/api/v1/admin/webhooks/${createdWh.webhook.id}`, {
      cookie: adm.cookie,
    });
    expect(getWh.statusCode).toBe(200);
    expect(getWh.text).not.toContain(createdWh.secret);
    expect(getWh.text).not.toContain('secret_enc');

    // Rotate secret -> returns new secret + overlap window
    const rotWh = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/webhooks/${createdWh.webhook.id}/rotate-secret`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { overlapSeconds: 3600 },
      },
    );
    expect(rotWh.statusCode).toBe(200);
    const rotated = rotWh.json<{
      data: { webhook: { hasPreviousSecret: boolean }; secret: string; rotateUntil: string };
    }>().data;
    expect(rotated.webhook.hasPreviousSecret).toBe(true);
    expect(rotated.secret).not.toBe(createdWh.secret);

    // Send live test delivery -> verify Standard Webhooks dual-secret HMAC signature!
    const testResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/webhooks/${createdWh.webhook.id}/test`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { payload: { ping: 'pong' } },
      },
    );
    expect(testResp.statusCode).toBe(200);
    const testData = testResp.json<{
      data: { delivery: { id: string; status: string }; result: { delivered: boolean; httpStatus: number } };
    }>().data;
    expect(testData.result.delivered).toBe(true);
    expect(testData.result.httpStatus).toBe(200);
    expect(testData.delivery.status).toBe('delivered');
    expect(received).toHaveLength(1);

    const req1 = received[0];
    const sigNew = verifyStandardWebhook({
      messageId: String(req1.headers['webhook-id'] ?? ''),
      timestamp: String(req1.headers['webhook-timestamp'] ?? ''),
      rawBody: req1.rawBody,
      signatureHeader: String(req1.headers['webhook-signature'] ?? ''),
      secrets: [rotated.secret],
    });
    const sigOld = verifyStandardWebhook({
      messageId: String(req1.headers['webhook-id'] ?? ''),
      timestamp: String(req1.headers['webhook-timestamp'] ?? ''),
      rawBody: req1.rawBody,
      signatureHeader: String(req1.headers['webhook-signature'] ?? ''),
      secrets: [createdWh.secret],
    });
    expect(sigNew.valid).toBe(true);
    expect(sigOld.valid).toBe(true);

    // Deliveries list & manual replay
    const delivList = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/webhooks/${createdWh.webhook.id}/deliveries`,
      { cookie: adm.cookie },
    );
    expect(delivList.statusCode).toBe(200);
    expect(delivList.json<{ data: Array<{ id: string }> }>().data[0].id).toBe(testData.delivery.id);

    const replayResp = await adminRequest(
      srv.httpPort,
      `/api/v1/admin/webhook-deliveries/${testData.delivery.id}/replay`,
      {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
      },
    );
    expect(replayResp.statusCode).toBe(200);
    expect(replayResp.json<{ data: { result: { delivered: boolean } } }>().data.result.delivered).toBe(true);
    expect(received).toHaveLength(2);
  });

  it('verifies tamper-evident audit chain, Ed25519 checkpoints, JSONL export, and detects exact firstBrokenSequence on DB tamper', async () => {
    const srv = await spawn({ tlsEnabled: false });
    await createStaffUser(srv.core, { username: 'auditadmin', role: 'super_admin' });
    const adm = await loginAdmin(srv.httpPort, 'auditadmin');

    // Generate several audited mutations
    for (let i = 1; i <= 3; i++) {
      await adminRequest(srv.httpPort, '/api/v1/admin/products', {
        method: 'POST',
        cookie: adm.cookie,
        csrfToken: adm.csrfToken,
        body: { slug: `audit-prod-${i}`, name: `Audit Prod ${i}`, keyPrefix: `AP${i}` },
      });
    }

    // Create Ed25519 signed checkpoint
    const cpResp = await adminRequest(srv.httpPort, '/api/v1/admin/audit-logs/checkpoint', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
    });
    expect(cpResp.statusCode).toBe(200);
    const cp = cpResp.json<{ data: { upToSequence: number; kid: string; signature: string } }>().data;
    expect(cp.upToSequence).toBeGreaterThanOrEqual(4);
    expect(cp.signature.length).toBeGreaterThan(20);

    // Verify clean chain
    const verifyOk = await adminRequest(srv.httpPort, '/api/v1/admin/audit-logs/verify', {
      cookie: adm.cookie,
    });
    expect(verifyOk.statusCode).toBe(200);
    const vOk = verifyOk.json<{
      data: { valid: boolean; checkedCount: number; checkpointsVerified: number; firstBrokenSequence: number | null };
    }>().data;
    expect(vOk.valid).toBe(true);
    expect(vOk.checkedCount).toBeGreaterThanOrEqual(4);
    expect(vOk.checkpointsVerified).toBeGreaterThanOrEqual(1);
    expect(vOk.firstBrokenSequence).toBeNull();

    // Export JSONL audit entries (pure JSONL by default)
    const exportResp = await adminRequest(srv.httpPort, '/api/v1/admin/audit-logs/export', {
      cookie: adm.cookie,
    });
    expect(exportResp.statusCode).toBe(200);
    expect(exportResp.headers['content-type']).toContain('application/x-ndjson');
    const lines = exportResp.text.trim().split('\n');
    expect(lines.length).toBeGreaterThanOrEqual(4);
    const firstEntry = JSON.parse(lines[0]) as { sequence: number; entry_hash: string };
    expect(Number.isInteger(firstEntry.sequence)).toBe(true);
    expect(firstEntry.entry_hash).toMatch(/^[a-f0-9]{64}$/);

    // Export JSONL proof bundle with explicit header (?includeHeader=true)
    const proofExportResp = await adminRequest(
      srv.httpPort,
      '/api/v1/admin/audit-logs/export?includeHeader=true',
      {
        cookie: adm.cookie,
      },
    );
    expect(proofExportResp.statusCode).toBe(200);
    const proofLines = proofExportResp.text.trim().split('\n');
    expect(proofLines.length).toBeGreaterThanOrEqual(5); // header + entries
    const headerObj = JSON.parse(proofLines[0]) as {
      type: string;
      jwks: { keys: unknown[] };
      latestCheckpoint: unknown;
    };
    expect(headerObj.type).toBe('proof_header');
    expect(headerObj.jwks.keys.length).toBeGreaterThanOrEqual(1);
    expect(headerObj.latestCheckpoint).toBeTruthy();

    // Tamper directly with row sequence = 2 in SQLite (simulating offline DB tampering)
    srv.core.db.exec('DROP TRIGGER IF EXISTS trg_audit_logs_no_update');
    srv.core.db.prepare("UPDATE audit_logs SET action = 'tampered.action' WHERE sequence = 2").run();

    const verifyBroken = await adminRequest(srv.httpPort, '/api/v1/admin/audit-logs/verify', {
      cookie: adm.cookie,
    });
    expect(verifyBroken.statusCode).toBe(200);
    const vBroken = verifyBroken.json<{
      data: { valid: boolean; firstBrokenSequence: number; reason: string };
    }>().data;
    expect(vBroken.valid).toBe(false);
    expect(vBroken.firstBrokenSequence).toBe(2);
    expect(vBroken.reason).toBe('ENTRY_HASH_MISMATCH');
  });

  it('serves dashboard overview, all 4 chart types across 24h/7d/30d, zero-leak system-status, settings CRUD with live maintenance reload, and decryptable SLSBK1 backups', async () => {
    const srv = await spawn({ tlsEnabled: true });
    seedBasicFixture(srv.core);
    await createStaffUser(srv.core, { username: 'dashadmin', role: 'super_admin' });
    const adm = await loginAdmin(srv.httpPort, 'dashadmin');

    // Overview
    const ovResp = await adminRequest(srv.httpPort, '/api/v1/admin/dashboard/overview?fresh=true', {
      cookie: adm.cookie,
    });
    expect(ovResp.statusCode).toBe(200);
    const ov = ovResp.json<{
      data: { totalProducts: number; totalLicenses: number; activeTlsConnections: number; maintenanceMode: boolean };
    }>().data;
    expect(ov.totalProducts).toBe(1);
    expect(ov.totalLicenses).toBe(1);
    expect(ov.maintenanceMode).toBe(false);

    // All 4 chart types across 24h/7d/30d
    const expectedBuckets: Record<string, number> = { '24h': 24, '7d': 7, '30d': 30 };
    for (const type of ['validations', 'downloads', 'security', 'licenses']) {
      for (const [range, count] of Object.entries(expectedBuckets)) {
        const cResp = await adminRequest(
          srv.httpPort,
          `/api/v1/admin/dashboard/charts/${type}?range=${range}`,
          { cookie: adm.cookie },
        );
        expect(cResp.statusCode).toBe(200);
        const body = cResp.json<{ data: { type: string; range: string; buckets: unknown[] } }>().data;
        expect(body.type).toBe(type);
        expect(body.range).toBe(range);
        expect(body.buckets).toHaveLength(count);
      }
    }

    // Invalid chart type / range -> 400
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/dashboard/charts/invalid', {
          cookie: adm.cookie,
        })
      ).statusCode,
    ).toBe(400);
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/dashboard/charts/validations?range=99d', {
          cookie: adm.cookie,
        })
      ).statusCode,
    ).toBe(400);

    // System status: real disk/RAM/DB/TLS/latency/cache and ZERO internal path or secret leaks!
    const stResp = await adminRequest(srv.httpPort, '/api/v1/admin/dashboard/system-status', {
      cookie: adm.cookie,
    });
    expect(stResp.statusCode).toBe(200);
    expect(stResp.text).not.toContain(srv.tmpDir);
    expect(stResp.text).not.toContain('test.db');
    expect(stResp.text).not.toContain(srv.core.config.masterKek);
    expect(stResp.text).not.toContain(srv.core.config.keyPepper);
    expect(stResp.text).not.toContain(srv.core.config.tokenPepper);
    const st = stResp.json<{
      data: {
        status: string;
        activeSigningKid: string;
        disk: { totalBytes: number } | null;
        memory: { rssBytes: number; systemTotalBytes: number };
        database: { dbBytes: number };
        tls: { enabled: boolean; listening: boolean; certDaysRemaining: number | null };
      };
    }>().data;
    expect(st.status).toBe('healthy');
    expect(st.activeSigningKid).toBeTruthy();
    expect(st.disk?.totalBytes).toBeGreaterThan(0);
    expect(st.memory.rssBytes).toBeGreaterThan(0);
    expect(st.database.dbBytes).toBeGreaterThan(0);
    expect(st.tls.enabled).toBe(true);
    expect(st.tls.listening).toBe(true);
    expect(st.tls.certDaysRemaining).toBeGreaterThan(0);

    // Settings CRUD: reject secret keys, reject empty PATCH, live-toggle maintenance_mode
    expect(
      (
        await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
          method: 'PATCH',
          cookie: adm.cookie,
          csrfToken: adm.csrfToken,
          body: {},
        })
      ).statusCode,
    ).toBe(400);

    const secretSet = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { token_secret: 'should-never-be-allowed' },
    });
    expect(secretSet.statusCode).toBe(400);
    expect(secretSet.json<{ error: { code: string } }>().error.code).toBe(
      'SECRET_SETTING_FORBIDDEN',
    );

    const enableMaint = await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { settings: { maintenance_mode: true } },
    });
    expect(enableMaint.statusCode).toBe(200);
    expect(srv.built.ctx.isMaintenanceMode()).toBe(true);

    // Public client API returns 503 MAINTENANCE_MODE while Admin API stays 200
    const blockedPublic = await rawHttpRequest(srv.httpPort, '/api/v1/client/challenge', {
      method: 'POST',
      body: {},
    });
    expect(blockedPublic.statusCode).toBe(503);
    expect(
      (await adminRequest(srv.httpPort, '/api/v1/admin/settings', { cookie: adm.cookie }))
        .statusCode,
    ).toBe(200);

    // Disable maintenance mode cleanly
    await adminRequest(srv.httpPort, '/api/v1/admin/settings', {
      method: 'PATCH',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { maintenance_mode: false },
    });
    expect(srv.built.ctx.isMaintenanceMode()).toBe(false);

    // Encrypted SLSBK1 Backup: JSON metadata preview never leaks path; binary stream decrypts to real SQLite DB
    const bkMeta = await adminRequest(srv.httpPort, '/api/v1/admin/backup?format=json', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
    });
    expect(bkMeta.statusCode).toBe(200);
    expect(bkMeta.text).not.toContain('encryptedPath');
    expect(bkMeta.text).not.toContain(srv.tmpDir);

    const bkStream = await adminRequest(srv.httpPort, '/api/v1/admin/backup', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
    });
    expect(bkStream.statusCode).toBe(200);
    expect(bkStream.headers['cache-control']).toContain('no-store');
    expect(bkStream.rawBody.subarray(0, 6).toString('ascii')).toBe('SLSBK1');
    const actualSha = crypto.createHash('sha256').update(bkStream.rawBody).digest('hex');
    expect(bkStream.headers['x-content-sha256']).toBe(actualSha);

    const encPath = path.join(srv.tmpDir, 'downloaded.slsbk');
    const plainPath = path.join(srv.tmpDir, 'decrypted.db');
    fs.writeFileSync(encPath, bkStream.rawBody);
    const decrypted = await srv.core.backups.decryptBackup(encPath, plainPath);
    expect(decrypted.sizeBytes).toBeGreaterThan(4096);
    const sqliteHeader = fs.readFileSync(plainPath).subarray(0, 16).toString('ascii');
    expect(sqliteHeader).toBe('SQLite format 3\0');
  });

  it('streams authenticated realtime SSE events, enforces per-actor cap (429), filters scoped API keys, and disconnects on logout/ban', async () => {
    const srv = await spawn({ tlsEnabled: false });
    const fixA = seedBasicFixture(srv.core, { product: { slug: 'sse-a', keyPrefix: 'SSEA' } });
    const fixB = seedBasicFixture(srv.core, { product: { slug: 'sse-b', keyPrefix: 'SSEB' } });

    const saUser = await createStaffUser(srv.core, { username: 'sseadmin', role: 'super_admin' });
    const otherUser = await createStaffUser(srv.core, { username: 'sseban', role: 'auditor' });
    const adm = await loginAdmin(srv.httpPort, saUser.username);
    const other = await loginAdmin(srv.httpPort, otherUser.username);

    // Unauthenticated SSE -> 401
    const unauth = await rawHttpRequest(srv.httpPort, '/api/v1/admin/realtime/stream');
    expect(unauth.statusCode).toBe(401);

    // Authenticated SSE receives immediate `connected` event
    const sse1 = await openSseStream(srv.httpPort, { cookie: adm.cookie });
    expect(sse1.statusCode).toBe(200);
    expect(String(sse1.headers['content-type'])).toContain('text/event-stream');
    const connected = await sse1.waitForEvent((e) => e.event === 'connected');
    expect(connected.json<{ connected: boolean }>().connected).toBe(true);

    // Scoped API key stream for Product A ONLY
    const { rawKey: scopedSseKey } = srv.core.apiKeys.create({
      name: 'SSE Prod A',
      scopes: ['realtime:read'],
      productIds: [fixA.product.id],
    });
    const sseScoped = await openSseStream(srv.httpPort, { bearer: scopedSseKey });
    await sseScoped.waitForEvent((e) => e.event === 'connected');

    // Revoke Product B license -> global admin SSE gets it, Product-A scoped SSE does NOT!
    await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${fixB.license.id}/revoke`, {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { reason: 'SSE B test' },
    });
    const revB = await sse1.waitForEvent(
      (e) =>
        e.event === 'revocation' &&
        e.json<{ licenseId?: string }>().licenseId === fixB.license.id,
    );
    expect(revB.json<{ type: string }>().type).toBe('LICENSE_REVOKED');

    // Revoke Product A license -> BOTH global admin SSE and Product-A scoped SSE receive it!
    await adminRequest(srv.httpPort, `/api/v1/admin/licenses/${fixA.license.id}/revoke`, {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { reason: 'SSE A test' },
    });
    const revA = await sseScoped.waitForEvent(
      (e) =>
        e.event === 'revocation' &&
        e.json<{ licenseId?: string }>().licenseId === fixA.license.id,
    );
    expect(revA.json<{ type: string }>().type).toBe('LICENSE_REVOKED');
    // Confirm scoped SSE never received Product B's revocation
    expect(
      sseScoped.events.some(
        (e) => e.event === 'revocation' && e.json<{ licenseId?: string }>().licenseId === fixB.license.id,
      ),
    ).toBe(false);
    sseScoped.close();

    // Per-actor cap: open 4 more streams (total 5) -> 6th stream MUST return 429 TOO_MANY_STREAMS
    const extras = [];
    for (let i = 0; i < 4; i++) {
      const s = await openSseStream(srv.httpPort, { cookie: adm.cookie });
      await s.waitForEvent((e) => e.event === 'connected');
      extras.push(s);
    }
    const sixth = await adminRequest(srv.httpPort, '/api/v1/admin/realtime/stream', {
      cookie: adm.cookie,
    });
    expect(sixth.statusCode).toBe(429);
    expect(sixth.json<{ error: { code: string } }>().error.code).toBe('TOO_MANY_STREAMS');

    for (const s of extras) s.close();

    // Ban `otherUser` -> their open SSE stream MUST close immediately
    const sseOther = await openSseStream(srv.httpPort, { cookie: other.cookie });
    await sseOther.waitForEvent((e) => e.event === 'connected');

    await adminRequest(srv.httpPort, `/api/v1/admin/users/${otherUser.id}/ban`, {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
      body: { reason: 'Immediate SSE revoke test' },
    });
    await sseOther.waitForClose(2_000);

    // Logout `adm` -> sse1 MUST close immediately
    await adminRequest(srv.httpPort, '/api/v1/admin/auth/logout', {
      method: 'POST',
      cookie: adm.cookie,
      csrfToken: adm.csrfToken,
    });
    await sse1.waitForClose(2_000);
  });
});
