import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import {
  addSecondsIso,
  computeX25519SharedSecret,
  CoreError,
  decryptAesGcm,
  deriveV2SessionKey,
  generateX25519KeyPair,
  type JwksDocument,
  PathTraversalError,
  randomBase64Url,
  sha256Hex,
  verifyOfflineCert,
} from '@sls/core';
import { afterEach, describe, expect, it } from 'vitest';
import { ServerMetrics } from '../src/metrics.js';
import { ssrfPinnedRequest } from '../src/workers/ssrf-http-client.js';
import {
  buildKeyResolverFromJwks,
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
  verifyClientHttpSignature,
} from './helpers/test-server.js';

describe('10. Iteration 2 Security Hardening — HTTP, STRICT Anti-Enumeration, Vault GCM Tamper, Portal, Admin Auth, Metrics, SPA & SSRF', () => {
  const handles: TestServerHandle[] = [];
  const serversToClose: Array<{ close(): Promise<void> }> = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.cleanup();
    }
    while (serversToClose.length > 0) {
      await serversToClose.pop()!.close();
    }
  });

  it('M2-B01: eliminates STRICT anti-enumeration oracles, enforces PROJECT.md §5 order (Steps 8-13 before 14-15 & 16-20 before 27), checks blacklists on register/upgrade/deactivate, and keeps deactivate/upgrade working on version/hash-gated products', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const allowedHash = 'c'.repeat(64);

    // STRICT product with minClientVersion + enforceBinaryHash + allowOffline=false
    const strictProd = srv.core.products.create({
      slug: 'strict-gated-prod',
      name: 'Strict Gated Product',
      keyPrefix: 'STRG',
      enumerationProtection: 'STRICT',
      minClientVersion: '2.0.0',
      latestClientVersion: '2.1.0',
      enforceBinaryHash: true,
      allowedBinaryHashes: [allowedHash],
    });
    const strictPolicy = srv.core.policies.create({
      productId: strictProd.id,
      name: 'Strict Policy',
      model: 'FLOATING',
      maxMachines: 2,
      allowOffline: false,
      offlineCertTtlSeconds: 3600,
    });
    const strictOfflinePolicy = srv.core.policies.create({
      productId: strictProd.id,
      name: 'Strict Offline Policy',
      model: 'FLOATING',
      maxMachines: 2,
      allowOffline: true,
      offlineCertTtlSeconds: 3600,
    });

    const revokedLic = srv.core.licenses.create({ productId: strictProd.id, policyId: strictPolicy.id });
    srv.core.licenses.revoke(revokedLic.license.id, 'Revoked test');

    const bannedLic = srv.core.licenses.create({ productId: strictProd.id, policyId: strictOfflinePolicy.id });
    srv.core.licenses.ban(bannedLic.license.id, 'Banned test');

    const activeLic = srv.core.licenses.create({ productId: strictProd.id, policyId: strictPolicy.id });
    const upgradeLic = srv.core.licenses.create({ productId: strictProd.id, policyId: strictPolicy.id });
    const regBlLic = srv.core.licenses.create({ productId: strictProd.id, policyId: strictPolicy.id });

    // 1. STRICT /activate: revoked key + outdated version + bogus entitlement MUST collapse to 404 INVALID_LICENSE (identical to unknown key!)
    const fakeKey = 'STRG-AAAAA-AAAAA-AAAAA-AAAAA-00';
    for (const key of [fakeKey, revokedLic.plaintextKey, bannedLic.plaintextKey]) {
      const rVer = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
        method: 'POST',
        body: {
          product: strictProd.slug,
          licenseKey: key,
          fingerprint: 'strict-probe-hwid-0001',
          clientVersion: '1.0.0',
          binarySha256: '0'.repeat(64),
          entitlements: ['__nonexistent_ent__'],
        },
      });
      expect(rVer.statusCode).toBe(404);
      const b = rVer.json<{ valid: boolean; code: string; data: unknown }>();
      expect(b.valid).toBe(false);
      expect(b.code).toBe('INVALID_LICENSE');
      expect(b.data).toBeNull();
    }

    // 2. Step 19 (CONDITION_MISMATCH) MUST run BEFORE Step 27 (ENTITLEMENT_MISSING) on /activate!
    const actOk = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: activeLic.plaintextKey,
        fingerprint: 'cond-probe-hwid-0001',
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
        conditions: { env: 'prod' },
      },
    });
    expect(actOk.statusCode).toBe(200);

    const condBeforeEnt = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: activeLic.plaintextKey,
        fingerprint: 'cond-probe-hwid-0001',
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
        conditions: { env: 'dev' },
        entitlements: ['__nonexistent_ent__'],
      },
    });
    // Step 19 CONDITION_MISMATCH collapses under STRICT to 404 INVALID_LICENSE instead of leaking 403 ENTITLEMENT_MISSING!
    expect(condBeforeEnt.statusCode).toBe(404);
    expect(condBeforeEnt.json<{ code: string }>().code).toBe('INVALID_LICENSE');

    // Same Step 19 before Step 27 check on server RPC POST /api/v1/licenses/activate -> HTTP 200 CONDITION_MISMATCH!
    const rpcVerifyKey = srv.core.apiKeys.create({ name: 'RPC Cond Check', scopes: ['licenses:verify'] });
    const rpcCondBeforeEnt = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/activate', {
      method: 'POST',
      headers: { authorization: `Bearer ${rpcVerifyKey.rawKey}` },
      body: {
        product: strictProd.slug,
        licenseKey: activeLic.plaintextKey,
        fingerprint: 'cond-probe-hwid-0001',
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
        conditions: { env: 'dev' },
        entitlements: ['__nonexistent_ent__'],
      },
    });
    expect(rpcCondBeforeEnt.statusCode).toBe(200);
    expect(rpcCondBeforeEnt.json<{ code: string }>().code).toBe('CONDITION_MISMATCH');

    // 3. STANDARD product: revoked key + outdated version MUST return 403 REVOKED (Step 10 before Step 14!)
    const stdFixture = seedBasicFixture(srv.core, {
      product: {
        slug: 'std-order-prod',
        keyPrefix: 'STDO',
        minClientVersion: '2.0.0',
        enumerationProtection: 'STANDARD',
      },
    });
    srv.core.licenses.revoke(stdFixture.license.id, 'Revoked');
    const stdOrder = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: stdFixture.product.slug,
        licenseKey: stdFixture.licenseKey,
        fingerprint: 'std-order-hwid-0001',
        clientVersion: '1.0.0',
      },
    });
    expect(stdOrder.statusCode).toBe(403);
    expect(stdOrder.json<{ code: string }>().code).toBe('REVOKED');

    // 4. STRICT /offline/activate: revoked key on allowOffline=false & banned key on allowOffline=true
    // MUST collapse to 404 INVALID_LICENSE and MUST NOT burn persistent 'offline_req' nonces!
    const offNonce = randomBase64Url(24);
    const offRevoked = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: revokedLic.plaintextKey,
        fingerprint: 'offline-probe-hwid-0001',
        nonce: offNonce,
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
      },
    });
    expect(offRevoked.statusCode).toBe(404);
    expect(offRevoked.json<{ code: string }>().code).toBe('INVALID_LICENSE');

    const offBanned = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: bannedLic.plaintextKey,
        fingerprint: 'offline-probe-hwid-0001',
        nonce: offNonce,
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
      },
    });
    expect(offBanned.statusCode).toBe(404);
    expect(offBanned.json<{ code: string }>().code).toBe('INVALID_LICENSE');
    const burnedNonces = (
      srv.core.db.prepare("SELECT COUNT(*) AS cnt FROM nonces WHERE purpose = 'offline_req'").get() as {
        cnt: number;
      }
    ).cnt;
    expect(burnedNonces).toBe(0);

    // 5. STRICT /register: revoked key collapses to 404 INVALID_LICENSE; blacklisted key_prefix blocked!
    const regRevoked = await rawHttpRequest(srv.httpPort, '/api/v1/client/register', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: revokedLic.plaintextKey,
        username: 'reg_revoked_user',
        email: 'regrev@example.com',
        password: 'StrongPassword123!',
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
      },
    });
    expect(regRevoked.statusCode).toBe(404);
    expect(regRevoked.json<{ code: string }>().code).toBe('INVALID_LICENSE');

    const blRegFixture = seedBasicFixture(srv.core, {
      product: { slug: 'bl-reg-prod', keyPrefix: 'BLRG', enumerationProtection: 'STANDARD' },
    });
    srv.core.blacklists.add({
      productId: blRegFixture.product.id,
      type: 'key_prefix',
      value: blRegFixture.license.keyPrefix,
      reason: 'Blocked prefix',
    });
    const regBlacklisted = await rawHttpRequest(srv.httpPort, '/api/v1/client/register', {
      method: 'POST',
      body: {
        product: blRegFixture.product.slug,
        licenseKey: blRegFixture.licenseKey,
        username: 'bl_reg_user',
        email: 'blreg@example.com',
        password: 'StrongPassword123!',
      },
    });
    expect(regBlacklisted.statusCode).toBe(403);
    expect(regBlacklisted.json<{ code: string }>().code).toBe('BLACKLISTED');

    // 6. C1-04: /client/deactivate (by key), /licenses/deactivate (admin override), and /client/upgrade
    // MUST succeed on products with minClientVersion + enforceBinaryHash (skipVersionAndBinaryGate: true)!
    const regOk = await rawHttpRequest(srv.httpPort, '/api/v1/client/register', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: regBlLic.plaintextKey,
        username: 'upgrade_target_user',
        email: 'upgtgt@example.com',
        password: 'StrongPassword123!',
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
      },
    });
    expect(regOk.statusCode).toBe(201);

    const upgOk = await rawHttpRequest(srv.httpPort, '/api/v1/client/upgrade', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: upgradeLic.plaintextKey,
        username: 'upgrade_target_user',
        password: 'StrongPassword123!',
      },
    });
    expect(upgOk.statusCode).toBe(200);
    expect(upgOk.json<{ code: string }>().code).toBe('VALID');

    // Revoked key on STRICT /upgrade collapses to 404 INVALID_LICENSE
    const upgRevoked = await rawHttpRequest(srv.httpPort, '/api/v1/client/upgrade', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: revokedLic.plaintextKey,
        username: 'upgrade_target_user',
        password: 'StrongPassword123!',
      },
    });
    expect(upgRevoked.statusCode).toBe(404);
    expect(upgRevoked.json<{ code: string }>().code).toBe('INVALID_LICENSE');

    // Revoked key on STRICT /deactivate collapses to 404 INVALID_LICENSE
    const deactRevoked = await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: revokedLic.plaintextKey,
        fingerprint: 'cond-probe-hwid-0001',
      },
    });
    expect(deactRevoked.statusCode).toBe(404);
    expect(deactRevoked.json<{ code: string }>().code).toBe('INVALID_LICENSE');

    // Active key /client/deactivate (by key) works despite minClientVersion + enforceBinaryHash!
    const deactClientOk = await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: activeLic.plaintextKey,
        fingerprint: 'cond-probe-hwid-0001',
      },
    });
    expect(deactClientOk.statusCode).toBe(200);
    expect(deactClientOk.json<{ code: string }>().code).toBe('VALID');

    // Re-activate and test /api/v1/licenses/deactivate (by key, isAdminOverride: true) works too!
    const actAgain = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: activeLic.plaintextKey,
        fingerprint: 'cond-probe-hwid-0002',
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
      },
    });
    expect(actAgain.statusCode).toBe(200);

    const writeKey = srv.core.apiKeys.create({
      name: 'RPC Write Key',
      scopes: ['licenses:write'],
    });
    const rpcDeactOk = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/deactivate', {
      method: 'POST',
      headers: { authorization: `Bearer ${writeKey.rawKey}` },
      body: {
        product: strictProd.slug,
        licenseKey: activeLic.plaintextKey,
        fingerprint: 'cond-probe-hwid-0002',
        isAdminOverride: true,
        reason: 'Admin hardware reset',
      },
    });
    expect(rpcDeactOk.statusCode).toBe(200);
    expect(rpcDeactOk.json<{ valid: boolean; code: string }>().valid).toBe(true);
  });

  it('M2-B02 & M2-B08: aborts tampered AES-256-GCM full/Range/1B/0B downloads, commits download_logs synchronously before EOF, enforces post-ticket blacklist, blocks ticket size oracle, sanitizes Unicode/ctrl Content-Disposition, and logs client disconnect', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    const { product, licenseKey } = seedBasicFixture(srv.core);
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    const act = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'vault-hardening-hwid-01' },
    });
    const leaseToken = act.json<{ data: { leaseToken: string } }>().data.leaseToken;

    const issueTicket = async (fileid: string): Promise<string> => {
      const r = await rawHttpRequest(srv.httpPort, `/api/v1/client/files/${fileid}/ticket`, {
        method: 'POST',
        body: { leaseToken },
      });
      expect(r.statusCode).toBe(200);
      return r.json<{ data: { ticket: string } }>().data.ticket;
    };

    // Upload 64B, 256KiB, 1B, 0B, and Unicode-filename files
    const buf64 = crypto.randomBytes(64);
    const buf256k = crypto.randomBytes(256 * 1024);
    const buf1 = Buffer.from([0x7a]);
    const f64 = await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'tamper-64b',
      filename: 'small.bin',
      stream: Readable.from([buf64]),
    });
    const f256k = await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'tamper-256k',
      filename: 'medium.bin',
      stream: Readable.from([buf256k]),
    });
    const f1 = await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'tamper-1b',
      filename: 'one.bin',
      stream: Readable.from([buf1]),
    });
    const f0 = await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'tamper-0b',
      filename: 'zero.txt',
      stream: Readable.from([]),
    });
    const fUnicode = await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'unicode-name',
      filename: 'ürün_şğ.txt',
      stream: Readable.from([Buffer.from('merhaba-unicode')]),
    });

    // Authentic 0-byte & 1-byte downloads succeed and synchronously commit 'completed' before EOF
    const t0Ok = await issueTicket('tamper-0b');
    const r0Ok = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/tamper-0b/download?ticket=${encodeURIComponent(t0Ok)}`,
    );
    expect(r0Ok.statusCode).toBe(200);
    expect(r0Ok.rawBody.byteLength).toBe(0);
    expect(srv.core.fileVault.listDownloadLogs(f0.id).items[0]?.status).toBe('completed');

    const t1Ok = await issueTicket('tamper-1b');
    const r1Ok = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/tamper-1b/download?ticket=${encodeURIComponent(t1Ok)}`,
    );
    expect(r1Ok.statusCode).toBe(200);
    expect(r1Ok.rawBody.equals(buf1)).toBe(true);
    expect(srv.core.fileVault.listDownloadLogs(f1.id).items[0]?.status).toBe('completed');

    // M2-B08: Replaying consumed ticket t1Ok with out-of-bounds Range MUST return 403 DOWNLOAD_TICKET_INVALID (NOT 416 size oracle!)
    const oracleProbe = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/tamper-1b/download?ticket=${encodeURIComponent(t1Ok)}`,
      { headers: { range: 'bytes=99999999-' } },
    );
    expect(oracleProbe.statusCode).toBe(403);
    expect(oracleProbe.headers['content-range']).toBeUndefined();
    expect(oracleProbe.json<{ code: string }>().code).toBe('DOWNLOAD_TICKET_INVALID');

    // M2-B08: Unicode filename MUST return 200 (not 500 ERR_INVALID_CHAR) with RFC 5987 filename*=UTF-8''
    const tUni = await issueTicket('unicode-name');
    const rUni = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/unicode-name/download?ticket=${encodeURIComponent(tUni)}`,
    );
    expect(rUni.statusCode).toBe(200);
    expect(rUni.text).toBe('merhaba-unicode');
    expect(String(rUni.headers['content-disposition'])).toContain(
      "filename*=UTF-8''%C3%BCr%C3%BCn_%C5%9F%C4%9F.txt",
    );

    // M2-B08: Path-traversal & control-char filenames in DB are safely stripped (no 500, no '..', no '/')
    srv.core.db
      .prepare('UPDATE files SET filename = ? WHERE id = ?')
      .run('evil"quote\r\nX-Injected: 1;../../etc/passwd', fUnicode.id);
    const tPath = await issueTicket('unicode-name');
    const rPath = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/unicode-name/download?ticket=${encodeURIComponent(tPath)}`,
    );
    expect(rPath.statusCode).toBe(200);
    const cdPath = String(rPath.headers['content-disposition']);
    expect(cdPath).not.toContain('..');
    expect(cdPath).not.toContain('/');
    expect(cdPath).toContain('filename="passwd"');

    srv.core.db.prepare('UPDATE files SET filename = ? WHERE id = ?').run('evil\x01ctrl.bin', fUnicode.id);
    const tCtrl = await issueTicket('unicode-name');
    const rCtrl = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/unicode-name/download?ticket=${encodeURIComponent(tCtrl)}`,
    );
    expect(rCtrl.statusCode).toBe(200);
    expect(String(rCtrl.headers['content-disposition'])).toContain('filename="evilctrl.bin"');

    // M2-B02: Corrupt 1 bit on disk for f64, f256k, f1; corrupt auth_tag_hex for f0
    const flipByte0OnDisk = (fileId: string): void => {
      const row = srv.core.db
        .prepare('SELECT storage_name FROM files WHERE id = ?')
        .get(fileId) as { storage_name: string };
      const encPath = path.join(srv.core.config.vaultDir, row.storage_name);
      const bytes = fs.readFileSync(encPath);
      bytes[0] ^= 0xff;
      fs.writeFileSync(encPath, bytes);
    };
    flipByte0OnDisk(f64.id);
    flipByte0OnDisk(f256k.id);
    flipByte0OnDisk(f1.id);
    srv.core.db
      .prepare('UPDATE files SET auth_tag_hex = ? WHERE id = ?')
      .run('00'.repeat(16), f0.id);

    // Tampered 0-byte file MUST return signed HTTP 500 (never 200 OK!)
    const t0Tamper = await issueTicket('tamper-0b');
    const r0Tamper = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/tamper-0b/download?ticket=${encodeURIComponent(t0Tamper)}`,
    );
    expect(r0Tamper.statusCode).toBe(500);
    expect(
      verifyClientHttpSignature({
        method: 'GET',
        url: `/api/v1/client/files/tamper-0b/download?ticket=${encodeURIComponent(t0Tamper)}`,
        host: `127.0.0.1:${srv.httpPort}`,
        resp: r0Tamper,
        jwks,
      }).primary.valid,
    ).toBe(true);
    expect(srv.core.fileVault.listDownloadLogs(f0.id).items.some((l) => l.status === 'failed')).toBe(true);

    // Tampered 1-byte file holds back the single byte so 0 bytes are flushed -> clean signed HTTP 500!
    const t1Tamper = await issueTicket('tamper-1b');
    const r1Tamper = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/tamper-1b/download?ticket=${encodeURIComponent(t1Tamper)}`,
    );
    expect(r1Tamper.statusCode).toBe(500);
    expect(srv.core.fileVault.listDownloadLogs(f1.id).items.some((l) => l.status === 'failed')).toBe(true);

    // Tampered 64B (full & Range) and 256KiB (full & Range) MUST abort stream mid-body so fetch() THROWS!
    const tamperCases: Array<{ fileid: string; fileId: string; range?: string }> = [
      { fileid: 'tamper-64b', fileId: f64.id },
      { fileid: 'tamper-64b', fileId: f64.id, range: 'bytes=0-15' },
      { fileid: 'tamper-256k', fileId: f256k.id },
      { fileid: 'tamper-256k', fileId: f256k.id, range: 'bytes=0-15' },
    ];
    for (const tc of tamperCases) {
      const tk = await issueTicket(tc.fileid);
      let threw = false;
      try {
        const res = await fetch(
          `${srv.baseUrl}/api/v1/client/files/${tc.fileid}/download?ticket=${encodeURIComponent(tk)}`,
          tc.range ? { headers: { Range: tc.range } } : undefined,
        );
        await res.arrayBuffer();
      } catch {
        threw = true;
      }
      expect(threw).toBe(true);
      expect(srv.core.fileVault.listDownloadLogs(tc.fileId).items.some((l) => l.status === 'failed')).toBe(
        true,
      );
    }

    // M2-B08: Premature client disconnect mid-stream logs status='cancelled' via reply.raw 'close'
    const bigAbortBuf = crypto.randomBytes(6 * 1024 * 1024);
    const fAbort = await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'abort-stream-bin',
      filename: 'abort.bin',
      stream: Readable.from([bigAbortBuf]),
    });
    const tAbort = await issueTicket('abort-stream-bin');
    await new Promise<void>((resolve) => {
      const req = http.request(
        {
          hostname: '127.0.0.1',
          port: srv.httpPort,
          path: `/api/v1/client/files/abort-stream-bin/download?ticket=${encodeURIComponent(tAbort)}`,
          method: 'GET',
        },
        (res) => {
          res.once('data', () => {
            req.destroy();
            res.destroy();
            resolve();
          });
        },
      );
      req.on('error', () => resolve());
      req.end();
    });
    await new Promise((r) => setTimeout(r, 80));
    expect(
      srv.core.fileVault.listDownloadLogs(fAbort.id).items.some((l) => l.status === 'cancelled'),
    ).toBe(true);

    // M2-B08: Post-ticket IP blacklist MUST block download with 403 BLACKLISTED before consuming ticket
    const tBl = await issueTicket('unicode-name');
    srv.core.blacklists.add({
      productId: product.id,
      type: 'ip',
      value: '127.0.0.1',
      reason: 'Post-ticket IP ban',
    });
    const rBl = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/unicode-name/download?ticket=${encodeURIComponent(tBl)}`,
    );
    expect(rBl.statusCode).toBe(403);
    expect(rBl.json<{ code: string }>().code).toBe('BLACKLISTED');
  });

  it('M2-B03, M2-B04, M2-B06, M2-B07 & M2-B17: hardens authenticateAdminRequest, portal offline-cert TTL & machine check, Prometheus cardinality/labels, SPA isolation, and TRUST_PROXY host signing', async () => {
    const tmpSpa = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-spa-check-'));
    fs.writeFileSync(path.join(tmpSpa, 'index.html'), '<html>SPA_INDEX_MARKER</html>', 'utf8');

    try {
      const srv = await createTestServer({
        staticDir: tmpSpa,
        env: { METRICS_TOKEN: 'metrics-hardening-secret', TRUST_PROXY: 'true' },
        adminPlugin: (app, ctx) => {
          app.get('/api/v1/admin/test-super-only', async (req) => {
            const p = ctx.auth.authenticateAdminRequest(req, { requiredRoles: ['super_admin'] });
            return { success: true, authType: p.authType };
          });
          app.get('/api/v1/admin/test-session-only', async (req) => {
            const p = ctx.auth.authenticateAdminRequest(req, { allowApiKey: false });
            return { success: true, authType: p.authType };
          });
          app.get('/api/v1/admin/test-default-staff', async (req) => {
            const p = ctx.auth.authenticateAdminRequest(req);
            return { success: true, authType: p.authType };
          });
          app.get('/api/v1/admin/test-explicit-user', async (req) => {
            const p = ctx.auth.authenticateAdminRequest(req, { requiredRoles: ['user'] });
            return { success: true, authType: p.authType };
          });
          app.get('/api/v1/admin/test-path-err', async () => {
            throw new PathTraversalError('Escaped /var/lib/secret-vault-path/foo.enc');
          });
          app.get('/api/v1/admin/test-500-core', async () => {
            throw new CoreError('INTERNAL_ERROR', 'Internal secret SQL detail xyz123', 500);
          });
        },
      });
      handles.push(srv);

      // --- M2-B03: authenticateAdminRequest ---
      const lowKey = srv.core.apiKeys.create({ name: 'Verify Only', scopes: ['licenses:verify'] });
      const fullKey = srv.core.apiKeys.create({ name: 'Admin Full', scopes: ['admin:full'] });

      // Low-privilege API key MUST NOT bypass requiredRoles-only admin routes (defaults to admin:full!)
      const esc1 = await rawHttpRequest(srv.httpPort, '/api/v1/admin/test-super-only', {
        headers: { authorization: `Bearer ${lowKey.rawKey}` },
      });
      expect(esc1.statusCode).toBe(403);

      const okFull = await rawHttpRequest(srv.httpPort, '/api/v1/admin/test-super-only', {
        headers: { authorization: `Bearer ${fullKey.rawKey}` },
      });
      expect(okFull.statusCode).toBe(200);

      // allowApiKey: false MUST reject even admin:full API keys!
      const noApiKey = await rawHttpRequest(srv.httpPort, '/api/v1/admin/test-session-only', {
        headers: { authorization: `Bearer ${fullKey.rawKey}` },
      });
      expect(noApiKey.statusCode).toBe(403);

      // Default cookie session rejects role='user', accepts staff ('support'), and explicit requiredRoles=['user'] allows 'user'
      const endUser = await srv.core.users.create({
        username: 'portal_end_user',
        email: 'enduser@example.com',
        password: 'StrongPassword123!',
        role: 'user',
      });
      const supportUser = await srv.core.users.create({
        username: 'staff_support_user',
        email: 'support@example.com',
        password: 'StrongPassword123!',
        role: 'support',
      });
      const userSess = srv.core.adminSessions.createSession({
        userId: endUser.id,
        tokenVersion: endUser.tokenVersion,
        totpVerified: true,
      });
      const staffSess = srv.core.adminSessions.createSession({
        userId: supportUser.id,
        tokenVersion: supportUser.tokenVersion,
        totpVerified: true,
      });

      const userDenied = await rawHttpRequest(srv.httpPort, '/api/v1/admin/test-default-staff', {
        headers: { cookie: `sls_session=${userSess.sessionToken}` },
      });
      expect(userDenied.statusCode).toBe(403);

      const staffAllowed = await rawHttpRequest(srv.httpPort, '/api/v1/admin/test-default-staff', {
        headers: { cookie: `sls_session=${staffSess.sessionToken}` },
      });
      expect(staffAllowed.statusCode).toBe(200);

      const staffSessionOnly = await rawHttpRequest(srv.httpPort, '/api/v1/admin/test-session-only', {
        headers: { cookie: `sls_session=${staffSess.sessionToken}` },
      });
      expect(staffSessionOnly.statusCode).toBe(200);

      const userExplicit = await rawHttpRequest(srv.httpPort, '/api/v1/admin/test-explicit-user', {
        headers: { cookie: `sls_session=${userSess.sessionToken}` },
      });
      expect(userExplicit.statusCode).toBe(200);

      // --- M2-B16 error sanitization ---
      const ptErr = await rawHttpRequest(srv.httpPort, '/api/v1/admin/test-path-err');
      expect(ptErr.statusCode).toBe(400);
      expect(ptErr.text).not.toContain('secret-vault-path');

      const core500 = await rawHttpRequest(srv.httpPort, '/api/v1/admin/test-500-core');
      expect(core500.statusCode).toBe(500);
      expect(core500.text).not.toContain('xyz123');

      // --- M2-B07: SPA fallback NEVER leaks index.html on /metrics/*, /health/*, /ready/* ---
      const spaOk = await rawHttpRequest(srv.httpPort, '/dashboard');
      expect(spaOk.statusCode).toBe(200);
      expect(spaOk.text).toContain('SPA_INDEX_MARKER');

      for (const sysPath of ['/metrics/nope', '/health/nope', '/ready/nope', '/api/v1/nope', '/.well-known/nope']) {
        const r = await rawHttpRequest(srv.httpPort, sysPath);
        expect(r.statusCode).toBe(404);
        expect(r.text).not.toContain('SPA_INDEX_MARKER');
        expect(String(r.headers['content-type'])).toContain('application/json');
      }

      // --- M2-B06: Prometheus 404 cardinality & pipe label injection ---
      for (let i = 0; i < 15; i++) {
        await rawHttpRequest(srv.httpPort, `/api/v1/random-404-cardinality-${i}`);
      }
      await rawHttpRequest(srv.httpPort, '/api/v1/pipe%7C2xx%7Cevil');
      await rawHttpRequest(srv.httpPort, '/pipe|2xx|evil');

      const metricsResp = await rawHttpRequest(srv.httpPort, '/metrics', {
        headers: { authorization: 'Bearer metrics-hardening-secret' },
      });
      expect(metricsResp.statusCode).toBe(200);
      expect(metricsResp.text).toContain('route="__unmatched__"');
      expect(metricsResp.text).not.toContain('random-404-cardinality-');
      expect(metricsResp.text).not.toContain('route="/pipe"');

      // Unit-check ServerMetrics series cap & '|' preservation
      const m = new ServerMetrics();
      m.recordHttpRequest('GET', '/route|with|pipes', 404, 1.0);
      for (let i = 0; i < 600; i++) {
        m.recordHttpRequest('GET', `/synthetic-route-${i}`, 200, 1.0);
      }
      const rendered = m.renderPrometheusText({
        activeTlsConnections: 0,
        hotCacheHitRate: 0,
        hotCacheSize: 0,
        telemetryQueueDepth: 0,
        uptimeSeconds: 1,
      });
      expect(rendered).toContain('route="/route|with|pipes",status="4xx"');
      expect(rendered).toContain('route="__other__"');

      // --- M2-B04: Portal offline-cert TTL clamp & active-machine verification + zero-TTL offline/activate ---
      const portalFix = seedBasicFixture(srv.core, {
        policy: {
          model: 'NODE_LOCKED',
          maxMachines: 1,
          allowOffline: true,
          offlineCertTtlSeconds: 3600,
        },
      });
      const ps = await rawHttpRequest(srv.httpPort, '/api/v1/portal/session', {
        method: 'POST',
        body: { product: portalFix.product.slug, licenseKey: portalFix.licenseKey },
      });
      const portalToken = ps.json<{ data: { portalToken: string } }>().data.portalToken;

      // Requesting 1-year TTL MUST be clamped to policy 3600s!
      const tBefore = Date.now();
      const licCertResp = await rawHttpRequest(srv.httpPort, '/api/v1/portal/offline-cert', {
        method: 'POST',
        headers: { authorization: `Bearer ${portalToken}` },
        body: { domain: 'license', licenseKey: portalFix.licenseKey, ttlSeconds: 31_536_000 },
      });
      expect(licCertResp.statusCode).toBe(200);
      const licCertExpMs = Date.parse(licCertResp.json<{ data: { expiresAt: string } }>().data.expiresAt);
      expect(licCertExpMs - tBefore).toBeLessThanOrEqual(3605_000);
      expect(licCertExpMs - tBefore).toBeGreaterThanOrEqual(3500_000);

      // Machine cert for unactivated fingerprint MUST fail 403 FINGERPRINT_MISMATCH!
      const unactCert = await rawHttpRequest(srv.httpPort, '/api/v1/portal/offline-cert', {
        method: 'POST',
        headers: { authorization: `Bearer ${portalToken}` },
        body: {
          domain: 'machine',
          licenseKey: portalFix.licenseKey,
          fingerprint: 'unactivated-arbitrary-9999',
          ttlSeconds: 31_536_000,
        },
      });
      expect(unactCert.statusCode).toBe(403);
      expect(unactCert.json<{ error: { code: string } }>().error.code).toBe('FINGERPRINT_MISMATCH');

      // Activate a machine -> machine cert now succeeds & clamps TTL to 3600s
      const actM = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
        method: 'POST',
        body: {
          product: portalFix.product.slug,
          licenseKey: portalFix.licenseKey,
          fingerprint: 'portal-activated-hwid-01',
        },
      });
      expect(actM.statusCode).toBe(200);

      const actCert = await rawHttpRequest(srv.httpPort, '/api/v1/portal/offline-cert', {
        method: 'POST',
        headers: { authorization: `Bearer ${portalToken}` },
        body: {
          domain: 'machine',
          licenseKey: portalFix.licenseKey,
          fingerprint: 'portal-activated-hwid-01',
          ttlSeconds: 31_536_000,
        },
      });
      expect(actCert.statusCode).toBe(200);
      const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();
      const verifiedCert = verifyOfflineCert(
        actCert.json<{ data: { certPem: string } }>().data.certPem,
        buildKeyResolverFromJwks(jwks),
        {
          canonicalLicenseKey: portalFix.licenseKey,
          fingerprint: 'portal-activated-hwid-01',
          expectedDomain: 'machine',
        },
      );
      expect(verifiedCert.valid).toBe(true);
      expect(
        Date.parse(actCert.json<{ data: { expiresAt: string } }>().data.expiresAt) - tBefore,
      ).toBeLessThanOrEqual(3610_000);

      // Zero offlineCertTtlSeconds on /offline/activate MUST NOT produce null/never-expiring cert!
      const zeroTtlFix = seedBasicFixture(srv.core, {
        policy: { allowOffline: true, offlineCertTtlSeconds: 0 },
      });
      const zeroOff = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
        method: 'POST',
        body: {
          product: zeroTtlFix.product.slug,
          licenseKey: zeroTtlFix.licenseKey,
          fingerprint: 'zero-ttl-hwid-0001',
          nonce: randomBase64Url(24),
        },
      });
      expect(zeroOff.statusCode).toBe(200);
      expect(zeroOff.json<{ data: { expiresAt: string | null } }>().data.expiresAt).not.toBeNull();

      // --- M2-B17: TRUST_PROXY=true canonical X-Forwarded-Host signing ---
      const xfhNonce = randomBase64Url(24);
      const xfhResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
        method: 'POST',
        headers: {
          'x-forwarded-host': 'license.example.com, internal.proxy:8080',
          'accept-signature': 'sig1',
          'x-request-nonce': xfhNonce,
        },
        body: {
          product: portalFix.product.slug,
          licenseKey: portalFix.licenseKey,
          fingerprint: 'portal-activated-hwid-01',
        },
      });
      expect(xfhResp.statusCode).toBe(200);
      const xfhSig = verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/validate',
        host: 'license.example.com',
        resp: xfhResp,
        jwks,
        expectedNonce: xfhNonce,
        verifyRfc9421: true,
      });
      expect(xfhSig.primary.valid).toBe(true);
      expect(xfhSig.rfc9421?.valid).toBe(true);
    } finally {
      fs.rmSync(tmpSpa, { recursive: true, force: true });
    }
  });

  it('M2-B05 & M2-B15: rejects malformed nonces across signed routes, enforces skew & replay across all 10 routes, sets preferredKid on leaseToken deactivate, honors login grace/starts_at, and rejects non-active machine leases', async () => {
    const srv = await createTestServer();
    handles.push(srv);

    // Create a second active signing key and pin product to initialKid to test preferredKid on leaseToken deactivate
    const initialKid = srv.core.signingKeys.getActiveSigningKey().kid;
    const rotatedKey = srv.core.signingKeys.rotate();
    expect(rotatedKey.kid).not.toBe(initialKid);
    // Keep initialKid active as a product-dedicated signing key alongside the default active rotatedKey
    srv.core.db.prepare("UPDATE signing_keys SET status = 'active' WHERE kid = ?").run(initialKid);
    srv.core.signingKeys.reloadFromDb();

    const { product, license, licenseKey } = seedBasicFixture(srv.core, {
      product: { signingKid: initialKid },
      policy: {
        model: 'FLOATING',
        maxMachines: 5,
        allowBorrow: true,
        maxBorrowSeconds: 3600,
        hwidResetCooldownHours: 0,
        maxHwidResets: null,
      },
    });
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'replay-test-file',
      filename: 'replay.bin',
      stream: Readable.from([Buffer.from('hello')]),
    });

    const proxyHook = srv.core.webhooks.create({
      productId: product.id,
      name: 'Replay Proxy',
      mode: 'client_proxy',
      url: 'https://example.com/replay-unused',
      events: ['*'],
    });
    // Point URL to blocked IMDS IP directly in DB to verify runtime SSRF + replay checks
    srv.core.db
      .prepare('UPDATE webhooks SET url = ? WHERE id = ?')
      .run('http://169.254.169.254/unused', proxyHook.webhook.id);

    // M2-B17 negative check: under default TRUST_PROXY=false, spoofed X-Forwarded-Host is ignored
    const spoofNonce = randomBase64Url(24);
    const spoofResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
      method: 'POST',
      headers: {
        'x-forwarded-host': 'evil.attacker.example',
        'x-request-nonce': spoofNonce,
      },
      body: { product: product.slug, licenseKey },
    });
    expect(spoofResp.statusCode).toBe(200);
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/validate',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: spoofResp,
        jwks,
        expectedNonce: spoofNonce,
      }).primary.valid,
    ).toBe(true);
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/validate',
        host: 'evil.attacker.example',
        resp: spoofResp,
        jwks,
        expectedNonce: spoofNonce,
      }).primary.valid,
    ).toBe(false);

    // 1. Malformed nonces of length 16..128 with VALID licenseKey MUST fail 400 MALFORMED_REQUEST (NOT 200 VALID!)
    const badNonces = [
      'abc";X-Evil:123456789012',
      'abc"\r\nX-Evil: 1234567890',
      'üñîçødé🚀12345678901234',
      'too-short',
    ];
    for (const badN of badNonces) {
      const r = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
        method: 'POST',
        body: { product: product.slug, licenseKey, nonce: badN },
      });
      expect(r.statusCode).toBe(400);
      expect(r.json<{ code: string }>().code).toBe('MALFORMED_REQUEST');
      expect(r.headers['x-response-nonce']).toBe('none');
      expect(
        verifyClientHttpSignature({
          method: 'POST',
          url: '/api/v1/client/validate',
          host: `127.0.0.1:${srv.httpPort}`,
          resp: r,
          jwks,
          expectedNonce: 'none',
        }).primary.valid,
      ).toBe(true);
    }

    // Activate a lease & create RPC API key
    const act = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'replay-10-routes-hwid-01' },
    });
    expect(act.statusCode).toBe(200);
    const leaseToken = act.json<{ data: { leaseToken: string } }>().data.leaseToken;
    const machineId = act.json<{ data: { machine: { id: string } } }>().data.machine.id;

    const rpcKey = srv.core.apiKeys.create({
      name: 'RPC Replay Key',
      scopes: ['licenses:verify', 'licenses:write'],
    });

    // Helper verifying BOTH 400 CLOCK_SKEW and 409 REPLAY_DETECTED on a route
    const assertSkewAndReplay = async (
      url: string,
      makeBody: (extra: Record<string, unknown>) => Record<string, unknown>,
      headers?: Record<string, string>,
      expectFirstOk = true,
    ) => {
      const skewResp = await rawHttpRequest(srv.httpPort, url, {
        method: 'POST',
        headers,
        body: makeBody({ timestamp: Date.now() - 900_000, nonce: randomBase64Url(24) }),
      });
      expect(skewResp.statusCode).toBe(400);
      expect(skewResp.json<{ code: string }>().code).toBe('CLOCK_SKEW');

      const n = randomBase64Url(24);
      const first = await rawHttpRequest(srv.httpPort, url, {
        method: 'POST',
        headers,
        body: makeBody({ timestamp: Date.now(), nonce: n }),
      });
      if (expectFirstOk) {
        expect(first.statusCode).toBe(200);
      }
      const second = await rawHttpRequest(srv.httpPort, url, {
        method: 'POST',
        headers,
        body: makeBody({ timestamp: Date.now(), nonce: n }),
      });
      expect(second.statusCode).toBe(409);
      expect(second.json<{ code: string }>().code).toBe('REPLAY_DETECTED');
    };

    // Test all 10 previously missing routes!
    await assertSkewAndReplay('/api/v1/client/variables', (e) => ({ leaseToken, ...e }));
    await assertSkewAndReplay('/api/v1/client/files', (e) => ({ leaseToken, ...e }));
    await assertSkewAndReplay('/api/v1/client/files/replay-test-file/ticket', (e) => ({
      leaseToken,
      ...e,
    }));
    await assertSkewAndReplay(
      `/api/v1/client/webhooks/${proxyHook.webhook.id}/proxy`,
      (e) => ({ leaseToken, payload: {}, ...e }),
      undefined,
      false, // SSRF-blocked target returns 403 on first call, 409 on replay!
    );
    await assertSkewAndReplay('/api/v1/client/borrow', (e) => ({
      leaseToken,
      durationSeconds: 600,
      ...e,
    }));
    await assertSkewAndReplay(
      '/api/v1/licenses/heartbeat',
      (e) => ({ leaseToken, ...e }),
      { authorization: `Bearer ${rpcKey.rawKey}` },
    );

    // Create fresh lease for /client/leases/release & /licenses/deactivate & /client/deactivate
    const act2 = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'replay-10-routes-hwid-02' },
    });
    const leaseToken2 = act2.json<{ data: { leaseToken: string } }>().data.leaseToken;
    await assertSkewAndReplay('/api/v1/client/leases/release', (e) => ({
      leaseToken: leaseToken2,
      ...e,
    }));

    const act3 = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'replay-10-routes-hwid-03' },
    });
    const leaseToken3 = act3.json<{ data: { leaseToken: string } }>().data.leaseToken;
    await assertSkewAndReplay(
      '/api/v1/licenses/deactivate',
      (e) => ({ leaseToken: leaseToken3, ...e }),
      { authorization: `Bearer ${rpcKey.rawKey}` },
    );

    // /client/deactivate (leaseToken branch): skew + replay + preferredKid pinned to `initialKid`!
    const act4 = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'replay-10-routes-hwid-04' },
    });
    const leaseToken4 = act4.json<{ data: { leaseToken: string } }>().data.leaseToken;
    const deactN = randomBase64Url(24);
    const deactResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
      method: 'POST',
      body: { leaseToken: leaseToken4, timestamp: Date.now(), nonce: deactN },
    });
    expect(deactResp.statusCode).toBe(200);
    expect(String(deactResp.headers['x-license-signature'])).toContain(`keyid="${initialKid}"`);
    const deactReplay = await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
      method: 'POST',
      body: { leaseToken: leaseToken4, timestamp: Date.now(), nonce: deactN },
    });
    expect(deactReplay.statusCode).toBe(409);
    expect(deactReplay.json<{ code: string }>().code).toBe('REPLAY_DETECTED');

    // M2-B15: /client/login honors grace_period_seconds & skips future starts_at license, plus enforces nonce replay!
    const gracePolicy = srv.core.policies.create({
      productId: product.id,
      name: 'Grace Policy',
      model: 'SUBSCRIPTION',
      durationSeconds: 3600,
      gracePeriodSeconds: 7200,
      maxMachines: 2,
    });
    const loginUser = await srv.core.users.create({
      username: 'grace_login_user',
      email: 'gracelogin@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const nowMs = Date.now();
    // Future starts_at license (NOT started yet!)
    const futureLic = srv.core.licenses.create({
      productId: product.id,
      policyId: gracePolicy.id,
      userId: loginUser.id,
      startsAt: addSecondsIso(nowMs, 86_400),
      expiresAt: addSecondsIso(nowMs, 172_800),
    });
    // Expired 1 hour ago, but within 2-hour grace period!
    const graceLic = srv.core.licenses.create({
      productId: product.id,
      policyId: gracePolicy.id,
      userId: loginUser.id,
      expiresAt: addSecondsIso(nowMs, -3600),
    });
    expect(futureLic.license.id).not.toBe(graceLic.license.id);

    const loginNonce = randomBase64Url(24);
    const loginOk = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
      method: 'POST',
      body: {
        product: product.slug,
        username: loginUser.username,
        password: 'StrongPassword123!',
        fingerprint: 'grace-login-hwid-01',
        timestamp: Date.now(),
        nonce: loginNonce,
      },
    });
    expect(loginOk.statusCode).toBe(200);
    expect(loginOk.json<{ data: { license: { id: string } } }>().data.license.id).toBe(
      graceLic.license.id,
    );

    // Replaying same nonce on /client/login -> 409 REPLAY_DETECTED!
    const loginReplay = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
      method: 'POST',
      body: {
        product: product.slug,
        username: loginUser.username,
        password: 'StrongPassword123!',
        fingerprint: 'grace-login-hwid-01',
        timestamp: Date.now(),
        nonce: loginNonce,
      },
    });
    expect(loginReplay.statusCode).toBe(409);
    expect(loginReplay.json<{ code: string }>().code).toBe('REPLAY_DETECTED');

    // M2-B15: Deactivated/dead machine row MUST be rejected by verifyActiveClientLease even if lease row is active
    srv.core.db.prepare("UPDATE machines SET status = 'deactivated' WHERE id = ?").run(machineId);
    const deadMachVars = await rawHttpRequest(srv.httpPort, '/api/v1/client/variables', {
      method: 'POST',
      body: { leaseToken },
    });
    expect(deadMachVars.statusCode).toBe(403);
    expect(deadMachVars.json<{ code: string }>().code).toBe('REVOKED');
    expect(license.id).toBeTruthy();
  });

  it('M2-B16: strips mixed-case framing/reserved headers, enforces DNS timeout, fails fast on premature close, sanitizes client_proxy 502 & records ssrf_blocked metric, and awaits in-flight webhook cycles on stop()', async () => {
    const receivedHeaders: Array<http.IncomingHttpHeaders> = [];
    const targetSrv = http.createServer((req, res) => {
      receivedHeaders.push(req.headers);
      if (req.url === '/drop-early') {
        res.writeHead(200, { 'content-length': '10000' });
        res.write('partial');
        setTimeout(() => req.socket.destroy(), 20);
        return;
      }
      if (req.url === '/slow-200') {
        setTimeout(() => {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        }, 120);
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => targetSrv.listen(0, '127.0.0.1', resolve));
    const targetPort = (targetSrv.address() as net.AddressInfo).port;
    serversToClose.push({ close: () => new Promise<void>((r) => targetSrv.close(() => r())) });

    // 1. Mixed-case Transfer-Encoding / Host / Content-Length smuggling stripped!
    const cleanResp = await ssrfPinnedRequest({
      url: `http://127.0.0.1:${targetPort}/ok`,
      method: 'POST',
      headers: {
        Host: 'evil.internal',
        'Transfer-Encoding': 'chunked',
        'Content-Length': '9999',
        Connection: 'keep-alive',
        'X-Custom-Header': 'kept-val',
      },
      body: '{"a":1}',
      nodeEnv: 'test',
      allowTestLoopbackPort: targetPort,
    });
    expect(cleanResp.statusCode).toBe(200);
    expect(receivedHeaders[0].host).toBe(`127.0.0.1:${targetPort}`);
    expect(receivedHeaders[0]['transfer-encoding']).toBeUndefined();
    expect(receivedHeaders[0]['content-length']).toBe('7');
    expect(receivedHeaders[0]['x-custom-header']).toBe('kept-val');

    // 2. DNS resolution timeout honored within timeoutMs budget!
    const tDns = Date.now();
    let dnsErr: unknown = null;
    try {
      await ssrfPinnedRequest({
        url: 'https://slow-dns.example.test/hook',
        timeoutMs: 150,
        resolver: () => new Promise(() => undefined), // never resolves
      });
    } catch (err) {
      dnsErr = err;
    }
    expect(Date.now() - tDns).toBeLessThan(1500);
    expect((dnsErr as { code?: string })?.code).toBe('WEBHOOK_TIMEOUT');

    // 3. Premature TCP close mid-response fails fast (does NOT wait 5s timeout!)
    const tDrop = Date.now();
    let dropErr: unknown = null;
    try {
      await ssrfPinnedRequest({
        url: `http://127.0.0.1:${targetPort}/drop-early`,
        method: 'GET',
        timeoutMs: 4_000,
        nodeEnv: 'test',
        allowTestLoopbackPort: targetPort,
      });
    } catch (err) {
      dropErr = err;
    }
    expect(Date.now() - tDrop).toBeLessThan(1500);
    expect((dropErr as { code?: string })?.code).toBe('WEBHOOK_NETWORK_ERROR');

    // 4. Allocate a guaranteed-closed port for client_proxy 502 leak check
    const tempSock = http.createServer();
    await new Promise<void>((resolve) => tempSock.listen(0, '127.0.0.1', resolve));
    const closedPort = (tempSock.address() as net.AddressInfo).port;
    await new Promise<void>((resolve) => tempSock.close(() => resolve()));

    const srv = await createTestServer({
      env: { WEBHOOK_TEST_ALLOW_PORT: String(closedPort), METRICS_TOKEN: 'm-ssrf' },
    });
    handles.push(srv);
    const { product, licenseKey } = seedBasicFixture(srv.core);
    const act = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'proxy-502-hwid-01' },
    });
    const leaseToken = act.json<{ data: { leaseToken: string } }>().data.leaseToken;

    const deadProxy = srv.core.webhooks.create({
      productId: product.id,
      name: 'Dead Target Proxy',
      mode: 'client_proxy',
      url: `http://127.0.0.1:${closedPort}/dead`,
      events: ['*'],
    });
    const r502 = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/webhooks/${deadProxy.webhook.id}/proxy`,
      { method: 'POST', body: { leaseToken, payload: {} } },
    );
    expect(r502.statusCode).toBe(502);
    expect(r502.json<{ message: string }>().message).toBe('Proxy target unreachable');
    expect(r502.text).not.toContain(String(closedPort));
    expect(r502.text).not.toContain('ECONNREFUSED');

    // SSRF-blocked client_proxy increments sls_webhooks_ssrf_blocked_total!
    const ssrfProxy = srv.core.webhooks.create({
      productId: product.id,
      name: 'IMDS Proxy',
      mode: 'client_proxy',
      url: 'https://example.com/imds-placeholder',
      events: ['*'],
    });
    srv.core.db
      .prepare('UPDATE webhooks SET url = ? WHERE id = ?')
      .run('http://169.254.169.254/latest/meta-data/', ssrfProxy.webhook.id);
    const rSsrf = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/webhooks/${ssrfProxy.webhook.id}/proxy`,
      { method: 'POST', body: { leaseToken, payload: {} } },
    );
    expect(rSsrf.statusCode).toBe(403);
    expect(rSsrf.json<{ code: string }>().code).toBe('SSRF_BLOCKED');

    const mResp = await rawHttpRequest(srv.httpPort, '/metrics', {
      headers: { authorization: 'Bearer m-ssrf' },
    });
    expect(mResp.text).toContain('sls_webhooks_ssrf_blocked_total 1');

    // 5. WebhookDeliveryWorker.stop() awaits in-flight processDueOnce() cleanly!
    const srv2 = await createTestServer({
      env: { WEBHOOK_TEST_ALLOW_PORT: String(targetPort) },
    });
    handles.push(srv2);
    const f2 = seedBasicFixture(srv2.core);
    const slowHook = srv2.core.webhooks.create({
      productId: f2.product.id,
      name: 'Slow Shutdown Hook',
      mode: 'outbound_event',
      url: `http://127.0.0.1:${targetPort}/slow-200`,
      events: ['test.shutdown'],
    });
    const deliv = srv2.core.webhooks.enqueueForWebhook(slowHook.webhook.id, 'test.shutdown', {
      ok: true,
    });

    const cyclePromise = srv2.built.ctx.webhookWorker.processDueOnce();
    // Immediately call stop() while the 120ms delivery is still in-flight!
    await srv2.built.ctx.webhookWorker.stop();
    const cycleRes = await cyclePromise;
    expect(cycleRes.delivered).toBe(1);
    expect(srv2.core.webhooks.getDeliveryById(deliv.id)?.status).toBe('delivered');
  });

  it('M2-C01: enforces global & product-scoped username, email_hash, and user_id blacklists on /client/register and /client/upgrade (password & cross-product leaseToken)', async () => {
    const srv = await createTestServer();
    handles.push(srv);

    const stdProd = srv.core.products.create({
      slug: 'c01-std-prod',
      name: 'C01 Standard Product',
      keyPrefix: 'C1ST',
      enumerationProtection: 'STANDARD',
    });
    const stdPolicy = srv.core.policies.create({
      productId: stdProd.id,
      name: 'C01 Standard Policy',
      model: 'FLOATING',
      maxMachines: 2,
    });

    const strictProd = srv.core.products.create({
      slug: 'c01-strict-prod',
      name: 'C01 Strict Product',
      keyPrefix: 'C1SR',
      enumerationProtection: 'STRICT',
    });
    const strictPolicy = srv.core.policies.create({
      productId: strictProd.id,
      name: 'C01 Strict Policy',
      model: 'FLOATING',
      maxMachines: 2,
    });

    const stdRegLic1 = srv.core.licenses.create({ productId: stdProd.id, policyId: stdPolicy.id });
    const stdRegLic2 = srv.core.licenses.create({ productId: stdProd.id, policyId: stdPolicy.id });
    const strictRegLic1 = srv.core.licenses.create({
      productId: strictProd.id,
      policyId: strictPolicy.id,
    });
    const strictRegLic2 = srv.core.licenses.create({
      productId: strictProd.id,
      policyId: strictPolicy.id,
    });

    // 1. Product-scoped username blacklist on STANDARD /register -> 403 BLACKLISTED
    srv.core.blacklists.add({
      productId: stdProd.id,
      type: 'username',
      value: 'prod_bl_actor',
      reason: 'Product username ban',
    });
    const rProdUser = await rawHttpRequest(srv.httpPort, '/api/v1/client/register', {
      method: 'POST',
      body: {
        product: stdProd.slug,
        licenseKey: stdRegLic1.plaintextKey,
        username: 'Prod_BL_Actor',
        email: 'clean1@example.com',
        password: 'StrongPassword123!',
      },
    });
    expect(rProdUser.statusCode).toBe(403);
    expect(rProdUser.json<{ code: string }>().code).toBe('BLACKLISTED');
    expect(srv.core.licenses.getById(stdRegLic1.license.id)?.userId).toBeNull();
    expect(
      srv.core.db.prepare('SELECT id FROM users WHERE lower(username) = ?').get('prod_bl_actor'),
    ).toBeUndefined();

    // 2. Global username blacklist on STRICT /register -> 404 INVALID_LICENSE (collapsed)
    srv.core.blacklists.add({
      productId: null,
      type: 'username',
      value: 'global_bl_actor',
      reason: 'Global username ban',
    });
    const rGlobalUser = await rawHttpRequest(srv.httpPort, '/api/v1/client/register', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: strictRegLic1.plaintextKey,
        username: 'global_bl_actor',
        email: 'clean2@example.com',
        password: 'StrongPassword123!',
      },
    });
    expect(rGlobalUser.statusCode).toBe(404);
    expect(rGlobalUser.json<{ code: string }>().code).toBe('INVALID_LICENSE');
    expect(srv.core.licenses.getById(strictRegLic1.license.id)?.userId).toBeNull();

    // 3. Product-scoped & global email_hash blacklists on /register (mixed-case input email)
    srv.core.blacklists.add({
      productId: stdProd.id,
      type: 'email_hash',
      value: sha256Hex('blocked_prod@example.com'),
      reason: 'Product email_hash ban',
    });
    srv.core.blacklists.add({
      productId: null,
      type: 'email_hash',
      value: sha256Hex('blocked_global@example.com'),
      reason: 'Global email_hash ban',
    });

    const rProdEmail = await rawHttpRequest(srv.httpPort, '/api/v1/client/register', {
      method: 'POST',
      body: {
        product: stdProd.slug,
        licenseKey: stdRegLic2.plaintextKey,
        username: 'clean_email_test1',
        email: 'Blocked_Prod@Example.COM',
        password: 'StrongPassword123!',
      },
    });
    expect(rProdEmail.statusCode).toBe(403);
    expect(rProdEmail.json<{ code: string }>().code).toBe('BLACKLISTED');
    expect(srv.core.licenses.getById(stdRegLic2.license.id)?.userId).toBeNull();

    const rGlobalEmail = await rawHttpRequest(srv.httpPort, '/api/v1/client/register', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: strictRegLic2.plaintextKey,
        username: 'clean_email_test2',
        email: 'BLOCKED_GLOBAL@EXAMPLE.COM',
        password: 'StrongPassword123!',
      },
    });
    expect(rGlobalEmail.statusCode).toBe(404);
    expect(rGlobalEmail.json<{ code: string }>().code).toBe('INVALID_LICENSE');
    expect(srv.core.licenses.getById(strictRegLic2.license.id)?.userId).toBeNull();

    // 4. Product-scoped user_id blacklist on /upgrade via BOTH username+password AND cross-product leaseToken
    const crossUser = await srv.core.users.create({
      username: 'cross_upgrade_actor',
      email: 'crossactor@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const prodALic = srv.core.licenses.create({
      productId: stdProd.id,
      policyId: stdPolicy.id,
      userId: crossUser.id,
    });
    const prodAact = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: stdProd.slug,
        licenseKey: prodALic.plaintextKey,
        fingerprint: 'cross-upgrade-hwid-0001',
      },
    });
    expect(prodAact.statusCode).toBe(200);
    const prodALeaseToken = prodAact.json<{ data: { leaseToken: string } }>().data.leaseToken;

    // Blacklist crossUser by user_id strictly on strictProd (and on a second STANDARD target product)
    const stdTargetProd = srv.core.products.create({
      slug: 'c01-std-target',
      name: 'C01 Standard Target',
      keyPrefix: 'C1TG',
      enumerationProtection: 'STANDARD',
    });
    const stdTargetPol = srv.core.policies.create({
      productId: stdTargetProd.id,
      name: 'C01 Standard Target Policy',
      model: 'FLOATING',
      maxMachines: 2,
    });
    const strictUpgLic = srv.core.licenses.create({
      productId: strictProd.id,
      policyId: strictPolicy.id,
    });
    const stdUpgLic = srv.core.licenses.create({
      productId: stdTargetProd.id,
      policyId: stdTargetPol.id,
    });

    srv.core.blacklists.add({
      productId: strictProd.id,
      type: 'user_id',
      value: crossUser.id,
      reason: 'User banned on strict target product',
    });
    srv.core.blacklists.add({
      productId: stdTargetProd.id,
      type: 'user_id',
      value: crossUser.id,
      reason: 'User banned on standard target product',
    });

    // Upgrade via username + password -> blocked on both STRICT (404 INVALID_LICENSE) & STANDARD (403 BLACKLISTED)
    const upgStrictPass = await rawHttpRequest(srv.httpPort, '/api/v1/client/upgrade', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: strictUpgLic.plaintextKey,
        username: crossUser.username,
        password: 'StrongPassword123!',
      },
    });
    expect(upgStrictPass.statusCode).toBe(404);
    expect(upgStrictPass.json<{ code: string }>().code).toBe('INVALID_LICENSE');
    expect(srv.core.licenses.getById(strictUpgLic.license.id)?.userId).toBeNull();

    const upgStdPass = await rawHttpRequest(srv.httpPort, '/api/v1/client/upgrade', {
      method: 'POST',
      body: {
        product: stdTargetProd.slug,
        licenseKey: stdUpgLic.plaintextKey,
        username: crossUser.username,
        password: 'StrongPassword123!',
      },
    });
    expect(upgStdPass.statusCode).toBe(403);
    expect(upgStdPass.json<{ code: string }>().code).toBe('BLACKLISTED');
    expect(srv.core.licenses.getById(stdUpgLic.license.id)?.userId).toBeNull();

    // Upgrade via valid cross-product leaseToken from prodA -> ALSO blocked on both STRICT & STANDARD!
    const upgStrictLease = await rawHttpRequest(srv.httpPort, '/api/v1/client/upgrade', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: strictUpgLic.plaintextKey,
        leaseToken: prodALeaseToken,
      },
    });
    expect(upgStrictLease.statusCode).toBe(404);
    expect(upgStrictLease.json<{ code: string }>().code).toBe('INVALID_LICENSE');
    expect(srv.core.licenses.getById(strictUpgLic.license.id)?.userId).toBeNull();

    const upgStdLease = await rawHttpRequest(srv.httpPort, '/api/v1/client/upgrade', {
      method: 'POST',
      body: {
        product: stdTargetProd.slug,
        licenseKey: stdUpgLic.plaintextKey,
        leaseToken: prodALeaseToken,
      },
    });
    expect(upgStdLease.statusCode).toBe(403);
    expect(upgStdLease.json<{ code: string }>().code).toBe('BLACKLISTED');
    expect(srv.core.licenses.getById(stdUpgLic.license.id)?.userId).toBeNull();
  });

  it('M2-C02: enforces Step 19 CONDITION_MISMATCH & Step 20 TRIAL_ALREADY_USED before Step 27 ENTITLEMENT_MISSING on dead/deactivated machines, collapses STRICT revoked/missing machine deactivate, and sets Retry-After', async () => {
    const srv = await createTestServer({
      env: { RATE_LIMIT_ENABLED: 'true', RATE_LIMIT_VALIDATE_RPM: '200' },
    });
    handles.push(srv);

    const strictProd = srv.core.products.create({
      slug: 'c02-strict-prod',
      name: 'C02 Strict Product',
      keyPrefix: 'C2SR',
      enumerationProtection: 'STRICT',
    });
    const strictPol = srv.core.policies.create({
      productId: strictProd.id,
      name: 'C02 Strict Policy',
      model: 'FLOATING',
      maxMachines: 2,
      hwidResetCooldownHours: 0,
      maxHwidResets: null,
    });
    const lic = srv.core.licenses.create({ productId: strictProd.id, policyId: strictPol.id });

    // 1. Activate with conditions { env: 'prod' }, then deactivate -> machine status = 'deactivated'
    const act1 = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: lic.plaintextKey,
        fingerprint: 'deact-cond-hwid-0001',
        conditions: { env: 'prod' },
      },
    });
    expect(act1.statusCode).toBe(200);

    const deact1 = await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: lic.plaintextKey,
        fingerprint: 'deact-cond-hwid-0001',
      },
    });
    expect(deact1.statusCode).toBe(200);

    // Re-activating deactivated machine with mismatched conditions + missing entitlement:
    // MUST evaluate Step 19 CONDITION_MISMATCH before Step 27 ENTITLEMENT_MISSING!
    const reactStrict = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: lic.plaintextKey,
        fingerprint: 'deact-cond-hwid-0001',
        conditions: { env: 'dev' },
        entitlements: ['__no_such_ent__'],
      },
    });
    expect(reactStrict.statusCode).toBe(404);
    expect(reactStrict.json<{ code: string; data: unknown }>().code).toBe('INVALID_LICENSE');
    expect(reactStrict.json<{ data: unknown }>().data).toBeNull();

    const rpcKey = srv.core.apiKeys.create({ name: 'C02 RPC Key', scopes: ['licenses:verify'] });
    const reactRpc = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/activate', {
      method: 'POST',
      headers: { authorization: `Bearer ${rpcKey.rawKey}` },
      body: {
        product: strictProd.slug,
        licenseKey: lic.plaintextKey,
        fingerprint: 'deact-cond-hwid-0001',
        conditions: { env: 'dev' },
        entitlements: ['__no_such_ent__'],
      },
    });
    expect(reactRpc.statusCode).toBe(200);
    expect(reactRpc.json<{ code: string }>().code).toBe('CONDITION_MISMATCH');

    // 2. Step 20 TRIAL_ALREADY_USED before Step 27 ENTITLEMENT_MISSING on dead & deactivated machines
    const trialProd = srv.core.products.create({
      slug: 'c02-trial-prod',
      name: 'C02 Trial Product',
      keyPrefix: 'C2TR',
      enumerationProtection: 'STANDARD',
    });
    const uniquePol = srv.core.policies.create({
      productId: trialProd.id,
      name: 'Unique Per Product Policy',
      model: 'TRIAL',
      maxMachines: 1,
      hwidUniquenessStrategy: 'UNIQUE_PER_PRODUCT',
      hwidResetCooldownHours: 0,
      maxHwidResets: null,
    });
    const openPol = srv.core.policies.create({
      productId: trialProd.id,
      name: 'Open Policy',
      model: 'FLOATING',
      maxMachines: 2,
      hwidUniquenessStrategy: 'UNIQUE_PER_MACHINE',
    });
    const trialLicA = srv.core.licenses.create({ productId: trialProd.id, policyId: uniquePol.id });
    const otherLicB = srv.core.licenses.create({ productId: trialProd.id, policyId: openPol.id });

    // Activate HWID on trialLicA, deactivate it, also activate same HWID on otherLicB (same product)
    const tActA = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: trialProd.slug,
        licenseKey: trialLicA.plaintextKey,
        fingerprint: 'trial-dead-deact-hwid-01',
      },
    });
    expect(tActA.statusCode).toBe(200);
    const tMachId = tActA.json<{ data: { machine: { id: string } } }>().data.machine.id;

    const tActB = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: trialProd.slug,
        licenseKey: otherLicB.plaintextKey,
        fingerprint: 'trial-dead-deact-hwid-01',
      },
    });
    expect(tActB.statusCode).toBe(200);

    // Check BOTH 'dead' and 'deactivated' machine states run Step 20 TRIAL_ALREADY_USED before Step 27 ENTITLEMENT_MISSING!
    for (const status of ['dead', 'deactivated'] as const) {
      srv.core.db.prepare('UPDATE machines SET status = ? WHERE id = ?').run(status, tMachId);
      const r = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
        method: 'POST',
        body: {
          product: trialProd.slug,
          licenseKey: trialLicA.plaintextKey,
          fingerprint: 'trial-dead-deact-hwid-01',
          entitlements: ['__missing_ent__'],
        },
      });
      expect(r.statusCode).toBe(403);
      expect(r.json<{ code: string }>().code).toBe('TRIAL_ALREADY_USED');
    }

    // 3. STRICT /client/deactivate (key path): revoked machine AND unknown machine collapse to 404 INVALID_LICENSE
    const actRev = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: lic.plaintextKey,
        fingerprint: 'strict-revoked-mach-0001',
      },
    });
    expect(actRev.statusCode).toBe(200);
    const revMachId = actRev.json<{ data: { machine: { id: string } } }>().data.machine.id;
    srv.core.db.prepare("UPDATE machines SET status = 'revoked' WHERE id = ?").run(revMachId);

    const deactRevokedMach = await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: lic.plaintextKey,
        fingerprint: 'strict-revoked-mach-0001',
      },
    });
    expect(deactRevokedMach.statusCode).toBe(404);
    expect(deactRevokedMach.json<{ code: string; data: unknown }>().code).toBe('INVALID_LICENSE');
    expect(deactRevokedMach.json<{ data: unknown }>().data).toBeNull();

    const deactUnknownMach = await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: lic.plaintextKey,
        fingerprint: 'strict-never-seen-hwid-99',
      },
    });
    expect(deactUnknownMach.statusCode).toBe(404);
    expect(deactUnknownMach.json<{ code: string; data: unknown }>().code).toBe('INVALID_LICENSE');
    expect(deactUnknownMach.json<{ data: unknown }>().data).toBeNull();

    // 4. Policy rate limit on /client/deactivate key path sets Retry-After header!
    const rlPol = srv.core.policies.create({
      productId: trialProd.id,
      name: 'Tight Deactivate RL',
      model: 'FLOATING',
      maxMachines: 2,
      rateLimitRpm: 1,
    });
    const rlLic = srv.core.licenses.create({ productId: trialProd.id, policyId: rlPol.id });
    await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
      method: 'POST',
      body: {
        product: trialProd.slug,
        licenseKey: rlLic.plaintextKey,
        fingerprint: 'rl-deact-hwid-0001',
      },
    });
    const rlHit = await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
      method: 'POST',
      body: {
        product: trialProd.slug,
        licenseKey: rlLic.plaintextKey,
        fingerprint: 'rl-deact-hwid-0001',
      },
    });
    expect(rlHit.statusCode).toBe(429);
    expect(rlHit.json<{ code: string }>().code).toBe('RATE_LIMITED');
    expect(Number(rlHit.headers['retry-after'])).toBeGreaterThanOrEqual(1);
  });

  it('M2-C03 & M2-C04 + Polish: strips binary download headers on tampered 1B/bytes=0-0/bytes=-1 vault 500s while preserving 416 Content-Range, guards lone UTF-16 surrogates, enforces RFC 9110 webhook headers, and fails closed on empty requiredScope', async () => {
    const receivedHeaders: Array<http.IncomingHttpHeaders> = [];
    const targetSrv = http.createServer((req, res) => {
      receivedHeaders.push(req.headers);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => targetSrv.listen(0, '127.0.0.1', resolve));
    const targetPort = (targetSrv.address() as net.AddressInfo).port;
    serversToClose.push({ close: () => new Promise<void>((r) => targetSrv.close(() => r())) });

    const srv = await createTestServer({
      env: { WEBHOOK_TEST_ALLOW_PORT: String(targetPort) },
      adminPlugin: (app, ctx) => {
        app.get('/api/v1/admin/test-empty-scope', async (req) => {
          const p = ctx.auth.authenticateAdminRequest(req, { requiredScope: '' });
          return { success: true, authType: p.authType };
        });
      },
    });
    handles.push(srv);

    const { product, licenseKey } = seedBasicFixture(srv.core);
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    const act = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'c03-vault-hwid-0001' },
    });
    expect(act.statusCode).toBe(200);
    const leaseToken = act.json<{ data: { leaseToken: string } }>().data.leaseToken;

    const issueTicket = async (fileid: string): Promise<string> => {
      const r = await rawHttpRequest(srv.httpPort, `/api/v1/client/files/${fileid}/ticket`, {
        method: 'POST',
        body: { leaseToken },
      });
      expect(r.statusCode).toBe(200);
      return r.json<{ data: { ticket: string } }>().data.ticket;
    };

    // Upload 20B PDF, 1B PDF, and a valid file for 416 + lone-surrogate filename checks
    const pdf20 = Buffer.from('%PDF-1.4\n1234567890\n', 'utf8');
    expect(pdf20.byteLength).toBe(20);
    const fPdf20 = await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'c03-pdf-20b',
      filename: 'secret.pdf',
      mimeType: 'application/pdf',
      stream: Readable.from([pdf20]),
    });
    const fPdf1 = await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'c03-bin-1b',
      filename: 'tiny.bin',
      mimeType: 'application/octet-stream',
      stream: Readable.from([Buffer.from([0x25])]),
    });
    const fGood = await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'c03-good-file',
      filename: 'valid.txt',
      mimeType: 'text/plain',
      stream: Readable.from([Buffer.from('hello-world')]),
    });

    // Verify 416 Range Not Satisfiable STILL preserves Content-Range: bytes */11 and returns application/json
    const t416 = await issueTicket('c03-good-file');
    const r416 = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/c03-good-file/download?ticket=${encodeURIComponent(t416)}`,
      { headers: { range: 'bytes=99999-' } },
    );
    expect(r416.statusCode).toBe(416);
    expect(r416.headers['content-range']).toBe('bytes */11');
    expect(String(r416.headers['content-type'])).toContain('application/json');
    expect(r416.headers['content-disposition']).toBeUndefined();

    // Polish: lone UTF-16 surrogate in DB filename MUST NOT throw URIError (200 OK!)
    srv.core.db
      .prepare('UPDATE files SET filename = ? WHERE id = ?')
      .run('surrogate_\uD800_test.txt', fGood.id);
    const rSurrogate = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/c03-good-file/download?ticket=${encodeURIComponent(t416)}`,
    );
    expect(rSurrogate.statusCode).toBe(200);
    expect(rSurrogate.text).toBe('hello-world');
    expect(String(rSurrogate.headers['content-disposition'])).toContain("filename*=UTF-8''");

    // Tamper ciphertext on disk for fPdf20 & fPdf1
    for (const fileId of [fPdf20.id, fPdf1.id]) {
      const row = srv.core.db
        .prepare('SELECT storage_name FROM files WHERE id = ?')
        .get(fileId) as { storage_name: string };
      const encPath = path.join(srv.core.config.vaultDir, row.storage_name);
      const bytes = fs.readFileSync(encPath);
      bytes[0] ^= 0xff;
      fs.writeFileSync(encPath, bytes);
    }

    // M2-C03: Tampered 1-byte full, Range: bytes=0-0, and Range: bytes=-1 MUST return clean signed 500 JSON with zero binary headers!
    const c03Cases: Array<{ fileid: string; range?: string }> = [
      { fileid: 'c03-bin-1b' },
      { fileid: 'c03-pdf-20b', range: 'bytes=0-0' },
      { fileid: 'c03-pdf-20b', range: 'bytes=-1' },
    ];
    for (const tc of c03Cases) {
      const tk = await issueTicket(tc.fileid);
      const urlPath = `/api/v1/client/files/${tc.fileid}/download?ticket=${encodeURIComponent(tk)}`;
      const r = await rawHttpRequest(srv.httpPort, urlPath, {
        headers: tc.range ? { range: tc.range } : undefined,
      });
      expect(r.statusCode).toBe(500);
      expect(String(r.headers['content-type'])).toBe('application/json; charset=utf-8');
      expect(r.headers['content-disposition']).toBeUndefined();
      expect(r.headers['content-range']).toBeUndefined();
      expect(r.headers['x-content-sha256']).toBeUndefined();
      expect(r.headers['accept-ranges']).toBeUndefined();
      expect(Number(r.headers['content-length'])).toBe(r.rawBody.byteLength);
      expect(r.json<{ code: string }>().code).toBe('INTERNAL_ERROR');
      expect(
        verifyClientHttpSignature({
          method: 'GET',
          url: urlPath,
          host: `127.0.0.1:${srv.httpPort}`,
          resp: r,
          jwks,
        }).primary.valid,
      ).toBe(true);
    }

    // M2-C04 (direct ssrfPinnedRequest): skips invalid RFC 9110 header names & control-byte values cleanly while sending X-Good
    const directResp = await ssrfPinnedRequest({
      url: `http://127.0.0.1:${targetPort}/c04-direct`,
      method: 'POST',
      headers: {
        'X-Custom-Null': 'abc\x00def',
        'X-Space Name': 'val',
        'X-Bell-Ctrl': 'bad\x07val',
        'X-Non-Ascii': 'café',
        'X-Good': 'ok',
      },
      body: '{"ok":true}',
      nodeEnv: 'test',
      allowTestLoopbackPort: targetPort,
    });
    expect(directResp.statusCode).toBe(200);
    expect(receivedHeaders[0]['x-good']).toBe('ok');
    expect(receivedHeaders[0]['x-custom-null']).toBeUndefined();
    expect(receivedHeaders[0]['x-space name']).toBeUndefined();
    expect(receivedHeaders[0]['x-bell-ctrl']).toBeUndefined();
    expect(receivedHeaders[0]['x-non-ascii']).toBeUndefined();

    // M2-C04 (WebhookDeliveryWorker): stored malformed custom headers are skipped cleanly without crashing delivery
    const hook = srv.core.webhooks.create({
      productId: product.id,
      name: 'C04 Header Sanitizer Hook',
      mode: 'outbound_event',
      url: `http://127.0.0.1:${targetPort}/c04-worker`,
      events: ['test.c04'],
      headers: {
        'X-Custom-Null': 'abc\x00def',
        'X-Space Name': 'val',
        'X-Good': 'ok',
      },
    });
    const delivery = srv.core.webhooks.enqueueForWebhook(hook.webhook.id, 'test.c04', {
      event: 'c04',
    });
    const workerRes = await srv.built.ctx.webhookWorker.processDueOnce();
    expect(workerRes.delivered).toBe(1);
    expect(srv.core.webhooks.getDeliveryById(delivery.id)?.status).toBe('delivered');
    expect(receivedHeaders[1]['x-good']).toBe('ok');
    expect(receivedHeaders[1]['x-custom-null']).toBeUndefined();
    expect(receivedHeaders[1]['x-space name']).toBeUndefined();
    expect(receivedHeaders[1]['webhook-signature']).toBeTruthy();
    expect(receivedHeaders[1]['x-sls-ed25519-signature']).toBeTruthy();

    // Polish: authenticateAdminRequest with empty string requiredScope fails closed to 'admin:full'
    const lowKey = srv.core.apiKeys.create({ name: 'C04 Low Key', scopes: ['licenses:verify'] });
    const fullKey = srv.core.apiKeys.create({ name: 'C04 Full Key', scopes: ['admin:full'] });
    const emptyScopeLow = await rawHttpRequest(srv.httpPort, '/api/v1/admin/test-empty-scope', {
      headers: { authorization: `Bearer ${lowKey.rawKey}` },
    });
    expect(emptyScopeLow.statusCode).toBe(403);
    const emptyScopeFull = await rawHttpRequest(srv.httpPort, '/api/v1/admin/test-empty-scope', {
      headers: { authorization: `Bearer ${fullKey.rawKey}` },
    });
    expect(emptyScopeFull.statusCode).toBe(200);
  });

  it('M2-D01 & M2-D02: enforces live IP/CIDR blacklists and active machine status on /client/borrow, enforces all 7 blacklist dimensions + portal rejection on /client/deactivate (leaseToken) & /client/leases/release while preserving legitimate idempotent cleanup', async () => {
    const srv = await createTestServer();
    handles.push(srv);

    // Pin a distinct product signing key to verify product-scoped kid on error paths too
    const prodKid = srv.core.signingKeys.getActiveSigningKey().kid;
    const rotated = srv.core.signingKeys.rotate();
    expect(rotated.kid).not.toBe(prodKid);
    srv.core.db.prepare("UPDATE signing_keys SET status = 'active' WHERE kid = ?").run(prodKid);
    srv.core.signingKeys.reloadFromDb();

    const { product, policy, license, licenseKey } = seedBasicFixture(srv.core, {
      product: { slug: 'd01-d02-prod', keyPrefix: 'D1D2', signingKid: prodKid },
      policy: {
        model: 'FLOATING',
        maxMachines: 10,
        allowBorrow: true,
        maxBorrowSeconds: 3600,
        protected: false,
        maxHwidResets: 5,
        hwidResetCooldownHours: 24,
      },
    });
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    // --- M2-D01: POST /api/v1/client/borrow ---
    const borrowFp = 'd01-borrow-machine-fp-0001';
    const actBorrow = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: borrowFp },
    });
    expect(actBorrow.statusCode).toBe(200);
    const borrowActData = actBorrow.json<{
      data: { leaseId: string; leaseToken: string; machine: { id: string } };
    }>().data;

    // Simulate lease originally activated on clean external IP 203.0.113.10 while current caller connects from 127.0.0.1
    srv.core.db
      .prepare('UPDATE leases SET client_ip = ? WHERE id = ?')
      .run('203.0.113.10', borrowActData.leaseId);

    // 1a. Live request CIDR blacklist (127.0.0.0/8) MUST block /borrow with 403 BLACKLISTED & product kid
    const cidrBl = srv.core.blacklists.add({
      productId: null,
      type: 'cidr',
      value: '127.0.0.0/8',
      reason: 'Live CIDR blocked',
    });
    const borrowCidr = await rawHttpRequest(srv.httpPort, '/api/v1/client/borrow', {
      method: 'POST',
      body: {
        leaseToken: borrowActData.leaseToken,
        durationSeconds: 600,
        alg: 'aes-256-gcm+ed25519',
        licenseKey,
        fingerprint: borrowFp,
      },
    });
    expect(borrowCidr.statusCode).toBe(403);
    expect(borrowCidr.json<{ code: string; data: unknown }>().code).toBe('BLACKLISTED');
    expect(borrowCidr.json<{ data: unknown }>().data).toBeNull();
    expect(String(borrowCidr.headers['x-license-signature'])).toContain(`keyid="${prodKid}"`);
    srv.core.blacklists.remove(cidrBl.id);

    // 1b. Live request IP blacklist (127.0.0.1) MUST block /borrow with 403 BLACKLISTED
    const ipBl = srv.core.blacklists.add({
      productId: product.id,
      type: 'ip',
      value: '127.0.0.1',
      reason: 'Live IP blocked',
    });
    const borrowIp = await rawHttpRequest(srv.httpPort, '/api/v1/client/borrow', {
      method: 'POST',
      body: {
        leaseToken: borrowActData.leaseToken,
        durationSeconds: 600,
        licenseKey,
        fingerprint: borrowFp,
      },
    });
    expect(borrowIp.statusCode).toBe(403);
    expect(borrowIp.json<{ code: string; data: unknown }>().code).toBe('BLACKLISTED');
    expect(borrowIp.json<{ data: unknown }>().data).toBeNull();
    srv.core.blacklists.remove(ipBl.id);

    // 1c. Machine status='deactivated' -> 403 REVOKED, zero borrow cert
    srv.core.db
      .prepare("UPDATE machines SET status = 'deactivated' WHERE id = ?")
      .run(borrowActData.machine.id);
    const borrowDeact = await rawHttpRequest(srv.httpPort, '/api/v1/client/borrow', {
      method: 'POST',
      body: {
        leaseToken: borrowActData.leaseToken,
        durationSeconds: 600,
        licenseKey,
        fingerprint: borrowFp,
      },
    });
    expect(borrowDeact.statusCode).toBe(403);
    expect(borrowDeact.json<{ code: string; data: unknown }>().code).toBe('REVOKED');
    expect(borrowDeact.json<{ data: unknown }>().data).toBeNull();

    // 1d. Machine status='dead' -> 403 HEARTBEAT_DEAD, zero borrow cert
    srv.core.db
      .prepare("UPDATE machines SET status = 'dead' WHERE id = ?")
      .run(borrowActData.machine.id);
    const borrowDead = await rawHttpRequest(srv.httpPort, '/api/v1/client/borrow', {
      method: 'POST',
      body: {
        leaseToken: borrowActData.leaseToken,
        durationSeconds: 600,
        licenseKey,
        fingerprint: borrowFp,
      },
    });
    expect(borrowDead.statusCode).toBe(403);
    expect(borrowDead.json<{ code: string; data: unknown }>().code).toBe('HEARTBEAT_DEAD');
    expect(borrowDead.json<{ data: unknown }>().data).toBeNull();

    // 1e. Legitimate active machine from clean IP succeeds & mints verifiable borrow/ .lic!
    srv.core.db
      .prepare("UPDATE machines SET status = 'active' WHERE id = ?")
      .run(borrowActData.machine.id);
    const borrowOk = await rawHttpRequest(srv.httpPort, '/api/v1/client/borrow', {
      method: 'POST',
      body: {
        leaseToken: borrowActData.leaseToken,
        durationSeconds: 600,
        alg: 'aes-256-gcm+ed25519',
        licenseKey,
        fingerprint: borrowFp,
      },
    });
    expect(borrowOk.statusCode).toBe(200);
    const borrowPem = borrowOk.json<{ data: { borrowCertPem: string } }>().data.borrowCertPem;
    const verifiedBorrow = verifyOfflineCert(borrowPem, buildKeyResolverFromJwks(jwks), {
      canonicalLicenseKey: licenseKey,
      fingerprint: borrowFp,
      expectedDomain: 'borrow',
    });
    expect(verifiedBorrow.valid).toBe(true);
    expect(verifiedBorrow.payload?.license_id).toBe(license.id);

    // --- M2-D02: POST /api/v1/client/deactivate (leaseToken) & POST /api/v1/client/leases/release ---
    const d02User = await srv.core.users.create({
      username: 'd02_bl_owner',
      email: 'D02Owner@Example.COM',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const d02Lic = srv.core.licenses.create({
      productId: product.id,
      policyId: policy.id,
      userId: d02User.id,
    });
    const d02Fp = 'd02-all-dims-hwid-0001';
    const mbVal = 'MB-SERIAL-D02-9999';
    const d02Act = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey: d02Lic.plaintextKey,
        fingerprint: d02Fp,
        components: [{ type: 'motherboard', value: mbVal }],
      },
    });
    expect(d02Act.statusCode).toBe(200);
    const d02Data = d02Act.json<{
      data: { leaseId: string; leaseToken: string; machine: { id: string } };
    }>().data;
    const d02FpHash = srv.core.machinesAndLeases.hashFingerprint(d02Fp);
    const d02CompHash = srv.core.machinesAndLeases.hashComponent('motherboard', mbVal);

    const dimensions: Array<{
      label: string;
      type: 'ip' | 'cidr' | 'hwid' | 'component_hash' | 'user_id' | 'username' | 'email_hash' | 'key_prefix';
      value: string;
      productId: string | null;
    }> = [
      { label: 'ip', type: 'ip', value: '127.0.0.1', productId: product.id },
      { label: 'cidr', type: 'cidr', value: '127.0.0.0/8', productId: null },
      { label: 'hwid', type: 'hwid', value: d02FpHash, productId: product.id },
      { label: 'component_hash', type: 'component_hash', value: d02CompHash, productId: null },
      { label: 'user_id', type: 'user_id', value: d02User.id, productId: product.id },
      { label: 'username', type: 'username', value: d02User.username, productId: product.id },
      {
        label: 'email_hash',
        type: 'email_hash',
        value: sha256Hex('d02owner@example.com'),
        productId: null,
      },
      { label: 'key_prefix', type: 'key_prefix', value: d02Lic.license.keyPrefix, productId: product.id },
    ];

    for (const dim of dimensions) {
      const blEntry = srv.core.blacklists.add({
        productId: dim.productId,
        type: dim.type,
        value: dim.value,
        reason: `Blocked dimension ${dim.label}`,
      });

      const deactBlocked = await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
        method: 'POST',
        body: { leaseToken: d02Data.leaseToken },
      });
      expect(deactBlocked.statusCode).toBe(403);
      expect(deactBlocked.json<{ code: string }>().code).toBe('BLACKLISTED');
      expect(String(deactBlocked.headers['x-license-signature'])).toContain(`keyid="${prodKid}"`);

      const relBlocked = await rawHttpRequest(srv.httpPort, '/api/v1/client/leases/release', {
        method: 'POST',
        body: { leaseToken: d02Data.leaseToken },
      });
      expect(relBlocked.statusCode).toBe(403);
      expect(relBlocked.json<{ code: string }>().code).toBe('BLACKLISTED');
      expect(String(relBlocked.headers['x-license-signature'])).toContain(`keyid="${prodKid}"`);

      // Zero hwid_resets_used burn, machine stays active, lease stays active!
      expect(srv.core.licenses.getById(d02Lic.license.id)?.hwidResetsUsed).toBe(0);
      const mStatus = (
        srv.core.db.prepare('SELECT status FROM machines WHERE id = ?').get(d02Data.machine.id) as {
          status: string;
        }
      ).status;
      expect(mStatus).toBe('active');
      expect(srv.core.machinesAndLeases.getLeaseById(d02Data.leaseId)?.status).toBe('active');

      srv.core.blacklists.remove(blEntry.id);
    }

    // Portal token MUST remain strictly rejected (401) on BOTH /client/deactivate and /client/leases/release!
    const ps = await rawHttpRequest(srv.httpPort, '/api/v1/portal/session', {
      method: 'POST',
      body: { product: product.slug, licenseKey: d02Lic.plaintextKey },
    });
    expect(ps.statusCode).toBe(200);
    const portalToken = ps.json<{ data: { portalToken: string } }>().data.portalToken;

    const portalDeact = await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
      method: 'POST',
      body: { leaseToken: portalToken },
    });
    expect(portalDeact.statusCode).toBe(401);

    const portalRel = await rawHttpRequest(srv.httpPort, '/api/v1/client/leases/release', {
      method: 'POST',
      body: { leaseToken: portalToken },
    });
    expect(portalRel.statusCode).toBe(401);

    // Legitimate non-blacklisted idempotent cleanup on already-deactivated machine (/deactivate) MUST still work!
    srv.core.db
      .prepare("UPDATE machines SET status = 'deactivated' WHERE id = ?")
      .run(d02Data.machine.id);
    const idempDeact = await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
      method: 'POST',
      body: { leaseToken: d02Data.leaseToken },
    });
    expect(idempDeact.statusCode).toBe(200);
    expect(idempDeact.json<{ data: { deactivated: boolean; revokedLeases: number } }>().data.deactivated).toBe(
      false,
    );
    expect(idempDeact.json<{ data: { revokedLeases: number } }>().data.revokedLeases).toBe(1);
    expect(srv.core.licenses.getById(d02Lic.license.id)?.hwidResetsUsed).toBe(0);

    // Legitimate non-blacklisted cleanup of an expired lease on /client/leases/release MUST still work!
    const expAct = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey: d02Lic.plaintextKey,
        fingerprint: 'd02-expired-cleanup-hwid-02',
      },
    });
    expect(expAct.statusCode).toBe(200);
    const expData = expAct.json<{ data: { leaseId: string; leaseToken: string } }>().data;
    srv.core.db.prepare("UPDATE leases SET status = 'expired' WHERE id = ?").run(expData.leaseId);

    const expRelease = await rawHttpRequest(srv.httpPort, '/api/v1/client/leases/release', {
      method: 'POST',
      body: { leaseToken: expData.leaseToken },
    });
    expect(expRelease.statusCode).toBe(200);
    expect(expRelease.json<{ data: { released: boolean } }>().data.released).toBe(true);
    expect(srv.core.machinesAndLeases.getLeaseById(expData.leaseId)?.status).toBe('released');
  });

  it('M2-D04, M2-D05 (HTTP) & Polish 1-3: enforces STRICT anti-enumeration, zero raw blacklist reason leak & Step 8-13/16-19 ordering on /client/login, blocks HEAD download ticket burn, sets Retry-After on /upgrade & /offline/activate, and uses product signingKid on /heartbeat errors', async () => {
    const srv = await createTestServer({
      env: { RATE_LIMIT_ENABLED: 'true', RATE_LIMIT_VALIDATE_RPM: '200', RATE_LIMIT_AUTH_RPM: '100' },
    });
    handles.push(srv);

    const prodKid = srv.core.signingKeys.getActiveSigningKey().kid;
    const rotated = srv.core.signingKeys.rotate();
    expect(rotated.kid).not.toBe(prodKid);
    srv.core.db.prepare("UPDATE signing_keys SET status = 'active' WHERE kid = ?").run(prodKid);
    srv.core.signingKeys.reloadFromDb();

    const allowedHash = 'd'.repeat(64);
    const strictProd = srv.core.products.create({
      slug: 'd04-strict-login',
      name: 'D04 Strict Login',
      keyPrefix: 'D4ST',
      signingKid: prodKid,
      enumerationProtection: 'STRICT',
      minClientVersion: '2.0.0',
      latestClientVersion: '2.1.0',
      enforceBinaryHash: true,
      allowedBinaryHashes: [allowedHash],
    });
    const strictPol = srv.core.policies.create({
      productId: strictProd.id,
      name: 'Strict 1-Seat Policy',
      model: 'FLOATING',
      maxMachines: 1,
      hwidResetCooldownHours: 0,
      maxHwidResets: null,
      allowOffline: true,
    });

    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    const blUser = await srv.core.users.create({
      username: 'd04_bl_user',
      email: 'd04bl@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    srv.core.licenses.create({
      productId: strictProd.id,
      policyId: strictPol.id,
      userId: blUser.id,
    });

    const noLicUser = await srv.core.users.create({
      username: 'd04_nolic_user',
      email: 'd04nolic@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });

    const condUser = await srv.core.users.create({
      username: 'd04_cond_user',
      email: 'd04cond@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const condLic = srv.core.licenses.create({
      productId: strictProd.id,
      policyId: strictPol.id,
      userId: condUser.id,
    });

    const assertStrictCollapsedLogin = async (
      body: Record<string, unknown>,
      forbiddenMarker?: string,
    ) => {
      const nonce = randomBase64Url(24);
      const r = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
        method: 'POST',
        headers: { 'x-request-nonce': nonce },
        body,
      });
      expect(r.statusCode).toBe(404);
      const parsed = r.json<{ valid: boolean; code: string; message: string; data: unknown }>();
      expect(parsed.valid).toBe(false);
      expect(parsed.code).toBe('INVALID_LICENSE');
      expect(parsed.message).toBe('License is invalid or unavailable');
      expect(parsed.data).toBeNull();
      if (forbiddenMarker) {
        expect(r.text).not.toContain(forbiddenMarker);
      }
      expect(String(r.headers['x-license-signature'])).toContain(`keyid="${prodKid}"`);
      expect(
        verifyClientHttpSignature({
          method: 'POST',
          url: '/api/v1/client/login',
          host: `127.0.0.1:${srv.httpPort}`,
          resp: r,
          jwks,
          expectedNonce: nonce,
        }).primary.valid,
      ).toBe(true);
    };

    // 1. M2-D04: Product & global user_id / username / email_hash blacklists collapse to 404 INVALID_LICENSE
    //    with ZERO raw admin reason leak AND run Steps 8-13 strictly BEFORE Steps 14-15 (clientVersion=1.0.0 & bad hash)!
    const blVectors: Array<{
      productId: string | null;
      type: 'user_id' | 'username' | 'email_hash';
      value: string;
      reason: string;
    }> = [
      { productId: strictProd.id, type: 'user_id', value: blUser.id, reason: 'SECRET_PROD_UID_REASON' },
      { productId: null, type: 'user_id', value: blUser.id, reason: 'SECRET_GLOBAL_UID_REASON' },
      { productId: strictProd.id, type: 'username', value: blUser.username, reason: 'SECRET_PROD_UNAME_REASON' },
      { productId: null, type: 'username', value: blUser.username, reason: 'SECRET_GLOBAL_UNAME_REASON' },
      {
        productId: strictProd.id,
        type: 'email_hash',
        value: sha256Hex('d04bl@example.com'),
        reason: 'SECRET_PROD_EMAIL_REASON',
      },
      {
        productId: null,
        type: 'email_hash',
        value: sha256Hex('d04bl@example.com'),
        reason: 'SECRET_GLOBAL_EMAIL_REASON',
      },
    ];

    for (const vec of blVectors) {
      const entry = srv.core.blacklists.add(vec);
      await assertStrictCollapsedLogin(
        {
          product: strictProd.slug,
          username: blUser.username,
          password: 'StrongPassword123!',
          fingerprint: 'd04-bl-hwid-0001',
          clientVersion: '1.0.0', // intentionally outdated to verify Step 8 precedes Step 14!
          binarySha256: '0'.repeat(64), // intentionally wrong to verify Step 8 precedes Step 15!
        },
        vec.reason,
      );
      srv.core.blacklists.remove(entry.id);
    }

    // 2. M2-D04: User with NO active license collapses to 404 INVALID_LICENSE (even with outdated version!)
    await assertStrictCollapsedLogin({
      product: strictProd.slug,
      username: noLicUser.username,
      password: 'StrongPassword123!',
      fingerprint: 'd04-nolic-hwid-0001',
      clientVersion: '1.0.0',
      binarySha256: '0'.repeat(64),
    });

    // 3. M2-D05 (HTTP): STRICT max_machines=1 where deactivated M1 has stored conditions { env: 'prod' }
    //    and M2 occupies the 1 seat -> /client/login for M1 with wrong conditions MUST collapse Step 19 CONDITION_MISMATCH
    //    to 404 INVALID_LICENSE (NOT leak 409 TOO_MANY_MACHINES!)
    const m1Act = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        username: condUser.username,
        password: 'StrongPassword123!',
        fingerprint: 'd05-http-m1-hwid-0001',
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
        conditions: { env: 'prod' },
      },
    });
    expect(m1Act.statusCode).toBe(200);
    const m1Lease = m1Act.json<{ data: { leaseToken: string; machine: { id: string } } }>().data;

    // Deactivate M1, then occupy the 1 seat with M2
    const m1Deact = await rawHttpRequest(srv.httpPort, '/api/v1/client/deactivate', {
      method: 'POST',
      body: { leaseToken: m1Lease.leaseToken },
    });
    expect(m1Deact.statusCode).toBe(200);

    const m2Act = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        username: condUser.username,
        password: 'StrongPassword123!',
        fingerprint: 'd05-http-m2-hwid-0002',
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
      },
    });
    expect(m2Act.statusCode).toBe(200);

    await assertStrictCollapsedLogin({
      product: strictProd.slug,
      username: condUser.username,
      password: 'StrongPassword123!',
      fingerprint: 'd05-http-m1-hwid-0001',
      clientVersion: '2.0.0',
      binarySha256: allowedHash,
      conditions: { env: 'wrong' },
    });

    // 4. M2-D04: Revoked machine on STRICT /client/login collapses to 404 INVALID_LICENSE
    srv.core.db.prepare("UPDATE machines SET status = 'revoked' WHERE id = ?").run(m1Lease.machine.id);
    await assertStrictCollapsedLogin({
      product: strictProd.slug,
      username: condUser.username,
      password: 'StrongPassword123!',
      fingerprint: 'd05-http-m1-hwid-0001',
      clientVersion: '2.0.0',
      binarySha256: allowedHash,
      conditions: { env: 'prod' },
    });

    // Verify internal validation_logs recorded exact granular codes (NO VERSION_OUTDATED / TOO_MANY_MACHINES!)
    srv.built.ctx.telemetryBatcher.flush();
    const loginLogs = (
      srv.core.db
        .prepare("SELECT code FROM validation_logs WHERE endpoint = '/api/v1/client/login'")
        .all() as Array<{ code: string }>
    ).map((r) => r.code);
    expect(loginLogs).toContain('BLACKLISTED');
    expect(loginLogs).toContain('NOT_FOUND');
    expect(loginLogs).toContain('CONDITION_MISMATCH');
    expect(loginLogs).toContain('REVOKED');
    expect(loginLogs).not.toContain('VERSION_OUTDATED');
    expect(loginLogs).not.toContain('CHECKSUM_MISMATCH');
    expect(loginLogs).not.toContain('TOO_MANY_MACHINES');

    // Clean user with outdated version still returns 426 VERSION_OUTDATED, and bad password still returns 401!
    const cleanOutdated = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        username: blUser.username,
        password: 'StrongPassword123!',
        fingerprint: 'd04-outdated-hwid-0001',
        clientVersion: '1.0.0',
        binarySha256: allowedHash,
      },
    });
    expect(cleanOutdated.statusCode).toBe(426);
    expect(cleanOutdated.json<{ code: string }>().code).toBe('VERSION_OUTDATED');

    const badPass = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        username: blUser.username,
        password: 'WrongPassword999!',
        fingerprint: 'd04-outdated-hwid-0001',
      },
    });
    expect(badPass.statusCode).toBe(401);
    expect(badPass.json<{ code: string }>().code).toBe('UNAUTHORIZED');

    // --- Polish 1: HEAD /api/v1/client/files/:fileid/download returns 404 & MUST NOT consume single-use ticket ---
    const m2LeaseToken = m2Act.json<{ data: { leaseToken: string } }>().data.leaseToken;
    const payloadBuf = Buffer.from('head-ticket-preservation-bytes');
    await srv.core.fileVault.uploadStream({
      productId: strictProd.id,
      fileid: 'polish-head-file',
      filename: 'polish.bin',
      stream: Readable.from([payloadBuf]),
    });
    const tResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/files/polish-head-file/ticket', {
      method: 'POST',
      body: { leaseToken: m2LeaseToken },
    });
    expect(tResp.statusCode).toBe(200);
    const ticket = tResp.json<{ data: { ticket: string } }>().data.ticket;

    const headResp = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/polish-head-file/download?ticket=${encodeURIComponent(ticket)}`,
      { method: 'HEAD' },
    );
    expect(headResp.statusCode).toBe(404);

    // Subsequent GET with the EXACT same ticket MUST still succeed 200 with exact bytes!
    const getResp = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/polish-head-file/download?ticket=${encodeURIComponent(ticket)}`,
    );
    expect(getResp.statusCode).toBe(200);
    expect(getResp.rawBody.equals(payloadBuf)).toBe(true);

    // Replay GET after consumption fails 403 DOWNLOAD_TICKET_INVALID
    const replayGet = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/polish-head-file/download?ticket=${encodeURIComponent(ticket)}`,
    );
    expect(replayGet.statusCode).toBe(403);
    expect(replayGet.json<{ code: string }>().code).toBe('DOWNLOAD_TICKET_INVALID');

    // --- Polish 2: Retry-After header on per-license 429 RATE_LIMITED for /client/upgrade & /client/offline/activate ---
    const rlPol = srv.core.policies.create({
      productId: strictProd.id,
      name: 'Tight Upgrade/Offline RL',
      model: 'FLOATING',
      maxMachines: 2,
      allowOffline: true,
      rateLimitRpm: 1,
    });
    const upgRlLic = srv.core.licenses.create({ productId: strictProd.id, policyId: rlPol.id });
    const offRlLic = srv.core.licenses.create({ productId: strictProd.id, policyId: rlPol.id });

    // Exhaust 1-rpm budget on upgRlLic via /upgrade, then second /upgrade -> 429 + Retry-After >= 1!
    const upg1 = await rawHttpRequest(srv.httpPort, '/api/v1/client/upgrade', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: upgRlLic.plaintextKey,
        username: blUser.username,
        password: 'StrongPassword123!',
      },
    });
    expect(upg1.statusCode).toBe(200);

    const upg2 = await rawHttpRequest(srv.httpPort, '/api/v1/client/upgrade', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: upgRlLic.plaintextKey,
        username: blUser.username,
        password: 'StrongPassword123!',
      },
    });
    expect(upg2.statusCode).toBe(429);
    expect(upg2.json<{ code: string }>().code).toBe('RATE_LIMITED');
    expect(Number(upg2.headers['retry-after'])).toBeGreaterThanOrEqual(1);

    // Exhaust 1-rpm budget on offRlLic via /offline/activate, then second /offline/activate -> 429 + Retry-After >= 1!
    const off1 = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: offRlLic.plaintextKey,
        fingerprint: 'polish-off-rl-hwid-0001',
        nonce: randomBase64Url(24),
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
      },
    });
    expect(off1.statusCode).toBe(200);

    const off2 = await rawHttpRequest(srv.httpPort, '/api/v1/client/offline/activate', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        licenseKey: offRlLic.plaintextKey,
        fingerprint: 'polish-off-rl-hwid-0001',
        nonce: randomBase64Url(24),
        clientVersion: '2.0.0',
        binarySha256: allowedHash,
      },
    });
    expect(off2.statusCode).toBe(429);
    expect(off2.json<{ code: string }>().code).toBe('RATE_LIMITED');
    expect(Number(off2.headers['retry-after'])).toBeGreaterThanOrEqual(1);

    // --- Polish 3: POST /api/v1/client/heartbeat error path signs with product-scoped kid ---
    srv.core.licenses.revoke(condLic.license.id, 'Revoked for heartbeat kid check');
    const hbNonce = randomBase64Url(24);
    const hbErr = await rawHttpRequest(srv.httpPort, '/api/v1/client/heartbeat', {
      method: 'POST',
      headers: { 'x-request-nonce': hbNonce },
      body: { leaseToken: m2LeaseToken },
    });
    expect(hbErr.statusCode).toBe(403);
    expect(String(hbErr.headers['x-license-signature'])).toContain(`keyid="${prodKid}"`);
    expect(
      verifyClientHttpSignature({
        method: 'POST',
        url: '/api/v1/client/heartbeat',
        host: `127.0.0.1:${srv.httpPort}`,
        resp: hbErr,
        jwks,
        expectedNonce: hbNonce,
      }).primary.valid,
    ).toBe(true);
  });

  it('M2-E01 & M2-E02: enforces raw/hashed hwid & component_hash blacklists on portal offline-cert (machine/license/refresh) and portal deactivate, normalizes portal email, and enforces post-ticket machines.status on vault download', async () => {
    const srv = await createTestServer();
    handles.push(srv);

    const prodKid = srv.core.signingKeys.getActiveSigningKey().kid;
    const rotated = srv.core.signingKeys.rotate();
    expect(rotated.kid).not.toBe(prodKid);
    srv.core.db.prepare("UPDATE signing_keys SET status = 'active' WHERE kid = ?").run(prodKid);
    srv.core.signingKeys.reloadFromDb();

    const { product, policy, license, licenseKey } = seedBasicFixture(srv.core, {
      product: { slug: 'e01-e02-prod', keyPrefix: 'E1E2', signingKid: prodKid },
      policy: {
        model: 'FLOATING',
        maxMachines: 3,
        allowOffline: true,
        offlineCertTtlSeconds: 3600,
        protected: false,
        maxHwidResets: 5,
        hwidResetCooldownHours: 0,
      },
    });
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    srv.core.variables.upsert({
      productId: product.id,
      scope: 'license',
      scopeId: license.id,
      varKey: 'PORTAL_DB_SECRET',
      value: 'postgres://portal-e01-secret-value-42',
      isSecret: true,
    });

    const fp = 'portal-e01-hw-blacklist-0001';
    const mbSerial = 'MB-PORTAL-E01-SERIAL-99';
    const act = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey,
        fingerprint: fp,
        components: [{ type: 'motherboard', value: mbSerial }],
      },
    });
    expect(act.statusCode).toBe(200);
    const actData = act.json<{ data: { leaseToken: string; machine: { id: string } } }>().data;
    const fpHash = srv.core.machinesAndLeases.hashFingerprint(fp);
    const compHash = srv.core.machinesAndLeases.hashComponent('motherboard', mbSerial);

    // Portal session exchange
    const ps = await rawHttpRequest(srv.httpPort, '/api/v1/portal/session', {
      method: 'POST',
      body: { product: product.slug, licenseKey },
    });
    expect(ps.statusCode).toBe(200);
    const portalToken = ps.json<{ data: { portalToken: string } }>().data.portalToken;

    // 1. M2-E01: POST /api/v1/portal/offline-cert MUST reject hashed hwid, raw hwid, and global/product component_hash
    //    blacklists across ALL domains ('machine', 'license', 'refresh') with 403 BLACKLISTED & zero secret/cert leak!
    const hwBlCases: Array<{
      label: string;
      productId: string | null;
      type: 'hwid' | 'component_hash';
      value: string;
    }> = [
      { label: 'product hashed hwid', productId: product.id, type: 'hwid', value: fpHash },
      { label: 'global raw hwid', productId: null, type: 'hwid', value: fp },
      { label: 'global component_hash', productId: null, type: 'component_hash', value: compHash },
      { label: 'product component_hash', productId: product.id, type: 'component_hash', value: compHash },
    ];

    for (const tc of hwBlCases) {
      const bl = srv.core.blacklists.add({
        productId: tc.productId,
        type: tc.type,
        value: tc.value,
        reason: `Blocked ${tc.label}`,
      });

      for (const domain of ['machine', 'license', 'refresh'] as const) {
        const resp = await rawHttpRequest(srv.httpPort, '/api/v1/portal/offline-cert', {
          method: 'POST',
          headers: { authorization: `Bearer ${portalToken}` },
          body: {
            domain,
            alg: 'aes-256-gcm+ed25519',
            licenseKey,
            fingerprint: fp,
          },
        });
        expect(resp.statusCode).toBe(403);
        expect(resp.json<{ error: { code: string } }>().error.code).toBe('BLACKLISTED');
        expect(resp.text).not.toContain('BEGIN SLS OFFLINE LICENSE');
        expect(resp.text).not.toContain('portal-e01-secret-value-42');
      }

      srv.core.blacklists.remove(bl.id);
    }

    // Clean hardware succeeds on machine, license, AND refresh domains!
    for (const domain of ['machine', 'license', 'refresh'] as const) {
      const okCert = await rawHttpRequest(srv.httpPort, '/api/v1/portal/offline-cert', {
        method: 'POST',
        headers: { authorization: `Bearer ${portalToken}` },
        body: {
          domain,
          alg: 'aes-256-gcm+ed25519',
          licenseKey,
          fingerprint: fp,
        },
      });
      expect(okCert.statusCode).toBe(200);
      const pem = okCert.json<{ data: { certPem: string } }>().data.certPem;
      const verified = verifyOfflineCert(pem, buildKeyResolverFromJwks(jwks), {
        canonicalLicenseKey: licenseKey,
        fingerprint: fp,
        expectedDomain: domain,
      });
      expect(verified.valid).toBe(true);
    }

    // 2. M2-E01: POST /api/v1/portal/machines/:machineId/deactivate MUST block hwid & component_hash blacklists
    //    with 403 BLACKLISTED, zero hwidResetsUsed burn, and machine staying 'active' — while NOT probing foreign UUIDs!
    const otherLic = srv.core.licenses.create({ productId: product.id, policyId: policy.id });
    const otherAct = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey: otherLic.plaintextKey,
        fingerprint: 'portal-e01-foreign-machine-02',
      },
    });
    expect(otherAct.statusCode).toBe(200);
    const foreignMachineId = otherAct.json<{ data: { machine: { id: string } } }>().data.machine.id;
    const foreignBl = srv.core.blacklists.add({
      productId: product.id,
      type: 'hwid',
      value: srv.core.machinesAndLeases.hashFingerprint('portal-e01-foreign-machine-02'),
      reason: 'Foreign machine blacklisted',
    });

    // Cross-license foreign UUID MUST return 404 NOT_FOUND (not 403 BLACKLISTED!)
    const foreignProbe = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/portal/machines/${foreignMachineId}/deactivate`,
      {
        method: 'POST',
        headers: { authorization: `Bearer ${portalToken}` },
        body: {},
      },
    );
    expect(foreignProbe.statusCode).toBe(404);
    srv.core.blacklists.remove(foreignBl.id);

    for (const [blType, blVal] of [
      ['hwid', fpHash],
      ['component_hash', compHash],
    ] as const) {
      const bl = srv.core.blacklists.add({
        productId: product.id,
        type: blType,
        value: blVal,
        reason: `Portal deactivate ${blType} ban`,
      });
      const deactBlocked = await rawHttpRequest(
        srv.httpPort,
        `/api/v1/portal/machines/${actData.machine.id}/deactivate`,
        {
          method: 'POST',
          headers: { authorization: `Bearer ${portalToken}` },
          body: {},
        },
      );
      expect(deactBlocked.statusCode).toBe(403);
      expect(deactBlocked.json<{ error: { code: string } }>().error.code).toBe('BLACKLISTED');
      expect(srv.core.licenses.getById(license.id)?.hwidResetsUsed).toBe(0);
      const mStat = (
        srv.core.db
          .prepare('SELECT status FROM machines WHERE id = ?')
          .get(actData.machine.id) as { status: string }
      ).status;
      expect(mStat).toBe('active');
      srv.core.blacklists.remove(bl.id);
    }

    // 3. M2-E01: Standardized trimmed+lowercased email_hash check on POST /api/v1/portal/session
    const padUser = await srv.core.users.create({
      username: 'portal_padded_email_user',
      email: 'paddedportal@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    srv.core.db
      .prepare('UPDATE users SET email = ? WHERE id = ?')
      .run('  PaddedPortal@Example.COM  ', padUser.id);
    const padLic = srv.core.licenses.create({
      productId: product.id,
      policyId: policy.id,
      userId: padUser.id,
    });
    const emailBl = srv.core.blacklists.add({
      productId: product.id,
      type: 'email_hash',
      value: sha256Hex('paddedportal@example.com'),
      reason: 'Trimmed email hash ban',
    });
    const paddedSession = await rawHttpRequest(srv.httpPort, '/api/v1/portal/session', {
      method: 'POST',
      body: { product: product.slug, licenseKey: padLic.plaintextKey },
    });
    expect(paddedSession.statusCode).toBe(403);
    expect(paddedSession.json<{ error: { code: string } }>().error.code).toBe('BLACKLISTED');
    srv.core.blacklists.remove(emailBl.id);

    // 4. M2-E02: GET /api/v1/client/files/:fileid/download?ticket=<tok> rejects revoked/deactivated/dead machines
    //    with 403 REVOKED / 403 HEARTBEAT_DEAD, zero plaintext bytes, product-pinned kid, and preserves unused ticket!
    const secretPayload = Buffer.from('CONFIDENTIAL_E02_FIRMWARE_IMAGE_2026');
    await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'e02-firmware-bin',
      filename: 'firmware.bin',
      stream: Readable.from([secretPayload]),
    });

    const ticketResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/files/e02-firmware-bin/ticket', {
      method: 'POST',
      body: { leaseToken: actData.leaseToken, ttlSeconds: 300 },
    });
    expect(ticketResp.statusCode).toBe(200);
    const ticket = ticketResp.json<{ data: { ticket: string } }>().data.ticket;

    for (const [badStatus, expectedCode] of [
      ['revoked', 'REVOKED'],
      ['deactivated', 'REVOKED'],
      ['dead', 'HEARTBEAT_DEAD'],
    ] as const) {
      srv.core.db
        .prepare('UPDATE machines SET status = ? WHERE id = ?')
        .run(badStatus, actData.machine.id);

      const dlResp = await rawHttpRequest(
        srv.httpPort,
        `/api/v1/client/files/e02-firmware-bin/download?ticket=${encodeURIComponent(ticket)}`,
      );
      expect(dlResp.statusCode).toBe(403);
      expect(dlResp.json<{ valid: boolean; code: string; data: unknown }>().valid).toBe(false);
      expect(dlResp.json<{ code: string }>().code).toBe(expectedCode);
      expect(dlResp.json<{ data: unknown }>().data).toBeNull();
      expect(dlResp.text).not.toContain('CONFIDENTIAL_E02_FIRMWARE_IMAGE_2026');
      expect(dlResp.headers['content-disposition']).toBeUndefined();
      expect(dlResp.headers['x-content-sha256']).toBeUndefined();
      expect(String(dlResp.headers['x-license-signature'])).toContain(`keyid="${prodKid}"`);
      expect(
        verifyClientHttpSignature({
          method: 'GET',
          url: `/api/v1/client/files/e02-firmware-bin/download?ticket=${encodeURIComponent(ticket)}`,
          host: `127.0.0.1:${srv.httpPort}`,
          resp: dlResp,
          jwks,
        }).primary.valid,
      ).toBe(true);
    }

    // Restoring active machine allows the unburned single-use ticket to download cleanly!
    srv.core.db.prepare("UPDATE machines SET status = 'active' WHERE id = ?").run(actData.machine.id);
    const okDl = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/files/e02-firmware-bin/download?ticket=${encodeURIComponent(ticket)}`,
    );
    expect(okDl.statusCode).toBe(200);
    expect(okDl.rawBody.equals(secretPayload)).toBe(true);
  });

  it('M2-E03, M2-E04 & Polish: enforces active-lease machine status on HTTP/RPC heartbeat (preserving resurrection) + uniform 401 portalToken, pre-validates clientX25519Pub before seat/lazy-expiry mutation, pins product kid on vault/upgrade errors, and reports revoked-only login status', async () => {
    const srv = await createTestServer();
    handles.push(srv);

    const prodKid = srv.core.signingKeys.getActiveSigningKey().kid;
    const rotated = srv.core.signingKeys.rotate();
    expect(rotated.kid).not.toBe(prodKid);
    srv.core.db.prepare("UPDATE signing_keys SET status = 'active' WHERE kid = ?").run(prodKid);
    srv.core.signingKeys.reloadFromDb();

    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    const { product, policy, license, licenseKey } = seedBasicFixture(srv.core, {
      product: { slug: 'e03-e04-std-prod', keyPrefix: 'E3E4', signingKid: prodKid, enumerationProtection: 'STANDARD' },
      policy: {
        model: 'FLOATING',
        maxMachines: 3,
        leaseTtlSeconds: 600,
        resurrectionStrategy: 'NO_REVIVE',
        cullStrategy: 'KEEP_DEAD',
      },
    });

    srv.core.variables.upsert({
      productId: product.id,
      scope: 'product',
      scopeId: product.id,
      varKey: 'HB_TOP_SECRET',
      value: 'super-secret-e03-runtime-val',
      isSecret: true,
    });

    // --- 1. M2-E03: /client/heartbeat & /licenses/heartbeat reject deactivated/dead machines while lease active ---
    const hbAct = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'e03-hb-machine-hwid-01' },
    });
    expect(hbAct.statusCode).toBe(200);
    const hbData = hbAct.json<{
      data: { leaseId: string; leaseToken: string; expiresAt: string; machine: { id: string } };
    }>().data;
    const origExpiresAt = hbData.expiresAt;

    const rpcKey = srv.core.apiKeys.create({
      name: 'E03 RPC Verify Key',
      scopes: ['licenses:verify'],
      productIds: [product.id],
    });

    for (const [badStatus, expectedCode] of [
      ['deactivated', 'REVOKED'],
      ['dead', 'HEARTBEAT_DEAD'],
    ] as const) {
      srv.core.db
        .prepare('UPDATE machines SET status = ? WHERE id = ?')
        .run(badStatus, hbData.machine.id);

      const clientHb = await rawHttpRequest(srv.httpPort, '/api/v1/client/heartbeat', {
        method: 'POST',
        body: { leaseToken: hbData.leaseToken },
      });
      expect(clientHb.statusCode).toBe(403);
      expect(clientHb.json<{ valid: boolean; code: string; data: unknown }>().valid).toBe(false);
      expect(clientHb.json<{ code: string }>().code).toBe(expectedCode);
      expect(clientHb.json<{ data: unknown }>().data).toBeNull();
      expect(clientHb.text).not.toContain('super-secret-e03-runtime-val');
      expect(String(clientHb.headers['x-license-signature'])).toContain(`keyid="${prodKid}"`);
      expect(srv.core.machinesAndLeases.getLeaseById(hbData.leaseId)?.expiresAt).toBe(origExpiresAt);

      const rpcHb = await rawHttpRequest(srv.httpPort, '/api/v1/licenses/heartbeat', {
        method: 'POST',
        headers: { authorization: `Bearer ${rpcKey.rawKey}` },
        body: { leaseToken: hbData.leaseToken },
      });
      expect(rpcHb.statusCode).toBe(200);
      expect(rpcHb.json<{ valid: boolean; code: string; data: unknown }>().valid).toBe(false);
      expect(rpcHb.json<{ code: string }>().code).toBe(expectedCode);
      expect(rpcHb.json<{ data: unknown }>().data).toBeNull();
      expect(rpcHb.text).not.toContain('super-secret-e03-runtime-val');
      expect(String(rpcHb.headers['x-license-signature'])).toContain(`keyid="${prodKid}"`);
      expect(srv.core.machinesAndLeases.getLeaseById(hbData.leaseId)?.expiresAt).toBe(origExpiresAt);
    }

    // Legitimate resurrection of dead lease under ALWAYS_REVIVE MUST still succeed!
    const revivePol = srv.core.policies.create({
      productId: product.id,
      name: 'Always Revive Policy',
      model: 'FLOATING',
      maxMachines: 2,
      leaseTtlSeconds: 60,
      cullStrategy: 'KEEP_DEAD',
      resurrectionStrategy: 'ALWAYS_REVIVE',
    });
    const reviveLic = srv.core.licenses.create({ productId: product.id, policyId: revivePol.id });
    const revAct = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey: reviveLic.plaintextKey,
        fingerprint: 'e03-always-revive-hwid-01',
      },
    });
    expect(revAct.statusCode).toBe(200);
    const revData = revAct.json<{ data: { leaseId: string; leaseToken: string; machine: { id: string } } }>().data;
    srv.built.ctx.leaseReaper.runOnce(Date.now() + 120_000);
    expect(srv.core.machinesAndLeases.getLeaseById(revData.leaseId)?.status).toBe('dead');
    expect(
      (
        srv.core.db.prepare('SELECT status FROM machines WHERE id = ?').get(revData.machine.id) as {
          status: string;
        }
      ).status,
    ).toBe('dead');

    const revivedHb = await rawHttpRequest(srv.httpPort, '/api/v1/client/heartbeat', {
      method: 'POST',
      body: { leaseToken: revData.leaseToken },
    });
    expect(revivedHb.statusCode).toBe(200);
    expect(revivedHb.json<{ valid: boolean; data: { resurrected: boolean } }>().valid).toBe(true);
    expect(revivedHb.json<{ data: { resurrected: boolean } }>().data.resurrected).toBe(true);
    expect(srv.core.machinesAndLeases.getLeaseById(revData.leaseId)?.status).toBe('active');

    // M2-E03: Domain-separated portalToken on POST /api/v1/client/heartbeat MUST return 401 UNAUTHORIZED!
    const ps = await rawHttpRequest(srv.httpPort, '/api/v1/portal/session', {
      method: 'POST',
      body: { product: product.slug, licenseKey },
    });
    expect(ps.statusCode).toBe(200);
    const portalToken = ps.json<{ data: { portalToken: string } }>().data.portalToken;
    const portalHb = await rawHttpRequest(srv.httpPort, '/api/v1/client/heartbeat', {
      method: 'POST',
      body: { leaseToken: portalToken },
    });
    expect(portalHb.statusCode).toBe(401);
    expect(portalHb.json<{ code: string }>().code).toBe('UNAUTHORIZED');

    // --- 2. M2-E04: Pre-validate clientX25519Pub strictly BEFORE activate() on /client/activate & /client/login ---
    const firstActPol = srv.core.policies.create({
      productId: product.id,
      name: 'Single-Seat First Activation Policy',
      model: 'SUBSCRIPTION',
      expirationBasis: 'FROM_FIRST_ACTIVATION',
      durationSeconds: 3600,
      maxMachines: 1,
    });
    const licE04Act = srv.core.licenses.create({ productId: product.id, policyId: firstActPol.id });
    const e04User = await srv.core.users.create({
      username: 'e04_x25519_user',
      email: 'e04x25519@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const licE04Login = srv.core.licenses.create({
      productId: product.id,
      policyId: firstActPol.id,
      userId: e04User.id,
    });

    const lowOrderZeroPub = Buffer.alloc(32, 0).toString('base64url');
    for (const badPub of [lowOrderZeroPub, 'not-a-valid-x25519-key']) {
      // /client/activate MUST fail 400 MALFORMED_REQUEST with ZERO seat/lease/status/expiry mutations!
      const badAct = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
        method: 'POST',
        body: {
          product: product.slug,
          licenseKey: licE04Act.plaintextKey,
          fingerprint: 'e04-bad-x25519-act-hwid-01',
          clientX25519Pub: badPub,
        },
      });
      expect(badAct.statusCode).toBe(400);
      expect(badAct.json<{ valid: boolean; code: string; data: unknown }>().valid).toBe(false);
      expect(badAct.json<{ code: string }>().code).toBe('MALFORMED_REQUEST');
      expect(badAct.json<{ data: unknown }>().data).toBeNull();
      expect(String(badAct.headers['x-license-signature'])).toContain(`keyid="${prodKid}"`);
      expect(
        verifyClientHttpSignature({
          method: 'POST',
          url: '/api/v1/client/activate',
          host: `127.0.0.1:${srv.httpPort}`,
          resp: badAct,
          jwks,
        }).primary.valid,
      ).toBe(true);

      const actMachCnt = (
        srv.core.db
          .prepare('SELECT COUNT(*) AS cnt FROM machines WHERE license_id = ?')
          .get(licE04Act.license.id) as { cnt: number }
      ).cnt;
      const actLeaseCnt = (
        srv.core.db
          .prepare('SELECT COUNT(*) AS cnt FROM leases WHERE license_id = ?')
          .get(licE04Act.license.id) as { cnt: number }
      ).cnt;
      const freshActLic = srv.core.licenses.getById(licE04Act.license.id)!;
      expect(actMachCnt).toBe(0);
      expect(actLeaseCnt).toBe(0);
      expect(freshActLic.status).toBe('inactive');
      expect(freshActLic.firstActivatedAt).toBeNull();
      expect(freshActLic.expiresAt).toBeNull();

      // /client/login MUST ALSO fail 400 MALFORMED_REQUEST with ZERO seat/lease/status/expiry mutations!
      const badLogin = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
        method: 'POST',
        body: {
          product: product.slug,
          username: e04User.username,
          password: 'StrongPassword123!',
          fingerprint: 'e04-bad-x25519-login-hwid-01',
          clientX25519Pub: badPub,
        },
      });
      expect(badLogin.statusCode).toBe(400);
      expect(badLogin.json<{ valid: boolean; code: string; data: unknown }>().valid).toBe(false);
      expect(badLogin.json<{ code: string }>().code).toBe('MALFORMED_REQUEST');
      expect(badLogin.json<{ data: unknown }>().data).toBeNull();
      expect(String(badLogin.headers['x-license-signature'])).toContain(`keyid="${prodKid}"`);

      const loginMachCnt = (
        srv.core.db
          .prepare('SELECT COUNT(*) AS cnt FROM machines WHERE license_id = ?')
          .get(licE04Login.license.id) as { cnt: number }
      ).cnt;
      const loginLeaseCnt = (
        srv.core.db
          .prepare('SELECT COUNT(*) AS cnt FROM leases WHERE license_id = ?')
          .get(licE04Login.license.id) as { cnt: number }
      ).cnt;
      const freshLoginLic = srv.core.licenses.getById(licE04Login.license.id)!;
      expect(loginMachCnt).toBe(0);
      expect(loginLeaseCnt).toBe(0);
      expect(freshLoginLic.status).toBe('inactive');
      expect(freshLoginLic.firstActivatedAt).toBeNull();
      expect(freshLoginLic.expiresAt).toBeNull();
    }

    // Subsequent clean M2 with valid X25519 key succeeds 200 VALID on BOTH /client/activate and /client/login!
    const validKp1 = generateX25519KeyPair();
    const cleanAct = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey: licE04Act.plaintextKey,
        fingerprint: 'e04-clean-m2-act-hwid-02',
        clientX25519Pub: validKp1.publicKeyB64Url,
      },
    });
    expect(cleanAct.statusCode).toBe(200);
    const encActVars = cleanAct.json<{
      data: {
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
    }>().data.encryptedVariables;
    const shared1 = computeX25519SharedSecret(validKp1.privateKey, encActVars.serverX25519Pub);
    const key1 = deriveV2SessionKey(
      shared1,
      Buffer.from(encActVars.serverNonce, 'base64url'),
      Buffer.from(encActVars.clientNonce, 'base64url'),
    );
    const decActVars = JSON.parse(
      decryptAesGcm(
        Buffer.from(encActVars.ciphertext, 'base64'),
        key1,
        Buffer.from(encActVars.iv, 'base64'),
        Buffer.from(encActVars.authTag, 'base64'),
        encActVars.aad,
      ).toString('utf8'),
    ) as Record<string, string>;
    expect(decActVars.HB_TOP_SECRET).toBe('super-secret-e03-runtime-val');
    shared1.fill(0);
    key1.fill(0);

    const validKp2 = generateX25519KeyPair();
    const cleanLogin = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
      method: 'POST',
      body: {
        product: product.slug,
        username: e04User.username,
        password: 'StrongPassword123!',
        fingerprint: 'e04-clean-m2-login-hwid-02',
        clientX25519Pub: validKp2.publicKeyB64Url,
      },
    });
    expect(cleanLogin.statusCode).toBe(200);
    const cleanLoginData = cleanLogin.json<{
      data: {
        leaseToken: string;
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
    const shared2 = computeX25519SharedSecret(
      validKp2.privateKey,
      cleanLoginData.encryptedVariables.serverX25519Pub,
    );
    const key2 = deriveV2SessionKey(
      shared2,
      Buffer.from(cleanLoginData.encryptedVariables.serverNonce, 'base64url'),
      Buffer.from(cleanLoginData.encryptedVariables.clientNonce, 'base64url'),
    );
    const decLoginVars = JSON.parse(
      decryptAesGcm(
        Buffer.from(cleanLoginData.encryptedVariables.ciphertext, 'base64'),
        key2,
        Buffer.from(cleanLoginData.encryptedVariables.iv, 'base64'),
        Buffer.from(cleanLoginData.encryptedVariables.authTag, 'base64'),
        cleanLoginData.encryptedVariables.aad,
      ).toString('utf8'),
    ) as Record<string, string>;
    expect(decLoginVars.HB_TOP_SECRET).toBe('super-secret-e03-runtime-val');
    shared2.fill(0);
    key2.fill(0);

    // --- 3. Polish 1: Product-pinned signingKid on error responses from /variables, /files, /ticket, /proxy & /upgrade ---
    const proxyHook = srv.core.webhooks.create({
      productId: product.id,
      name: 'Kid Check Proxy',
      mode: 'client_proxy',
      url: 'https://example.com/kid-unused',
      events: ['*'],
    });
    const upgLic = srv.core.licenses.create({ productId: product.id, policyId: policy.id });
    const ipBl = srv.core.blacklists.add({
      productId: product.id,
      type: 'ip',
      value: '127.0.0.1',
      reason: 'Product kid verification IP ban',
    });

    for (const [url, reqBody] of [
      ['/api/v1/client/variables', { leaseToken: cleanLoginData.leaseToken }],
      ['/api/v1/client/files', { leaseToken: cleanLoginData.leaseToken }],
      ['/api/v1/client/files/any-file/ticket', { leaseToken: cleanLoginData.leaseToken }],
      [
        `/api/v1/client/webhooks/${proxyHook.webhook.id}/proxy`,
        { leaseToken: cleanLoginData.leaseToken, payload: {} },
      ],
      [
        '/api/v1/client/upgrade',
        { product: product.slug, licenseKey: upgLic.plaintextKey, leaseToken: cleanLoginData.leaseToken },
      ],
    ] as const) {
      const errResp = await rawHttpRequest(srv.httpPort, url, { method: 'POST', body: reqBody });
      expect(errResp.statusCode).toBe(403);
      expect(errResp.json<{ code: string }>().code).toBe('BLACKLISTED');
      expect(String(errResp.headers['x-license-signature'])).toContain(`keyid="${prodKid}"`);
      expect(
        verifyClientHttpSignature({
          method: 'POST',
          url,
          host: `127.0.0.1:${srv.httpPort}`,
          resp: errResp,
          jwks,
        }).primary.valid,
      ).toBe(true);
    }
    srv.core.blacklists.remove(ipBl.id);

    // --- 4. Polish 2: Revoked-only license login returns 403 REVOKED on STANDARD & collapses to 404 INVALID_LICENSE (logging REVOKED) on STRICT ---
    const revOnlyUser = await srv.core.users.create({
      username: 'revoked_only_login_user',
      email: 'revokedonly@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const stdRevLic = srv.core.licenses.create({
      productId: product.id,
      policyId: policy.id,
      userId: revOnlyUser.id,
    });
    srv.core.licenses.revoke(stdRevLic.license.id, 'Revoked for login test');

    const strictProd = srv.core.products.create({
      slug: 'e04-strict-rev-login',
      name: 'Strict Rev Login',
      keyPrefix: 'SRLG',
      signingKid: prodKid,
      enumerationProtection: 'STRICT',
    });
    const strictPol = srv.core.policies.create({
      productId: strictProd.id,
      name: 'Strict Rev Pol',
      model: 'FLOATING',
      maxMachines: 2,
    });
    const strictRevLic = srv.core.licenses.create({
      productId: strictProd.id,
      policyId: strictPol.id,
      userId: revOnlyUser.id,
    });
    srv.core.licenses.revoke(strictRevLic.license.id, 'Strict revoked for login test');

    // STANDARD: both auto-select and explicit licenseId return 403 REVOKED
    for (const extra of [{}, { licenseId: stdRevLic.license.id }]) {
      const rStd = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
        method: 'POST',
        body: {
          product: product.slug,
          username: revOnlyUser.username,
          password: 'StrongPassword123!',
          fingerprint: 'rev-only-login-hwid-01',
          ...extra,
        },
      });
      expect(rStd.statusCode).toBe(403);
      expect(rStd.json<{ code: string }>().code).toBe('REVOKED');
    }

    // STRICT: collapses externally to 404 INVALID_LICENSE (data: null) while logging REVOKED!
    const rStrict = await rawHttpRequest(srv.httpPort, '/api/v1/client/login', {
      method: 'POST',
      body: {
        product: strictProd.slug,
        username: revOnlyUser.username,
        password: 'StrongPassword123!',
        fingerprint: 'rev-only-login-hwid-02',
      },
    });
    expect(rStrict.statusCode).toBe(404);
    expect(rStrict.json<{ code: string; data: unknown }>().code).toBe('INVALID_LICENSE');
    expect(rStrict.json<{ data: unknown }>().data).toBeNull();

    srv.built.ctx.telemetryBatcher.flush();
    const strictRevLog = srv.core.db
      .prepare(
        "SELECT code FROM validation_logs WHERE endpoint = '/api/v1/client/login' AND license_id = ?",
      )
      .get(strictRevLic.license.id) as { code: string } | undefined;
    expect(strictRevLog?.code).toBe('REVOKED');
    expect(license.id).toBeTruthy();
  });
});
