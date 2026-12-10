import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { Readable } from 'node:stream';
import {
  addSecondsIso,
  computeX25519SharedSecret,
  deriveV2SessionKey,
  generateX25519KeyPair,
  type JwksDocument,
  nowIso,
  randomBase64Url,
  sha256Hex,
  verifyOfflineCert,
} from '@sls/core';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildKeyResolverFromJwks,
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
  TestTlsV2Client,
  verifyTlsServerFrameSignature,
} from './helpers/test-server.js';

describe('11. Iteration 2 Security Hardening — TLS 1.3 Socket Protocol v2 Regressions', () => {
  const handles: TestServerHandle[] = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.cleanup();
    }
  });

  async function openTlsAuth(
    srv: TestServerHandle,
    opts: {
      productSlug: string;
      licenseKey?: string;
      username?: string;
      password?: string;
      fingerprint: string;
      clientVersion?: string;
      conditions?: Record<string, unknown>;
      components?: Array<{ type: 'cpu_id' | 'motherboard' | 'disk' | 'os_machine_id' | 'mac' | 'custom'; value: string }>;
      jwks: JwksDocument;
      expectValid?: boolean;
    },
  ) {
    const ca = fs.readFileSync(srv.certPath);
    const client = await TestTlsV2Client.connect(srv.tlsPort!, { ca });
    const hello = await client.nextFrame();
    expect(hello.type).toBe('SERVER_HELLO');

    const serverNonceRaw = Buffer.from(String(hello.payload.server_nonce), 'base64url');
    const serverX25519Pub = String(hello.payload.server_x25519_pub);
    const clientKp = generateX25519KeyPair();
    const clientNonce = randomBase64Url(24);
    const clientNonceRaw = Buffer.from(clientNonce, 'base64url');
    const shared = computeX25519SharedSecret(clientKp.privateKey, serverX25519Pub);
    const sessionKey = deriveV2SessionKey(shared, serverNonceRaw, clientNonceRaw);
    shared.fill(0);

    client.sendFrame({
      type: 'AUTH_REQUEST',
      seq: 1,
      nonce: clientNonce,
      payload: {
        product: opts.productSlug,
        ...(opts.licenseKey ? { license_key: opts.licenseKey } : {}),
        ...(opts.username ? { username: opts.username, password: opts.password } : {}),
        ...(opts.clientVersion ? { client_version: opts.clientVersion } : {}),
        ...(opts.conditions ? { conditions: opts.conditions } : {}),
        ...(opts.components ? { components: opts.components } : {}),
        fingerprint: opts.fingerprint,
        client_x25519_pub: clientKp.publicKeyB64Url,
      },
    });

    const authResp = await client.nextFrame();
    expect(authResp.type).toBe('AUTH_RESPONSE');
    expect(verifyTlsServerFrameSignature(authResp, opts.jwks)).toBe(true);
    if (opts.expectValid !== false) {
      expect(authResp.payload.valid).toBe(true);
    }
    return { client, sessionKey, authResp };
  }

  it('M2-B01: evaluates Steps 5-13 before 14-15 and collapses STRICT codes to INVALID_LICENSE on TLS AUTH_REQUEST while logging granular codes', async () => {
    const srv = await createTestServer({ tlsEnabled: true });
    handles.push(srv);
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    const strictFix = seedBasicFixture(srv.core, {
      product: {
        slug: 'tls-strict-app',
        keyPrefix: 'TSTR',
        enumerationProtection: 'STRICT',
        minClientVersion: '2.0.0',
      },
    });
    const revLic = srv.core.licenses.create({
      productId: strictFix.product.id,
      policyId: strictFix.policy.id,
    });
    srv.core.licenses.revoke(revLic.license.id, 'Revoked');

    const suspLic = srv.core.licenses.create({
      productId: strictFix.product.id,
      policyId: strictFix.policy.id,
    });
    srv.core.licenses.suspend(suspLic.license.id, 'Suspended');

    // Bad key format, revoked key (even with outdated client_version 1.0.0!), suspended key -> ALL collapse to INVALID_LICENSE
    for (const testKey of ['BAD-FORMAT-KEY', revLic.plaintextKey, suspLic.plaintextKey]) {
      const res = await openTlsAuth(srv, {
        productSlug: strictFix.product.slug,
        licenseKey: testKey,
        fingerprint: 'tls-strict-hwid-0001',
        clientVersion: '1.0.0',
        jwks,
        expectValid: false,
      });
      expect(res.authResp.payload.valid).toBe(false);
      expect(res.authResp.payload.code).toBe('INVALID_LICENSE');
      expect(res.authResp.payload.message).toBe('License is invalid or unavailable');
      res.sessionKey.fill(0);
      res.client.close();
    }

    // Internal validation_logs MUST have captured granular codes (NOT VERSION_OUTDATED for revoked/suspended!)
    srv.built.ctx.telemetryBatcher.flush();
    const logged = (
      srv.core.db
        .prepare("SELECT code FROM validation_logs WHERE endpoint = 'tls:AUTH_REQUEST'")
        .all() as Array<{ code: string }>
    ).map((r) => r.code);
    expect(logged).toContain('KEY_FORMAT_INVALID');
    expect(logged).toContain('REVOKED');
    expect(logged).toContain('SUSPENDED');
    expect(logged).not.toContain('VERSION_OUTDATED');

    // STANDARD product: revoked key + outdated clientVersion returns REVOKED (Step 10 before Step 14!)
    const stdFix = seedBasicFixture(srv.core, {
      product: {
        slug: 'tls-std-order',
        keyPrefix: 'TSTD',
        enumerationProtection: 'STANDARD',
        minClientVersion: '2.0.0',
      },
    });
    srv.core.licenses.revoke(stdFix.license.id, 'Revoked');
    const stdRes = await openTlsAuth(srv, {
      productSlug: stdFix.product.slug,
      licenseKey: stdFix.licenseKey,
      fingerprint: 'tls-std-hwid-0001',
      clientVersion: '1.0.0',
      jwks,
      expectValid: false,
    });
    expect(stdRes.authResp.payload.code).toBe('REVOKED');
    stdRes.sessionKey.fill(0);
    stdRes.client.close();
  });

  it('M2-B09: verifies 0-byte AES-256-GCM tag and handles missing vault disk blobs gracefully without crashing socket or leaving started logs', async () => {
    const srv = await createTestServer({ tlsEnabled: true });
    handles.push(srv);
    const { product, licenseKey } = seedBasicFixture(srv.core);
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    const emptyFile = await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'tls-zero-tamper',
      filename: 'zero.txt',
      stream: Readable.from([]),
    });
    const missingFile = await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'tls-missing-blob',
      filename: 'missing.bin',
      stream: Readable.from([Buffer.from('will-be-deleted')]),
    });

    // Corrupt 0-byte auth_tag_hex in SQLite AND unlink non-zero blob on disk
    srv.core.db
      .prepare('UPDATE files SET auth_tag_hex = ? WHERE id = ?')
      .run('00'.repeat(16), emptyFile.id);
    const missingRow = srv.core.db
      .prepare('SELECT storage_name FROM files WHERE id = ?')
      .get(missingFile.id) as { storage_name: string };
    fs.unlinkSync(path.join(srv.core.config.vaultDir, missingRow.storage_name));

    const { client, sessionKey } = await openTlsAuth(srv, {
      productSlug: product.slug,
      licenseKey,
      fingerprint: 'tls-vault-tamper-hwid-01',
      jwks,
    });

    try {
      // 1. Tampered 0-byte file MUST emit ERROR(DOWNLOAD_FAILED), NOT DOWNLOAD_COMPLETE!
      client.sendFrame({
        type: 'DOWNLOAD_REQUEST',
        seq: 2,
        payload: { fileid: 'tls-zero-tamper' },
      });
      const err0 = await client.nextFrame();
      expect(err0.type).toBe('ERROR');
      expect(err0.payload.code).toBe('DOWNLOAD_FAILED');
      expect(srv.core.fileVault.listDownloadLogs(emptyFile.id).items[0]?.status).toBe('failed');

      // 2. Missing disk blob MUST fail BEFORE DOWNLOAD_META and mark download_logs='failed' without dropping socket!
      client.sendFrame({
        type: 'DOWNLOAD_REQUEST',
        seq: 3,
        payload: { fileid: 'tls-missing-blob' },
      });
      const errMissing = await client.nextFrame();
      expect(errMissing.type).toBe('ERROR');
      expect(errMissing.payload.code).toBe('DOWNLOAD_FAILED');
      expect(srv.core.fileVault.listDownloadLogs(missingFile.id).items[0]?.status).toBe('failed');

      // 3. Socket MUST still be alive for subsequent HEARTBEAT!
      client.sendFrame({ type: 'HEARTBEAT', seq: 4, payload: {} });
      const hb = await client.nextFrame();
      expect(hb.type).toBe('HEARTBEAT_RESPONSE');
      expect(hb.payload.valid).toBe(true);
    } finally {
      sessionKey.fill(0);
      client.close();
    }
  });

  it('M2-B10, M2-B11, M2-B14 & M2-B15: prevents mid-Argon2id seat leak, kicks on raw HWID blacklist & transfer(clearMachines:true), rejects invalid UTF-8 frames, preserves password whitespace, and honors grace/starts_at on TLS login', async () => {
    const srv = await createTestServer({ tlsEnabled: true });
    handles.push(srv);
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();
    const ca = fs.readFileSync(srv.certPath);

    // --- M2-B10: Mid-Argon2id client disconnect MUST NOT leak seat/lease ---
    const raceFix = seedBasicFixture(srv.core, {
      policy: { model: 'NODE_LOCKED', maxMachines: 1 },
    });
    const raceUser = await srv.core.users.create({
      username: 'tls_argon_race_user',
      email: 'argonrace@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    srv.core.db.prepare('UPDATE licenses SET user_id = ? WHERE id = ?').run(raceUser.id, raceFix.license.id);
    srv.core.hotCache.invalidateLicense(raceFix.license.id);

    const raceClient = await TestTlsV2Client.connect(srv.tlsPort!, { ca });
    await raceClient.nextFrame(); // SERVER_HELLO
    const raceKp = generateX25519KeyPair();
    raceClient.sendFrame({
      type: 'AUTH_REQUEST',
      seq: 1,
      payload: {
        product: raceFix.product.slug,
        username: raceUser.username,
        password: 'StrongPassword123!',
        fingerprint: 'argon-race-hwid-0001',
        client_x25519_pub: raceKp.publicKeyB64Url,
      },
    });
    await new Promise((r) => setTimeout(r, 2));
    raceClient.close();
    await new Promise((r) => setTimeout(r, 350));

    const leakedMachines = (
      srv.core.db
        .prepare("SELECT COUNT(*) AS cnt FROM machines WHERE license_id = ? AND status = 'active'")
        .get(raceFix.license.id) as { cnt: number }
    ).cnt;
    const leakedLeases = (
      srv.core.db
        .prepare("SELECT COUNT(*) AS cnt FROM leases WHERE license_id = ? AND status = 'active'")
        .get(raceFix.license.id) as { cnt: number }
    ).cnt;
    expect(leakedMachines).toBe(0);
    expect(leakedLeases).toBe(0);
    expect(srv.built.ctx.liveRegistry.count()).toBe(0);

    // --- M2-B14: Fatal UTF-8 decoding rejects invalid UTF-8 bytes inside JSON strings ---
    const badUtf8Client = await TestTlsV2Client.connect(srv.tlsPort!, { ca });
    await badUtf8Client.nextFrame(); // SERVER_HELLO
    const prefix = Buffer.from(
      `{"type":"AUTH_REQUEST","seq":1,"timestamp":${Date.now()},"nonce":"${randomBase64Url(24)}","payload":{"product":"${raceFix.product.slug}","license_key":"${raceFix.licenseKey}","fingerprint":"bad-`,
      'utf8',
    );
    const badSeq = Buffer.from([0xff, 0xfe, 0xc0, 0xaf]);
    const suffix = Buffer.from('"}}', 'utf8');
    const badBody = Buffer.concat([prefix, badSeq, suffix]);
    const badHeader = Buffer.alloc(4);
    badHeader.writeUInt32BE(badBody.byteLength, 0);
    badUtf8Client.sendRaw(Buffer.concat([badHeader, badBody]));
    const utf8Err = await badUtf8Client.nextFrame();
    expect(utf8Err.type).toBe('ERROR');
    expect(utf8Err.payload.code).toBe('FRAME_INVALID_JSON');
    badUtf8Client.close();

    // --- M2-B14 & M2-B15: Password with leading/trailing spaces preserved + grace_period & starts_at selection ---
    const spaceProd = srv.core.products.create({
      slug: 'tls-space-grace',
      name: 'Space Grace',
      keyPrefix: 'SPGR',
    });
    const gracePol = srv.core.policies.create({
      productId: spaceProd.id,
      name: 'Grace Pol',
      model: 'SUBSCRIPTION',
      durationSeconds: 3600,
      gracePeriodSeconds: 7200,
      maxMachines: 2,
    });
    const spaceUser = await srv.core.users.create({
      username: 'space_pass_user',
      email: 'spacepass@example.com',
      password: ' SpacePass123! ',
      role: 'user',
    });
    const nowMs = Date.now();
    // Future starts_at license (should be skipped!)
    srv.core.licenses.create({
      productId: spaceProd.id,
      policyId: gracePol.id,
      userId: spaceUser.id,
      startsAt: addSecondsIso(nowMs, 86_400),
      expiresAt: addSecondsIso(nowMs, 172_800),
    });
    // Grace-period license (expired 1h ago, 2h grace period -> eligible!)
    const graceLic = srv.core.licenses.create({
      productId: spaceProd.id,
      policyId: gracePol.id,
      userId: spaceUser.id,
      expiresAt: addSecondsIso(nowMs, -3600),
    });

    // Trimmed password MUST fail UNAUTHORIZED
    const trimmedAttempt = await openTlsAuth(srv, {
      productSlug: spaceProd.slug,
      username: spaceUser.username,
      password: 'SpacePass123!',
      fingerprint: 'space-pass-hwid-01',
      jwks,
      expectValid: false,
    });
    expect(trimmedAttempt.authResp.payload.code).toBe('UNAUTHORIZED');
    trimmedAttempt.sessionKey.fill(0);
    trimmedAttempt.client.close();

    // Verbatim password with leading/trailing spaces MUST succeed & pick grace-period license!
    const exactAttempt = await openTlsAuth(srv, {
      productSlug: spaceProd.slug,
      username: spaceUser.username,
      password: ' SpacePass123! ',
      fingerprint: 'space-pass-hwid-01',
      jwks,
    });
    expect(exactAttempt.authResp.payload.license_id).toBe(graceLic.license.id);
    exactAttempt.sessionKey.fill(0);
    exactAttempt.client.close();

    // --- M2-B11: Live RAW HWID blacklist kick + snapshots never expose rawFingerprint ---
    const rawHwidFix = seedBasicFixture(srv.core);
    const rawSess = await openTlsAuth(srv, {
      productSlug: rawHwidFix.product.slug,
      licenseKey: rawHwidFix.licenseKey,
      fingerprint: 'raw-hwid-ban-target-0001',
      jwks,
    });
    const snaps = srv.built.ctx.liveRegistry.listSnapshots();
    expect(JSON.stringify(snaps)).not.toContain('raw-hwid-ban-target-0001');

    const kickRawPromise = rawSess.client.nextFrame();
    const t0 = performance.now();
    srv.core.blacklists.add({
      productId: rawHwidFix.product.id,
      type: 'hwid',
      value: 'raw-hwid-ban-target-0001',
      reason: 'Live raw HWID ban',
    });
    const kickRawFrame = await kickRawPromise;
    expect(kickRawFrame.type).toBe('SESSION_REVOKED');
    expect(kickRawFrame.payload.code).toBe('BLACKLISTED');
    expect(performance.now() - t0).toBeLessThan(150);
    expect(verifyTlsServerFrameSignature(kickRawFrame, jwks)).toBe(true);
    rawSess.sessionKey.fill(0);
    rawSess.client.close();

    // --- M2-B11: licenses.transfer(clearMachines: true) kicks immediately, while benign extend() keeps session alive ---
    const xferFix = seedBasicFixture(srv.core);
    const newOwner = await srv.core.users.create({
      username: 'xfer_new_owner',
      email: 'xferowner@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const xferSess = await openTlsAuth(srv, {
      productSlug: xferFix.product.slug,
      licenseKey: xferFix.licenseKey,
      fingerprint: 'xfer-live-hwid-0001',
      jwks,
    });
    // Benign LICENSE_UPDATED (extend) MUST NOT kick live session!
    srv.core.licenses.extend(xferFix.license.id, { addSeconds: 3600, reason: 'Bonus month' });
    xferSess.client.sendFrame({ type: 'HEARTBEAT', seq: 2, payload: {} });
    const aliveHb = await xferSess.client.nextFrame();
    expect(aliveHb.type).toBe('HEARTBEAT_RESPONSE');
    expect(aliveHb.payload.valid).toBe(true);

    // transfer(clearMachines: true) MUST immediately push signed SESSION_REVOKED!
    const kickXferPromise = xferSess.client.nextFrame();
    const t1 = performance.now();
    srv.core.licenses.transfer(xferFix.license.id, {
      newUserId: newOwner.id,
      clearMachines: true,
      reason: 'Transferred ownership',
    });
    const kickXfer = await kickXferPromise;
    expect(kickXfer.type).toBe('SESSION_REVOKED');
    expect(kickXfer.payload.code).toBe('REVOKED');
    expect(performance.now() - t1).toBeLessThan(150);
    expect(verifyTlsServerFrameSignature(kickXfer, jwks)).toBe(true);
    xferSess.sessionKey.fill(0);
    xferSess.client.close();
  });

  it('M2-B12 & M2-B13: defeats pre-TLS slowloris, enforces pre-TLS TCP per-IP/global cap with zero counter leak, disconnects unauth malformed frames immediately, and caps post-auth consecutive errors', async () => {
    const srv = await createTestServer({
      tlsEnabled: true,
      env: {
        TLS_MAX_CONNECTIONS: '4',
        TLS_MAX_CONNECTIONS_PER_IP: '3',
        TLS_HANDSHAKE_TIMEOUT_MS: '400',
      },
    });
    handles.push(srv);
    const { product, licenseKey } = seedBasicFixture(srv.core);
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();
    const ca = fs.readFileSync(srv.certPath);

    // 1. M2-B12: Silent raw TCP socket (0 bytes sent) MUST be closed within handshakeTimeout (~400ms, well below 120s default!)
    const tSlow = Date.now();
    const closedSlow = await new Promise<boolean>((resolve) => {
      const sock = net.createConnection({ host: '127.0.0.1', port: srv.tlsPort! });
      const timer = setTimeout(() => {
        sock.destroy();
        resolve(false);
      }, 1500);
      sock.once('close', () => {
        clearTimeout(timer);
        resolve(true);
      });
      sock.on('error', () => {
        // expected on server destroy
      });
    });
    expect(closedSlow).toBe(true);
    expect(Date.now() - tSlow).toBeLessThan(1500);

    // 2. M2-B12: Opening 6 silent raw TCP sockets simultaneously MUST cap at TLS_MAX_CONNECTIONS_PER_IP=3!
    const rawSocks: net.Socket[] = [];
    const closedStates: boolean[] = [];
    for (let i = 0; i < 6; i++) {
      closedStates.push(false);
      const idx = i;
      const s = net.createConnection({ host: '127.0.0.1', port: srv.tlsPort! });
      s.on('close', () => {
        closedStates[idx] = true;
      });
      s.on('error', () => {
        // ignore ECONNRESET
      });
      rawSocks.push(s);
    }
    await new Promise((r) => setTimeout(r, 120));
    const stillOpen = closedStates.filter((c) => !c).length;
    expect(stillOpen).toBeLessThanOrEqual(3);
    for (const s of rawSocks) s.destroy();
    await new Promise((r) => setTimeout(r, 80));

    // After closing all raw sockets, counters MUST be cleanly decremented so normal TLS auth works!
    // 3. M2-B13: Unauthenticated malformed-frame flood MUST disconnect after 1 single signed ERROR frame!
    const floodClient = await TestTlsV2Client.connect(srv.tlsPort!, { ca });
    await floodClient.nextFrame(); // SERVER_HELLO
    const closedPromise = new Promise<boolean>((resolve) => {
      const t = setTimeout(() => resolve(false), 1500);
      floodClient.socket.once('close', () => {
        clearTimeout(t);
        resolve(true);
      });
    });
    floodClient.sendFrame({
      type: 'AUTH_REQUEST',
      seq: 0, // fails Zod schema!
      payload: {},
    });
    const singleErr = await floodClient.nextFrame();
    expect(singleErr.type).toBe('ERROR');
    expect(singleErr.payload.code).toBe('MALFORMED_REQUEST');
    expect(await closedPromise).toBe(true);
    floodClient.close();

    // 4. M2-B13: Authenticated peer sending 10 consecutive protocol errors is disconnected!
    const authSess = await openTlsAuth(srv, {
      productSlug: product.slug,
      licenseKey,
      fingerprint: 'post-auth-err-cap-hwid-01',
      jwks,
    });
    const postAuthClosed = new Promise<boolean>((resolve) => {
      const t = setTimeout(() => resolve(false), 2000);
      authSess.client.socket.once('close', () => {
        clearTimeout(t);
        resolve(true);
      });
    });
    for (let i = 0; i < 10; i++) {
      authSess.client.sendFrame({ type: 'HEARTBEAT', seq: 1, payload: {} }); // regressed seq
      const errF = await authSess.client.nextFrame();
      expect(errF.type).toBe('ERROR');
      expect(errF.payload.code).toBe('INVALID_SEQUENCE');
    }
    expect(await postAuthClosed).toBe(true);
    authSess.sessionKey.fill(0);
    authSess.client.close();
  });

  it('M2-D01 & M2-D02 (TLS): blocks OFFLINE_LEASE_REQUEST on live IP blacklist & deactivated/dead machines and blocks TLS DEACTIVATE across blacklist dimensions with zero hwid_resets_used burn', async () => {
    const srv = await createTestServer({ tlsEnabled: true });
    handles.push(srv);
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    const { product, policy, license, licenseKey } = seedBasicFixture(srv.core, {
      product: { slug: 'tls-d01-d02-app', keyPrefix: 'TD12' },
      policy: {
        model: 'FLOATING',
        maxMachines: 5,
        allowBorrow: true,
        maxBorrowSeconds: 3600,
        protected: false,
        maxHwidResets: 5,
        hwidResetCooldownHours: 0,
      },
    });

    // Helper: insert blacklist directly into DB + bump blacklist epoch WITHOUT emitting BLACKLIST_UPDATED
    // so the live TLS socket stays connected and exercises handleOfflineLeaseRequest / handleDeactivate guards directly!
    const insertSilentBlacklist = (
      productId: string | null,
      type: 'ip' | 'cidr' | 'hwid' | 'component_hash' | 'user_id' | 'username' | 'email_hash' | 'key_prefix',
      value: string,
      reason: string,
    ): string => {
      const id = crypto.randomUUID();
      const norm =
        type === 'username' || type === 'email_hash' || type === 'component_hash'
          ? value.trim().toLowerCase()
          : type === 'key_prefix'
            ? value.trim().toUpperCase()
            : value.trim();
      srv.core.db
        .prepare(
          `INSERT INTO blacklists (id, product_id, type, value, value_hash, reason, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(id, productId, type, norm, sha256Hex(`${type}:${norm}`), reason, nowIso());
      srv.core.epochs.bump('blacklist');
      return id;
    };
    const deleteSilentBlacklist = (id: string): void => {
      srv.core.db.prepare('DELETE FROM blacklists WHERE id = ?').run(id);
      srv.core.epochs.bump('blacklist');
    };

    // 1. M2-D01 (TLS): OFFLINE_LEASE_REQUEST blocked on live IP blacklist
    const fp1 = 'tls-d01-ip-borrow-0001';
    const s1 = await openTlsAuth(srv, {
      productSlug: product.slug,
      licenseKey,
      fingerprint: fp1,
      jwks,
    });
    const leaseId1 = String(s1.authResp.payload.lease_id);
    // Mark historical activation IP clean while live socket clientIp is 127.0.0.1
    srv.core.db.prepare('UPDATE leases SET client_ip = ? WHERE id = ?').run('203.0.113.55', leaseId1);
    const blIpId = insertSilentBlacklist(product.id, 'ip', '127.0.0.1', 'Live TLS IP ban');

    s1.client.sendFrame({
      type: 'OFFLINE_LEASE_REQUEST',
      seq: 2,
      payload: { duration_seconds: 600, license_key: licenseKey, fingerprint: fp1 },
    });
    const errIp = await s1.client.nextFrame();
    expect(errIp.type).toBe('ERROR');
    expect(errIp.payload.code).toBe('BLACKLISTED');
    expect(errIp.payload.borrow_cert_pem).toBeUndefined();
    const revIp = await s1.client.nextFrame();
    expect(revIp.type).toBe('SESSION_REVOKED');
    expect(revIp.payload.code).toBe('BLACKLISTED');
    s1.sessionKey.fill(0);
    s1.client.close();
    deleteSilentBlacklist(blIpId);

    // 2. M2-D01 (TLS): OFFLINE_LEASE_REQUEST blocked on machine status='deactivated' and status='dead'
    for (const [badStatus, expectedCode, fp] of [
      ['deactivated', 'REVOKED', 'tls-d01-deact-borrow-0002'],
      ['dead', 'HEARTBEAT_DEAD', 'tls-d01-dead-borrow-0003'],
    ] as const) {
      const s = await openTlsAuth(srv, {
        productSlug: product.slug,
        licenseKey,
        fingerprint: fp,
        jwks,
      });
      const machId = String(s.authResp.payload.machine_id);
      srv.core.db.prepare('UPDATE machines SET status = ? WHERE id = ?').run(badStatus, machId);

      s.client.sendFrame({
        type: 'OFFLINE_LEASE_REQUEST',
        seq: 2,
        payload: { duration_seconds: 600, license_key: licenseKey, fingerprint: fp },
      });
      const errF = await s.client.nextFrame();
      expect(errF.type).toBe('ERROR');
      expect(errF.payload.code).toBe(expectedCode);
      expect(errF.payload.borrow_cert_pem).toBeUndefined();
      const revF = await s.client.nextFrame();
      expect(revF.type).toBe('SESSION_REVOKED');
      expect(revF.payload.code).toBe(expectedCode);
      s.sessionKey.fill(0);
      s.client.close();
    }

    // Legitimate active TLS session OFFLINE_LEASE_REQUEST succeeds with verifiable borrow cert!
    const okFp = 'tls-d01-clean-borrow-0004';
    const sOk = await openTlsAuth(srv, {
      productSlug: product.slug,
      licenseKey,
      fingerprint: okFp,
      jwks,
    });
    sOk.client.sendFrame({
      type: 'OFFLINE_LEASE_REQUEST',
      seq: 2,
      payload: {
        duration_seconds: 600,
        alg: 'aes-256-gcm+ed25519',
        license_key: licenseKey,
        fingerprint: okFp,
      },
    });
    const okBorrow = await sOk.client.nextFrame();
    expect(okBorrow.type).toBe('OFFLINE_LEASE_RESPONSE');
    expect(okBorrow.payload.valid).toBe(true);
    const certCheck = verifyOfflineCert(
      String(okBorrow.payload.borrow_cert_pem),
      buildKeyResolverFromJwks(jwks),
      {
        canonicalLicenseKey: licenseKey,
        fingerprint: okFp,
        expectedDomain: 'borrow',
      },
    );
    expect(certCheck.valid).toBe(true);
    sOk.sessionKey.fill(0);
    sOk.client.close();

    // 3. M2-D02 (TLS): DEACTIVATE blocked across IP, HWID, component_hash, key_prefix & owner user blacklists with 0 hwid_resets_used burn
    const deactUser = await srv.core.users.create({
      username: 'tls_d02_owner',
      email: 'tlsd02@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const deactLic = srv.core.licenses.create({
      productId: product.id,
      policyId: policy.id,
      userId: deactUser.id,
    });
    const mbSerial = 'TLS-D02-MB-8888';
    const compHash = srv.core.machinesAndLeases.hashComponent('motherboard', mbSerial);

    const tlsBlCases: Array<{
      type: 'ip' | 'hwid' | 'component_hash' | 'key_prefix' | 'username';
      value: (fp: string) => string;
    }> = [
      { type: 'ip', value: () => '127.0.0.1' },
      { type: 'hwid', value: (fp) => srv.core.machinesAndLeases.hashFingerprint(fp) },
      { type: 'component_hash', value: () => compHash },
      { type: 'key_prefix', value: () => deactLic.license.keyPrefix },
      { type: 'username', value: () => deactUser.username },
    ];

    for (let i = 0; i < tlsBlCases.length; i++) {
      const tc = tlsBlCases[i];
      const fp = `tls-d02-deact-hwid-000${i}`;
      const sess = await openTlsAuth(srv, {
        productSlug: product.slug,
        licenseKey: deactLic.plaintextKey,
        fingerprint: fp,
        components: [{ type: 'motherboard', value: mbSerial }],
        jwks,
      });
      const machId = String(sess.authResp.payload.machine_id);
      const blId = insertSilentBlacklist(product.id, tc.type, tc.value(fp), `TLS DEACTIVATE ${tc.type} ban`);

      sess.client.sendFrame({ type: 'DEACTIVATE', seq: 2, payload: { reason: 'Attempt while blacklisted' } });
      const errF = await sess.client.nextFrame();
      expect(errF.type).toBe('ERROR');
      expect(errF.payload.code).toBe('BLACKLISTED');
      const revF = await sess.client.nextFrame();
      expect(revF.type).toBe('SESSION_REVOKED');
      expect(revF.payload.code).toBe('BLACKLISTED');

      // Zero hwid_resets_used burn & machine stays active!
      expect(srv.core.licenses.getById(deactLic.license.id)?.hwidResetsUsed).toBe(0);
      const machStatus = (
        srv.core.db.prepare('SELECT status FROM machines WHERE id = ?').get(machId) as {
          status: string;
        }
      ).status;
      expect(machStatus).toBe('active');

      sess.sessionKey.fill(0);
      sess.client.close();
      deleteSilentBlacklist(blId);
    }
    expect(license.id).toBeTruthy();
  });

  it('M2-D03 (TLS LICENSE_UPDATED live byUserId sync) & M2-D05 (TLS Step 19 CONDITION_MISMATCH before Step 21 TOO_MANY_MACHINES)', async () => {
    const srv = await createTestServer({ tlsEnabled: true });
    handles.push(srv);
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    const { product, policy } = seedBasicFixture(srv.core, {
      product: { slug: 'tls-d03-sync-app', keyPrefix: 'TD03' },
      policy: { model: 'FLOATING', maxMachines: 4 },
    });

    // --- M2-D03 Case 1: Live TLS on unbound license -> HTTP /client/register -> users.ban() kicks in <200ms ---
    const licReg = srv.core.licenses.create({ productId: product.id, policyId: policy.id });
    const sReg = await openTlsAuth(srv, {
      productSlug: product.slug,
      licenseKey: licReg.plaintextKey,
      fingerprint: 'd03-reg-live-hwid-0001',
      jwks,
    });
    const regResp = await rawHttpRequest(srv.httpPort, '/api/v1/client/register', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey: licReg.plaintextKey,
        username: 'd03_reg_live_user',
        email: 'd03reg@example.com',
        password: 'StrongPassword123!',
      },
    });
    expect(regResp.statusCode).toBe(201);
    const regUserId = regResp.json<{ data: { user: { id: string } } }>().data.user.id;

    const kickRegPromise = sReg.client.nextFrame();
    const tReg = performance.now();
    srv.core.users.ban(regUserId, 'Banned after register claim');
    const kickReg = await kickRegPromise;
    expect(kickReg.type).toBe('SESSION_REVOKED');
    expect(kickReg.payload.code).toBe('BANNED');
    expect(performance.now() - tReg).toBeLessThan(200);
    expect(verifyTlsServerFrameSignature(kickReg, jwks)).toBe(true);
    sReg.sessionKey.fill(0);
    sReg.client.close();

    // --- M2-D03 Case 2a: Live TLS on unbound license -> HTTP /client/upgrade -> users.update(suspended) kicks in <200ms ---
    const upgUserA = await srv.core.users.create({
      username: 'd03_upg_susp_user',
      email: 'd03upgsusp@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const licUpgA = srv.core.licenses.create({ productId: product.id, policyId: policy.id });
    const sUpgA = await openTlsAuth(srv, {
      productSlug: product.slug,
      licenseKey: licUpgA.plaintextKey,
      fingerprint: 'd03-upg-susp-hwid-0002',
      jwks,
    });
    const upgRespA = await rawHttpRequest(srv.httpPort, '/api/v1/client/upgrade', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey: licUpgA.plaintextKey,
        username: upgUserA.username,
        password: 'StrongPassword123!',
      },
    });
    expect(upgRespA.statusCode).toBe(200);

    const kickSuspPromise = sUpgA.client.nextFrame();
    const tSusp = performance.now();
    srv.core.users.update(upgUserA.id, { status: 'suspended' });
    const kickSusp = await kickSuspPromise;
    expect(kickSusp.type).toBe('SESSION_REVOKED');
    expect(kickSusp.payload.code).toBe('SESSION_REVOKED');
    expect(kickSusp.payload.reason).toBe('User suspended');
    expect(performance.now() - tSusp).toBeLessThan(200);
    expect(verifyTlsServerFrameSignature(kickSusp, jwks)).toBe(true);
    sUpgA.sessionKey.fill(0);
    sUpgA.client.close();

    // --- M2-D03 Case 2b: Live TLS on unbound license -> HTTP /client/upgrade -> username blacklist kicks in <200ms ---
    const upgUserB = await srv.core.users.create({
      username: 'd03_upg_bl_user',
      email: 'd03upgbl@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const licUpgB = srv.core.licenses.create({ productId: product.id, policyId: policy.id });
    const sUpgB = await openTlsAuth(srv, {
      productSlug: product.slug,
      licenseKey: licUpgB.plaintextKey,
      fingerprint: 'd03-upg-bl-hwid-0003',
      jwks,
    });
    const upgRespB = await rawHttpRequest(srv.httpPort, '/api/v1/client/upgrade', {
      method: 'POST',
      body: {
        product: product.slug,
        licenseKey: licUpgB.plaintextKey,
        username: upgUserB.username,
        password: 'StrongPassword123!',
      },
    });
    expect(upgRespB.statusCode).toBe(200);

    const kickBlPromise = sUpgB.client.nextFrame();
    const tBl = performance.now();
    srv.core.blacklists.add({
      productId: product.id,
      type: 'username',
      value: upgUserB.username,
      reason: 'Username blacklisted post-upgrade',
    });
    const kickBl = await kickBlPromise;
    expect(kickBl.type).toBe('SESSION_REVOKED');
    expect(kickBl.payload.code).toBe('BLACKLISTED');
    expect(performance.now() - tBl).toBeLessThan(200);
    expect(verifyTlsServerFrameSignature(kickBl, jwks)).toBe(true);
    sUpgB.sessionKey.fill(0);
    sUpgB.client.close();

    // --- M2-D03 Case 3: transfer(clearMachines: false) -> ban(newOwner) kicks in <200ms ---
    const owner1 = await srv.core.users.create({
      username: 'd03_xfer_old',
      email: 'd03old@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const owner2 = await srv.core.users.create({
      username: 'd03_xfer_new',
      email: 'd03new@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const licXfer = srv.core.licenses.create({
      productId: product.id,
      policyId: policy.id,
      userId: owner1.id,
    });
    const sXfer = await openTlsAuth(srv, {
      productSlug: product.slug,
      licenseKey: licXfer.plaintextKey,
      fingerprint: 'd03-xfer-live-hwid-0004',
      jwks,
    });
    srv.core.licenses.transfer(licXfer.license.id, {
      newUserId: owner2.id,
      clearMachines: false,
      reason: 'Soft transfer to active user',
    });
    // Still alive right after soft transfer to active user
    sXfer.client.sendFrame({ type: 'HEARTBEAT', seq: 2, payload: {} });
    const hbAlive = await sXfer.client.nextFrame();
    expect(hbAlive.type).toBe('HEARTBEAT_RESPONSE');
    expect(hbAlive.payload.valid).toBe(true);

    const kickXferBanPromise = sXfer.client.nextFrame();
    const tXferBan = performance.now();
    srv.core.users.ban(owner2.id, 'New owner banned');
    const kickXferBan = await kickXferBanPromise;
    expect(kickXferBan.type).toBe('SESSION_REVOKED');
    expect(kickXferBan.payload.code).toBe('BANNED');
    expect(performance.now() - tXferBan).toBeLessThan(200);
    expect(verifyTlsServerFrameSignature(kickXferBan, jwks)).toBe(true);
    sXfer.sessionKey.fill(0);
    sXfer.client.close();

    // --- M2-D03 Case 4: transfer(newUserId: alreadyBannedUser, clearMachines: false) kicks IMMEDIATELY in <200ms ---
    const alreadyBanned = await srv.core.users.create({
      username: 'd03_already_banned',
      email: 'd03banned@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    srv.core.users.ban(alreadyBanned.id, 'Already banned before transfer');
    const licXferBanned = srv.core.licenses.create({ productId: product.id, policyId: policy.id });
    const sXferBanned = await openTlsAuth(srv, {
      productSlug: product.slug,
      licenseKey: licXferBanned.plaintextKey,
      fingerprint: 'd03-xfer-banned-hwid-0005',
      jwks,
    });

    const kickImmedPromise = sXferBanned.client.nextFrame();
    const tImmed = performance.now();
    srv.core.licenses.transfer(licXferBanned.license.id, {
      newUserId: alreadyBanned.id,
      clearMachines: false,
      reason: 'Transferred to banned account',
    });
    const kickImmed = await kickImmedPromise;
    expect(kickImmed.type).toBe('SESSION_REVOKED');
    expect(kickImmed.payload.code).toBe('BANNED');
    expect(performance.now() - tImmed).toBeLessThan(200);
    expect(verifyTlsServerFrameSignature(kickImmed, jwks)).toBe(true);
    sXferBanned.sessionKey.fill(0);
    sXferBanned.client.close();

    // --- M2-D03 Case 4b: transfer(newUserId: alreadyBlacklistedUser, clearMachines: false) kicks IMMEDIATELY in <200ms ---
    const alreadyBlUser = await srv.core.users.create({
      username: 'd03_already_blacklisted',
      email: 'd03alreadybl@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    srv.core.blacklists.add({
      productId: product.id,
      type: 'email_hash',
      value: sha256Hex('d03alreadybl@example.com'),
      reason: 'Already blacklisted before transfer',
    });
    const licXferBl = srv.core.licenses.create({ productId: product.id, policyId: policy.id });
    const sXferBl = await openTlsAuth(srv, {
      productSlug: product.slug,
      licenseKey: licXferBl.plaintextKey,
      fingerprint: 'd03-xfer-bl-hwid-0006',
      jwks,
    });
    const kickImmedBlPromise = sXferBl.client.nextFrame();
    const tImmedBl = performance.now();
    srv.core.licenses.transfer(licXferBl.license.id, {
      newUserId: alreadyBlUser.id,
      clearMachines: false,
      reason: 'Transferred to blacklisted account',
    });
    const kickImmedBl = await kickImmedBlPromise;
    expect(kickImmedBl.type).toBe('SESSION_REVOKED');
    expect(kickImmedBl.payload.code).toBe('BLACKLISTED');
    expect(performance.now() - tImmedBl).toBeLessThan(200);
    expect(verifyTlsServerFrameSignature(kickImmedBl, jwks)).toBe(true);
    sXferBl.sessionKey.fill(0);
    sXferBl.client.close();

    // --- M2-D05 (TLS): STRICT max_machines=1 where deactivated M1 has stored conditions & M2 occupies seat ---
    const strictProd = srv.core.products.create({
      slug: 'tls-d05-strict',
      name: 'TLS D05 Strict',
      keyPrefix: 'TD05',
      enumerationProtection: 'STRICT',
    });
    const strictOneSeat = srv.core.policies.create({
      productId: strictProd.id,
      name: 'Strict 1 Seat',
      model: 'FLOATING',
      maxMachines: 1,
      hwidResetCooldownHours: 0,
      maxHwidResets: null,
    });
    const d05User = await srv.core.users.create({
      username: 'tls_d05_user',
      email: 'tlsd05@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const d05Lic = srv.core.licenses.create({
      productId: strictProd.id,
      policyId: strictOneSeat.id,
      userId: d05User.id,
    });

    // Activate M1 with conditions { env: 'prod' }, then deactivate M1
    const m1Sess = await openTlsAuth(srv, {
      productSlug: strictProd.slug,
      licenseKey: d05Lic.plaintextKey,
      fingerprint: 'tls-d05-m1-hwid-0001',
      conditions: { env: 'prod' },
      jwks,
    });
    m1Sess.client.sendFrame({ type: 'DEACTIVATE', seq: 2, payload: { reason: 'Vacate seat' } });
    const m1DeactFrame = await m1Sess.client.nextFrame();
    expect(m1DeactFrame.type).toBe('DEACTIVATE_RESPONSE');
    m1Sess.sessionKey.fill(0);
    m1Sess.client.close();

    // Occupy the single seat with M2
    const m2Sess = await openTlsAuth(srv, {
      productSlug: strictProd.slug,
      licenseKey: d05Lic.plaintextKey,
      fingerprint: 'tls-d05-m2-hwid-0002',
      jwks,
    });

    try {
      // Key-based TLS AUTH_REQUEST for M1 with wrong conditions MUST collapse Step 19 CONDITION_MISMATCH -> INVALID_LICENSE (NOT TOO_MANY_MACHINES!)
      const keyProbe = await openTlsAuth(srv, {
        productSlug: strictProd.slug,
        licenseKey: d05Lic.plaintextKey,
        fingerprint: 'tls-d05-m1-hwid-0001',
        conditions: { env: 'wrong' },
        jwks,
        expectValid: false,
      });
      expect(keyProbe.authResp.payload.valid).toBe(false);
      expect(keyProbe.authResp.payload.code).toBe('INVALID_LICENSE');
      expect(keyProbe.authResp.payload.message).toBe('License is invalid or unavailable');
      keyProbe.sessionKey.fill(0);
      keyProbe.client.close();

      // Username+password TLS AUTH_REQUEST for M1 with wrong conditions MUST also collapse -> INVALID_LICENSE (NOT TOO_MANY_MACHINES!)
      const userProbe = await openTlsAuth(srv, {
        productSlug: strictProd.slug,
        username: d05User.username,
        password: 'StrongPassword123!',
        fingerprint: 'tls-d05-m1-hwid-0001',
        conditions: { env: 'wrong' },
        jwks,
        expectValid: false,
      });
      expect(userProbe.authResp.payload.valid).toBe(false);
      expect(userProbe.authResp.payload.code).toBe('INVALID_LICENSE');
      expect(userProbe.authResp.payload.message).toBe('License is invalid or unavailable');
      userProbe.sessionKey.fill(0);
      userProbe.client.close();

      srv.built.ctx.telemetryBatcher.flush();
      const d05Logs = (
        srv.core.db
          .prepare(
            "SELECT code FROM validation_logs WHERE endpoint = 'tls:AUTH_REQUEST' AND license_id = ? AND valid = 0",
          )
          .all(d05Lic.license.id) as Array<{ code: string }>
      ).map((r) => r.code);
      expect(d05Logs).toEqual(['CONDITION_MISMATCH', 'CONDITION_MISMATCH']);
    } finally {
      m2Sess.sessionKey.fill(0);
      m2Sess.client.close();
    }
  });

  it('M2-E03 (TLS), M2-E05 (USER_UPDATED live BL), M2-E06 (TLS LOGOUT BL & raw-HWID parity) & Polish 2 (revoked-only TLS login)', async () => {
    const srv = await createTestServer({ tlsEnabled: true });
    handles.push(srv);
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    const { product, policy, licenseKey } = seedBasicFixture(srv.core, {
      product: { slug: 'tls-e03-e06-prod', keyPrefix: 'TE36' },
      policy: {
        model: 'FLOATING',
        maxMachines: 8,
        allowBorrow: true,
        maxBorrowSeconds: 3600,
        protected: false,
        resurrectionStrategy: 'NO_REVIVE',
      },
    });

    srv.core.variables.upsert({
      productId: product.id,
      scope: 'product',
      scopeId: product.id,
      varKey: 'TLS_TOP_SECRET',
      value: 'tls-e06-secret-runtime-val',
      isSecret: true,
    });
    await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'e06-raw-hwid-file',
      filename: 'secret.bin',
      stream: Readable.from([Buffer.from('CONFIDENTIAL_TLS_E06_ARTIFACT')]),
    });

    const insertSilentBlacklist = (
      productId: string | null,
      type: 'ip' | 'hwid' | 'username',
      value: string,
      reason: string,
    ): string => {
      const id = crypto.randomUUID();
      const norm = type === 'username' ? value.trim().toLowerCase() : value.trim();
      srv.core.db
        .prepare(
          `INSERT INTO blacklists (id, product_id, type, value, value_hash, reason, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(id, productId, type, norm, sha256Hex(`${type}:${norm}`), reason, nowIso());
      srv.core.epochs.bump('blacklist');
      return id;
    };
    const deleteSilentBlacklist = (id: string): void => {
      srv.core.db.prepare('DELETE FROM blacklists WHERE id = ?').run(id);
      srv.core.epochs.bump('blacklist');
    };

    // --- 1. M2-E03 (TLS): HEARTBEAT rejects deactivated & dead machines while lease active ---
    for (const [badStatus, expectedCode, fp] of [
      ['deactivated', 'REVOKED', 'tls-e03-hb-deact-0001'],
      ['dead', 'HEARTBEAT_DEAD', 'tls-e03-hb-dead-0002'],
    ] as const) {
      const sess = await openTlsAuth(srv, {
        productSlug: product.slug,
        licenseKey,
        fingerprint: fp,
        jwks,
      });
      const leaseId = String(sess.authResp.payload.lease_id);
      const machId = String(sess.authResp.payload.machine_id);
      const origExp = srv.core.machinesAndLeases.getLeaseById(leaseId)?.expiresAt;

      srv.core.db.prepare('UPDATE machines SET status = ? WHERE id = ?').run(badStatus, machId);

      sess.client.sendFrame({ type: 'HEARTBEAT', seq: 2, payload: {} });
      const hbF = await sess.client.nextFrame();
      expect(hbF.type).toBe('HEARTBEAT_RESPONSE');
      expect(verifyTlsServerFrameSignature(hbF, jwks)).toBe(true);
      expect(hbF.payload.valid).toBe(false);
      expect(hbF.payload.code).toBe(expectedCode);
      expect(hbF.payload.variables).toBeUndefined();
      expect(JSON.stringify(hbF.payload)).not.toContain('tls-e06-secret-runtime-val');

      const revF = await sess.client.nextFrame();
      expect(revF.type).toBe('SESSION_REVOKED');
      expect(verifyTlsServerFrameSignature(revF, jwks)).toBe(true);
      expect(revF.payload.code).toBe(expectedCode);
      expect(srv.core.machinesAndLeases.getLeaseById(leaseId)?.expiresAt).toBe(origExp);

      sess.sessionKey.fill(0);
      sess.client.close();
    }

    // --- 2. M2-E05: core.users.update(username / email) to blacklisted values immediately kicks live TLS sessions (<200ms) ---
    srv.core.blacklists.add({
      productId: product.id,
      type: 'username',
      value: 'e05_evil_username_target',
      reason: 'Pre-blacklisted username',
    });
    srv.core.blacklists.add({
      productId: null,
      type: 'email_hash',
      value: sha256Hex('e05_evil_email@blocked.test'),
      reason: 'Pre-blacklisted email',
    });

    const uRename = await srv.core.users.create({
      username: 'e05_clean_user_1',
      email: 'e05clean1@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const licRename = srv.core.licenses.create({
      productId: product.id,
      policyId: policy.id,
      userId: uRename.id,
    });
    const sRename = await openTlsAuth(srv, {
      productSlug: product.slug,
      username: uRename.username,
      password: 'StrongPassword123!',
      fingerprint: 'tls-e05-rename-hwid-0001',
      jwks,
    });
    const kickRenamePromise = sRename.client.nextFrame();
    const tRename = performance.now();
    srv.core.users.update(uRename.id, { username: 'e05_evil_username_target' });
    const kickRename = await kickRenamePromise;
    expect(kickRename.type).toBe('SESSION_REVOKED');
    expect(kickRename.payload.code).toBe('BLACKLISTED');
    expect(performance.now() - tRename).toBeLessThan(200);
    expect(verifyTlsServerFrameSignature(kickRename, jwks)).toBe(true);
    sRename.sessionKey.fill(0);
    sRename.client.close();

    const uEmail = await srv.core.users.create({
      username: 'e05_clean_user_2',
      email: 'e05clean2@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const licEmail = srv.core.licenses.create({
      productId: product.id,
      policyId: policy.id,
      userId: uEmail.id,
    });
    const sEmail = await openTlsAuth(srv, {
      productSlug: product.slug,
      licenseKey: licEmail.plaintextKey,
      fingerprint: 'tls-e05-email-hwid-0002',
      jwks,
    });
    const kickEmailPromise = sEmail.client.nextFrame();
    const tEmail = performance.now();
    srv.core.users.update(uEmail.id, { email: 'E05_Evil_Email@Blocked.TEST' });
    const kickEmail = await kickEmailPromise;
    expect(kickEmail.type).toBe('SESSION_REVOKED');
    expect(kickEmail.payload.code).toBe('BLACKLISTED');
    expect(performance.now() - tEmail).toBeLessThan(200);
    expect(verifyTlsServerFrameSignature(kickEmail, jwks)).toBe(true);
    sEmail.sessionKey.fill(0);
    sEmail.client.close();
    expect(licRename.license.id).toBeTruthy();

    // --- 3. M2-E06: TLS LOGOUT under IP, raw HWID & username blacklists fails closed and preserves active floating machine & lease ---
    const logoutUser = await srv.core.users.create({
      username: 'tls_e06_logout_user',
      email: 'tlse06logout@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const logoutLic = srv.core.licenses.create({
      productId: product.id,
      policyId: policy.id,
      userId: logoutUser.id,
    });

    for (const [idx, tc] of (
      [
        { type: 'ip', value: () => '127.0.0.1' },
        { type: 'hwid', value: (fp: string) => fp },
        { type: 'username', value: () => logoutUser.username },
      ] as const
    ).entries()) {
      const fp = `tls-e06-logout-hwid-000${idx}`;
      const sLog = await openTlsAuth(srv, {
        productSlug: product.slug,
        licenseKey: logoutLic.plaintextKey,
        fingerprint: fp,
        jwks,
      });
      const leaseId = String(sLog.authResp.payload.lease_id);
      const machId = String(sLog.authResp.payload.machine_id);
      const blId = insertSilentBlacklist(product.id, tc.type, tc.value(fp), `TLS LOGOUT ${tc.type} ban`);

      sLog.client.sendFrame({ type: 'LOGOUT', seq: 2, payload: {} });
      const errF = await sLog.client.nextFrame();
      expect(errF.type).toBe('ERROR');
      expect(verifyTlsServerFrameSignature(errF, jwks)).toBe(true);
      expect(errF.payload.code).toBe('BLACKLISTED');

      const revF = await sLog.client.nextFrame();
      expect(revF.type).toBe('SESSION_REVOKED');
      expect(verifyTlsServerFrameSignature(revF, jwks)).toBe(true);
      expect(revF.payload.code).toBe('BLACKLISTED');

      // Floating machine & lease MUST stay active (not released/auto-deactivated!)
      const machStat = (
        srv.core.db.prepare('SELECT status FROM machines WHERE id = ?').get(machId) as {
          status: string;
        }
      ).status;
      expect(machStat).toBe('active');
      expect(srv.core.machinesAndLeases.getLeaseById(leaseId)?.status).toBe('active');

      sLog.sessionKey.fill(0);
      sLog.client.close();
      deleteSilentBlacklist(blId);
    }

    // --- 4. M2-E06 (C8-04): Raw-HWID blacklist parity across GET_VARIABLE, HEARTBEAT, OFFLINE_LEASE_REQUEST & DOWNLOAD_REQUEST ---
    const rawHwidActions: Array<{
      label: string;
      send: (client: TestTlsV2Client) => void;
      expectedFirstType: 'ERROR' | 'HEARTBEAT_RESPONSE';
    }> = [
      {
        label: 'GET_VARIABLE',
        send: (c) => c.sendFrame({ type: 'GET_VARIABLE', seq: 2, payload: { key: 'TLS_TOP_SECRET' } }),
        expectedFirstType: 'ERROR',
      },
      {
        label: 'HEARTBEAT',
        send: (c) => c.sendFrame({ type: 'HEARTBEAT', seq: 2, payload: {} }),
        expectedFirstType: 'HEARTBEAT_RESPONSE',
      },
      {
        label: 'OFFLINE_LEASE_REQUEST',
        send: (c) =>
          c.sendFrame({
            type: 'OFFLINE_LEASE_REQUEST',
            seq: 2,
            payload: { duration_seconds: 600, alg: 'base64+ed25519' },
          }),
        expectedFirstType: 'ERROR',
      },
      {
        label: 'DOWNLOAD_REQUEST',
        send: (c) =>
          c.sendFrame({
            type: 'DOWNLOAD_REQUEST',
            seq: 2,
            payload: { fileid: 'e06-raw-hwid-file' },
          }),
        expectedFirstType: 'ERROR',
      },
    ];

    for (let i = 0; i < rawHwidActions.length; i++) {
      const action = rawHwidActions[i];
      const rawFp = `tls-e06-raw-hwid-parity-000${i}`;
      const sRaw = await openTlsAuth(srv, {
        productSlug: product.slug,
        licenseKey,
        fingerprint: rawFp,
        jwks,
      });
      const leaseId = String(sRaw.authResp.payload.lease_id);
      const origExp = srv.core.machinesAndLeases.getLeaseById(leaseId)?.expiresAt;
      const blId = insertSilentBlacklist(product.id, 'hwid', rawFp, `Raw HWID parity ${action.label}`);

      action.send(sRaw.client);
      const firstF = await sRaw.client.nextFrame();
      expect(firstF.type).toBe(action.expectedFirstType);
      expect(verifyTlsServerFrameSignature(firstF, jwks)).toBe(true);
      expect(firstF.payload.code).toBe('BLACKLISTED');
      if (action.expectedFirstType === 'HEARTBEAT_RESPONSE') {
        expect(firstF.payload.valid).toBe(false);
        expect(srv.core.machinesAndLeases.getLeaseById(leaseId)?.expiresAt).toBe(origExp);
      }
      expect(JSON.stringify(firstF.payload)).not.toContain('tls-e06-secret-runtime-val');
      expect(firstF.payload.borrow_cert_pem).toBeUndefined();
      expect(firstF.payload.fileid).toBeUndefined();

      const revF = await sRaw.client.nextFrame();
      expect(revF.type).toBe('SESSION_REVOKED');
      expect(verifyTlsServerFrameSignature(revF, jwks)).toBe(true);
      expect(revF.payload.code).toBe('BLACKLISTED');

      sRaw.sessionKey.fill(0);
      sRaw.client.close();
      deleteSilentBlacklist(blId);
    }

    // --- 5. Polish 2 (TLS AUTH_REQUEST): Revoked-only license reports REVOKED on STANDARD & INVALID_LICENSE (logging REVOKED) on STRICT ---
    const tlsRevUser = await srv.core.users.create({
      username: 'tls_rev_only_user',
      email: 'tlsrevonly@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    const stdRevLic = srv.core.licenses.create({
      productId: product.id,
      policyId: policy.id,
      userId: tlsRevUser.id,
    });
    srv.core.licenses.revoke(stdRevLic.license.id, 'TLS revoked test');

    const strictProd = srv.core.products.create({
      slug: 'tls-e06-strict-rev',
      name: 'TLS Strict Rev',
      keyPrefix: 'TSRV',
      enumerationProtection: 'STRICT',
    });
    const strictPol = srv.core.policies.create({
      productId: strictProd.id,
      name: 'TLS Strict Rev Pol',
      model: 'FLOATING',
      maxMachines: 2,
    });
    const strictRevLic = srv.core.licenses.create({
      productId: strictProd.id,
      policyId: strictPol.id,
      userId: tlsRevUser.id,
    });
    srv.core.licenses.revoke(strictRevLic.license.id, 'TLS strict revoked test');

    const stdTlsRev = await openTlsAuth(srv, {
      productSlug: product.slug,
      username: tlsRevUser.username,
      password: 'StrongPassword123!',
      fingerprint: 'tls-rev-only-hwid-01',
      jwks,
      expectValid: false,
    });
    expect(stdTlsRev.authResp.payload.valid).toBe(false);
    expect(stdTlsRev.authResp.payload.code).toBe('REVOKED');
    stdTlsRev.sessionKey.fill(0);
    stdTlsRev.client.close();

    const strictTlsRev = await openTlsAuth(srv, {
      productSlug: strictProd.slug,
      username: tlsRevUser.username,
      password: 'StrongPassword123!',
      fingerprint: 'tls-rev-only-hwid-02',
      jwks,
      expectValid: false,
    });
    expect(strictTlsRev.authResp.payload.valid).toBe(false);
    expect(strictTlsRev.authResp.payload.code).toBe('INVALID_LICENSE');
    strictTlsRev.sessionKey.fill(0);
    strictTlsRev.client.close();

    srv.built.ctx.telemetryBatcher.flush();
    const strictTlsLog = srv.core.db
      .prepare(
        "SELECT code FROM validation_logs WHERE endpoint = 'tls:AUTH_REQUEST' AND license_id = ?",
      )
      .get(strictRevLic.license.id) as { code: string } | undefined;
    expect(strictTlsLog?.code).toBe('REVOKED');
  });
});
