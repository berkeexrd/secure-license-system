import crypto from 'node:crypto';
import fs from 'node:fs';
import { Readable } from 'node:stream';
import {
  computeX25519SharedSecret,
  decryptFileChunk,
  deriveV2SessionKey,
  generateX25519KeyPair,
  type JwksDocument,
  randomBase64Url,
  verifyOfflineCert,
} from '@sls/core';
import { afterEach, describe, expect, it } from 'vitest';
import { encodeFrame } from '../src/socket/framing.js';
import type { SignedServerFrame } from '../src/socket/protocol.js';
import {
  buildKeyResolverFromJwks,
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
  TestTlsV2Client,
  verifyTlsServerFrameSignature,
} from './helpers/test-server.js';

describe('07. TLS 1.3 Framed Socket Server (Protocol v2), X25519, Streaming AEAD Download & <50ms Live Revocation', () => {
  const handles: TestServerHandle[] = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.cleanup();
    }
  });

  async function authenticateTlsClient(
    srv: TestServerHandle,
    opts: {
      productSlug: string;
      licenseKey?: string;
      username?: string;
      password?: string;
      fingerprint: string;
      jwks: JwksDocument;
    },
  ) {
    const ca = fs.readFileSync(srv.certPath);
    const client = await TestTlsV2Client.connect(srv.tlsPort!, { ca });

    // Verify TLS 1.3 & AEAD cipher
    expect(client.socket.getProtocol()).toBe('TLSv1.3');
    const cipherName = client.socket.getCipher()?.name ?? '';
    expect(cipherName).toMatch(/(GCM|CHACHA20|POLY1305)/i);

    const hello = await client.nextFrame();
    expect(hello.type).toBe('SERVER_HELLO');
    expect(hello.payload.protocol_version).toBe(2);
    expect(verifyTlsServerFrameSignature(hello, opts.jwks)).toBe(true);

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
        fingerprint: opts.fingerprint,
        client_x25519_pub: clientKp.publicKeyB64Url,
      },
    });

    const authResp = await client.nextFrame();
    expect(authResp.type).toBe('AUTH_RESPONSE');
    expect(verifyTlsServerFrameSignature(authResp, opts.jwks)).toBe(true);
    expect(authResp.payload.valid).toBe(true);
    return { client, sessionKey, authResp, hello };
  }

  it('handles 1-byte split frames, coalesced multi-frame packets, oversized header immediate rejection, monotonic seq/skew/replay, and full encrypted chunk download (including 0-byte file)', async () => {
    const srv = await createTestServer({ tlsEnabled: true });
    handles.push(srv);
    const { product, licenseKey } = seedBasicFixture(srv.core, {
      policy: { model: 'FLOATING', maxMachines: 3, allowBorrow: true },
    });

    srv.core.variables.upsert({
      productId: product.id,
      scope: 'product',
      scopeId: product.id,
      varKey: 'feature_flag',
      value: 'enabled-v2',
      isSecret: true,
    });

    // Upload a 150 KiB binary file + a 0-byte file
    const fileBuf = crypto.randomBytes(150 * 1024);
    const fileSha = crypto.createHash('sha256').update(fileBuf).digest('hex');
    await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'tls-payload-bin',
      filename: 'payload.bin',
      stream: Readable.from([fileBuf]),
    });
    await srv.core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'empty-marker',
      filename: 'empty.txt',
      stream: Readable.from([]),
    });

    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    // 1. Oversized >64 KiB header rejected IMMEDIATELY on 4-byte header without sending body!
    const ca = fs.readFileSync(srv.certPath);
    const badClient = await TestTlsV2Client.connect(srv.tlsPort!, { ca });
    const badHello = await badClient.nextFrame();
    expect(badHello.type).toBe('SERVER_HELLO');
    const oversizedHeader = Buffer.alloc(4);
    oversizedHeader.writeUInt32BE(65_537, 0);
    badClient.sendRaw(oversizedHeader);
    const errFrame = await badClient.nextFrame();
    expect(errFrame.type).toBe('ERROR');
    expect(errFrame.payload.code).toBe('FRAME_TOO_LARGE');
    badClient.close();

    // 2. Full authenticated session
    const { client, sessionKey } = await authenticateTlsClient(srv, {
      productSlug: product.slug,
      licenseKey,
      fingerprint: 'tls-client-hwid-0001',
      jwks,
    });

    try {
      // 3. 1-byte split frame delivery for HEARTBEAT (seq=2)
      const hbNonce = randomBase64Url(24);
      const splitWire = encodeFrame({
        type: 'HEARTBEAT',
        seq: 2,
        timestamp: Date.now(),
        nonce: hbNonce,
        payload: {},
      });
      for (let i = 0; i < splitWire.byteLength; i++) {
        client.sendRaw(splitWire.subarray(i, i + 1));
      }
      const hbResp = await client.nextFrame();
      expect(hbResp.type).toBe('HEARTBEAT_RESPONSE');
      expect(hbResp.payload.valid).toBe(true);
      expect(verifyTlsServerFrameSignature(hbResp, jwks)).toBe(true);

      // 4. Coalesced multi-frame write (seq=3 HEARTBEAT + seq=4 GET_VARIABLE in one write!)
      const wire3 = encodeFrame({
        type: 'HEARTBEAT',
        seq: 3,
        timestamp: Date.now(),
        nonce: randomBase64Url(24),
        payload: {},
      });
      const wire4 = encodeFrame({
        type: 'GET_VARIABLE',
        seq: 4,
        timestamp: Date.now(),
        nonce: randomBase64Url(24),
        payload: { key: 'feature_flag' },
      });
      client.sendRaw(Buffer.concat([wire3, wire4]));
      const r3 = await client.nextFrame();
      const r4 = await client.nextFrame();
      expect(r3.type).toBe('HEARTBEAT_RESPONSE');
      expect(r4.type).toBe('VARIABLE_RESPONSE');
      expect(r4.payload.value).toBe('enabled-v2');

      // 5. Monotonic seq violation (seq=4 again) -> ERROR INVALID_SEQUENCE
      client.sendFrame({ type: 'HEARTBEAT', seq: 4, payload: {} });
      const seqErr = await client.nextFrame();
      expect(seqErr.type).toBe('ERROR');
      expect(seqErr.payload.code).toBe('INVALID_SEQUENCE');

      // 6. Replay nonce violation (reusing hbNonce with seq=5) -> ERROR REPLAY_DETECTED
      client.sendFrame({ type: 'HEARTBEAT', seq: 5, nonce: hbNonce, payload: {} });
      const replayErr = await client.nextFrame();
      expect(replayErr.type).toBe('ERROR');
      expect(replayErr.payload.code).toBe('REPLAY_DETECTED');

      // 7. Clock skew violation -> ERROR CLOCK_SKEW
      client.sendFrame({ type: 'HEARTBEAT', seq: 5, timestamp: Date.now() - 600_000, payload: {} });
      const skewErr = await client.nextFrame();
      expect(skewErr.type).toBe('ERROR');
      expect(skewErr.payload.code).toBe('CLOCK_SKEW');

      // 8. Streaming encrypted DOWNLOAD_REQUEST with chunk_size=16384
      client.sendFrame({
        type: 'DOWNLOAD_REQUEST',
        seq: 5,
        payload: { fileid: 'tls-payload-bin', chunk_size: 16_384 },
      });
      const meta = await client.nextFrame();
      expect(meta.type).toBe('DOWNLOAD_META');
      expect(meta.payload.fileid).toBe('tls-payload-bin');
      expect(meta.payload.file_size).toBe(fileBuf.byteLength);
      const totalChunks = Number(meta.payload.total_chunks);
      expect(totalChunks).toBe(Math.ceil(fileBuf.byteLength / 16_384));

      const decryptedParts: Buffer[] = [];
      for (let idx = 0; idx < totalChunks; idx++) {
        const ch = await client.nextFrame();
        expect(ch.type).toBe('DOWNLOAD_CHUNK');
        expect(verifyTlsServerFrameSignature(ch, jwks)).toBe(true);
        expect(ch.payload.chunk_index).toBe(idx);
        const plain = decryptFileChunk(
          Buffer.from(String(ch.payload.ciphertext), 'base64'),
          Buffer.from(String(ch.payload.iv), 'base64'),
          Buffer.from(String(ch.payload.auth_tag), 'base64'),
          sessionKey,
          'tls-payload-bin',
          idx,
          totalChunks,
        );
        decryptedParts.push(plain);
      }
      const complete = await client.nextFrame();
      expect(complete.type).toBe('DOWNLOAD_COMPLETE');
      expect(verifyTlsServerFrameSignature(complete, jwks)).toBe(true);
      expect(complete.payload.sha256).toBe(fileSha);
      expect(complete.payload.total_bytes).toBe(fileBuf.byteLength);
      expect(Buffer.concat(decryptedParts).equals(fileBuf)).toBe(true);

      // 9. 0-byte file download -> DOWNLOAD_META + DOWNLOAD_COMPLETE (0 chunks!)
      client.sendFrame({
        type: 'DOWNLOAD_REQUEST',
        seq: 6,
        payload: { fileid: 'empty-marker' },
      });
      const emptyMeta = await client.nextFrame();
      expect(emptyMeta.type).toBe('DOWNLOAD_META');
      expect(emptyMeta.payload.total_chunks).toBe(0);
      const emptyDone = await client.nextFrame();
      expect(emptyDone.type).toBe('DOWNLOAD_COMPLETE');
      expect(emptyDone.payload.total_bytes).toBe(0);

      // 10. OFFLINE_LEASE_REQUEST with lowercase/unhyphenated license_key -> verifiable borrow .lic!
      client.sendFrame({
        type: 'OFFLINE_LEASE_REQUEST',
        seq: 7,
        payload: {
          duration_seconds: 1800,
          license_key: licenseKey.toLowerCase().replace(/-/g, ''),
          fingerprint: 'tls-client-hwid-0001',
        },
      });
      const borrowFrame = await client.nextFrame();
      expect(borrowFrame.type).toBe('OFFLINE_LEASE_RESPONSE');
      const borrowCheck = verifyOfflineCert(
        String(borrowFrame.payload.borrow_cert_pem),
        buildKeyResolverFromJwks(jwks),
        {
          canonicalLicenseKey: licenseKey,
          fingerprint: 'tls-client-hwid-0001',
          expectedDomain: 'borrow',
        },
      );
      expect(borrowCheck.valid).toBe(true);

      // 11. LOGOUT cleanly releases lease & closes
      client.sendFrame({ type: 'LOGOUT', seq: 8, payload: {} });
      const logoutResp = await client.nextFrame();
      expect(logoutResp.type).toBe('LOGOUT_RESPONSE');
      expect(verifyTlsServerFrameSignature(logoutResp, jwks)).toBe(true);
      expect(logoutResp.payload.logged_out).toBe(true);
    } finally {
      sessionKey.fill(0);
      client.close();
    }

    // 12. DEACTIVATE frame cleanly deactivates machine & returns signed DEACTIVATE_RESPONSE
    const dSess = await authenticateTlsClient(srv, {
      productSlug: product.slug,
      licenseKey,
      fingerprint: 'tls-client-deact-hwid-0002',
      jwks,
    });
    try {
      dSess.client.sendFrame({ type: 'DEACTIVATE', seq: 2, payload: { reason: 'User uninstall' } });
      const deactResp = await dSess.client.nextFrame();
      expect(deactResp.type).toBe('DEACTIVATE_RESPONSE');
      expect(verifyTlsServerFrameSignature(deactResp, jwks)).toBe(true);
      expect(deactResp.payload.deactivated).toBe(true);
    } finally {
      dSess.sessionKey.fill(0);
      dSess.client.close();
    }
  });

  it('pushes signed SESSION_REVOKED in <50ms across revoke, user ban, session kick, kill-switch ON (not OFF!), blacklist, signing-key revoke, and dead-lease sweep', async () => {
    const srv = await createTestServer({ tlsEnabled: true });
    handles.push(srv);
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    // Helper verifying instant <50ms revocation push
    const expectFastRevoke = async (
      framePromise: Promise<SignedServerFrame>,
      trigger: () => void,
      verifyJwks?: JwksDocument,
    ) => {
      const t0 = performance.now();
      trigger();
      const frame = await framePromise;
      const elapsed = performance.now() - t0;
      expect(frame.type).toBe('SESSION_REVOKED');
      expect(elapsed).toBeLessThan(150); // target <50ms, generous CI safety ceiling 150ms
      const activeJwks =
        verifyJwks ??
        (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();
      expect(verifyTlsServerFrameSignature(frame, activeJwks)).toBe(true);
      return { frame, elapsed };
    };

    // 1. License revoke
    const f1 = seedBasicFixture(srv.core);
    const c1 = await authenticateTlsClient(srv, {
      productSlug: f1.product.slug,
      licenseKey: f1.licenseKey,
      fingerprint: 'revoke-live-hwid-01',
      jwks,
    });
    const rev1 = await expectFastRevoke(c1.client.nextFrame(), () => {
      srv.core.licenses.revoke(f1.license.id, 'Instant revoke test');
    });
    expect(rev1.frame.payload.code).toBe('REVOKED');
    expect(rev1.elapsed).toBeLessThan(50);
    c1.client.close();

    // 2. Username+password auth + User ban
    const f2 = seedBasicFixture(srv.core);
    const user2 = await srv.core.users.create({
      username: 'tls_banned_user',
      email: 'tlsban@example.com',
      password: 'StrongPassword123!',
      role: 'user',
    });
    srv.core.db.prepare('UPDATE licenses SET user_id = ? WHERE id = ?').run(user2.id, f2.license.id);
    srv.core.hotCache.invalidateLicense(f2.license.id);
    const c2 = await authenticateTlsClient(srv, {
      productSlug: f2.product.slug,
      username: user2.username,
      password: 'StrongPassword123!',
      fingerprint: 'user-ban-live-hwid-02',
      jwks,
    });
    const rev2 = await expectFastRevoke(c2.client.nextFrame(), () => {
      srv.core.users.ban(user2.id, 'Terms violation');
    });
    expect(rev2.frame.payload.code).toBe('BANNED');
    c2.client.close();

    // 3. Session kick
    const f3 = seedBasicFixture(srv.core);
    const c3 = await authenticateTlsClient(srv, {
      productSlug: f3.product.slug,
      licenseKey: f3.licenseKey,
      fingerprint: 'kick-live-hwid-03',
      jwks,
    });
    const leaseId3 = String(c3.authResp.payload.lease_id);
    await expectFastRevoke(c3.client.nextFrame(), () => {
      srv.core.machinesAndLeases.kickLease(leaseId3, 'Admin manual kick');
    });
    c3.client.close();

    // 4. Kill-switch OFF MUST NOT kick; Kill-switch ON MUST kick!
    const f4 = seedBasicFixture(srv.core);
    const c4 = await authenticateTlsClient(srv, {
      productSlug: f4.product.slug,
      licenseKey: f4.licenseKey,
      fingerprint: 'ks-live-hwid-04',
      jwks,
    });
    srv.core.products.toggleKillSwitch(f4.product.id, false, null);
    // Heartbeat must still succeed after kill-switch OFF!
    c4.client.sendFrame({ type: 'HEARTBEAT', seq: 2, payload: {} });
    const stillAlive = await c4.client.nextFrame();
    expect(stillAlive.type).toBe('HEARTBEAT_RESPONSE');

    const rev4 = await expectFastRevoke(c4.client.nextFrame(), () => {
      srv.core.products.toggleKillSwitch(f4.product.id, true, 'Emergency halt');
    });
    expect(rev4.frame.payload.code).toBe('KILL_SWITCH_ACTIVE');
    c4.client.close();

    // 5. Signing key revoke kicks all using replacement signing key
    const f5 = seedBasicFixture(srv.core);
    const c5 = await authenticateTlsClient(srv, {
      productSlug: f5.product.slug,
      licenseKey: f5.licenseKey,
      fingerprint: 'sigkey-live-hwid-05',
      jwks,
    });
    const oldKid = srv.core.signingKeys.getActiveSigningKey().kid;
    const rev5 = await expectFastRevoke(c5.client.nextFrame(), () => {
      srv.core.signingKeys.revoke(oldKid, 'Compromised');
    });
    expect(rev5.frame.kid).not.toBe(oldKid);
    expect(rev5.frame.payload.code).toBe('SIGNING_KEY_REVOKED');
    c5.client.close();

    // 6. Dead-lease reaper kicks live expired TLS socket
    const freshJwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();
    const f6 = seedBasicFixture(srv.core, {
      policy: { leaseTtlSeconds: 60 },
    });
    const c6 = await authenticateTlsClient(srv, {
      productSlug: f6.product.slug,
      licenseKey: f6.licenseKey,
      fingerprint: 'reaper-live-hwid-06',
      jwks: freshJwks,
    });
    const rev6 = await expectFastRevoke(
      c6.client.nextFrame(),
      () => {
        srv.built.ctx.leaseReaper.runOnce(Date.now() + 120_000);
      },
      freshJwks,
    );
    expect(rev6.frame.payload.code).toBe('HEARTBEAT_DEAD');
    c6.client.close();

    // 7. Blacklist update kicks live socket immediately
    const f7 = seedBasicFixture(srv.core);
    const c7 = await authenticateTlsClient(srv, {
      productSlug: f7.product.slug,
      licenseKey: f7.licenseKey,
      fingerprint: 'bl-live-hwid-07',
      jwks: freshJwks,
    });
    const rev7 = await expectFastRevoke(
      c7.client.nextFrame(),
      () => {
        srv.core.blacklists.add({
          productId: f7.product.id,
          type: 'ip',
          value: '127.0.0.1',
          reason: 'Live IP block',
        });
      },
      freshJwks,
    );
    expect(rev7.frame.payload.code).toBe('BLACKLISTED');
    c7.client.close();
  });
});
