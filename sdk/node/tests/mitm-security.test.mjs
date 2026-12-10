import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';

import {
  canonicalizeJsonBuffer,
  ClockGuard,
  ClockRollbackError,
  computeEd25519Kid,
  computeX25519SharedSecret,
  deriveV2SessionKey,
  ED25519_ORDER_L,
  Ed25519KeyRing,
  ed25519PublicKeyToRaw,
  encodeFrame,
  FileClockStateStore,
  FrameDecoder,
  generateX25519KeyPair,
  IntegrityError,
  LicenseHttpClient,
  LicenseTlsClient,
  ProtocolError,
  SessionRevokedError,
  SignatureVerificationError,
  TlsPinMismatchError,
  unwrapX25519Payload,
  verifyRfc9421ResponseSignature,
  verifySignedCrl,
} from '../dist/index.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

function genEd25519() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const kid = computeEd25519Kid(publicKey);
  const pubB64Url = ed25519PublicKeyToRaw(publicKey).toString('base64url');
  return { publicKey, privateKey, kid, pubB64Url };
}

function makeMalleable(sigBuf) {
  let s = 0n;
  for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(sigBuf[i]);
  let sp = s + ED25519_ORDER_L;
  const out = Buffer.from(sigBuf);
  for (let i = 32; i < 64; i++) {
    out[i] = Number(sp & 0xffn);
    sp >>= 8n;
  }
  return out;
}

function signHttp(req, statusCode, bodyBuf, keyPair, opts = {}) {
  const serverTimeMs = opts.serverTimeMs ?? Date.now();
  const date = new Date(serverTimeMs).toUTCString();
  const nonce = opts.responseNonce ?? String(req.headers['x-request-nonce'] ?? 'none');
  const digestB64 = crypto.createHash('sha256').update(opts.digestOver ?? bodyBuf).digest('base64');
  const digest = `sha-256=${digestB64}`;
  const canonical = [
    `(request-target): ${req.method.toLowerCase()} ${req.url}`,
    `host: ${String(req.headers.host).toLowerCase()}`,
    `date: ${date}`,
    `x-server-time: ${serverTimeMs}`,
    `x-response-nonce: ${nonce}`,
    `digest: ${digest}`,
  ].join('\n');
  let sig = crypto.sign(null, Buffer.from(canonical, 'utf8'), keyPair.privateKey);
  if (opts.malleable) sig = makeMalleable(sig);
  const headers = {
    'Content-Type': 'application/json',
    Date: date,
    'X-Server-Time': String(serverTimeMs),
    'X-Response-Nonce': nonce,
    Digest: digest,
    'X-License-Signature': `keyid="${opts.kidOverride ?? keyPair.kid}", algorithm="ed25519", headers="(request-target) host date x-server-time x-response-nonce digest", signature="${sig.toString('base64')}"`,
  };
  if (opts.rfc9421) {
    const contentDigest = `sha-256=:${digestB64}:`;
    const comps = '"@status" "@method";req "@path";req "@query";req "@authority";req "date" "x-server-time" "x-response-nonce" "content-digest"';
    const sigParams = `(${comps});created=${Math.floor(serverTimeMs / 1000)};keyid="${keyPair.kid}";alg="ed25519";nonce="${nonce}"`;
    const rfcBase = [
      `"@status": ${statusCode}`,
      `"@method";req: ${req.method.toUpperCase()}`,
      `"@path";req: ${req.url.split('?')[0]}`,
      `"@query";req: ${req.url.includes('?') ? req.url.slice(req.url.indexOf('?')) : '?'}`,
      `"@authority";req: ${String(req.headers.host).toLowerCase()}`,
      `"date": ${date}`,
      `"x-server-time": ${serverTimeMs}`,
      `"x-response-nonce": ${nonce}`,
      `"content-digest": ${contentDigest}`,
      `"@signature-params": ${sigParams}`,
    ].join('\n');
    const rfcSig = crypto.sign(null, Buffer.from(rfcBase, 'utf8'), keyPair.privateKey);
    if (opts.tamperRfc9421) rfcSig[0] ^= 0xff;
    headers['Content-Digest'] = contentDigest;
    headers['Signature-Input'] = `sig1=${sigParams}`;
    headers.Signature = `sig1=:${rfcSig.toString('base64')}:`;
  }
  return headers;
}

describe('Active MITM & adversarial security rejection tests', () => {
  it('rejects body tamper, header tamper, S+L malleability, RFC 9421 tamper, clock rollback, forged JWKS kid, and download tamper', async () => {
    const kp1 = genEd25519();
    const kp2 = genEd25519();
    let mode = 'valid';
    let jwksCalls = 0;

    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        if (req.url === '/.well-known/jwks.json') {
          jwksCalls++;
          const body =
            mode === 'forged-jwks'
              ? JSON.stringify({ keys: [{ kty: 'OKP', crv: 'Ed25519', kid: 'evil-forged', x: kp2.pubB64Url }] })
              : JSON.stringify({ keys: [{ kty: 'OKP', crv: 'Ed25519', kid: kp2.kid, x: kp2.pubB64Url, status: 'active' }] });
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(body);
          return;
        }

        if (req.url.startsWith('/api/v1/client/files/')) {
          const goodBytes = Buffer.from('authentic-binary-payload');
          const goodHash = crypto.createHash('sha256').update(goodBytes).digest('hex');
          res.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'X-Content-SHA256': goodHash,
          });
          // MITM modifies 1 byte in transit!
          res.end(Buffer.from('TAMPERED!-binary-payload'));
          return;
        }

        const nonce = String(req.headers['x-request-nonce'] ?? 'none');
        const now = mode === 'rollback' ? Date.now() - 10_000 : mode === 'skew' ? Date.now() - 600_000 : Date.now();
        const payload = {
          success: true,
          valid: true,
          code: 'VALID',
          message: 'OK',
          serverTime: now,
          nonce,
          data: null,
        };
        const raw = Buffer.from(JSON.stringify(payload), 'utf8');
        const signer = mode === 'rotated' ? kp2 : kp1;
        const headers = signHttp(req, 200, raw, signer, {
          serverTimeMs: now,
          malleable: mode === 'malleable',
          rfc9421: mode === 'rfc9421-tamper',
          tamperRfc9421: mode === 'rfc9421-tamper',
        });

        if (mode === 'body-tamper') {
          res.writeHead(200, headers);
          res.end(Buffer.from(JSON.stringify({ ...payload, code: 'HACKED' }), 'utf8'));
          return;
        }
        if (mode === 'header-tamper') {
          headers.Date = new Date(now - 5000).toUTCString();
        }
        res.writeHead(200, headers);
        res.end(raw);
      });
    });

    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const client = new LicenseHttpClient({
        baseUrl,
        publicKey: kp1.publicKey,
        autoFetchJwks: false,
      });

      // Baseline valid
      mode = 'valid';
      const ok = await client.validate({ product: 'p', licenseKey: 'k' });
      assert.equal(ok.body.valid, true);

      // Body tamper -> DIGEST_MISMATCH
      mode = 'body-tamper';
      await assert.rejects(
        () => client.validate({ product: 'p', licenseKey: 'k' }),
        (err) => err instanceof SignatureVerificationError && err.reason === 'DIGEST_MISMATCH',
      );

      // Header tamper -> INVALID_SIGNATURE
      mode = 'header-tamper';
      await assert.rejects(
        () => client.validate({ product: 'p', licenseKey: 'k' }),
        (err) => err instanceof SignatureVerificationError && err.reason === 'INVALID_SIGNATURE',
      );

      // Malleable S' = S + L -> INVALID_SIGNATURE
      mode = 'malleable';
      await assert.rejects(
        () => client.validate({ product: 'p', licenseKey: 'k' }),
        (err) => err instanceof SignatureVerificationError && err.reason === 'INVALID_SIGNATURE',
      );

      // Clock skew -> CLOCK_SKEW
      mode = 'skew';
      await assert.rejects(
        () => client.validate({ product: 'p', licenseKey: 'k' }),
        (err) => err instanceof SignatureVerificationError && err.reason === 'CLOCK_SKEW',
      );

      // Clock rollback -> ClockRollbackError
      mode = 'rollback';
      await assert.rejects(
        () => client.validate({ product: 'p', licenseKey: 'k' }),
        ClockRollbackError,
      );

      // RFC 9421 tamper rejected
      const rfcClient = new LicenseHttpClient({
        baseUrl,
        publicKey: kp1.publicKey,
        requestRfc9421: true,
      });
      mode = 'rfc9421-tamper';
      await assert.rejects(
        () => rfcClient.validate({ product: 'p', licenseKey: 'k' }),
        (err) => err instanceof SignatureVerificationError && err.reason === 'INVALID_SIGNATURE',
      );

      // Rate-limited JWKS refresh & forged kid rejection
      const autoClient = new LicenseHttpClient({
        baseUrl,
        publicKey: kp1.publicKey,
        autoFetchJwks: true,
        jwksRefreshCooldownMs: 60_000,
      });
      mode = 'forged-jwks';
      // Trigger unknown kid -> attempts JWKS refresh -> rejects forged kid
      const forgedKpClient = new LicenseHttpClient({
        baseUrl,
        publicKey: kp1.publicKey,
        autoFetchJwks: true,
        jwksRefreshCooldownMs: 60_000,
      });
      mode = 'rotated';
      // Succeeds via JWKS refresh once!
      const rotRes = await autoClient.validate({ product: 'p', licenseKey: 'k' });
      assert.equal(rotRes.kid, kp2.kid);
      assert.equal(jwksCalls, 1);

      mode = 'forged-jwks';
      await assert.rejects(() => forgedKpClient.fetchJwks(), SignatureVerificationError);

      // Download MITM tamper -> IntegrityError + no leftover output file
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-mitm-dl-'));
      try {
        const dest = path.join(tmpDir, 'artifact.bin');
        await assert.rejects(
          () => client.downloadFile('app', 'ticket_1234567890123456', dest),
          IntegrityError,
        );
        assert.equal(fs.existsSync(dest), false);
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
    } finally {
      server.close();
    }
  });

  it('rejects TLS SPKI pin mismatch, tampered SERVER_HELLO, and tampered AES-256-GCM download chunk', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-mitm-tls-'));
    try {
      const certMeta = JSON.parse(
        execFileSync(
          process.execPath,
          [path.join(REPO_ROOT, 'scripts/generate-certs.mjs'), '--out', tmpDir, '--cn', 'localhost'],
          { encoding: 'utf8' },
        ),
      );
      const certPem = fs.readFileSync(certMeta.certPath);
      const keyPem = fs.readFileSync(certMeta.keyPath);
      const edKp = genEd25519();
      const xSrv = crypto.generateKeyPairSync('x25519');
      const xSrvPubB64u = xSrv.publicKey.export({ type: 'spki', format: 'der' }).subarray(12).toString('base64url');

      let tlsMode = 'tamper-hello';

      const signFrame = (type, nonce, payload, tamperSig = false) => {
        const unsigned = {
          type,
          server_time: Date.now(),
          nonce,
          kid: edKp.kid,
          payload,
        };
        const sig = crypto.sign(null, canonicalizeJsonBuffer(unsigned), edKp.privateKey);
        if (tamperSig) sig[0] ^= 0xff;
        return encodeFrame({ ...unsigned, signature: sig.toString('base64') }, 524_288);
      };

      const srv = tls.createServer({ cert: certPem, key: keyPem, minVersion: 'TLSv1.3' }, (sock) => {
        const serverNonce = crypto.randomBytes(32);
        const serverNonceB64u = serverNonce.toString('base64url');
        sock.write(
          signFrame(
            'SERVER_HELLO',
            serverNonceB64u,
            {
              protocol_version: 2,
              server_nonce: serverNonceB64u,
              server_time: Date.now(),
              server_x25519_pub: xSrvPubB64u,
            },
            tlsMode === 'tamper-hello',
          ),
        );

        const dec = new FrameDecoder();
        sock.on('data', (chunk) => {
          for (const frame of dec.push(chunk)) {
            if (frame.type === 'AUTH_REQUEST') {
              sock.write(
                signFrame('AUTH_RESPONSE', frame.nonce, {
                  valid: true,
                  code: 'VALID',
                  message: 'OK',
                  lease_id: 'l1',
                  lease_token: 't1',
                  license_id: 'lic1',
                  product_id: 'prod1',
                  machine_id: 'm1',
                  expires_at: new Date(Date.now() + 60_000).toISOString(),
                  session_encrypted: true,
                }),
              );
            } else if (frame.type === 'DOWNLOAD_REQUEST') {
              sock.write(
                signFrame('DOWNLOAD_META', frame.nonce, {
                  fileid: 'f1',
                  filename: 'f1.bin',
                  file_size: 5,
                  sha256: crypto.createHash('sha256').update('hello').digest('hex'),
                  chunk_size: 4096,
                  total_chunks: 1,
                }),
              );
              // Send corrupted ciphertext/auth tag
              sock.write(
                signFrame('DOWNLOAD_CHUNK', frame.nonce, {
                  fileid: 'f1',
                  chunk_index: 0,
                  total_chunks: 1,
                  iv: crypto.randomBytes(12).toString('base64'),
                  auth_tag: crypto.randomBytes(16).toString('base64'),
                  ciphertext: Buffer.from('corrupt').toString('base64'),
                }),
              );
            }
          }
        });
      });

      await new Promise((r) => srv.listen(0, '127.0.0.1', r));
      const port = srv.address().port;

      try {
        // 1. SPKI pin mismatch
        const badPinCli = new LicenseTlsClient({
          host: '127.0.0.1',
          port,
          publicKey: edKp.publicKey,
          ca: certPem,
          pinSpkiSha256: '0'.repeat(64),
        });
        await assert.rejects(() => badPinCli.connect(), TlsPinMismatchError);

        // 2. Tampered SERVER_HELLO Ed25519 signature
        tlsMode = 'tamper-hello';
        const badHelloCli = new LicenseTlsClient({
          host: '127.0.0.1',
          port,
          publicKey: edKp.publicKey,
          ca: certPem,
          pinSpkiSha256: certMeta.spkiSha256,
        });
        await assert.rejects(() => badHelloCli.connect(), SignatureVerificationError);

        // 3. Tampered GCM chunk -> IntegrityError & cleans up tmp file
        tlsMode = 'tamper-chunk';
        const chunkCli = new LicenseTlsClient({
          host: '127.0.0.1',
          port,
          publicKey: edKp.publicKey,
          ca: certPem,
          pinSpkiSha256: certMeta.spkiSha256,
        });
        await chunkCli.connect();
        await chunkCli.authenticate({
          product: 'demo',
          licenseKey: 'k',
          fingerprint: 'a'.repeat(64),
        });
        const outPath = path.join(tmpDir, 'bad-dl.bin');
        await assert.rejects(() => chunkCli.downloadFile('f1', outPath), IntegrityError);
        assert.equal(fs.existsSync(outPath), false);
        chunkCli.close();
      } finally {
        srv.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('handles mid-download & coalesced SESSION_REVOKED cleanly (no ERR_STREAM_DESTROYED crash or .tmp leaks), serializes concurrent RPCs, and rejects low-order server_x25519_pub before AUTH_REQUEST', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-mitm-tls-hard-'));
    try {
      const certMeta = JSON.parse(
        execFileSync(
          process.execPath,
          [path.join(REPO_ROOT, 'scripts/generate-certs.mjs'), '--out', tmpDir, '--cn', 'localhost'],
          { encoding: 'utf8' },
        ),
      );
      const certPem = fs.readFileSync(certMeta.certPath);
      const keyPem = fs.readFileSync(certMeta.keyPath);
      const edKp = genEd25519();
      const xSrv = crypto.generateKeyPairSync('x25519');
      const xSrvPubB64u = xSrv.publicKey.export({ type: 'spki', format: 'der' }).subarray(12).toString('base64url');

      let mode = 'low-order';
      let receivedAuthFrames = 0;

      const signFrame = (type, nonce, payload) => {
        const unsigned = {
          type,
          server_time: Date.now(),
          nonce,
          kid: edKp.kid,
          payload,
        };
        const sig = crypto.sign(null, canonicalizeJsonBuffer(unsigned), edKp.privateKey);
        return encodeFrame({ ...unsigned, signature: sig.toString('base64') }, 524_288);
      };

      const encryptChunk = (sessionKey, fileid, chunkIndex, totalChunks, plainBuf) => {
        const iv = crypto.randomBytes(12);
        const aad = Buffer.from(`${fileid}|${chunkIndex}|${totalChunks}`, 'utf8');
        const cipher = crypto.createCipheriv('aes-256-gcm', sessionKey, iv, { authTagLength: 16 });
        cipher.setAAD(aad);
        const ct = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
        const tag = cipher.getAuthTag();
        return {
          fileid,
          chunk_index: chunkIndex,
          total_chunks: totalChunks,
          iv: iv.toString('base64'),
          auth_tag: tag.toString('base64'),
          ciphertext: ct.toString('base64'),
        };
      };

      const srv = tls.createServer({ cert: certPem, key: keyPem, minVersion: 'TLSv1.3' }, (sock) => {
        const curMode = mode;
        const serverNonce = crypto.randomBytes(32);
        const serverNonceB64u = serverNonce.toString('base64url');
        let sessionKey = null;

        sock.write(
          signFrame('SERVER_HELLO', serverNonceB64u, {
            protocol_version: 2,
            server_nonce: serverNonceB64u,
            server_time: Date.now(),
            server_x25519_pub: curMode === 'low-order' ? 'A'.repeat(43) : xSrvPubB64u,
          }),
        );

        const dec = new FrameDecoder();
        sock.on('data', (chunk) => {
          for (const frame of dec.push(chunk)) {
            if (frame.type === 'AUTH_REQUEST') {
              receivedAuthFrames++;
              const clientNonceRaw = Buffer.from(frame.nonce, 'base64url');
              const shared = computeX25519SharedSecret(xSrv.privateKey, frame.payload.client_x25519_pub);
              sessionKey = deriveV2SessionKey(shared, serverNonce, clientNonceRaw);
              shared.fill(0);
              sock.write(
                signFrame('AUTH_RESPONSE', frame.nonce, {
                  valid: true,
                  code: 'VALID',
                  message: 'OK',
                  lease_id: 'l-hard',
                  lease_token: 't-hard',
                  license_id: 'lic-hard',
                  product_id: 'prod-hard',
                  machine_id: 'm-hard',
                  expires_at: new Date(Date.now() + 60_000).toISOString(),
                  session_encrypted: true,
                }),
              );
            } else if (frame.type === 'GET_VARIABLE') {
              setTimeout(() => {
                if (!sock.destroyed) {
                  sock.write(
                    signFrame('VARIABLE_RESPONSE', frame.nonce, {
                      encrypted: false,
                      found: true,
                      value: 'val-1',
                      variables: { k: 'val-1' },
                    }),
                  );
                }
              }, 25);
            } else if (frame.type === 'HEARTBEAT') {
              setTimeout(() => {
                if (!sock.destroyed) {
                  sock.write(
                    signFrame('HEARTBEAT_RESPONSE', frame.nonce, {
                      valid: true,
                      code: 'VALID',
                      expires_at: new Date(Date.now() + 60_000).toISOString(),
                    }),
                  );
                }
              }, 10);
            } else if (frame.type === 'DOWNLOAD_REQUEST') {
              const chunk0Data = Buffer.alloc(16384, 0x41);
              const chunk1Data = Buffer.alloc(16384, 0x42);
              const fullSha = crypto.createHash('sha256').update(chunk0Data).update(chunk1Data).digest('hex');
              const metaBuf = signFrame('DOWNLOAD_META', frame.nonce, {
                fileid: 'f-rev',
                filename: 'f-rev.bin',
                file_size: chunk0Data.byteLength + chunk1Data.byteLength,
                sha256: fullSha,
                chunk_size: 16384,
                total_chunks: 2,
              });
              const c0Buf = signFrame(
                'DOWNLOAD_CHUNK',
                frame.nonce,
                encryptChunk(sessionKey, 'f-rev', 0, 2, chunk0Data),
              );
              const revBuf = signFrame('SESSION_REVOKED', crypto.randomBytes(24).toString('base64url'), {
                code: 'LICENSE_REVOKED',
                reason: 'Revoked mid-download',
              });

              if (curMode === 'delayed-revoke') {
                sock.write(metaBuf);
                sock.write(c0Buf);
                setTimeout(() => {
                  if (!sock.destroyed) sock.write(revBuf);
                }, 30);
              } else if (curMode === 'coalesced-all') {
                // Single TCP write coalescing META + CHUNK #0 + SESSION_REVOKED
                sock.write(Buffer.concat([metaBuf, c0Buf, revBuf]));
              } else if (curMode === 'coalesced-chunk-revoke') {
                sock.write(metaBuf);
                setTimeout(() => {
                  if (!sock.destroyed) sock.write(Buffer.concat([c0Buf, revBuf]));
                }, 15);
              }
            }
          }
        });
      });

      await new Promise((r) => srv.listen(0, '127.0.0.1', r));
      const port = srv.address().port;

      const makeClient = () =>
        new LicenseTlsClient({
          host: '127.0.0.1',
          port,
          publicKey: edKp.publicKey,
          ca: certPem,
          pinSpkiSha256: certMeta.spkiSha256,
          ioTimeoutMs: 2000,
        });

      try {
        // 1. Low-order all-zero server_x25519_pub rejected in connect() with 0 AUTH_REQUEST frames sent
        mode = 'low-order';
        receivedAuthFrames = 0;
        const weakCli = makeClient();
        await assert.rejects(
          () => weakCli.connect(),
          (err) => err instanceof ProtocolError && err.code === 'WEAK_SHARED_SECRET',
        );
        await assert.rejects(
          () =>
            weakCli.authenticate({
              product: 'demo',
              licenseKey: 'SECRET-KEY',
              password: 'SECRET-PASSWORD',
              fingerprint: 'a'.repeat(64),
            }),
          ProtocolError,
        );
        assert.equal(receivedAuthFrames, 0, 'Must transmit 0 AUTH_REQUEST frames on low-order server_x25519_pub');

        // 2. Mid-download delayed SESSION_REVOKED (30ms) -> SessionRevokedError, zero crash, zero .tmp
        mode = 'delayed-revoke';
        const dlDir1 = path.join(tmpDir, 'dl1');
        const cli1 = makeClient();
        await cli1.connect();
        await cli1.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) });
        const out1 = path.join(dlDir1, 'file.bin');
        const t1 = Date.now();
        await assert.rejects(() => cli1.downloadFile('f-rev', out1), SessionRevokedError);
        assert.ok(Date.now() - t1 < 1500, 'delayed-revoke rejected promptly without IO_TIMEOUT');
        assert.equal(fs.existsSync(out1), false);
        assert.deepEqual(fs.existsSync(dlDir1) ? fs.readdirSync(dlDir1) : [], []);

        // 3. Coalesced [DOWNLOAD_META + DOWNLOAD_CHUNK #0 + SESSION_REVOKED] -> SessionRevokedError immediately
        mode = 'coalesced-all';
        const dlDir2 = path.join(tmpDir, 'dl2');
        const cli2 = makeClient();
        await cli2.connect();
        await cli2.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) });
        const out2 = path.join(dlDir2, 'file.bin');
        const t2 = Date.now();
        await assert.rejects(() => cli2.downloadFile('f-rev', out2), SessionRevokedError);
        assert.ok(Date.now() - t2 < 1000, 'coalesced-all rejected immediately with SessionRevokedError');
        assert.equal(fs.existsSync(out2), false);
        assert.deepEqual(fs.existsSync(dlDir2) ? fs.readdirSync(dlDir2) : [], []);

        // 4. Coalesced [DOWNLOAD_CHUNK #0 + SESSION_REVOKED] after META -> SessionRevokedError (never raw TypeError)
        mode = 'coalesced-chunk-revoke';
        const dlDir3 = path.join(tmpDir, 'dl3');
        const cli3 = makeClient();
        await cli3.connect();
        await cli3.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) });
        const out3 = path.join(dlDir3, 'file.bin');
        const t3 = Date.now();
        await assert.rejects(() => cli3.downloadFile('f-rev', out3), SessionRevokedError);
        assert.ok(Date.now() - t3 < 1000, 'coalesced-chunk-revoke rejected immediately with SessionRevokedError');
        assert.equal(fs.existsSync(out3), false);
        assert.deepEqual(fs.existsSync(dlDir3) ? fs.readdirSync(dlDir3) : [], []);

        // 5. Concurrent getVariable() + heartbeat() serialize cleanly (zero hang, zero NONCE_MISMATCH)
        mode = 'concurrent';
        const cli4 = makeClient();
        await cli4.connect();
        await cli4.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) });
        const [varRes, hbRes] = await Promise.all([
          cli4.getVariable('k', { encrypt: false }),
          cli4.heartbeat(),
        ]);
        assert.equal(varRes.value, 'val-1');
        assert.equal(hbRes.valid, true);
        cli4.close();
      } finally {
        srv.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects missing encryptedPayload.aad with IntegrityError, missing X-Content-SHA256 on HTTP 200, malformed CRL nextUpdate, and RFC 9421 CRLF inputs', async () => {
    const kp = genEd25519();

    // Direct unwrapX25519Payload missing/non-string aad -> IntegrityError (never TypeError)
    const xCli = generateX25519KeyPair();
    assert.throws(
      () =>
        unwrapX25519Payload(
          {
            alg: 'x25519+hkdf-sha256+aes-256-gcm',
            serverX25519Pub: xCli.publicKeyB64Url,
            serverNonce: 'A'.repeat(43),
            clientNonce: 'B'.repeat(43),
            iv: Buffer.alloc(12).toString('base64'),
            authTag: Buffer.alloc(16).toString('base64'),
            ciphertext: Buffer.from('x').toString('base64'),
            aad: undefined,
          },
          xCli.privateKey,
        ),
      (err) => err instanceof IntegrityError && err.code === 'AAD_MISMATCH',
    );

    // Malformed CRL nextUpdate -> fail-closed MALFORMED_CRL
    const kr = new Ed25519KeyRing({ publicKey: kp.publicKey });
    const badCrlPayload = {
      productId: 'p1',
      epoch: 1,
      generatedAt: new Date().toISOString(),
      nextUpdate: 'not-a-valid-date',
      revokedLicenseIds: [],
      kid: kp.kid,
    };
    const badCrlSig = crypto.sign(null, canonicalizeJsonBuffer(badCrlPayload), kp.privateKey);
    const crlCheck = verifySignedCrl(
      { ...badCrlPayload, signature: badCrlSig.toString('base64') },
      kr,
    );
    assert.equal(crlCheck.valid, false);
    assert.equal(crlCheck.reason, 'MALFORMED_CRL');

    // RFC 9421 direct CRLF injection on method/url/host/date/responseNonce -> rejected
    const crlfRes = verifyRfc9421ResponseSignature(
      {
        method: 'POST\r\nInjected: 1',
        url: '/api/v1/client/validate',
        host: '127.0.0.1',
        statusCode: 200,
        date: new Date().toUTCString(),
        serverTimeMs: Date.now(),
        responseNonce: 'nonce-1234567890123456',
        rawBody: Buffer.from('{}'),
        contentDigestHeader: 'sha-256=:abc:',
        signatureInputHeader: 'sig1=("@status");keyid="k";alg="ed25519"',
        signatureHeader: 'sig1=:AAAA:',
      },
      () => kp.publicKey,
    );
    assert.equal(crlfRes.valid, false);
    assert.equal(crlfRes.reason, 'MALFORMED_SIGNATURE_HEADER');

    // HTTP server returning missing encryptedPayload.aad AND HTTP 200 download with no X-Content-SHA256
    const server = http.createServer((req, res) => {
      req.resume();
      req.on('end', () => {
        if (req.url.startsWith('/api/v1/client/files/')) {
          res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
          res.end(Buffer.from('no-checksum-header-body'));
          return;
        }
        const nonce = String(req.headers['x-request-nonce'] ?? 'none');
        const now = Date.now();
        const payload = {
          success: true,
          valid: true,
          code: 'VALID',
          message: 'OK',
          serverTime: now,
          nonce,
          data: {
            variables: {},
            encryptedPayload: {
              alg: 'x25519+hkdf-sha256+aes-256-gcm',
              serverX25519Pub: xCli.publicKeyB64Url,
              serverNonce: 'A'.repeat(43),
              clientNonce: 'B'.repeat(43),
              iv: Buffer.alloc(12).toString('base64'),
              authTag: Buffer.alloc(16).toString('base64'),
              ciphertext: Buffer.from('x').toString('base64'),
            },
          },
        };
        const raw = Buffer.from(JSON.stringify(payload), 'utf8');
        res.writeHead(200, signHttp(req, 200, raw, kp, { serverTimeMs: now }));
        res.end(raw);
      });
    });

    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-mitm-http-hard-'));
    try {
      const client = new LicenseHttpClient({
        baseUrl: `http://127.0.0.1:${port}`,
        publicKey: kp.publicKey,
        autoFetchJwks: false,
      });

      await assert.rejects(
        () => client.getVariables({ leaseToken: 'tok', encrypt: true }),
        (err) => err instanceof IntegrityError && err.code === 'AAD_MISMATCH',
      );

      const dlPath = path.join(tmpDir, 'missing-sha.bin');
      await assert.rejects(
        () => client.downloadFile('f1', 'ticket_1234567890123456', dlPath),
        (err) => err instanceof IntegrityError && err.code === 'MISSING_CHECKSUM',
      );
      assert.equal(fs.existsSync(dlPath), false);
      assert.deepEqual(fs.readdirSync(tmpDir), []);
    } finally {
      server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('blocks unsolicited HTTP 206, invalid Content-Range on 206, and enforces expectedSha256 on 206 byte ranges', async () => {
    const kp = genEd25519();
    const goodSlice = Buffer.from('AUTHENTIC_SLICE_18');
    const goodSliceSha = crypto.createHash('sha256').update(goodSlice).digest('hex');
    const corruptedSlice = Buffer.from('CORRUPTED_SLICE_18');

    let dlMode = 'unsolicited-206';
    const server = http.createServer((req, res) => {
      req.resume();
      req.on('end', () => {
        if (dlMode === 'unsolicited-206') {
          res.writeHead(206, {
            'Content-Type': 'application/octet-stream',
            'Content-Range': 'bytes 0-34/35',
            'X-Content-SHA256': goodSliceSha,
          });
          res.end(Buffer.from('EVIL_MALWARE_BYPASSING_SHA256_CHECK'));
        } else if (dlMode === 'missing-content-range') {
          res.writeHead(206, {
            'Content-Type': 'application/octet-stream',
          });
          res.end(goodSlice);
        } else if (dlMode === 'invalid-content-range') {
          res.writeHead(206, {
            'Content-Type': 'application/octet-stream',
            'Content-Range': 'bytes 17-0/18',
          });
          res.end(goodSlice);
        } else if (dlMode === 'corrupted-206-slice') {
          res.writeHead(206, {
            'Content-Type': 'application/octet-stream',
            'Content-Range': 'bytes 0-17/100',
          });
          res.end(corruptedSlice);
        } else if (dlMode === 'valid-206-slice') {
          res.writeHead(206, {
            'Content-Type': 'application/octet-stream',
            'Content-Range': 'bytes 0-17/100',
          });
          res.end(goodSlice);
        }
      });
    });

    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-mitm-http206-'));
    try {
      const client = new LicenseHttpClient({
        baseUrl: `http://127.0.0.1:${port}`,
        publicKey: kp.publicKey,
        autoFetchJwks: false,
      });

      // 1. Unsolicited HTTP 206 (no Range header) -> ProtocolError('UNEXPECTED_STATUS'), NO files created
      dlMode = 'unsolicited-206';
      const out1 = path.join(tmpDir, 'sub1', 'unsolicited.bin');
      await assert.rejects(
        () => client.downloadFile('f1', 'ticket_1234567890123456', out1, { expectedSha256: goodSliceSha }),
        (err) => err instanceof ProtocolError && err.code === 'UNEXPECTED_STATUS',
      );
      assert.equal(fs.existsSync(out1), false);
      assert.equal(fs.existsSync(path.join(tmpDir, 'sub1')), false);

      // 2. HTTP 206 with Range + missing Content-Range -> ProtocolError('UNEXPECTED_STATUS'), NO files created
      dlMode = 'missing-content-range';
      const out2 = path.join(tmpDir, 'sub2', 'missing-cr.bin');
      await assert.rejects(
        () => client.downloadFile('f1', 'ticket_1234567890123456', out2, { range: 'bytes=0-17' }),
        (err) => err instanceof ProtocolError && err.code === 'UNEXPECTED_STATUS',
      );
      assert.equal(fs.existsSync(out2), false);
      assert.equal(fs.existsSync(path.join(tmpDir, 'sub2')), false);

      // 3. HTTP 206 with Range + invalid Content-Range (start > end) -> ProtocolError('UNEXPECTED_STATUS')
      dlMode = 'invalid-content-range';
      const out3 = path.join(tmpDir, 'sub3', 'invalid-cr.bin');
      await assert.rejects(
        () => client.downloadFile('f1', 'ticket_1234567890123456', out3, { range: 'bytes=0-17' }),
        (err) => err instanceof ProtocolError && err.code === 'UNEXPECTED_STATUS',
      );
      assert.equal(fs.existsSync(out3), false);
      assert.equal(fs.existsSync(path.join(tmpDir, 'sub3')), false);

      // 4. HTTP 206 with Range + valid Content-Range + caller expectedSha256 mismatch -> IntegrityError('CHECKSUM_MISMATCH')
      dlMode = 'corrupted-206-slice';
      const out4 = path.join(tmpDir, 'corrupt-slice.bin');
      await assert.rejects(
        () =>
          client.downloadFile('f1', 'ticket_1234567890123456', out4, {
            range: 'bytes=0-17',
            expectedSha256: goodSliceSha,
          }),
        (err) => err instanceof IntegrityError && err.code === 'CHECKSUM_MISMATCH',
      );
      assert.equal(fs.existsSync(out4), false);
      assert.deepEqual(fs.readdirSync(tmpDir), []);

      // 5. HTTP 206 with Range + valid Content-Range + matching expectedSha256 -> succeeds!
      dlMode = 'valid-206-slice';
      const out5 = path.join(tmpDir, 'valid-slice.bin');
      const ok = await client.downloadFile('f1', 'ticket_1234567890123456', out5, {
        range: 'bytes=0-17',
        expectedSha256: goodSliceSha.toUpperCase(),
      });
      assert.equal(ok.status, 206);
      assert.equal(ok.bytesWritten, goodSlice.byteLength);
      assert.equal(ok.sha256, goodSliceSha);
      assert.equal(ok.contentRange, 'bytes 0-17/100');
      assert.deepEqual(fs.readFileSync(out5), goodSlice);
    } finally {
      server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects coalesced [AUTH_RESPONSE + SESSION_REVOKED] and RPC + SESSION_REVOKED without retaining unzeroed sessionKey', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-mitm-tls-coal-'));
    try {
      const certMeta = JSON.parse(
        execFileSync(
          process.execPath,
          [path.join(REPO_ROOT, 'scripts/generate-certs.mjs'), '--out', tmpDir, '--cn', 'localhost'],
          { encoding: 'utf8' },
        ),
      );
      const certPem = fs.readFileSync(certMeta.certPath);
      const keyPem = fs.readFileSync(certMeta.keyPath);
      const edKp = genEd25519();
      const xSrv = crypto.generateKeyPairSync('x25519');
      const xSrvPubB64u = xSrv.publicKey.export({ type: 'spki', format: 'der' }).subarray(12).toString('base64url');

      let mode = 'auth-coalesced-revoke';

      const signFrame = (type, nonce, payload) => {
        const unsigned = {
          type,
          server_time: Date.now(),
          nonce,
          kid: edKp.kid,
          payload,
        };
        const sig = crypto.sign(null, canonicalizeJsonBuffer(unsigned), edKp.privateKey);
        return encodeFrame({ ...unsigned, signature: sig.toString('base64') }, 524_288);
      };

      const srv = tls.createServer({ cert: certPem, key: keyPem, minVersion: 'TLSv1.3' }, (sock) => {
        const curMode = mode;
        const serverNonce = crypto.randomBytes(32);
        const serverNonceB64u = serverNonce.toString('base64url');

        sock.write(
          signFrame('SERVER_HELLO', serverNonceB64u, {
            protocol_version: 2,
            server_nonce: serverNonceB64u,
            server_time: Date.now(),
            server_x25519_pub: xSrvPubB64u,
          }),
        );

        const dec = new FrameDecoder();
        sock.on('data', (chunk) => {
          for (const frame of dec.push(chunk)) {
            const makeRevBuf = () =>
              signFrame('SESSION_REVOKED', crypto.randomBytes(24).toString('base64url'), {
                code: 'LICENSE_REVOKED',
                reason: 'Coalesced revocation',
              });

            if (frame.type === 'AUTH_REQUEST') {
              const authBuf = signFrame('AUTH_RESPONSE', frame.nonce, {
                valid: true,
                code: 'VALID',
                message: 'OK',
                lease_id: 'l-coal',
                lease_token: 't-coal',
                license_id: 'lic-coal',
                product_id: 'prod-coal',
                machine_id: 'm-coal',
                expires_at: new Date(Date.now() + 60_000).toISOString(),
                session_encrypted: true,
              });
              if (curMode === 'auth-coalesced-revoke') {
                sock.write(Buffer.concat([authBuf, makeRevBuf()]));
              } else {
                sock.write(authBuf);
              }
            } else if (frame.type === 'HEARTBEAT') {
              const hbBuf = signFrame('HEARTBEAT_RESPONSE', frame.nonce, {
                valid: true,
                code: 'VALID',
                expires_at: new Date(Date.now() + 60_000).toISOString(),
              });
              sock.write(Buffer.concat([hbBuf, makeRevBuf()]));
            } else if (frame.type === 'GET_VARIABLE') {
              const varBuf = signFrame('VARIABLE_RESPONSE', frame.nonce, {
                encrypted: false,
                found: true,
                value: 'plain-val',
                variables: { k: 'plain-val' },
              });
              sock.write(Buffer.concat([varBuf, makeRevBuf()]));
            } else if (frame.type === 'OFFLINE_LEASE_REQUEST') {
              const borrowBuf = signFrame('OFFLINE_LEASE_RESPONSE', frame.nonce, {
                lease_id: 'bl-1',
                expires_at: new Date(Date.now() + 60_000).toISOString(),
                borrow_cert_pem: '-----BEGIN LICENSE CERTIFICATE-----\nAAAA\n-----END LICENSE CERTIFICATE-----',
              });
              sock.write(Buffer.concat([borrowBuf, makeRevBuf()]));
            }
          }
        });
      });

      await new Promise((r) => srv.listen(0, '127.0.0.1', r));
      const port = srv.address().port;

      const makeClient = () =>
        new LicenseTlsClient({
          host: '127.0.0.1',
          port,
          publicKey: edKp.publicKey,
          ca: certPem,
          pinSpkiSha256: certMeta.spkiSha256,
          ioTimeoutMs: 2000,
        });

      try {
        // 1. Coalesced [AUTH_RESPONSE(valid:true) + SESSION_REVOKED]
        mode = 'auth-coalesced-revoke';
        const cli1 = makeClient();
        let revEvents = 0;
        cli1.on('revoked', () => {
          revEvents++;
        });
        await cli1.connect();
        await assert.rejects(
          () => cli1.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) }),
          (err) =>
            err instanceof SessionRevokedError &&
            err.code === 'SESSION_REVOKED' &&
            err.revokeCode === 'LICENSE_REVOKED',
        );
        assert.equal(revEvents, 1, 'revoked event emitted once');
        assert.equal(cli1.isRevoked(), true, 'client marked revoked');
        assert.equal(cli1.authenticated, false, 'client.authenticated remains false');
        assert.equal(cli1.sessionKey, null, 'sessionKey is null (never populated on revoked client)');

        // 2. Coalesced [HEARTBEAT_RESPONSE + SESSION_REVOKED]
        mode = 'rpc-coalesced-revoke';
        const cli2 = makeClient();
        await cli2.connect();
        await cli2.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) });
        await assert.rejects(() => cli2.heartbeat(), SessionRevokedError);
        assert.equal(cli2.authenticated, false);
        assert.equal(cli2.sessionKey, null);

        // 3. Coalesced [VARIABLE_RESPONSE(encrypted:false) + SESSION_REVOKED]
        const cli3 = makeClient();
        await cli3.connect();
        await cli3.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) });
        await assert.rejects(() => cli3.getVariable('k', { encrypt: false }), SessionRevokedError);
        assert.equal(cli3.authenticated, false);
        assert.equal(cli3.sessionKey, null);

        // 4. Coalesced [OFFLINE_LEASE_RESPONSE + SESSION_REVOKED]
        const cli4 = makeClient();
        await cli4.connect();
        await cli4.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) });
        await assert.rejects(() => cli4.borrowOfflineLease({ durationSeconds: 3600 }), SessionRevokedError);
        assert.equal(cli4.authenticated, false);
        assert.equal(cli4.sessionKey, null);
      } finally {
        srv.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces exact HTTP 206 Content-Range byte length, pre-disk Content-Length match, and safe range arithmetic (BUG-9)', async () => {
    const kp = genEd25519();
    const exact10 = Buffer.from('0123456789');

    let dlMode = 'chunked-5b';
    const server = http.createServer((req, res) => {
      req.resume();
      req.on('end', () => {
        if (dlMode === 'chunked-5b') {
          res.writeHead(206, {
            'Content-Type': 'application/octet-stream',
            'Content-Range': 'bytes 0-9/100',
            'Transfer-Encoding': 'chunked',
          });
          res.write(Buffer.from('12345'));
          res.end();
        } else if (dlMode === 'cl-5b') {
          res.writeHead(206, {
            'Content-Type': 'application/octet-stream',
            'Content-Range': 'bytes 0-9/100',
            'Content-Length': '5',
          });
          res.end(Buffer.from('12345'));
        } else if (dlMode === 'chunked-20b') {
          res.writeHead(206, {
            'Content-Type': 'application/octet-stream',
            'Content-Range': 'bytes 0-9/100',
            'Transfer-Encoding': 'chunked',
          });
          res.write(Buffer.from('0123456789'));
          res.write(Buffer.from('abcdefghij'));
          res.end();
        } else if (dlMode === 'cl-20b') {
          res.writeHead(206, {
            'Content-Type': 'application/octet-stream',
            'Content-Range': 'bytes 0-9/100',
            'Content-Length': '20',
          });
          res.end(Buffer.from('0123456789abcdefghij'));
        } else if (dlMode === 'cl-0b') {
          res.writeHead(206, {
            'Content-Type': 'application/octet-stream',
            'Content-Range': 'bytes 0-9/100',
            'Content-Length': '0',
          });
          res.end();
        } else if (dlMode === 'unsafe-range-len') {
          res.writeHead(206, {
            'Content-Type': 'application/octet-stream',
            'Content-Range': 'bytes 0-9007199254740991/*',
            'Transfer-Encoding': 'chunked',
          });
          res.end(Buffer.from('12345'));
        } else if (dlMode === 'valid-10b') {
          res.writeHead(206, {
            'Content-Type': 'application/octet-stream',
            'Content-Range': 'bytes 0-9/100',
            'Content-Length': '10',
          });
          res.end(exact10);
        }
      });
    });

    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const port = server.address().port;
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-mitm-bug9-'));
    try {
      const client = new LicenseHttpClient({
        baseUrl: `http://127.0.0.1:${port}`,
        publicKey: kp.publicKey,
        autoFetchJwks: false,
      });

      // 1. Chunked truncated 5B (expected 10B, no expectedSha256) -> IntegrityError('CONTENT_RANGE_LENGTH_MISMATCH'), 0 files
      dlMode = 'chunked-5b';
      const dir1 = path.join(tmpDir, 'd1');
      const out1 = path.join(dir1, 'slice.bin');
      await assert.rejects(
        () => client.downloadFile('f1', 'ticket_1234567890123456', out1, { range: 'bytes=0-9' }),
        (err) => err instanceof IntegrityError && err.code === 'CONTENT_RANGE_LENGTH_MISMATCH',
      );
      assert.equal(fs.existsSync(out1), false);
      assert.deepEqual(fs.existsSync(dir1) ? fs.readdirSync(dir1) : [], []);

      // 2. Content-Length: 5 mismatch -> rejected pre-disk with ProtocolError('UNEXPECTED_STATUS'), subdir not created
      dlMode = 'cl-5b';
      const dir2 = path.join(tmpDir, 'd2');
      const out2 = path.join(dir2, 'slice.bin');
      await assert.rejects(
        () => client.downloadFile('f1', 'ticket_1234567890123456', out2, { range: 'bytes=0-9' }),
        (err) => err instanceof ProtocolError && err.code === 'UNEXPECTED_STATUS',
      );
      assert.equal(fs.existsSync(dir2), false);

      // 3. Chunked oversized 20B (expected 10B) -> IntegrityError('CONTENT_RANGE_LENGTH_MISMATCH'), 0 files
      dlMode = 'chunked-20b';
      const dir3 = path.join(tmpDir, 'd3');
      const out3 = path.join(dir3, 'slice.bin');
      await assert.rejects(
        () => client.downloadFile('f1', 'ticket_1234567890123456', out3, { range: 'bytes=0-9' }),
        (err) =>
          err instanceof IntegrityError &&
          err.code === 'CONTENT_RANGE_LENGTH_MISMATCH' &&
          /received \d+ bytes/.test(err.message) &&
          !/received >\d+/.test(err.message),
      );
      assert.equal(fs.existsSync(out3), false);
      assert.deepEqual(fs.existsSync(dir3) ? fs.readdirSync(dir3) : [], []);

      // 4. Content-Length: 20 mismatch -> rejected pre-disk with ProtocolError('UNEXPECTED_STATUS'), subdir not created
      dlMode = 'cl-20b';
      const dir4 = path.join(tmpDir, 'd4');
      const out4 = path.join(dir4, 'slice.bin');
      await assert.rejects(
        () => client.downloadFile('f1', 'ticket_1234567890123456', out4, { range: 'bytes=0-9' }),
        (err) => err instanceof ProtocolError && err.code === 'UNEXPECTED_STATUS',
      );
      assert.equal(fs.existsSync(dir4), false);

      // 5. Content-Length: 0 empty body -> rejected pre-disk with ProtocolError('UNEXPECTED_STATUS'), subdir not created
      dlMode = 'cl-0b';
      const dir5 = path.join(tmpDir, 'd5');
      const out5 = path.join(dir5, 'slice.bin');
      await assert.rejects(
        () => client.downloadFile('f1', 'ticket_1234567890123456', out5, { range: 'bytes=0-9' }),
        (err) => err instanceof ProtocolError && err.code === 'UNEXPECTED_STATUS',
      );
      assert.equal(fs.existsSync(dir5), false);

      // 6. Unsafe Content-Range 0-9007199254740991/* (rangeLen > MAX_SAFE_INTEGER) -> pre-disk ProtocolError
      dlMode = 'unsafe-range-len';
      const dir6 = path.join(tmpDir, 'd6');
      const out6 = path.join(dir6, 'slice.bin');
      await assert.rejects(
        () => client.downloadFile('f1', 'ticket_1234567890123456', out6, { range: 'bytes=0-9' }),
        (err) => err instanceof ProtocolError && err.code === 'UNEXPECTED_STATUS',
      );
      assert.equal(fs.existsSync(dir6), false);

      // 7. Valid 10B HTTP 206 without expectedSha256 succeeds and writes exact slice
      dlMode = 'valid-10b';
      const out7 = path.join(tmpDir, 'valid-10b.bin');
      const resOk = await client.downloadFile('f1', 'ticket_1234567890123456', out7, { range: 'bytes=0-9' });
      assert.equal(resOk.status, 206);
      assert.equal(resOk.bytesWritten, 10);
      assert.equal(resOk.contentRange, 'bytes 0-9/100');
      assert.deepEqual(fs.readFileSync(out7), exact10);
    } finally {
      server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('fails closed on coalesced connect() errors (BUG-10), zeroes sessionKey on peer TCP FIN (BUG-11), preserves deactivate/logout FIN, handles throwing revoked listener (M5-D07), and keeps ClockGuard tamper sticky', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-mitm-bug1011-'));
    try {
      const certMeta = JSON.parse(
        execFileSync(
          process.execPath,
          [path.join(REPO_ROOT, 'scripts/generate-certs.mjs'), '--out', tmpDir, '--cn', 'localhost'],
          { encoding: 'utf8' },
        ),
      );
      const certPem = fs.readFileSync(certMeta.certPath);
      const keyPem = fs.readFileSync(certMeta.keyPath);
      const edKp = genEd25519();
      const xSrv = crypto.generateKeyPairSync('x25519');
      const xSrvPubB64u = xSrv.publicKey.export({ type: 'spki', format: 'der' }).subarray(12).toString('base64url');

      let mode = 'hello-tampered';
      let peerFinSock = null;

      const signFrame = (type, nonce, payload, tamperSig = false) => {
        const unsigned = {
          type,
          server_time: Date.now(),
          nonce,
          kid: edKp.kid,
          payload,
        };
        const sig = crypto.sign(null, canonicalizeJsonBuffer(unsigned), edKp.privateKey);
        if (tamperSig) sig[0] ^= 0xff;
        return encodeFrame({ ...unsigned, signature: sig.toString('base64') }, 524_288);
      };

      const srv = tls.createServer({ cert: certPem, key: keyPem, minVersion: 'TLSv1.3' }, (sock) => {
        const curMode = mode;
        const serverNonce = crypto.randomBytes(32);
        const serverNonceB64u = serverNonce.toString('base64url');
        const helloBuf = signFrame('SERVER_HELLO', serverNonceB64u, {
          protocol_version: 2,
          server_nonce: serverNonceB64u,
          server_time: Date.now(),
          server_x25519_pub: xSrvPubB64u,
        });

        if (curMode === 'hello-tampered') {
          const badFrame = signFrame('HEARTBEAT_RESPONSE', 'bad-nonce', { valid: true }, true);
          sock.write(Buffer.concat([helloBuf, badFrame]));
          return;
        }
        if (curMode === 'hello-fin') {
          sock.cork();
          sock.write(helloBuf);
          sock.end();
          sock.uncork();
          return;
        }

        sock.write(helloBuf);
        if (curMode === 'peer-fin-after-auth') {
          peerFinSock = sock;
        }

        const dec = new FrameDecoder();
        sock.on('data', (chunk) => {
          for (const frame of dec.push(chunk)) {
            if (frame.type === 'AUTH_REQUEST') {
              sock.write(
                signFrame('AUTH_RESPONSE', frame.nonce, {
                  valid: true,
                  code: 'VALID',
                  message: 'OK',
                  lease_id: 'l-fin',
                  lease_token: 't-fin',
                  license_id: 'lic-fin',
                  product_id: 'prod-fin',
                  machine_id: 'm-fin',
                  expires_at: new Date(Date.now() + 60_000).toISOString(),
                  session_encrypted: true,
                }),
              );
            } else if (frame.type === 'DEACTIVATE') {
              sock.write(
                signFrame('DEACTIVATE_RESPONSE', frame.nonce, {
                  deactivated: true,
                }),
              );
              sock.end();
            } else if (frame.type === 'LOGOUT') {
              sock.write(
                signFrame('LOGOUT_RESPONSE', frame.nonce, {
                  logged_out: true,
                }),
              );
              sock.end();
            }
          }
        });
      });

      await new Promise((r) => srv.listen(0, '127.0.0.1', r));
      const port = srv.address().port;

      const makeClient = () =>
        new LicenseTlsClient({
          host: '127.0.0.1',
          port,
          publicKey: edKp.publicKey,
          ca: certPem,
          pinSpkiSha256: certMeta.spkiSha256,
          ioTimeoutMs: 2000,
        });

      try {
        // 1. BUG-10a: Coalesced [SERVER_HELLO + tampered frame] rejects connect() with SignatureVerificationError
        mode = 'hello-tampered';
        const cliTamper = makeClient();
        await assert.rejects(
          () => cliTamper.connect(),
          (err) => err instanceof SignatureVerificationError && err.reason === 'INVALID_SIGNATURE',
        );
        assert.equal(cliTamper.socket, null);

        // 2. BUG-10b: Coalesced [SERVER_HELLO + immediate TCP FIN / close] rejects connect() with ProtocolError('CONNECTION_CLOSED')
        mode = 'hello-fin';
        const cliFinHello = makeClient();
        const origAttachFin = cliFinHello.attachSocketListeners.bind(cliFinHello);
        cliFinHello.attachSocketListeners = (s) => {
          origAttachFin(s);
          // Deterministically coalesce socket close into the exact same turn as SERVER_HELLO arrival
          s.once('data', () => s.destroy());
        };
        await assert.rejects(
          () => cliFinHello.connect(),
          (err) => err instanceof ProtocolError && err.code === 'CONNECTION_CLOSED',
        );
        assert.equal(cliFinHello.socket, null);

        // Also test pre-buffered [SERVER_HELLO + server TCP FIN] arriving before waitForFrame consumes queue
        const cliFinBuffered = makeClient();
        const origWaitFin = cliFinBuffered.waitForFrame.bind(cliFinBuffered);
        cliFinBuffered.waitForFrame = async (...args) => {
          await new Promise((r) => setTimeout(r, 25));
          return origWaitFin(...args);
        };
        await assert.rejects(
          () => cliFinBuffered.connect(),
          (err) => err instanceof ProtocolError && err.code === 'CONNECTION_CLOSED',
        );
        assert.equal(cliFinBuffered.socket, null);

        // 3. BUG-11a: Peer clean TCP FIN on authenticated TLS session zeroes sessionKey & clears authenticated
        mode = 'peer-fin-after-auth';
        peerFinSock = null;
        const cliPeerFin = makeClient();
        await cliPeerFin.connect();
        await cliPeerFin.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) });
        const keyRef = cliPeerFin.sessionKey;
        assert.ok(Buffer.isBuffer(keyRef) && keyRef.byteLength === 32, 'sessionKey is 32B Buffer');
        assert.ok(keyRef.some((b) => b !== 0), 'sessionKey starts non-zero');
        assert.equal(cliPeerFin.authenticated, true);

        const closedPromise = new Promise((resolve) => cliPeerFin.socket.once('close', resolve));
        peerFinSock.end();
        await closedPromise;

        assert.equal(keyRef.every((b) => b === 0), true, 'sessionKey buffer 100% zeroed on peer TCP FIN');
        assert.equal(cliPeerFin.sessionKey, null, 'sessionKey cleared to null on peer TCP FIN');
        assert.equal(cliPeerFin.authenticated, false, 'authenticated cleared to false on peer TCP FIN');
        await assert.rejects(
          () => cliPeerFin.heartbeat(),
          (err) => err instanceof ProtocolError && err.code === 'CONNECTION_CLOSED',
        );

        // 4. BUG-11b: deactivate() + immediate server TCP FIN still resolves cleanly & zeroes sessionKey
        mode = 'normal';
        const cliDeact = makeClient();
        await cliDeact.connect();
        await cliDeact.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) });
        const deactKeyRef = cliDeact.sessionKey;
        const deactRes = await cliDeact.deactivate('test-done');
        assert.equal(deactRes.deactivated, true);
        assert.equal(deactKeyRef.every((b) => b === 0), true);
        assert.equal(cliDeact.sessionKey, null);
        assert.equal(cliDeact.authenticated, false);

        // 5. BUG-11c: logout() + immediate server TCP FIN still resolves cleanly & zeroes sessionKey
        const cliLogout = makeClient();
        await cliLogout.connect();
        await cliLogout.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) });
        const logoutKeyRef = cliLogout.sessionKey;
        const logoutRes = await cliLogout.logout();
        assert.equal(logoutRes.logged_out, true);
        assert.equal(logoutKeyRef.every((b) => b === 0), true);
        assert.equal(cliLogout.sessionKey, null);
        assert.equal(cliLogout.authenticated, false);

        // 6. M5-D07: Throwing 'revoked' listener still zeroes sessionKey & destroys socket via finally
        const cliThrowRev = makeClient();
        await cliThrowRev.connect();
        await cliThrowRev.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) });
        const revKeyRef = cliThrowRev.sessionKey;
        const rawSock = cliThrowRev.socket;
        assert.ok(revKeyRef.some((b) => b !== 0), 'sessionKey starts non-zero before revoked throw');
        cliThrowRev.on('revoked', () => {
          throw new Error('listener-sync-boom');
        });
        const revFrame = signFrame('SESSION_REVOKED', crypto.randomBytes(24).toString('base64url'), {
          code: 'ADMIN_KICK',
          reason: 'Revoked with throwing listener',
        });
        assert.throws(() => rawSock.emit('data', revFrame), /listener-sync-boom/);
        assert.equal(revKeyRef.every((b) => b === 0), true, 'sessionKey zeroed even when revoked listener throws');
        assert.equal(cliThrowRev.sessionKey, null);
        assert.equal(cliThrowRev.authenticated, false);
        assert.equal(cliThrowRev.isRevoked(), true);
        assert.equal(cliThrowRev.socket, null);
        assert.equal(rawSock.destroyed, true);

        // 7. Node SDK ClockGuard sticky tamper check (tampered watermark fails repeatedly & never overwritten)
        const wmPath = path.join(tmpDir, 'tampered-wm.json');
        const badWm = JSON.stringify({ last_utc_ms: 9999999999999, hmac: 'deadbeef' });
        fs.writeFileSync(wmPath, badWm, 'utf8');
        const guard = new ClockGuard({ store: new FileClockStateStore(wmPath, 'salt-sticky'), maxSkewMs: 300_000 });
        assert.throws(() => guard.checkAndAdvanceLocalWallClock(Date.now()), ClockRollbackError);
        assert.throws(() => guard.checkAndAdvanceLocalWallClock(Date.now()), ClockRollbackError);
        assert.throws(() => guard.observeServerTime(Date.now()), ClockRollbackError);
        assert.equal(fs.readFileSync(wmPath, 'utf8'), badWm, 'tampered watermark file untouched on disk');

        // 8. OBS-M5-C4-03: Node SDK ClockGuard rejects non-positive/non-finite timestamps before persistence
        const nonPosWmPath = path.join(tmpDir, 'nonpos-wm.json');
        const nonPosStore = new FileClockStateStore(nonPosWmPath, 'salt-nonpos');
        const nonPosGuard = new ClockGuard({ store: nonPosStore, maxSkewMs: Number.MAX_SAFE_INTEGER });
        for (const badTs of [0, -1, -5000, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
          assert.throws(() => nonPosGuard.observeServerTime(badTs, false), ClockRollbackError);
          assert.throws(() => nonPosGuard.checkAndAdvanceLocalWallClock(badTs), ClockRollbackError);
          assert.throws(() => nonPosStore.saveLastSeenMs(badTs), ClockRollbackError);
        }
        assert.equal(fs.existsSync(nonPosWmPath), false, 'non-positive timestamps never create watermark file');

        const validNow = Date.now();
        nonPosGuard.observeServerTime(validNow, false);
        const goodWmBytes = fs.readFileSync(nonPosWmPath, 'utf8');
        assert.throws(() => nonPosGuard.observeServerTime(0, false), ClockRollbackError);
        assert.throws(() => nonPosGuard.observeServerTime(-1, false), ClockRollbackError);
        assert.throws(() => nonPosGuard.checkAndAdvanceLocalWallClock(0), ClockRollbackError);
        assert.throws(() => nonPosGuard.checkAndAdvanceLocalWallClock(-1), ClockRollbackError);
        assert.equal(fs.readFileSync(nonPosWmPath, 'utf8'), goodWmBytes, 'valid watermark file untouched');

        const reloadedGuard = new ClockGuard({
          store: new FileClockStateStore(nonPosWmPath, 'salt-nonpos'),
          maxSkewMs: 300_000,
        });
        assert.equal(reloadedGuard.getLastSeenMs(), validNow);
        reloadedGuard.checkAndAdvanceLocalWallClock(validNow + 1000);
      } finally {
        srv.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('M5-G01: tears down session and zeroes 32B sessionKey before emitting revoked on HEARTBEAT_RESPONSE { valid: false } (standalone, split TCP, coalesced, heartbeat loop, and throwing listeners)', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-mitm-m5g01-'));
    try {
      const certMeta = JSON.parse(
        execFileSync(
          process.execPath,
          [path.join(REPO_ROOT, 'scripts/generate-certs.mjs'), '--out', tmpDir, '--cn', 'localhost'],
          { encoding: 'utf8' },
        ),
      );
      const certPem = fs.readFileSync(certMeta.certPath);
      const keyPem = fs.readFileSync(certMeta.keyPath);
      const edKp = genEd25519();
      const xSrv = crypto.generateKeyPairSync('x25519');
      const xSrvPubB64u = xSrv.publicKey.export({ type: 'spki', format: 'der' }).subarray(12).toString('base64url');

      let mode = 'hb-false-alone';
      let hbReceivedCount = 0;

      const signFrame = (type, nonce, payload) => {
        const unsigned = {
          type,
          server_time: Date.now(),
          nonce,
          kid: edKp.kid,
          payload,
        };
        const sig = crypto.sign(null, canonicalizeJsonBuffer(unsigned), edKp.privateKey);
        return encodeFrame({ ...unsigned, signature: sig.toString('base64') }, 524_288);
      };

      const srv = tls.createServer({ cert: certPem, key: keyPem, minVersion: 'TLSv1.3' }, (sock) => {
        const curMode = mode;
        const serverNonce = crypto.randomBytes(32);
        const serverNonceB64u = serverNonce.toString('base64url');

        sock.on('error', () => {});
        sock.write(
          signFrame('SERVER_HELLO', serverNonceB64u, {
            protocol_version: 2,
            server_nonce: serverNonceB64u,
            server_time: Date.now(),
            server_x25519_pub: xSrvPubB64u,
          }),
        );

        const dec = new FrameDecoder();
        sock.on('data', (chunk) => {
          for (const frame of dec.push(chunk)) {
            if (frame.type === 'AUTH_REQUEST') {
              sock.write(
                signFrame('AUTH_RESPONSE', frame.nonce, {
                  valid: true,
                  code: 'VALID',
                  message: 'OK',
                  lease_id: 'l-g01',
                  lease_token: 't-g01',
                  license_id: 'lic-g01',
                  product_id: 'prod-g01',
                  machine_id: 'm-g01',
                  expires_at: new Date(Date.now() + 60_000).toISOString(),
                  session_encrypted: true,
                }),
              );
            } else if (frame.type === 'HEARTBEAT') {
              hbReceivedCount++;
              if (curMode === 'hb-false-alone') {
                sock.write(
                  signFrame('HEARTBEAT_RESPONSE', frame.nonce, {
                    valid: false,
                    code: 'LEASE_EXPIRED',
                    message: 'Lease expired on server',
                  }),
                );
              } else if (curMode === 'hb-false-fallback') {
                sock.write(
                  signFrame('HEARTBEAT_RESPONSE', frame.nonce, {
                    valid: false,
                    code: '',
                    message: '',
                  }),
                );
              } else if (curMode === 'hb-false-split-50ms') {
                sock.write(
                  signFrame('HEARTBEAT_RESPONSE', frame.nonce, {
                    valid: false,
                    code: 'MACHINE_DEACTIVATED',
                    message: 'Machine deactivated by admin',
                  }),
                );
                setTimeout(() => {
                  if (!sock.destroyed && sock.writable) {
                    sock.write(
                      signFrame('SESSION_REVOKED', crypto.randomBytes(24).toString('base64url'), {
                        code: 'MACHINE_DEACTIVATED',
                        reason: 'Machine deactivated by admin',
                      }),
                    );
                  }
                }, 50);
              } else if (curMode === 'hb-false-coalesced') {
                const hbBuf = signFrame('HEARTBEAT_RESPONSE', frame.nonce, {
                  valid: false,
                  code: 'BLACKLISTED',
                  message: 'Hardware blacklisted',
                });
                const revBuf = signFrame('SESSION_REVOKED', crypto.randomBytes(24).toString('base64url'), {
                  code: 'BLACKLISTED',
                  reason: 'Hardware blacklisted',
                });
                sock.write(Buffer.concat([hbBuf, revBuf]));
              } else if (curMode === 'hb-pending-then-revoked') {
                // Do not reply to HEARTBEAT; send SESSION_REVOKED asynchronously
                setTimeout(() => {
                  if (!sock.destroyed && sock.writable) {
                    sock.write(
                      signFrame('SESSION_REVOKED', crypto.randomBytes(24).toString('base64url'), {
                        code: 'ADMIN_KICK',
                        reason: 'Kicked while heartbeat in-flight',
                      }),
                    );
                  }
                }, 15);
              }
            }
          }
        });
      });

      await new Promise((r) => srv.listen(0, '127.0.0.1', r));
      const port = srv.address().port;

      const makeClient = () =>
        new LicenseTlsClient({
          host: '127.0.0.1',
          port,
          publicKey: edKp.publicKey,
          ca: certPem,
          pinSpkiSha256: certMeta.spkiSha256,
          ioTimeoutMs: 2000,
        });

      const authClient = async () => {
        const cli = makeClient();
        await cli.connect();
        await cli.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) });
        const keyRef = cli.sessionKey;
        assert.ok(Buffer.isBuffer(keyRef) && keyRef.byteLength === 32);
        assert.ok(keyRef.some((b) => b !== 0));
        return { cli, keyRef };
      };

      try {
        // 1. Standalone HEARTBEAT_RESPONSE { valid: false } (no SESSION_REVOKED)
        mode = 'hb-false-alone';
        hbReceivedCount = 0;
        {
          const { cli, keyRef } = await authClient();
          const revEvents = [];
          cli.on('revoked', (ev) => revEvents.push(ev));
          await assert.rejects(
            () => cli.heartbeat(),
            (err) =>
              err instanceof SessionRevokedError &&
              err.revokeCode === 'LEASE_EXPIRED' &&
              err.reason === 'Lease expired on server',
          );
          assert.equal(cli.isRevoked(), true);
          assert.equal(cli.authenticated, false);
          assert.equal(cli.socket, null);
          assert.equal(cli.sessionKey, null);
          assert.equal(keyRef.every((b) => b === 0), true, '32B sessionKey zeroed');
          assert.equal(revEvents.length, 1);
          assert.equal(revEvents[0].code, 'LEASE_EXPIRED');
          assert.equal(revEvents[0].reason, 'Lease expired on server');
          // Subsequent heartbeat fails immediately without sending another frame
          await assert.rejects(() => cli.heartbeat(), SessionRevokedError);
          assert.equal(hbReceivedCount, 1);
        }

        // 1b. Empty code/message fallback defaults
        mode = 'hb-false-fallback';
        {
          const { cli, keyRef } = await authClient();
          await assert.rejects(
            () => cli.heartbeat(),
            (err) =>
              err instanceof SessionRevokedError &&
              err.revokeCode === 'SESSION_REVOKED' &&
              err.reason === 'Session revoked by server',
          );
          assert.equal(keyRef.every((b) => b === 0), true);
          assert.equal(cli.socket, null);
        }

        // 2. Split TCP: HEARTBEAT_RESPONSE { valid: false } followed 50ms later by SESSION_REVOKED
        mode = 'hb-false-split-50ms';
        {
          const { cli, keyRef } = await authClient();
          let revCount = 0;
          cli.on('revoked', () => revCount++);
          const t0 = Date.now();
          await assert.rejects(
            () => cli.heartbeat(),
            (err) => err instanceof SessionRevokedError && err.revokeCode === 'MACHINE_DEACTIVATED',
          );
          assert.ok(Date.now() - t0 < 45, 'must reject immediately on HEARTBEAT_RESPONSE before 50ms SESSION_REVOKED');
          assert.equal(cli.isRevoked(), true);
          assert.equal(cli.authenticated, false);
          assert.equal(cli.socket, null);
          assert.equal(keyRef.every((b) => b === 0), true);
          await new Promise((r) => setTimeout(r, 90));
          assert.equal(revCount, 1, 'revoked event emitted strictly ONCE across split TCP');
        }

        // 2b. Coalesced [HEARTBEAT_RESPONSE { valid: false } + SESSION_REVOKED] in single TCP write
        mode = 'hb-false-coalesced';
        {
          const { cli, keyRef } = await authClient();
          let revCount = 0;
          cli.on('revoked', () => revCount++);
          await assert.rejects(
            () => cli.heartbeat(),
            (err) => err instanceof SessionRevokedError && err.revokeCode === 'BLACKLISTED',
          );
          assert.equal(revCount, 1, 'revoked event emitted strictly ONCE when coalesced');
          assert.equal(cli.isRevoked(), true);
          assert.equal(cli.authenticated, false);
          assert.equal(cli.socket, null);
          assert.equal(keyRef.every((b) => b === 0), true);
        }

        // 3. startHeartbeatLoop() receiving { valid: false } stops cleanly, routes SessionRevokedError to onError, zeroes key
        mode = 'hb-false-alone';
        hbReceivedCount = 0;
        {
          const { cli, keyRef } = await authClient();
          const loopErrors = [];
          let revCount = 0;
          cli.on('revoked', () => revCount++);
          cli.startHeartbeatLoop({
            intervalMs: 250,
            onError: (err) => loopErrors.push(err),
          });
          await new Promise((r) => setTimeout(r, 650));
          assert.equal(hbReceivedCount, 1, 'loop must stop after first { valid: false } and send no further heartbeats');
          assert.equal(loopErrors.length, 1);
          assert.ok(loopErrors[0] instanceof SessionRevokedError);
          assert.equal(loopErrors[0].revokeCode, 'LEASE_EXPIRED');
          assert.equal(revCount, 1);
          assert.equal(cli.isRevoked(), true);
          assert.equal(cli.authenticated, false);
          assert.equal(cli.socket, null);
          assert.equal(cli.heartbeatTimer, null);
          assert.equal(keyRef.every((b) => b === 0), true);
          // Re-starting loop on already-revoked client must not arm a timer
          cli.startHeartbeatLoop({ intervalMs: 250, onError: () => {} });
          assert.equal(cli.heartbeatTimer, null);
        }

        // 4a. Throwing 'revoked' listener on HEARTBEAT_RESPONSE { valid: false }: teardown completed BEFORE listener runs
        mode = 'hb-false-alone';
        {
          const { cli, keyRef } = await authClient();
          let observedInListener = null;
          cli.on('revoked', () => {
            observedInListener = {
              revoked: cli.isRevoked(),
              authenticated: cli.authenticated,
              socket: cli.socket,
              sessionKey: cli.sessionKey,
              keyZeroed: keyRef.every((b) => b === 0),
              heartbeatTimer: cli.heartbeatTimer,
            };
            throw new Error('hb-revoked-listener-boom');
          });
          await assert.rejects(() => cli.heartbeat(), /hb-revoked-listener-boom/);
          assert.deepEqual(observedInListener, {
            revoked: true,
            authenticated: false,
            socket: null,
            sessionKey: null,
            keyZeroed: true,
            heartbeatTimer: null,
          });
          assert.equal(cli.channelBusyCount, 0, 'runExclusive lock released cleanly after throwing listener');
          await assert.rejects(() => cli.heartbeat(), SessionRevokedError);
        }

        // 4b. Throwing 'revoked' listener on SESSION_REVOKED frame: teardown completed BEFORE listener runs (and in-flight waiter rejects cleanly)
        mode = 'hb-pending-then-revoked';
        {
          const { cli, keyRef } = await authClient();
          const rawSock = cli.socket;
          let observedInListener = null;
          cli.on('revoked', () => {
            observedInListener = {
              revoked: cli.isRevoked(),
              authenticated: cli.authenticated,
              socket: cli.socket,
              sessionKey: cli.sessionKey,
              keyZeroed: keyRef.every((b) => b === 0),
              heartbeatTimer: cli.heartbeatTimer,
            };
            throw new Error('frame-revoked-listener-boom');
          });
          const revFrame = signFrame('SESSION_REVOKED', crypto.randomBytes(24).toString('base64url'), {
            code: 'ADMIN_KICK',
            reason: 'Immediate teardown before emit',
          });
          // Start an in-flight RPC waiter, then deliver SESSION_REVOKED synchronously via socket 'data'
          const inflightHb = cli.heartbeat();
          assert.throws(() => rawSock.emit('data', revFrame), /frame-revoked-listener-boom/);
          assert.deepEqual(observedInListener, {
            revoked: true,
            authenticated: false,
            socket: null,
            sessionKey: null,
            keyZeroed: true,
            heartbeatTimer: null,
          });
          await assert.rejects(
            () => inflightHb,
            (err) => err instanceof SessionRevokedError && err.revokeCode === 'ADMIN_KICK',
          );
          assert.equal(cli.channelBusyCount, 0);
        }

        // 4c. startHeartbeatLoop() with synchronously throwing 'revoked' listener stops cleanly & routes error to onError
        mode = 'hb-false-alone';
        hbReceivedCount = 0;
        {
          const { cli, keyRef } = await authClient();
          const loopErrors = [];
          cli.on('revoked', () => {
            throw new Error('loop-revoked-listener-boom');
          });
          cli.startHeartbeatLoop({
            intervalMs: 250,
            onError: (err) => loopErrors.push(err),
          });
          await new Promise((r) => setTimeout(r, 650));
          assert.equal(hbReceivedCount, 1, 'loop stopped cleanly after throwing revoked listener');
          assert.equal(loopErrors.length, 1);
          assert.match(String(loopErrors[0]), /loop-revoked-listener-boom/);
          assert.equal(cli.heartbeatTimer, null);
          assert.equal(cli.isRevoked(), true);
          assert.equal(cli.authenticated, false);
          assert.equal(cli.socket, null);
          assert.equal(keyRef.every((b) => b === 0), true);
        }
      } finally {
        srv.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('M5-G02: fails closed and zeroes 32B sessionKey on mid-download GCM failure, IO_TIMEOUT, getVariable AEAD/JSON failure, NONCE_MISMATCH, and UNEXPECTED_FRAME while keeping pre-transfer ERROR non-terminal', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-mitm-m5g02-'));
    try {
      const certMeta = JSON.parse(
        execFileSync(
          process.execPath,
          [path.join(REPO_ROOT, 'scripts/generate-certs.mjs'), '--out', tmpDir, '--cn', 'localhost'],
          { encoding: 'utf8' },
        ),
      );
      const certPem = fs.readFileSync(certMeta.certPath);
      const keyPem = fs.readFileSync(certMeta.keyPath);
      const edKp = genEd25519();
      const xSrv = crypto.generateKeyPairSync('x25519');
      const xSrvPubB64u = xSrv.publicKey.export({ type: 'spki', format: 'der' }).subarray(12).toString('base64url');

      let mode = 'dl-bad-gcm-multi';

      const signFrame = (type, nonce, payload) => {
        const unsigned = {
          type,
          server_time: Date.now(),
          nonce,
          kid: edKp.kid,
          payload,
        };
        const sig = crypto.sign(null, canonicalizeJsonBuffer(unsigned), edKp.privateKey);
        return encodeFrame({ ...unsigned, signature: sig.toString('base64') }, 524_288);
      };

      const encryptChunk = (sessionKey, fileid, chunkIndex, totalChunks, plainBuf, corruptTag = false) => {
        const iv = crypto.randomBytes(12);
        const aad = Buffer.from(`${fileid}|${chunkIndex}|${totalChunks}`, 'utf8');
        const cipher = crypto.createCipheriv('aes-256-gcm', sessionKey, iv, { authTagLength: 16 });
        cipher.setAAD(aad);
        const ct = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
        const tag = Buffer.from(cipher.getAuthTag());
        if (corruptTag) tag[0] ^= 0x01;
        return {
          fileid,
          chunk_index: chunkIndex,
          total_chunks: totalChunks,
          iv: iv.toString('base64'),
          auth_tag: tag.toString('base64'),
          ciphertext: ct.toString('base64'),
        };
      };

      const srv = tls.createServer({ cert: certPem, key: keyPem, minVersion: 'TLSv1.3' }, (sock) => {
        const curMode = mode;
        const serverNonce = crypto.randomBytes(32);
        const serverNonceB64u = serverNonce.toString('base64url');
        let sessionKey = null;

        sock.on('error', () => {});
        sock.write(
          signFrame('SERVER_HELLO', serverNonceB64u, {
            protocol_version: 2,
            server_nonce: serverNonceB64u,
            server_time: Date.now(),
            server_x25519_pub: xSrvPubB64u,
          }),
        );

        const dec = new FrameDecoder();
        sock.on('data', (chunk) => {
          for (const frame of dec.push(chunk)) {
            if (frame.type === 'AUTH_REQUEST') {
              const clientNonceRaw = Buffer.from(frame.nonce, 'base64url');
              const shared = computeX25519SharedSecret(xSrv.privateKey, frame.payload.client_x25519_pub);
              sessionKey = deriveV2SessionKey(shared, serverNonce, clientNonceRaw);
              shared.fill(0);
              sock.write(
                signFrame('AUTH_RESPONSE', frame.nonce, {
                  valid: true,
                  code: 'VALID',
                  message: 'OK',
                  lease_id: 'l-g02',
                  lease_token: 't-g02',
                  license_id: 'lic-g02',
                  product_id: 'prod-g02',
                  machine_id: 'm-g02',
                  expires_at: new Date(Date.now() + 60_000).toISOString(),
                  session_encrypted: true,
                }),
              );
            } else if (frame.type === 'DOWNLOAD_REQUEST') {
              if (curMode === 'app-errors') {
                sock.write(
                  signFrame('ERROR', frame.nonce, {
                    code: 'FILE_NOT_FOUND',
                    message: 'No such file',
                  }),
                );
              } else if (curMode === 'dl-unexpected-meta') {
                sock.write(signFrame('HEARTBEAT_RESPONSE', frame.nonce, { valid: true }));
              } else if (curMode === 'dl-bad-gcm-multi') {
                const c0 = Buffer.alloc(4096, 0x41);
                const c1 = Buffer.alloc(4096, 0x42);
                const fullSha = crypto.createHash('sha256').update(c0).update(c1).digest('hex');
                // Stream META + corrupted chunk #0 + valid chunk #1 + DOWNLOAD_COMPLETE back-to-back
                sock.write(
                  Buffer.concat([
                    signFrame('DOWNLOAD_META', frame.nonce, {
                      fileid: 'f-multi',
                      filename: 'multi.bin',
                      file_size: c0.byteLength + c1.byteLength,
                      sha256: fullSha,
                      chunk_size: 4096,
                      total_chunks: 2,
                    }),
                    signFrame('DOWNLOAD_CHUNK', frame.nonce, encryptChunk(sessionKey, 'f-multi', 0, 2, c0, true)),
                    signFrame('DOWNLOAD_CHUNK', frame.nonce, encryptChunk(sessionKey, 'f-multi', 1, 2, c1, false)),
                    signFrame('DOWNLOAD_COMPLETE', frame.nonce, {
                      fileid: 'f-multi',
                      sha256: fullSha,
                      total_bytes: c0.byteLength + c1.byteLength,
                      total_chunks: 2,
                    }),
                  ]),
                );
              }
            } else if (frame.type === 'HEARTBEAT') {
              if (curMode === 'io-timeout-delayed') {
                setTimeout(() => {
                  if (!sock.destroyed && sock.writable) {
                    sock.write(
                      signFrame('HEARTBEAT_RESPONSE', frame.nonce, {
                        valid: true,
                        code: 'VALID',
                      }),
                    );
                  }
                }, 260);
              } else if (curMode === 'hb-nonce-mismatch') {
                sock.write(
                  signFrame('HEARTBEAT_RESPONSE', crypto.randomBytes(32).toString('base64url'), {
                    valid: true,
                    code: 'VALID',
                  }),
                );
              } else if (curMode === 'hb-unexpected-frame') {
                sock.write(signFrame('LOGOUT_RESPONSE', frame.nonce, { logged_out: true }));
              } else {
                sock.write(
                  signFrame('HEARTBEAT_RESPONSE', frame.nonce, {
                    valid: true,
                    code: 'VALID',
                  }),
                );
              }
            } else if (frame.type === 'GET_VARIABLE') {
              if (curMode === 'app-errors') {
                sock.write(
                  signFrame('ERROR', frame.nonce, {
                    code: 'VARIABLE_NOT_FOUND',
                    message: 'Variable not found',
                  }),
                );
              } else if (curMode === 'var-bad-gcm') {
                const aad = `tls-var:prod-g02:l-g02:${frame.seq}`;
                const iv = crypto.randomBytes(12);
                const cipher = crypto.createCipheriv('aes-256-gcm', sessionKey, iv, { authTagLength: 16 });
                cipher.setAAD(Buffer.from(aad, 'utf8'));
                const ct = Buffer.concat([cipher.update(Buffer.from('{"k":"v"}', 'utf8')), cipher.final()]);
                const tag = Buffer.from(cipher.getAuthTag());
                tag[0] ^= 0xff;
                sock.write(
                  signFrame('VARIABLE_RESPONSE', frame.nonce, {
                    encrypted: true,
                    aad,
                    iv: iv.toString('base64'),
                    auth_tag: tag.toString('base64'),
                    ciphertext: ct.toString('base64'),
                  }),
                );
              } else if (curMode === 'var-bad-json') {
                const aad = `tls-var:prod-g02:l-g02:${frame.seq}`;
                const iv = crypto.randomBytes(12);
                const cipher = crypto.createCipheriv('aes-256-gcm', sessionKey, iv, { authTagLength: 16 });
                cipher.setAAD(Buffer.from(aad, 'utf8'));
                const ct = Buffer.concat([cipher.update(Buffer.from('{not-json', 'utf8')), cipher.final()]);
                const tag = cipher.getAuthTag();
                sock.write(
                  signFrame('VARIABLE_RESPONSE', frame.nonce, {
                    encrypted: true,
                    aad,
                    iv: iv.toString('base64'),
                    auth_tag: tag.toString('base64'),
                    ciphertext: ct.toString('base64'),
                  }),
                );
              } else if (curMode === 'var-unexpected-frame') {
                sock.write(signFrame('HEARTBEAT_RESPONSE', frame.nonce, { valid: true }));
              }
            } else if (frame.type === 'OFFLINE_LEASE_REQUEST') {
              sock.write(signFrame('HEARTBEAT_RESPONSE', frame.nonce, { valid: true }));
            } else if (frame.type === 'DEACTIVATE') {
              sock.write(signFrame('HEARTBEAT_RESPONSE', frame.nonce, { valid: true }));
            } else if (frame.type === 'LOGOUT') {
              sock.write(signFrame('HEARTBEAT_RESPONSE', frame.nonce, { valid: true }));
            }
          }
        });
      });

      await new Promise((r) => srv.listen(0, '127.0.0.1', r));
      const port = srv.address().port;

      const makeClient = (ioTimeoutMs = 2000) =>
        new LicenseTlsClient({
          host: '127.0.0.1',
          port,
          publicKey: edKp.publicKey,
          ca: certPem,
          pinSpkiSha256: certMeta.spkiSha256,
          ioTimeoutMs,
        });

      const authClient = async (ioTimeoutMs = 2000) => {
        const cli = makeClient(ioTimeoutMs);
        await cli.connect();
        await cli.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) });
        const keyRef = cli.sessionKey;
        assert.ok(Buffer.isBuffer(keyRef) && keyRef.byteLength === 32);
        assert.ok(keyRef.some((b) => b !== 0));
        return { cli, keyRef };
      };

      const assertTornDown = (cli, keyRef) => {
        assert.equal(cli.socket, null, 'socket destroyed and nulled');
        assert.equal(cli.authenticated, false, 'authenticated cleared');
        assert.equal(cli.sessionKey, null, 'sessionKey nulled');
        assert.equal(keyRef.every((b) => b === 0), true, '32B sessionKey zeroed');
        assert.equal(cli.frameQueue.length, 0, 'frameQueue empty');
      };

      try {
        // 1. Mid-download bad AES-256-GCM tag on chunk #0 while chunk #1 + DOWNLOAD_COMPLETE stream
        mode = 'dl-bad-gcm-multi';
        {
          const { cli, keyRef } = await authClient();
          const dlDir = path.join(tmpDir, 'dl-bad');
          const outPath = path.join(dlDir, 'multi.bin');
          await assert.rejects(() => cli.downloadFile('f-multi', outPath), IntegrityError);
          assert.equal(fs.existsSync(outPath), false);
          assert.deepEqual(fs.existsSync(dlDir) ? fs.readdirSync(dlDir) : [], []);
          assertTornDown(cli, keyRef);
          // Subsequent heartbeat fails cleanly with terminal IntegrityError (NOT NONCE_MISMATCH)
          await assert.rejects(() => cli.heartbeat(), IntegrityError);
        }

        // 2. IO_TIMEOUT on heartbeat() followed by delayed server reply
        mode = 'io-timeout-delayed';
        {
          const { cli, keyRef } = await authClient(150);
          await assert.rejects(
            () => cli.heartbeat(),
            (err) => err instanceof ProtocolError && err.code === 'IO_TIMEOUT',
          );
          await new Promise((r) => setTimeout(r, 200));
          assertTornDown(cli, keyRef);
          // Subsequent heartbeat fails cleanly with terminal IO_TIMEOUT (NOT NONCE_MISMATCH)
          await assert.rejects(
            () => cli.heartbeat(),
            (err) => err instanceof ProtocolError && err.code === 'IO_TIMEOUT',
          );
        }

        // 3. getVariable() bad AES-256-GCM tag -> IntegrityError + full teardown
        mode = 'var-bad-gcm';
        {
          const { cli, keyRef } = await authClient();
          await assert.rejects(() => cli.getVariable('k', { encrypt: true }), IntegrityError);
          assertTornDown(cli, keyRef);
          await assert.rejects(() => cli.heartbeat(), IntegrityError);
        }

        // 3b. getVariable() corrupted decrypted JSON -> full teardown
        mode = 'var-bad-json';
        {
          const { cli, keyRef } = await authClient();
          await assert.rejects(() => cli.getVariable('k', { encrypt: true }), SyntaxError);
          assertTornDown(cli, keyRef);
          await assert.rejects(() => cli.heartbeat(), SyntaxError);
        }

        // 4. NONCE_MISMATCH -> full teardown
        mode = 'hb-nonce-mismatch';
        {
          const { cli, keyRef } = await authClient();
          await assert.rejects(
            () => cli.heartbeat(),
            (err) => err instanceof ProtocolError && err.code === 'NONCE_MISMATCH',
          );
          assertTornDown(cli, keyRef);
          await assert.rejects(
            () => cli.heartbeat(),
            (err) => err instanceof ProtocolError && err.code === 'NONCE_MISMATCH',
          );
        }

        // 5. UNEXPECTED_FRAME across heartbeat, getVariable, downloadFile, borrowOfflineLease, deactivate, logout
        for (const [m, call] of [
          ['hb-unexpected-frame', (c) => c.heartbeat()],
          ['var-unexpected-frame', (c) => c.getVariable('k')],
          ['dl-unexpected-meta', (c) => c.downloadFile('f1', path.join(tmpDir, 'u.bin'))],
          ['borrow-unexpected', (c) => c.borrowOfflineLease({ durationSeconds: 600 })],
          ['deact-unexpected', (c) => c.deactivate()],
          ['logout-unexpected', (c) => c.logout()],
        ]) {
          mode = m;
          const { cli, keyRef } = await authClient();
          await assert.rejects(
            () => call(cli),
            (err) => err instanceof ProtocolError && err.code === 'UNEXPECTED_FRAME',
          );
          assertTornDown(cli, keyRef);
          await assert.rejects(
            () => cli.heartbeat(),
            (err) => err instanceof ProtocolError && err.code === 'UNEXPECTED_FRAME',
          );
        }

        // 6. Clean pre-transfer application ERROR frames in getVariable() and downloadFile() stay NON-TERMINAL
        mode = 'app-errors';
        {
          const { cli, keyRef } = await authClient();
          await assert.rejects(
            () => cli.getVariable('missing'),
            (err) => err instanceof ProtocolError && err.code === 'VARIABLE_NOT_FOUND',
          );
          assert.notEqual(cli.socket, null, 'socket stays open after getVariable ERROR');
          assert.equal(cli.authenticated, true);
          assert.ok(keyRef.some((b) => b !== 0));

          const nonTermOut = path.join(tmpDir, 'missing-dir', 'missing.bin');
          await assert.rejects(
            () => cli.downloadFile('missing-file', nonTermOut),
            (err) => err instanceof ProtocolError && err.code === 'FILE_NOT_FOUND',
          );
          assert.equal(fs.existsSync(path.join(tmpDir, 'missing-dir')), false);
          assert.notEqual(cli.socket, null, 'socket stays open after pre-transfer download ERROR');
          assert.equal(cli.authenticated, true);

          // Subsequent heartbeat succeeds cleanly!
          const hb = await cli.heartbeat();
          assert.equal(hb.valid, true);
          cli.close();
        }
      } finally {
        srv.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('M5-G03: unconditionally rejects server_time <= 0 on TLS and X-Server-Time <= 0 on HTTP with ClockRollbackError even without ClockGuard and with huge clockSkewMs', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-mitm-m5g03-'));
    try {
      const certMeta = JSON.parse(
        execFileSync(
          process.execPath,
          [path.join(REPO_ROOT, 'scripts/generate-certs.mjs'), '--out', tmpDir, '--cn', 'localhost'],
          { encoding: 'utf8' },
        ),
      );
      const certPem = fs.readFileSync(certMeta.certPath);
      const keyPem = fs.readFileSync(certMeta.keyPath);
      const edKp = genEd25519();
      const xSrv = crypto.generateKeyPairSync('x25519');
      const xSrvPubB64u = xSrv.publicKey.export({ type: 'spki', format: 'der' }).subarray(12).toString('base64url');

      // 1. TLS: server_time: 0 and -5 (both on SERVER_HELLO and post-auth HEARTBEAT_RESPONSE)
      let tlsServerTime = 0;
      let tlsStage = 'hello';

      const signTlsFrame = (type, nonce, payload, serverTime) => {
        const unsigned = {
          type,
          server_time: serverTime,
          nonce,
          kid: edKp.kid,
          payload,
        };
        const sig = crypto.sign(null, canonicalizeJsonBuffer(unsigned), edKp.privateKey);
        return encodeFrame({ ...unsigned, signature: sig.toString('base64') }, 524_288);
      };

      const tlsSrv = tls.createServer({ cert: certPem, key: keyPem, minVersion: 'TLSv1.3' }, (sock) => {
        const curStage = tlsStage;
        const curTs = tlsServerTime;
        const serverNonce = crypto.randomBytes(32).toString('base64url');
        sock.on('error', () => {});
        sock.write(
          signTlsFrame(
            'SERVER_HELLO',
            serverNonce,
            {
              protocol_version: 2,
              server_nonce: serverNonce,
              server_time: curStage === 'hello' ? curTs : Date.now(),
              server_x25519_pub: xSrvPubB64u,
            },
            curStage === 'hello' ? curTs : Date.now(),
          ),
        );
        const dec = new FrameDecoder();
        sock.on('data', (chunk) => {
          for (const frame of dec.push(chunk)) {
            if (frame.type === 'AUTH_REQUEST') {
              sock.write(
                signTlsFrame(
                  'AUTH_RESPONSE',
                  frame.nonce,
                  {
                    valid: true,
                    code: 'VALID',
                    message: 'OK',
                    lease_id: 'l-g03',
                    lease_token: 't-g03',
                    license_id: 'lic-g03',
                    product_id: 'prod-g03',
                    machine_id: 'm-g03',
                    expires_at: new Date(Date.now() + 60_000).toISOString(),
                    session_encrypted: true,
                  },
                  Date.now(),
                ),
              );
            } else if (frame.type === 'HEARTBEAT') {
              sock.write(
                signTlsFrame(
                  'HEARTBEAT_RESPONSE',
                  frame.nonce,
                  { valid: true, code: 'VALID' },
                  curTs,
                ),
              );
            }
          }
        });
      });

      await new Promise((r) => tlsSrv.listen(0, '127.0.0.1', r));
      const tlsPort = tlsSrv.address().port;

      // 2. HTTP: X-Server-Time: 0 and -5 (plus malformed non-integer check)
      let httpServerTime = 0;
      let httpRawOverride = null;

      const httpSrv = http.createServer((req, res) => {
        req.resume();
        req.on('end', () => {
          const nonce = String(req.headers['x-request-nonce'] ?? 'none');
          const payload = {
            success: true,
            valid: true,
            code: 'VALID',
            message: 'OK',
            serverTime: httpServerTime,
            nonce,
            data: null,
          };
          const raw = Buffer.from(JSON.stringify(payload), 'utf8');
          const headers = signHttp(req, 200, raw, edKp, { serverTimeMs: httpServerTime });
          if (httpRawOverride !== null) {
            headers['X-Server-Time'] = httpRawOverride;
          }
          res.writeHead(200, headers);
          res.end(raw);
        });
      });

      await new Promise((r) => httpSrv.listen(0, '127.0.0.1', r));
      const httpPort = httpSrv.address().port;

      try {
        // TLS SERVER_HELLO with server_time: 0 and -5 (NO clockGuard, huge clockSkewMs: 1e18)
        tlsStage = 'hello';
        for (const badTs of [0, -5]) {
          tlsServerTime = badTs;
          const cli = new LicenseTlsClient({
            host: '127.0.0.1',
            port: tlsPort,
            publicKey: edKp.publicKey,
            ca: certPem,
            pinSpkiSha256: certMeta.spkiSha256,
            clockSkewMs: 1e18,
          });
          await assert.rejects(() => cli.connect(), ClockRollbackError);
          assert.equal(cli.socket, null);
        }

        // TLS post-auth HEARTBEAT_RESPONSE with server_time: 0 -> ClockRollbackError + key zeroed + closed
        tlsStage = 'heartbeat';
        tlsServerTime = 0;
        {
          const cli = new LicenseTlsClient({
            host: '127.0.0.1',
            port: tlsPort,
            publicKey: edKp.publicKey,
            ca: certPem,
            pinSpkiSha256: certMeta.spkiSha256,
            clockSkewMs: 1e18,
          });
          await cli.connect();
          await cli.authenticate({ product: 'demo', licenseKey: 'k', fingerprint: 'a'.repeat(64) });
          const keyRef = cli.sessionKey;
          assert.ok(keyRef.some((b) => b !== 0));
          await assert.rejects(() => cli.heartbeat(), ClockRollbackError);
          assert.equal(cli.socket, null);
          assert.equal(cli.authenticated, false);
          assert.equal(keyRef.every((b) => b === 0), true);
        }

        // HTTP X-Server-Time: 0 and -5 (NO clockGuard, huge clockSkewMs: 1e18)
        const httpClient = new LicenseHttpClient({
          baseUrl: `http://127.0.0.1:${httpPort}`,
          publicKey: edKp.publicKey,
          autoFetchJwks: false,
          clockSkewMs: 1e18,
        });
        for (const badTs of [0, -5]) {
          httpServerTime = badTs;
          httpRawOverride = null;
          await assert.rejects(
            () => httpClient.validate({ product: 'p', licenseKey: 'k' }),
            ClockRollbackError,
          );
        }

        // HTTP malformed non-integer X-Server-Time still rejects as MALFORMED_SIGNATURE_HEADER
        httpServerTime = Date.now();
        httpRawOverride = 'not-a-number';
        await assert.rejects(
          () => httpClient.validate({ product: 'p', licenseKey: 'k' }),
          (err) => err instanceof SignatureVerificationError && err.reason === 'MALFORMED_SIGNATURE_HEADER',
        );
      } finally {
        tlsSrv.close();
        httpSrv.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
