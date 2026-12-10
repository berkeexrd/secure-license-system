import { createHash, generateKeyPairSync, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import tls from 'node:tls';
import {
  canonicalJson,
  computeJwkThumbprint,
  constantTimeEqual,
  decryptTlsChunk,
  deriveTlsSessionKey,
  jwkToEd25519PublicKey,
  randomNonce,
} from './crypto.mjs';

const DEFAULT_MAX_FRAME_BYTES = 524_288;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function lookupPubKey(jwks, kid) {
  const keys = Array.isArray(jwks) ? jwks : jwks?.keys;
  if (!Array.isArray(keys) || keys.length === 0) {
    throw new Error('JWKS contains no keys for TLS frame verification.');
  }
  const jwk = keys.find((entry) => entry && entry.kid === kid);
  if (!jwk) {
    throw new Error(`TLS frame kid "${kid}" not found in JWKS.`);
  }
  if (jwk.status === 'revoked') {
    throw new Error(`TLS frame kid "${kid}" is revoked in JWKS.`);
  }
  const thumb = computeJwkThumbprint(jwk);
  if (!constantTimeEqual(thumb, jwk.kid)) {
    throw new Error(`TLS JWK kid "${jwk.kid}" failed RFC 7638 thumbprint check.`);
  }
  return jwkToEd25519PublicKey(jwk);
}

/**
 * Encode a Protocol v2 message as `uint32be(byteLength) + UTF-8 JSON`.
 *
 * @param {object|string} obj
 * @returns {Buffer}
 */
export function encodeFrame(obj) {
  const jsonText = typeof obj === 'string' ? obj : JSON.stringify(obj);
  const body = Buffer.from(jsonText, 'utf8');
  if (body.byteLength === 0) {
    throw new RangeError('Cannot encode empty TLS frame body.');
  }
  if (body.byteLength > 0xffffffff) {
    throw new RangeError(`TLS frame body exceeds uint32 maximum (${body.byteLength} bytes).`);
  }
  const header = Buffer.allocUnsafe(4);
  header.writeUInt32BE(body.byteLength, 0);
  return Buffer.concat([header, body]);
}

/**
 * Incremental uint32be length-prefixed JSON frame decoder safely handling
 * arbitrary 1-byte split chunks, multi-frame coalesced packets, and strict size bounds.
 */
export class FrameDecoder {
  constructor({ maxFrameBytes = DEFAULT_MAX_FRAME_BYTES } = {}) {
    if (!Number.isInteger(maxFrameBytes) || maxFrameBytes <= 0) {
      throw new RangeError(`maxFrameBytes must be a positive integer (got ${maxFrameBytes}).`);
    }
    this.maxFrameBytes = maxFrameBytes;
    this._buffer = Buffer.alloc(0);
  }

  get bufferedBytes() {
    return this._buffer.byteLength;
  }

  reset() {
    this._buffer = Buffer.alloc(0);
  }

  /**
   * Append a chunk of bytes and return all complete decoded JSON frames.
   *
   * @param {Buffer|Uint8Array} chunk
   * @returns {Array<any>}
   */
  push(chunk) {
    if (!chunk || chunk.length === 0) return [];
    const bufChunk = Buffer.isBuffer(chunk)
      ? chunk
      : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);

    this._buffer =
      this._buffer.byteLength === 0
        ? Buffer.from(bufChunk)
        : Buffer.concat([this._buffer, bufChunk]);
    const frames = [];

    while (this._buffer.byteLength >= 4) {
      const frameLen = this._buffer.readUInt32BE(0);
      if (frameLen === 0) {
        this._buffer = Buffer.alloc(0);
        throw new RangeError('Invalid TLS Protocol v2 frame: length must be > 0.');
      }
      if (frameLen > this.maxFrameBytes) {
        this._buffer = Buffer.alloc(0);
        throw new RangeError(
          `TLS Protocol v2 frame length ${frameLen} exceeds maxFrameBytes (${this.maxFrameBytes}).`,
        );
      }
      if (this._buffer.byteLength < 4 + frameLen) {
        break;
      }

      const payloadBytes = this._buffer.subarray(4, 4 + frameLen);
      const remaining = this._buffer.byteLength - (4 + frameLen);
      this._buffer = remaining === 0 ? Buffer.alloc(0) : Buffer.from(this._buffer.subarray(4 + frameLen));

      let jsonText;
      try {
        jsonText = UTF8_FATAL_DECODER.decode(payloadBytes);
      } catch (err) {
        throw new SyntaxError(`Invalid UTF-8 in TLS Protocol v2 frame: ${err.message}`);
      }

      let parsed;
      try {
        parsed = JSON.parse(jsonText);
      } catch (err) {
        throw new SyntaxError(`Invalid JSON in TLS Protocol v2 frame: ${err.message}`);
      }
      frames.push(parsed);
    }

    return frames;
  }
}

/**
 * TLS 1.3 Protocol v2 framed socket client supporting SPKI pinning, Ed25519 verification
 * of `SERVER_HELLO` and server frames, X25519+HKDF session key derivation,
 * AES-256-GCM chunked file download with AAD & SHA-256 checks, and live `SESSION_REVOKED` waits.
 */
export class TlsLicenseClient {
  constructor({ jwks = null, allowSkewMs = 300_000, maxFrameBytes = DEFAULT_MAX_FRAME_BYTES } = {}) {
    this.jwks = jwks;
    this.allowSkewMs = allowSkewMs;
    this.maxFrameBytes = maxFrameBytes;

    this.socket = null;
    this.decoder = new FrameDecoder({ maxFrameBytes });
    this.protocol = null;
    this.cipher = null;
    this.peerSpkiSha256 = null;

    this.hello = null;
    this.serverNonceRaw = null;
    this.serverX25519PubRaw = null;
    this.sessionKey = null;
    this.leaseToken = null;

    this._seq = 0;
    this._frameQueue = [];
    this._waiters = [];
    this._closed = false;
    this._fatalError = null;
  }

  _failPending(err) {
    if (!this._fatalError) this._fatalError = err;
    while (this._waiters.length > 0) {
      const waiter = this._waiters.shift();
      clearTimeout(waiter.timer);
      waiter.reject(err);
    }
  }

  _enqueueFrame(frame) {
    if (this._waiters.length > 0) {
      const waiter = this._waiters.shift();
      clearTimeout(waiter.timer);
      waiter.resolve(frame);
    } else {
      this._frameQueue.push(frame);
    }
  }

  _verifyServerFrame(frame, { required = true } = {}) {
    if (!frame || typeof frame !== 'object') {
      throw new Error('Server frame must be a JSON object.');
    }
    if (!frame.signature) {
      if (required) {
        throw new Error(`Missing Ed25519 signature on server frame "${frame.type}".`);
      }
      return false;
    }
    if (!this.jwks) {
      throw new Error(`Cannot verify Ed25519 signature on "${frame.type}" without JWKS.`);
    }
    if (typeof frame.kid !== 'string' || frame.kid.length === 0) {
      throw new Error(`Missing kid on signed server frame "${frame.type}".`);
    }
    if (typeof frame.signature !== 'string' || !STRICT_BASE64_RE.test(frame.signature)) {
      throw new Error(`Malformed base64 signature on server frame "${frame.type}".`);
    }

    const sigBytes = Buffer.from(frame.signature, 'base64');
    if (sigBytes.length !== 64 || sigBytes.toString('base64') !== frame.signature) {
      throw new Error(`Invalid 64-byte Ed25519 signature on server frame "${frame.type}".`);
    }

    const pubKey = lookupPubKey(this.jwks, frame.kid);
    const { signature: _sig, ...unsigned } = frame;
    const canonical = canonicalJson(unsigned);
    const ok = verify(null, Buffer.from(canonical, 'utf8'), pubKey, sigBytes);
    if (!ok) {
      throw new Error(
        `Ed25519 signature verification failed on TLS server frame "${frame.type}" (kid="${frame.kid}").`,
      );
    }
    return true;
  }

  /**
   * Connect to the TLS Protocol v2 socket server, enforce optional SPKI pinning,
   * read and Ed25519-verify `SERVER_HELLO`, and return the hello frame.
   */
  async connect({
    host = '127.0.0.1',
    port,
    caCertPath,
    ca,
    rejectUnauthorized = true,
    minVersion,
    maxVersion,
    pinSpki,
    servername,
    jwks,
    verifyHello = true,
    timeoutMs = 5000,
  } = {}) {
    if (jwks) this.jwks = jwks;
    if (!port) throw new TypeError('TlsLicenseClient.connect requires a port.');

    this.decoder.reset();
    this._seq = 0;
    this._frameQueue = [];
    this._waiters = [];
    this._closed = false;
    this._fatalError = null;
    this.hello = null;
    this.sessionKey = null;
    this.leaseToken = null;

    const tlsOpts = {
      host,
      port,
      rejectUnauthorized,
      ...(caCertPath ? { ca: readFileSync(caCertPath) } : ca ? { ca } : {}),
      ...(minVersion ? { minVersion } : {}),
      ...(maxVersion ? { maxVersion } : {}),
      ...(servername ? { servername } : {}),
    };

    const socket = tls.connect(tlsOpts);
    this.socket = socket;

    // Attach data/error/close listeners immediately so SERVER_HELLO bytes arriving on handshake never race
    socket.on('data', (chunk) => {
      try {
        const frames = this.decoder.push(chunk);
        for (const frame of frames) {
          this._enqueueFrame(frame);
        }
      } catch (err) {
        this._failPending(err);
        socket.destroy();
      }
    });

    socket.on('error', (err) => {
      this._failPending(err);
    });

    socket.on('close', () => {
      this._closed = true;
      this._failPending(new Error('TLS socket closed.'));
    });

    try {
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          socket.destroy();
          reject(new Error(`Timed out after ${timeoutMs}ms connecting to TLS ${host}:${port}.`));
        }, timeoutMs);
        timer.unref();

        const onSecureConnect = () => {
          clearTimeout(timer);
          socket.removeListener('error', onError);
          resolve();
        };
        const onError = (err) => {
          clearTimeout(timer);
          socket.removeListener('secureConnect', onSecureConnect);
          reject(err);
        };
        socket.once('secureConnect', onSecureConnect);
        socket.once('error', onError);
      });

      this.protocol = socket.getProtocol();
      this.cipher = socket.getCipher();

      const peer = socket.getPeerCertificate(true);
      if (peer && peer.raw) {
        const x509 = new X509Certificate(peer.raw);
        const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
        this.peerSpkiSha256 = createHash('sha256').update(spkiDer).digest('hex').toLowerCase();
      }

      if (pinSpki) {
        if (!this.peerSpkiSha256) {
          throw new Error('Peer X.509 certificate raw bytes unavailable for SPKI pinning.');
        }
        const expected = String(pinSpki).trim().toLowerCase();
        if (!constantTimeEqual(this.peerSpkiSha256, expected)) {
          throw new Error(`TLS SPKI pin mismatch: expected ${expected}, got ${this.peerSpkiSha256}.`);
        }
      }

      const hello = await this.nextFrame(timeoutMs);
      if (hello.type !== 'SERVER_HELLO') {
        throw new Error(`Expected initial SERVER_HELLO frame, received "${hello.type}".`);
      }

      const helloData = hello.payload && typeof hello.payload === 'object' ? hello.payload : hello;
      const protocolVersion = helloData.protocol_version ?? hello.protocol_version;
      if (protocolVersion !== 2) {
        throw new Error(`Unsupported SERVER_HELLO protocol_version: ${protocolVersion} (expected 2).`);
      }

      const serverNonceStr = helloData.server_nonce ?? hello.server_nonce;
      const serverPubStr = helloData.server_x25519_pub ?? hello.server_x25519_pub;
      const serverTime = hello.server_time ?? helloData.server_time;

      if (typeof serverNonceStr !== 'string' || typeof serverPubStr !== 'string') {
        throw new Error('SERVER_HELLO missing server_nonce or server_x25519_pub.');
      }

      const serverNonceRaw = Buffer.from(serverNonceStr, 'base64url');
      const serverX25519PubRaw = Buffer.from(serverPubStr, 'base64url');
      if (serverNonceRaw.length !== 32) {
        throw new Error(`SERVER_HELLO server_nonce must decode to 32 bytes (got ${serverNonceRaw.length}).`);
      }
      if (serverX25519PubRaw.length !== 32) {
        throw new Error(
          `SERVER_HELLO server_x25519_pub must decode to 32 bytes (got ${serverX25519PubRaw.length}).`,
        );
      }

      if (typeof serverTime === 'number' && !(Math.abs(Date.now() - serverTime) <= this.allowSkewMs)) {
        throw new Error(`SERVER_HELLO server_time ${serverTime} exceeds allowed clock skew ±${this.allowSkewMs}ms.`);
      }

      if (verifyHello && this.jwks) {
        this._verifyServerFrame(hello, { required: true });
      }

      this.hello = hello;
      this.serverNonceRaw = serverNonceRaw;
      this.serverX25519PubRaw = serverX25519PubRaw;
      return hello;
    } catch (err) {
      await this.close();
      throw err;
    }
  }

  async _writeBuffer(buf) {
    if (!this.socket || this.socket.destroyed) {
      throw new Error('Cannot write to closed TLS socket.');
    }
    await new Promise((resolve, reject) => {
      this.socket.write(buf, (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }

  /**
   * Send a framed Protocol v2 message. Optionally splits writes into `splitBytes`-sized
   * chunks across event-loop ticks to verify split TCP framing.
   */
  async sendFrame(type, payload = {}, { seq, timestamp, nonce, splitBytes } = {}) {
    const effectiveSeq = seq !== undefined ? seq : ++this._seq;
    const frame = {
      type,
      seq: effectiveSeq,
      timestamp: timestamp !== undefined ? timestamp : Date.now(),
      nonce: nonce !== undefined ? nonce : randomNonce(32),
      payload,
    };
    const encoded = encodeFrame(frame);

    if (splitBytes && splitBytes > 0 && splitBytes < encoded.byteLength) {
      for (let offset = 0; offset < encoded.byteLength; offset += splitBytes) {
        const slice = encoded.subarray(offset, Math.min(offset + splitBytes, encoded.byteLength));
        await this._writeBuffer(slice);
        await new Promise((resolve) => setImmediate(resolve));
      }
    } else {
      await this._writeBuffer(encoded);
    }

    return frame;
  }

  /**
   * Send raw bytes directly over the TLS stream (for oversized/coalesced framing tests).
   *
   * @param {Buffer|Uint8Array} buf
   */
  async sendRawBytes(buf) {
    const raw = Buffer.isBuffer(buf) ? buf : Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
    await this._writeBuffer(raw);
  }

  /**
   * Await the next decoded server frame.
   *
   * @param {number} [timeoutMs=5000]
   * @returns {Promise<any>}
   */
  nextFrame(timeoutMs = 5000) {
    if (this._frameQueue.length > 0) {
      return Promise.resolve(this._frameQueue.shift());
    }
    if (this._fatalError) {
      return Promise.reject(this._fatalError);
    }
    if (this._closed) {
      return Promise.reject(new Error('TLS socket closed before next frame arrived.'));
    }

    return new Promise((resolve, reject) => {
      const waiter = {
        resolve,
        reject,
        timer: setTimeout(() => {
          const idx = this._waiters.indexOf(waiter);
          if (idx !== -1) this._waiters.splice(idx, 1);
          reject(new Error(`Timed out after ${timeoutMs}ms waiting for next TLS frame.`));
        }, timeoutMs),
      };
      waiter.timer.unref();
      this._waiters.push(waiter);
    });
  }

  /**
   * Generate ephemeral X25519 keypair, send `AUTH_REQUEST`, derive `sessionKey` via HKDF-SHA256,
   * and verify the returned `AUTH_RESPONSE` Ed25519 signature.
   */
  async auth({
    product,
    licenseKey,
    username,
    password,
    fingerprint,
    components,
    clientVersion,
    verifySig = true,
    timeoutMs = 5000,
    extraPayload = {},
  } = {}) {
    if (!this.serverNonceRaw || !this.serverX25519PubRaw) {
      throw new Error('Cannot call auth() before connect() completes SERVER_HELLO.');
    }

    const { publicKey, privateKey } = generateKeyPairSync('x25519');
    const rawClientPub32 = publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
    const clientPubB64Url = rawClientPub32.toString('base64url');
    const clientNonceB64Url = randomNonce(32);
    const clientNonceRaw = Buffer.from(clientNonceB64Url, 'base64url');

    const payload = {
      ...(product !== undefined ? { product } : {}),
      ...(licenseKey !== undefined ? { license_key: licenseKey } : {}),
      ...(username !== undefined ? { username } : {}),
      ...(password !== undefined ? { password } : {}),
      ...(fingerprint !== undefined ? { fingerprint } : {}),
      ...(components !== undefined ? { components } : {}),
      ...(clientVersion !== undefined ? { client_version: clientVersion } : {}),
      client_x25519_pub: clientPubB64Url,
      ...extraPayload,
    };

    await this.sendFrame('AUTH_REQUEST', payload, { nonce: clientNonceB64Url });

    this.sessionKey = deriveTlsSessionKey({
      privateKey,
      peerPublicKeyRaw32: this.serverX25519PubRaw,
      serverNonceRaw: this.serverNonceRaw,
      clientNonceRaw,
    });

    const response = await this.nextFrame(timeoutMs);
    if (verifySig && this.jwks) {
      this._verifyServerFrame(response, { required: true });
    }
    const respPayload = response.payload || {};
    if (respPayload.lease_token || respPayload.leaseToken) {
      this.leaseToken = respPayload.lease_token ?? respPayload.leaseToken;
    }
    return response;
  }

  async heartbeat(payload = {}, { verifySig = true, timeoutMs = 5000 } = {}) {
    await this.sendFrame('HEARTBEAT', payload);
    const res = await this.nextFrame(timeoutMs);
    if (verifySig && this.jwks) {
      this._verifyServerFrame(res, { required: true });
    }
    return res;
  }

  async getVariable(key, { verifySig = true, timeoutMs = 5000 } = {}) {
    await this.sendFrame('GET_VARIABLE', { key });
    const res = await this.nextFrame(timeoutMs);
    if (verifySig && this.jwks) {
      this._verifyServerFrame(res, { required: true });
    }
    return res;
  }

  /**
   * Request a file over Protocol v2, decrypt every `DOWNLOAD_CHUNK` via AES-256-GCM with AAD,
   * verify signed `DOWNLOAD_COMPLETE` SHA-256 and `total_bytes`, and return assembled buffer.
   */
  async downloadFile(fileid, { chunkSize, verifySig = true, timeoutMs = 30_000 } = {}) {
    if (!this.sessionKey) {
      throw new Error('Cannot downloadFile() before sessionKey is derived via auth().');
    }

    const reqPayload = {
      fileid,
      ...(chunkSize !== undefined ? { chunk_size: chunkSize } : {}),
    };
    await this.sendFrame('DOWNLOAD_REQUEST', reqPayload);

    const deadline = Date.now() + timeoutMs;
    let meta = null;
    let complete = null;
    const chunksByIndex = new Map();

    while (!complete) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(`Timed out after ${timeoutMs}ms downloading file "${fileid}" over TLS.`);
      }
      const frame = await this.nextFrame(remaining);

      if (frame.type === 'ERROR' || frame.type === 'SESSION_REVOKED') {
        if (verifySig && this.jwks && frame.signature) {
          this._verifyServerFrame(frame, { required: false });
        }
        const err = new Error(
          `TLS downloadFile("${fileid}") aborted by ${frame.type}: ${JSON.stringify(frame.payload || {})}`,
        );
        err.frame = frame;
        throw err;
      }

      if (frame.type === 'DOWNLOAD_META') {
        if (verifySig && this.jwks) {
          this._verifyServerFrame(frame, { required: true });
        }
        meta = frame;
      } else if (frame.type === 'DOWNLOAD_CHUNK') {
        if (verifySig && this.jwks && frame.signature) {
          this._verifyServerFrame(frame, { required: false });
        }
        const p = frame.payload || frame;
        const chunkIndex = p.chunk_index ?? p.chunkIndex;
        const totalChunks = p.total_chunks ?? p.totalChunks ?? meta?.payload?.total_chunks ?? meta?.payload?.totalChunks;
        const chunkFileId = p.fileid ?? fileid;
        const ciphertextB64 = p.ciphertext ?? p.data ?? '';

        const plain = decryptTlsChunk({
          sessionKey: this.sessionKey,
          fileid: chunkFileId,
          chunkIndex,
          totalChunks,
          ciphertextB64,
          ivB64: p.iv,
          tagB64: p.tag,
        });
        chunksByIndex.set(chunkIndex, plain);
      } else if (frame.type === 'DOWNLOAD_COMPLETE') {
        if (verifySig && this.jwks) {
          this._verifyServerFrame(frame, { required: true });
        }
        complete = frame;
      } else {
        throw new Error(`Unexpected frame type "${frame.type}" during TLS downloadFile("${fileid}").`);
      }
    }

    const sortedIndices = [...chunksByIndex.keys()].sort((a, b) => a - b);
    const buffer = Buffer.concat(sortedIndices.map((idx) => chunksByIndex.get(idx)));
    const sha256 = createHash('sha256').update(buffer).digest('hex').toLowerCase();

    const completePayload = complete.payload || complete;
    const expectedTotalBytes = completePayload.total_bytes ?? completePayload.totalBytes;
    const expectedSha256 = completePayload.sha256;

    if (expectedTotalBytes !== undefined && buffer.byteLength !== expectedTotalBytes) {
      throw new Error(
        `TLS download total_bytes mismatch for "${fileid}": expected ${expectedTotalBytes}, got ${buffer.byteLength}.`,
      );
    }
    if (typeof expectedSha256 !== 'string' || !constantTimeEqual(sha256, expectedSha256.toLowerCase())) {
      throw new Error(
        `TLS download SHA-256 mismatch for "${fileid}": expected ${expectedSha256}, got ${sha256}.`,
      );
    }

    return { meta, complete, buffer, sha256 };
  }

  async deactivate(payload = {}, { verifySig = true, timeoutMs = 5000 } = {}) {
    await this.sendFrame('DEACTIVATE', payload);
    const res = await this.nextFrame(timeoutMs);
    if (verifySig && this.jwks) {
      this._verifyServerFrame(res, { required: true });
    }
    return res;
  }

  async logout({ verifySig = true, timeoutMs = 5000 } = {}) {
    await this.sendFrame('LOGOUT', {});
    const res = await this.nextFrame(timeoutMs);
    if (verifySig && this.jwks) {
      this._verifyServerFrame(res, { required: true });
    }
    return res;
  }

  async waitForRevoked(timeoutMs = 2000, { verifySig = true } = {}) {
    const deadline = Date.now() + timeoutMs;
    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(`Timed out after ${timeoutMs}ms waiting for SESSION_REVOKED frame.`);
      }
      const frame = await this.nextFrame(remaining);
      if (frame.type === 'SESSION_REVOKED') {
        if (verifySig && this.jwks) {
          this._verifyServerFrame(frame, { required: true });
        }
        return frame;
      }
    }
  }

  async close() {
    this._closed = true;
    const sock = this.socket;
    this.socket = null;
    if (!sock) return;

    while (this._waiters.length > 0) {
      const waiter = this._waiters.shift();
      clearTimeout(waiter.timer);
      waiter.reject(new Error('TLS client closed.'));
    }

    if (sock.destroyed) return;
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        sock.destroy();
        resolve();
      }, 1000);
      timer.unref();
      sock.once('close', () => {
        clearTimeout(timer);
        resolve();
      });
      sock.end();
      sock.destroy();
    });
  }
}
