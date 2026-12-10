import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import tls from 'node:tls';
import { canonicalizeJsonBuffer } from './canonical-json.js';
import type { ClockGuard } from './clock-guard.js';
import {
  computeX25519SharedSecret,
  decodeCanonicalBase64Strict,
  decodeCanonicalBase64UrlStrict,
  decodeStrictEd25519SignatureBase64,
  decryptAes256Gcm,
  deriveV2SessionKey,
  ed25519Verify,
  generateX25519KeyPair,
  safeEqual,
  sha256Hex,
  x25519PublicKeyFromB64Url,
} from './crypto.js';
import {
  ClockRollbackError,
  IntegrityError,
  ProtocolError,
  SessionRevokedError,
  SignatureVerificationError,
  TlsPinMismatchError,
} from './errors.js';
import { encodeFrame, FrameDecoder, MAX_INCOMING_FRAME_BYTES } from './framing.js';
import { Ed25519KeyRing } from './key-ring.js';
import type {
  LicenseTlsClientOptions,
  OfflineCertAlg,
  TlsAuthRequestOptions,
  TlsAuthResponsePayload,
  TlsDownloadResult,
} from './types.js';

const AEAD_TLS12_CIPHERS = [
  'ECDHE-ECDSA-AES256-GCM-SHA384',
  'ECDHE-RSA-AES256-GCM-SHA384',
  'ECDHE-ECDSA-CHACHA20-POLY1305',
  'ECDHE-RSA-CHACHA20-POLY1305',
  'ECDHE-ECDSA-AES128-GCM-SHA256',
  'ECDHE-RSA-AES128-GCM-SHA256',
  '!aNULL',
  '!eNULL',
  '!CBC',
  '!RC4',
  '!3DES',
  '!MD5',
  '!SHA1',
].join(':');

const AEAD_TLS13_CIPHERSUITES = [
  'TLS_AES_256_GCM_SHA384',
  'TLS_CHACHA20_POLY1305_SHA256',
  'TLS_AES_128_GCM_SHA256',
].join(':');

interface VerifiedServerFrame {
  type: string;
  server_time: number;
  nonce: string;
  kid: string;
  payload: Record<string, unknown>;
}

interface PendingWaiter {
  expectedNonce: string | null;
  allowServerHello: boolean;
  resolve: (frame: VerifiedServerFrame) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

function parseTrustedPemCerts(
  ca: string | Buffer | Array<string | Buffer> | undefined,
): crypto.X509Certificate[] {
  if (!ca) return [];
  const items = Array.isArray(ca) ? ca : [ca];
  const certs: crypto.X509Certificate[] = [];
  const pemRegex = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
  for (const item of items) {
    const str = Buffer.isBuffer(item) ? item.toString('utf8') : item;
    const matches = str.match(pemRegex);
    if (matches) {
      for (const block of matches) {
        try {
          certs.push(new crypto.X509Certificate(block));
        } catch {
          // ignore malformed block
        }
      }
    }
  }
  return certs;
}

function checkCertMatchesHost(x509: crypto.X509Certificate, host: string): boolean {
  if (net.isIP(host) !== 0) {
    return x509.checkIP(host) !== undefined;
  }
  return x509.checkHost(host) !== undefined;
}

function checkCertValidityDates(x509: crypto.X509Certificate, nowMs: number = Date.now()): boolean {
  const from = Date.parse(x509.validFrom);
  const to = Date.parse(x509.validTo);
  return Number.isFinite(from) && Number.isFinite(to) && nowMs >= from && nowMs <= to;
}

export class LicenseTlsClient extends EventEmitter {
  private readonly opts: LicenseTlsClientOptions;
  private readonly keyRing: Ed25519KeyRing;
  private readonly clockSkewMs: number;
  private readonly clockGuard?: ClockGuard;
  private readonly ioTimeoutMs: number;

  private socket: tls.TLSSocket | null = null;
  private readonly decoder = new FrameDecoder(MAX_INCOMING_FRAME_BYTES);
  private readonly frameQueue: VerifiedServerFrame[] = [];
  private waiter: PendingWaiter | null = null;
  private terminalError: Error | null = null;
  private channelQueue: Promise<void> = Promise.resolve();
  private channelBusyCount = 0;

  private serverNonceRaw: Buffer | null = null;
  private serverX25519Pub: string | null = null;
  private sessionKey: Buffer | null = null;
  private seq = 0;
  private lastSeenServerTimeMs: number | null = null;
  private productId: string | null = null;
  private leaseId: string | null = null;
  private authenticated = false;
  private revoked = false;
  private heartbeatTimer: NodeJS.Timeout | null = null;
  private peerSpkiSha256: string | null = null;
  private tlsProtocol: string | null = null;

  constructor(options: LicenseTlsClientOptions) {
    super();
    this.opts = options;
    this.keyRing = new Ed25519KeyRing({
      publicKey: options.publicKey,
      jwks: options.jwks,
    });
    this.clockSkewMs = options.clockSkewMs ?? 300_000;
    this.clockGuard = options.clockGuard;
    this.ioTimeoutMs = options.ioTimeoutMs ?? 15_000;
  }

  getKeyRing(): Ed25519KeyRing {
    return this.keyRing;
  }

  getNegotiatedTlsProtocol(): string | null {
    return this.tlsProtocol;
  }

  getPeerSpkiSha256(): string | null {
    return this.peerSpkiSha256;
  }

  isRevoked(): boolean {
    return this.revoked;
  }

  async connect(): Promise<Record<string, unknown>> {
    this.close();
    this.terminalError = null;
    this.revoked = false;
    this.authenticated = false;
    this.seq = 0;
    this.frameQueue.length = 0;
    this.decoder.reset();

    if (this.keyRing.size() === 0) {
      throw new SignatureVerificationError('NO_PUBLIC_KEY', 'At least one Ed25519 public key is required');
    }

    const expectedPin = this.opts.pinSpkiSha256?.trim().toLowerCase();
    if (expectedPin !== undefined && !/^[0-9a-f]{64}$/.test(expectedPin)) {
      throw new ProtocolError('INVALID_PIN', 'pinSpkiSha256 must be a 64-char SHA-256 hex digest');
    }

    const trustedCaCerts = parseTrustedPemCerts(this.opts.ca);
    const hasCustomCa = this.opts.ca !== undefined;
    const targetHost = this.opts.servername ?? this.opts.host;
    const isIp = net.isIP(targetHost) !== 0;

    // When custom CA (which may be a self-signed CA:FALSE cert from generate-certs.mjs) OR explicit SPKI pin
    // is configured, verify strictly in 'secureConnect' BEFORE sending/accepting any application bytes!
    const useCustomPostVerify = hasCustomCa || expectedPin !== undefined;

    const tlsOpts: tls.ConnectionOptions = {
      host: this.opts.host,
      port: this.opts.port,
      minVersion: this.opts.tls13Only ? 'TLSv1.3' : 'TLSv1.2',
      maxVersion: 'TLSv1.3',
      ciphers: AEAD_TLS12_CIPHERS,
      secureOptions: crypto.constants.SSL_OP_NO_COMPRESSION,
      ...(hasCustomCa ? { ca: this.opts.ca } : {}),
      // Strict SNI: DNS hostnames ONLY, never IP literals
      ...(!isIp ? { servername: targetHost } : {}),
      rejectUnauthorized: !useCustomPostVerify,
    };

    const socket = tls.connect({
      ...tlsOpts,
      ...({ ciphersuites: AEAD_TLS13_CIPHERSUITES } as Record<string, unknown>),
    });
    this.socket = socket;

    const connectTimeoutMs = this.opts.connectTimeoutMs ?? 10_000;

    await new Promise<void>((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          socket.destroy();
          reject(new ProtocolError('TLS_CONNECT_TIMEOUT', 'TLS handshake timed out'));
        }
      }, connectTimeoutMs);
      timer.unref?.();

      const onErr = (err: Error): void => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          socket.off('secureConnect', onSecure);
          reject(err);
        }
      };

      const onSecure = (): void => {
        if (settled) return;
        clearTimeout(timer);
        socket.off('error', onErr);

        try {
          const peerCert = socket.getPeerX509Certificate();
          if (!peerCert) {
            throw new ProtocolError('MISSING_PEER_CERT', 'TLS server did not present a certificate');
          }
          const spkiDer = peerCert.publicKey.export({ type: 'spki', format: 'der' });
          const actualPin = sha256Hex(spkiDer);
          this.peerSpkiSha256 = actualPin;
          this.tlsProtocol = socket.getProtocol?.() ?? null;

          // 1. Check SPKI pin FIRST so pin mismatch always throws TlsPinMismatchError
          if (expectedPin !== undefined && !safeEqual(actualPin, expectedPin)) {
            throw new TlsPinMismatchError(expectedPin, actualPin);
          }

          // 2. Enforce certificate chain / exact pinned self-signed cert verification
          if (useCustomPostVerify && !socket.authorized) {
            let trustedSelfSignedMatch = false;
            if (hasCustomCa) {
              for (const trusted of trustedCaCerts) {
                if (trusted.raw.equals(peerCert.raw)) {
                  if (!peerCert.verify(peerCert.publicKey)) {
                    throw new ProtocolError('TLS_VERIFY_FAILED', 'Self-signed certificate signature invalid');
                  }
                  if (!checkCertValidityDates(peerCert)) {
                    throw new ProtocolError('TLS_VERIFY_FAILED', 'Peer certificate is expired or not yet valid');
                  }
                  if (!checkCertMatchesHost(peerCert, targetHost)) {
                    throw new ProtocolError('TLS_VERIFY_FAILED', `Peer certificate hostname/SAN mismatch for ${targetHost}`);
                  }
                  trustedSelfSignedMatch = true;
                  break;
                }
              }
              if (!trustedSelfSignedMatch) {
                throw new ProtocolError(
                  'TLS_VERIFY_FAILED',
                  `TLS certificate verification failed: ${String(socket.authorizationError ?? 'untrusted')}`,
                );
              }
            } else if (expectedPin !== undefined) {
              // Pin-only mode: pin already verified; still enforce validity dates & SAN/host
              if (!checkCertValidityDates(peerCert)) {
                throw new ProtocolError('TLS_VERIFY_FAILED', 'Peer certificate is expired or not yet valid');
              }
              if (!checkCertMatchesHost(peerCert, targetHost)) {
                throw new ProtocolError('TLS_VERIFY_FAILED', `Peer certificate hostname/SAN mismatch for ${targetHost}`);
              }
            }
          }

          settled = true;
          resolve();
        } catch (err) {
          settled = true;
          socket.destroy();
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      };

      socket.once('error', onErr);
      socket.once('secureConnect', onSecure);
    });

    this.attachSocketListeners(socket);

    // Wait for & Ed25519-verify SERVER_HELLO immediately
    let hello: VerifiedServerFrame;
    try {
      hello = await this.waitForFrame(null, true);
    } catch (err) {
      this.close();
      throw err;
    }
    if (this.terminalError) {
      this.close();
      throw this.terminalError;
    }
    if (!this.socket || this.socket.destroyed || this.socket.readableEnded) {
      this.close();
      throw new ProtocolError('CONNECTION_CLOSED', 'TLS socket closed during handshake');
    }
    if (hello.type !== 'SERVER_HELLO') {
      const err = new ProtocolError('UNEXPECTED_FRAME', `Expected SERVER_HELLO, got ${hello.type}`);
      this.failAndClose(err);
      throw err;
    }
    const protoVer = hello.payload.protocol_version;
    const serverNonce = hello.payload.server_nonce;
    const serverX25519Pub = hello.payload.server_x25519_pub;
    if (
      protoVer !== 2 ||
      typeof serverNonce !== 'string' ||
      typeof serverX25519Pub !== 'string' ||
      !safeEqual(serverNonce, hello.nonce)
    ) {
      const err = new ProtocolError('INVALID_SERVER_HELLO', 'Malformed SERVER_HELLO payload');
      this.failAndClose(err);
      throw err;
    }
    const serverNonceRaw = decodeCanonicalBase64UrlStrict(serverNonce);
    if (!serverNonceRaw || serverNonceRaw.byteLength < 16 || serverNonceRaw.byteLength > 64) {
      const err = new ProtocolError('INVALID_SERVER_HELLO', 'Invalid SERVER_HELLO server_nonce encoding');
      this.failAndClose(err);
      throw err;
    }

    // Strictly validate server_x25519_pub and reject all-zero / RFC 7748 low-order points
    // before connect() completes so credentials can never be transmitted over a weak DH exchange.
    try {
      const peerKeyObj = x25519PublicKeyFromB64Url(serverX25519Pub);
      const probeKp = generateX25519KeyPair();
      const probeShared = computeX25519SharedSecret(probeKp.privateKey, peerKeyObj);
      probeShared.fill(0);
    } catch (err) {
      this.failAndClose(err instanceof Error ? err : new ProtocolError('INVALID_SERVER_HELLO', String(err)));
      throw err;
    }

    this.serverNonceRaw = serverNonceRaw;
    this.serverX25519Pub = serverX25519Pub;

    return hello.payload;
  }

  private attachSocketListeners(socket: tls.TLSSocket): void {
    socket.on('data', (chunk: Buffer) => {
      let decoded: unknown[];
      try {
        decoded = this.decoder.push(chunk);
      } catch (err) {
        this.failAndClose(err instanceof Error ? err : new ProtocolError('MALFORMED_FRAME', String(err)));
        return;
      }

      for (const raw of decoded) {
        if (this.terminalError) {
          return;
        }
        let verified: VerifiedServerFrame;
        try {
          verified = this.verifyIncomingFrame(raw);
        } catch (err) {
          this.failAndClose(err instanceof Error ? err : new ProtocolError('VERIFY_ERROR', String(err)));
          return;
        }

        if (verified.type === 'SESSION_REVOKED') {
          const alreadyRevoked = this.revoked;
          this.revoked = true;
          const revCode =
            typeof verified.payload.code === 'string' && verified.payload.code.length > 0
              ? verified.payload.code
              : 'SESSION_REVOKED';
          const revReason =
            typeof verified.payload.reason === 'string' && verified.payload.reason.length > 0
              ? verified.payload.reason
              : 'Session revoked by server';
          const revErr = new SessionRevokedError(revCode, revReason);
          this.failAndClose(revErr);
          if (!alreadyRevoked) {
            this.emit('revoked', { code: revCode, reason: revReason, payload: verified.payload });
          }
          return;
        }

        this.dispatchVerifiedFrame(verified);
      }
    });

    socket.on('error', (err) => {
      this.failAndClose(err);
    });

    const onSocketClosed = (): void => {
      this.authenticated = false;
      if (this.sessionKey) {
        this.sessionKey.fill(0);
        this.sessionKey = null;
      }
      const closeErr =
        this.terminalError ??
        (this.revoked
          ? new SessionRevokedError('SESSION_REVOKED', 'Connection closed after revocation')
          : new ProtocolError('CONNECTION_CLOSED', 'TLS socket closed before receiving response'));
      if (!this.terminalError) {
        this.terminalError = closeErr;
      }
      if (this.waiter) {
        const w = this.waiter;
        this.waiter = null;
        clearTimeout(w.timer);
        w.reject(closeErr);
      }
      this.stopHeartbeatLoop();
    };

    socket.on('end', onSocketClosed);
    socket.on('close', onSocketClosed);
  }

  private verifyIncomingFrame(raw: unknown): VerifiedServerFrame {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new ProtocolError('MALFORMED_FRAME', 'Server frame is not a JSON object');
    }
    const obj = raw as Record<string, unknown>;
    const type = obj.type;
    const serverTime = obj.server_time;
    const nonce = obj.nonce;
    const kid = obj.kid;
    const payload = obj.payload;
    const signature = obj.signature;

    if (
      typeof type !== 'string' ||
      typeof serverTime !== 'number' ||
      typeof nonce !== 'string' ||
      typeof kid !== 'string' ||
      !payload ||
      typeof payload !== 'object' ||
      Array.isArray(payload) ||
      typeof signature !== 'string'
    ) {
      throw new ProtocolError('MALFORMED_FRAME', 'Server frame missing required signed envelope fields');
    }

    if (!Number.isFinite(serverTime)) {
      throw new ClockRollbackError(
        `Invalid non-finite server frame timestamp (${String(serverTime)})`,
        serverTime,
        this.lastSeenServerTimeMs ?? 1,
      );
    }

    const sigBuf = decodeStrictEd25519SignatureBase64(signature);
    if (!sigBuf) {
      throw new SignatureVerificationError('MALFORMED_SIGNATURE', 'Malformed Ed25519 frame signature', kid);
    }

    const pubKey = this.keyRing.resolve(kid);
    if (!pubKey) {
      throw new SignatureVerificationError('UNKNOWN_KID', `Unknown signing key kid "${kid}"`, kid);
    }

    const unsigned = {
      type,
      server_time: serverTime,
      nonce,
      kid,
      payload,
    };
    let canonical: Buffer;
    try {
      canonical = canonicalizeJsonBuffer(unsigned);
    } catch (err) {
      throw new ProtocolError(
        'MALFORMED_FRAME',
        `Server frame "${type}" contains non-canonicalizable JCS data`,
        { cause: err },
      );
    }
    if (!ed25519Verify(canonical, sigBuf, pubKey)) {
      throw new SignatureVerificationError(
        'INVALID_SIGNATURE',
        `Ed25519 signature verification failed on frame "${type}"`,
        kid,
      );
    }

    // Clock skew & monotonic server_time guard AFTER signature verification
    if (!Number.isFinite(serverTime) || serverTime <= 0) {
      throw new ClockRollbackError(
        `Invalid non-positive server frame timestamp (${String(serverTime)})`,
        serverTime,
        this.lastSeenServerTimeMs ?? 1,
      );
    }
    const localNow = Date.now();
    if (Math.abs(localNow - serverTime) > this.clockSkewMs) {
      throw new ClockRollbackError(
        `Server frame timestamp ${serverTime} outside clock skew window (${this.clockSkewMs}ms)`,
        serverTime,
        localNow,
      );
    }
    const prev = this.clockGuard?.getLastSeenMs() ?? this.lastSeenServerTimeMs;
    if (prev !== null && serverTime < prev) {
      throw new ClockRollbackError(
        `Server frame timestamp rolled back (${serverTime} < ${prev})`,
        serverTime,
        prev,
      );
    }
    if (this.clockGuard) {
      this.clockGuard.observeServerTime(serverTime, false);
    }
    this.lastSeenServerTimeMs = prev === null ? serverTime : Math.max(prev, serverTime);

    return {
      type,
      server_time: serverTime,
      nonce,
      kid,
      payload: payload as Record<string, unknown>,
    };
  }

  private dispatchVerifiedFrame(frame: VerifiedServerFrame): void {
    if (this.terminalError) {
      return;
    }
    if (this.waiter) {
      const w = this.waiter;
      if (!w.allowServerHello && w.expectedNonce !== null && !safeEqual(frame.nonce, w.expectedNonce)) {
        this.failAndClose(
          new ProtocolError('NONCE_MISMATCH', 'Server frame nonce does not match request nonce'),
        );
        return;
      }
      this.waiter = null;
      clearTimeout(w.timer);
      w.resolve(frame);
      return;
    }
    this.frameQueue.push(frame);
  }

  private async runExclusive<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.channelQueue;
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.channelQueue = prev.then(
      () => next,
      () => next,
    );
    this.channelBusyCount += 1;
    await prev;
    try {
      return await fn();
    } finally {
      this.channelBusyCount -= 1;
      release();
    }
  }

  private waitForFrame(expectedNonce: string | null, allowServerHello = false): Promise<VerifiedServerFrame> {
    if (this.terminalError) {
      return Promise.reject(this.terminalError);
    }
    if (this.frameQueue.length > 0) {
      const next = this.frameQueue.shift()!;
      if (!allowServerHello && expectedNonce !== null && !safeEqual(next.nonce, expectedNonce)) {
        const err = new ProtocolError('NONCE_MISMATCH', 'Server frame nonce does not match request nonce');
        this.failAndClose(err);
        return Promise.reject(err);
      }
      return Promise.resolve(next);
    }
    if (!this.socket || this.socket.destroyed) {
      return Promise.reject(
        this.revoked
          ? new SessionRevokedError('SESSION_REVOKED', 'Session revoked by server')
          : new ProtocolError('CONNECTION_CLOSED', 'TLS socket is closed'),
      );
    }

    return new Promise<VerifiedServerFrame>((resolve, reject) => {
      const myWaiter: PendingWaiter = {
        expectedNonce,
        allowServerHello,
        resolve,
        reject,
        timer: null as unknown as NodeJS.Timeout,
      };
      myWaiter.timer = setTimeout(() => {
        if (this.waiter === myWaiter) {
          this.failAndClose(
            new ProtocolError('IO_TIMEOUT', 'Timed out waiting for Protocol v2 server frame'),
          );
        }
      }, this.ioTimeoutMs);
      myWaiter.timer.unref?.();
      this.waiter = myWaiter;
    });
  }

  private sendFrame(
    type: string,
    payload: Record<string, unknown>,
    overrideNonce?: { nonceRaw: Buffer; nonceB64Url: string },
  ): { seq: number; nonceB64Url: string; nonceRaw: Buffer } {
    if (this.terminalError) {
      throw this.terminalError;
    }
    if (!this.socket || this.socket.destroyed || !this.socket.writable) {
      throw new ProtocolError('NOT_CONNECTED', 'TLS socket is not connected');
    }
    const nonceRaw = overrideNonce?.nonceRaw ?? crypto.randomBytes(32);
    const nonceB64Url = overrideNonce?.nonceB64Url ?? nonceRaw.toString('base64url');
    this.seq += 1;
    const frame = {
      type,
      seq: this.seq,
      timestamp: Date.now(),
      nonce: nonceB64Url,
      payload,
    };
    const wire = encodeFrame(frame);
    this.socket.write(wire);
    return { seq: this.seq, nonceB64Url, nonceRaw };
  }

  private failAndClose(err: Error): void {
    if (!this.terminalError) {
      this.terminalError = err;
    }
    this.frameQueue.length = 0;
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      clearTimeout(w.timer);
      w.reject(this.terminalError);
    }
    this.close();
  }

  async authenticate(req: TlsAuthRequestOptions): Promise<TlsAuthResponsePayload> {
    return this.runExclusive(async () => {
      if (this.terminalError) {
        throw this.terminalError;
      }
      if (!this.serverNonceRaw || !this.serverX25519Pub) {
        throw new ProtocolError('NOT_CONNECTED', 'Must call connect() before authenticate()');
      }

      const clientX25519 = generateX25519KeyPair();
      const nonceRaw = crypto.randomBytes(32);
      const nonceB64Url = nonceRaw.toString('base64url');

      // Compute X25519 shared secret and HKDF-SHA256 session key STRICTLY BEFORE transmitting
      // AUTH_REQUEST so plaintext credentials are NEVER written on a weak/low-order peer key!
      let derivedSessionKey: Buffer;
      let shared: Buffer | null = null;
      try {
        shared = computeX25519SharedSecret(clientX25519.privateKey, this.serverX25519Pub);
        derivedSessionKey = deriveV2SessionKey(shared, this.serverNonceRaw, nonceRaw);
      } catch (err) {
        this.close();
        throw err;
      } finally {
        if (shared) shared.fill(0);
      }

      const payload: Record<string, unknown> = {
        product: req.product,
        fingerprint: req.fingerprint,
        client_x25519_pub: clientX25519.publicKeyB64Url,
      };
      if (req.licenseKey !== undefined) payload.license_key = req.licenseKey;
      if (req.username !== undefined) payload.username = req.username;
      if (req.password !== undefined) payload.password = req.password;
      if (req.components !== undefined) payload.components = req.components;
      if (req.clientVersion !== undefined) payload.client_version = req.clientVersion;
      if (req.binarySha256 !== undefined) payload.binary_sha256 = req.binarySha256;
      if (req.isVm !== undefined) payload.is_vm = req.isVm;
      if (req.machineName !== undefined) payload.machine_name = req.machineName;
      if (req.platform !== undefined) payload.platform = req.platform;
      if (req.osInfo !== undefined) payload.os_info = req.osInfo;
      if (req.cores !== undefined) payload.cores = req.cores;
      if (req.memoryBytes !== undefined) payload.memory_bytes = req.memoryBytes;
      if (req.diskBytes !== undefined) payload.disk_bytes = req.diskBytes;
      if (req.instanceId !== undefined) payload.instance_id = req.instanceId;
      if (req.conditions !== undefined) payload.conditions = req.conditions;
      if (req.meta !== undefined) payload.meta = req.meta;

      let resp: VerifiedServerFrame;
      try {
        this.sendFrame('AUTH_REQUEST', payload, { nonceRaw, nonceB64Url });
        resp = await this.waitForFrame(nonceB64Url);
      } catch (err) {
        derivedSessionKey.fill(0);
        throw err;
      }

      if (this.terminalError) {
        derivedSessionKey.fill(0);
        throw this.terminalError;
      }
      if (this.revoked) {
        derivedSessionKey.fill(0);
        throw new SessionRevokedError('SESSION_REVOKED', 'Session revoked during authentication');
      }
      if (!this.socket || this.socket.destroyed) {
        derivedSessionKey.fill(0);
        throw new ProtocolError('CONNECTION_CLOSED', 'TLS socket closed during authentication');
      }

      if (resp.type === 'ERROR') {
        derivedSessionKey.fill(0);
        return {
          valid: false,
          code: typeof resp.payload.code === 'string' ? resp.payload.code : 'AUTH_ERROR',
          message: typeof resp.payload.message === 'string' ? resp.payload.message : 'Authentication error',
        };
      }
      if (resp.type !== 'AUTH_RESPONSE') {
        derivedSessionKey.fill(0);
        const err = new ProtocolError('UNEXPECTED_FRAME', `Expected AUTH_RESPONSE, got ${resp.type}`);
        this.failAndClose(err);
        throw err;
      }

      const authPayload = resp.payload as unknown as TlsAuthResponsePayload;
      if (!authPayload.valid) {
        derivedSessionKey.fill(0);
        return authPayload;
      }

      if (this.sessionKey) {
        this.sessionKey.fill(0);
      }
      this.sessionKey = derivedSessionKey;
      this.authenticated = true;
      this.productId = typeof authPayload.product_id === 'string' ? authPayload.product_id : null;
      this.leaseId = typeof authPayload.lease_id === 'string' ? authPayload.lease_id : null;
      return authPayload;
    });
  }

  async heartbeat(options?: {
    rotateToken?: boolean;
    clientVersion?: string;
  }): Promise<Record<string, unknown>> {
    return this.runExclusive(async () => {
      if (this.terminalError) {
        throw this.terminalError;
      }
      if (!this.authenticated) {
        throw new ProtocolError('UNAUTHORIZED', 'Session is not authenticated');
      }
      const { nonceB64Url } = this.sendFrame('HEARTBEAT', {
        rotate_token: options?.rotateToken ?? false,
        ...(options?.clientVersion ? { client_version: options.clientVersion } : {}),
      });
      const resp = await this.waitForFrame(nonceB64Url);
      if (this.terminalError) {
        throw this.terminalError;
      }
      if (resp.type === 'ERROR') {
        throw new ProtocolError(
          typeof resp.payload.code === 'string' ? resp.payload.code : 'HEARTBEAT_ERROR',
          typeof resp.payload.message === 'string' ? resp.payload.message : 'Heartbeat error',
        );
      }
      if (resp.type !== 'HEARTBEAT_RESPONSE') {
        const err = new ProtocolError('UNEXPECTED_FRAME', `Expected HEARTBEAT_RESPONSE, got ${resp.type}`);
        this.failAndClose(err);
        throw err;
      }
      if (resp.payload.valid !== true) {
        const revCode =
          typeof resp.payload.code === 'string' && resp.payload.code.length > 0
            ? resp.payload.code
            : 'SESSION_REVOKED';
        const revReason =
          typeof resp.payload.message === 'string' && resp.payload.message.length > 0
            ? resp.payload.message
            : 'Session revoked by server';
        const revErr = new SessionRevokedError(revCode, revReason);
        const alreadyRevoked = this.revoked;
        this.revoked = true;
        this.failAndClose(revErr);
        if (!alreadyRevoked) {
          this.emit('revoked', { code: revCode, reason: revReason, payload: resp.payload });
        }
        throw revErr;
      }
      return resp.payload;
    });
  }

  async getVariable(
    key?: string,
    options?: { keys?: string[]; encrypt?: boolean },
  ): Promise<{ encrypted: boolean; found?: boolean; value?: unknown; variables: Record<string, unknown> }> {
    return this.runExclusive(async () => {
      if (this.terminalError) {
        throw this.terminalError;
      }
      if (!this.authenticated) {
        throw new ProtocolError('UNAUTHORIZED', 'Session is not authenticated');
      }
      const encrypt = (options?.encrypt ?? true) && this.sessionKey !== null;
      const { seq, nonceB64Url } = this.sendFrame('GET_VARIABLE', {
        ...(key ? { key } : {}),
        ...(options?.keys ? { keys: options.keys } : {}),
        encrypt,
      });
      const resp = await this.waitForFrame(nonceB64Url);
      if (this.terminalError) {
        throw this.terminalError;
      }
      if (resp.type === 'ERROR') {
        throw new ProtocolError(
          typeof resp.payload.code === 'string' ? resp.payload.code : 'VARIABLE_ERROR',
          typeof resp.payload.message === 'string' ? resp.payload.message : 'Variable lookup failed',
        );
      }
      if (resp.type !== 'VARIABLE_RESPONSE') {
        const err = new ProtocolError('UNEXPECTED_FRAME', `Expected VARIABLE_RESPONSE, got ${resp.type}`);
        this.failAndClose(err);
        throw err;
      }

      if (resp.payload.encrypted === true) {
        if (this.terminalError) {
          throw this.terminalError;
        }
        if (!this.sessionKey || !this.productId || !this.leaseId) {
          const err = this.revoked
            ? new SessionRevokedError('SESSION_REVOKED', 'Session revoked during variable lookup')
            : new ProtocolError('MISSING_SESSION_KEY', 'Cannot decrypt VARIABLE_RESPONSE without session key');
          this.failAndClose(err);
          throw err;
        }
        const expectedAad = `tls-var:${this.productId}:${this.leaseId}:${seq}`;
        const aad = resp.payload.aad;
        const ivB64 = resp.payload.iv;
        const tagB64 = resp.payload.auth_tag;
        const ctB64 = resp.payload.ciphertext;
        if (
          typeof aad !== 'string' ||
          !safeEqual(aad, expectedAad) ||
          typeof ivB64 !== 'string' ||
          typeof tagB64 !== 'string' ||
          typeof ctB64 !== 'string'
        ) {
          const err = new IntegrityError('AAD_MISMATCH', 'Encrypted variable payload AAD mismatch or missing fields');
          this.failAndClose(err);
          throw err;
        }
        const iv = decodeCanonicalBase64Strict(ivB64);
        const tag = decodeCanonicalBase64Strict(tagB64);
        const ct = decodeCanonicalBase64Strict(ctB64);
        if (!iv || !tag || !ct) {
          const err = new IntegrityError('MALFORMED_CIPHERTEXT', 'Malformed base64 GCM parameters in VARIABLE_RESPONSE');
          this.failAndClose(err);
          throw err;
        }
        let variables: Record<string, unknown>;
        try {
          const pt = decryptAes256Gcm(ct, this.sessionKey, iv, tag, expectedAad);
          const parsed: unknown = JSON.parse(pt.toString('utf8'));
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            throw new IntegrityError(
              'MALFORMED_PLAINTEXT',
              'Decrypted VARIABLE_RESPONSE payload is not a JSON object',
            );
          }
          variables = parsed as Record<string, unknown>;
        } catch (err) {
          const termErr =
            err instanceof Error ? err : new IntegrityError('DECRYPTION_FAILED', String(err));
          this.failAndClose(termErr);
          throw termErr;
        }
        return {
          encrypted: true,
          ...(key !== undefined ? { found: key in variables, value: variables[key] ?? null } : {}),
          variables,
        };
      }

      const variables = (resp.payload.variables as Record<string, unknown> | undefined) ?? {};
      return {
        encrypted: false,
        ...(key !== undefined
          ? {
              found: typeof resp.payload.found === 'boolean' ? resp.payload.found : key in variables,
              value: 'value' in resp.payload ? resp.payload.value : (variables[key] ?? null),
            }
          : {}),
        variables,
      };
    });
  }

  async downloadFile(
    fileid: string,
    outputPath: string,
    options?: { chunkSize?: number },
  ): Promise<TlsDownloadResult> {
    return this.runExclusive(async () => {
      if (this.terminalError) {
        throw this.terminalError;
      }
      if (!this.authenticated || !this.sessionKey) {
        throw new ProtocolError('UNAUTHORIZED', 'Authenticated X25519 session required for downloadFile');
      }

      const { nonceB64Url } = this.sendFrame('DOWNLOAD_REQUEST', {
        fileid,
        ...(options?.chunkSize !== undefined ? { chunk_size: options.chunkSize } : {}),
      });

      const meta = await this.waitForFrame(nonceB64Url);
      if (this.terminalError) {
        throw this.terminalError;
      }
      if (meta.type === 'ERROR') {
        throw new ProtocolError(
          typeof meta.payload.code === 'string' ? meta.payload.code : 'DOWNLOAD_DENIED',
          typeof meta.payload.message === 'string' ? meta.payload.message : 'Download denied',
        );
      }
      if (meta.type !== 'DOWNLOAD_META') {
        const err = new ProtocolError('UNEXPECTED_FRAME', `Expected DOWNLOAD_META, got ${meta.type}`);
        this.failAndClose(err);
        throw err;
      }

      const metaFileId = meta.payload.fileid;
      const filename = typeof meta.payload.filename === 'string' ? meta.payload.filename : fileid;
      const metaSha = meta.payload.sha256;
      const expectedSize = meta.payload.file_size;
      const totalChunks = meta.payload.total_chunks;

      if (
        metaFileId !== fileid ||
        typeof metaSha !== 'string' ||
        typeof expectedSize !== 'number' ||
        typeof totalChunks !== 'number' ||
        !Number.isSafeInteger(expectedSize) ||
        !Number.isSafeInteger(totalChunks) ||
        expectedSize < 0 ||
        totalChunks < 0
      ) {
        const err = new ProtocolError('MALFORMED_META', 'Invalid DOWNLOAD_META payload');
        this.failAndClose(err);
        throw err;
      }

      // If SESSION_REVOKED arrived coalesced with DOWNLOAD_META, fail immediately before creating temp file
      if (this.terminalError) {
        throw this.terminalError;
      }
      if (!this.sessionKey) {
        const err = new SessionRevokedError('SESSION_REVOKED', 'Session closed during download');
        this.failAndClose(err);
        throw err;
      }

      const resolvedOut = path.resolve(outputPath);
      let tmpPath: string;
      let outStream: fs.WriteStream;
      try {
        fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
        tmpPath = `${resolvedOut}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
        outStream = fs.createWriteStream(tmpPath, { mode: 0o600 });
      } catch (err) {
        const termErr = err instanceof Error ? err : new ProtocolError('DOWNLOAD_FAILED', String(err));
        this.failAndClose(termErr);
        throw err;
      }
      let streamError: Error | null = null;
      // Persistent error listener prevents unhandled ERR_STREAM_DESTROYED crashes if destroyed mid-write/open
      outStream.on('error', (err: Error) => {
        streamError = err;
      });

      const closeOutStreamSafely = async (): Promise<void> => {
        if (outStream.closed) return;
        await new Promise<void>((resolve) => {
          let done = false;
          const finish = (): void => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            outStream.off('close', finish);
            resolve();
          };
          const timer = setTimeout(finish, 500);
          timer.unref?.();
          outStream.once('close', finish);
          if (!outStream.destroyed) {
            outStream.destroy();
          }
        });
      };

      const hasher = crypto.createHash('sha256');
      let receivedBytes = 0;

      const writeChunkToDisk = (buf: Buffer): Promise<void> => {
        if (streamError) {
          return Promise.reject(streamError);
        }
        if (outStream.destroyed || outStream.closed) {
          return Promise.reject(new ProtocolError('IO_ERROR', 'Download output stream closed unexpectedly'));
        }
        return new Promise<void>((resolve, reject) => {
          const onErr = (err: Error): void => {
            outStream.off('drain', onDrain);
            outStream.off('close', onClose);
            reject(err);
          };
          const onDrain = (): void => {
            outStream.off('error', onErr);
            outStream.off('close', onClose);
            resolve();
          };
          const onClose = (): void => {
            outStream.off('error', onErr);
            outStream.off('drain', onDrain);
            reject(streamError ?? new ProtocolError('IO_ERROR', 'Download output stream closed while writing'));
          };
          outStream.once('error', onErr);
          outStream.once('close', onClose);
          if (outStream.write(buf)) {
            outStream.off('error', onErr);
            outStream.off('close', onClose);
            if (streamError) reject(streamError);
            else resolve();
          } else {
            outStream.once('drain', onDrain);
          }
        });
      };

      try {
        for (let idx = 0; idx < totalChunks; idx++) {
          const chunkFrame = await this.waitForFrame(nonceB64Url);
          if (this.terminalError) {
            throw this.terminalError;
          }
          if (!this.sessionKey) {
            throw new SessionRevokedError('SESSION_REVOKED', 'Session closed during download');
          }
          if (chunkFrame.type === 'ERROR') {
            throw new ProtocolError(
              typeof chunkFrame.payload.code === 'string' ? chunkFrame.payload.code : 'DOWNLOAD_FAILED',
              typeof chunkFrame.payload.message === 'string' ? chunkFrame.payload.message : 'Download failed',
            );
          }
          if (chunkFrame.type !== 'DOWNLOAD_CHUNK') {
            throw new ProtocolError('UNEXPECTED_FRAME', `Expected DOWNLOAD_CHUNK, got ${chunkFrame.type}`);
          }
          if (
            chunkFrame.payload.fileid !== fileid ||
            chunkFrame.payload.chunk_index !== idx ||
            chunkFrame.payload.total_chunks !== totalChunks
          ) {
            throw new ProtocolError('MALFORMED_CHUNK', `Chunk index/fileid mismatch at index ${idx}`);
          }
          const iv = decodeCanonicalBase64Strict(String(chunkFrame.payload.iv ?? ''));
          const tag = decodeCanonicalBase64Strict(String(chunkFrame.payload.auth_tag ?? ''));
          const ct = decodeCanonicalBase64Strict(String(chunkFrame.payload.ciphertext ?? ''));
          if (!iv || !tag || !ct) {
            throw new IntegrityError('MALFORMED_CHUNK', 'Invalid base64 GCM parameters in DOWNLOAD_CHUNK');
          }
          const aad = `${fileid}|${idx}|${totalChunks}`;
          const plain = decryptAes256Gcm(ct, this.sessionKey, iv, tag, aad);
          if (plain.byteLength > 0) {
            hasher.update(plain);
            await writeChunkToDisk(plain);
            receivedBytes += plain.byteLength;
          }
        }

        const comp = await this.waitForFrame(nonceB64Url);
        if (this.terminalError) {
          throw this.terminalError;
        }
        if (comp.type !== 'DOWNLOAD_COMPLETE') {
          throw new ProtocolError('UNEXPECTED_FRAME', `Expected DOWNLOAD_COMPLETE, got ${comp.type}`);
        }
        const compSha = comp.payload.sha256;
        const compBytes = comp.payload.total_bytes;
        const compChunks = comp.payload.total_chunks;
        const actualSha = hasher.digest('hex');

        if (
          comp.payload.fileid !== fileid ||
          typeof compSha !== 'string' ||
          compBytes !== receivedBytes ||
          receivedBytes !== expectedSize ||
          compChunks !== totalChunks ||
          !safeEqual(actualSha, metaSha.toLowerCase()) ||
          !safeEqual(actualSha, compSha.toLowerCase())
        ) {
          throw new IntegrityError(
            'CHECKSUM_MISMATCH',
            'Downloaded artifact SHA-256 or byte size failed verification',
          );
        }

        if (streamError) {
          throw streamError;
        }
        await new Promise<void>((resolve, reject) => {
          const onErr = (err: Error): void => {
            outStream.off('close', onClose);
            reject(err);
          };
          const onClose = (): void => {
            outStream.off('error', onErr);
            if (streamError) reject(streamError);
            else resolve();
          };
          outStream.once('error', onErr);
          outStream.once('close', onClose);
          outStream.end();
        });

        fs.renameSync(tmpPath, resolvedOut);
        return {
          fileid,
          filename,
          outputPath: resolvedOut,
          sha256: actualSha,
          totalBytes: receivedBytes,
          totalChunks,
        };
      } catch (err) {
        const termErr =
          err instanceof Error ? err : new ProtocolError('DOWNLOAD_FAILED', String(err));
        if (!this.terminalError) {
          this.terminalError = termErr;
        }
        await closeOutStreamSafely();
        await fs.promises.unlink(tmpPath).catch(() => {});
        this.failAndClose(termErr);
        throw err;
      }
    });
  }

  async borrowOfflineLease(options: {
    durationSeconds: number;
    alg?: OfflineCertAlg;
    licenseKey?: string;
    fingerprint?: string;
  }): Promise<{ leaseId: string; expiresAt: string; borrowCertPem: string }> {
    return this.runExclusive(async () => {
      if (this.terminalError) {
        throw this.terminalError;
      }
      if (!this.authenticated) {
        throw new ProtocolError('UNAUTHORIZED', 'Session is not authenticated');
      }
      const { nonceB64Url } = this.sendFrame('OFFLINE_LEASE_REQUEST', {
        duration_seconds: options.durationSeconds,
        ...(options.alg ? { alg: options.alg } : {}),
        ...(options.licenseKey ? { license_key: options.licenseKey } : {}),
        ...(options.fingerprint ? { fingerprint: options.fingerprint } : {}),
      });
      const resp = await this.waitForFrame(nonceB64Url);
      if (this.terminalError) {
        throw this.terminalError;
      }
      if (resp.type === 'ERROR') {
        throw new ProtocolError(
          typeof resp.payload.code === 'string' ? resp.payload.code : 'BORROW_DENIED',
          typeof resp.payload.message === 'string' ? resp.payload.message : 'Offline borrow denied',
        );
      }
      if (resp.type !== 'OFFLINE_LEASE_RESPONSE') {
        const err = new ProtocolError('UNEXPECTED_FRAME', `Expected OFFLINE_LEASE_RESPONSE, got ${resp.type}`);
        this.failAndClose(err);
        throw err;
      }
      return {
        leaseId: String(resp.payload.lease_id ?? ''),
        expiresAt: String(resp.payload.expires_at ?? ''),
        borrowCertPem: String(resp.payload.borrow_cert_pem ?? ''),
      };
    });
  }

  async deactivate(reason?: string): Promise<Record<string, unknown>> {
    return this.runExclusive(async () => {
      if (this.terminalError) {
        throw this.terminalError;
      }
      if (!this.authenticated) {
        throw new ProtocolError('UNAUTHORIZED', 'Session is not authenticated');
      }
      const { nonceB64Url } = this.sendFrame('DEACTIVATE', reason ? { reason } : {});
      const resp = await this.waitForFrame(nonceB64Url);
      if (resp.type === 'ERROR') {
        throw new ProtocolError(
          typeof resp.payload.code === 'string' ? resp.payload.code : 'DEACTIVATE_DENIED',
          typeof resp.payload.message === 'string' ? resp.payload.message : 'Deactivate denied',
        );
      }
      if (resp.type !== 'DEACTIVATE_RESPONSE') {
        const err = new ProtocolError('UNEXPECTED_FRAME', `Expected DEACTIVATE_RESPONSE, got ${resp.type}`);
        this.failAndClose(err);
        throw err;
      }
      this.close();
      return resp.payload;
    });
  }

  async logout(): Promise<Record<string, unknown>> {
    return this.runExclusive(async () => {
      if (this.terminalError) {
        throw this.terminalError;
      }
      if (!this.authenticated) {
        throw new ProtocolError('UNAUTHORIZED', 'Session is not authenticated');
      }
      const { nonceB64Url } = this.sendFrame('LOGOUT', {});
      const resp = await this.waitForFrame(nonceB64Url);
      if (resp.type !== 'LOGOUT_RESPONSE') {
        const err = new ProtocolError('UNEXPECTED_FRAME', `Expected LOGOUT_RESPONSE, got ${resp.type}`);
        this.failAndClose(err);
        throw err;
      }
      this.close();
      return resp.payload;
    });
  }

  startHeartbeatLoop(options: {
    intervalMs: number;
    rotateToken?: boolean;
    clientVersion?: string;
    onHeartbeat?: (payload: Record<string, unknown>) => void;
    onError?: (err: unknown) => void;
  }): () => void {
    this.stopHeartbeatLoop();
    if (this.revoked || this.terminalError !== null) {
      return () => this.stopHeartbeatLoop();
    }
    let inFlight = false;
    const intervalMs = Math.max(250, options.intervalMs);

    this.heartbeatTimer = setInterval(() => {
      if (this.revoked || this.terminalError !== null) {
        this.stopHeartbeatLoop();
        return;
      }
      if (inFlight || this.channelBusyCount > 0 || !this.authenticated) {
        return;
      }
      inFlight = true;
      void this.heartbeat({
        rotateToken: options.rotateToken,
        clientVersion: options.clientVersion,
      })
        .then((p) => options.onHeartbeat?.(p))
        .catch((err) => {
          if (this.revoked || this.terminalError !== null || err instanceof SessionRevokedError) {
            this.stopHeartbeatLoop();
          }
          options.onError?.(err);
        })
        .finally(() => {
          inFlight = false;
        });
    }, intervalMs);
    this.heartbeatTimer.unref?.();
    return () => this.stopHeartbeatLoop();
  }

  stopHeartbeatLoop(): void {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  close(): void {
    this.stopHeartbeatLoop();
    this.authenticated = false;
    this.frameQueue.length = 0;
    if (this.sessionKey) {
      this.sessionKey.fill(0);
      this.sessionKey = null;
    }
    this.serverNonceRaw = null;
    this.serverX25519Pub = null;
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      clearTimeout(w.timer);
      w.reject(
        this.terminalError ?? new ProtocolError('CONNECTION_CLOSED', 'TLS client closed'),
      );
    }
    if (this.socket) {
      const sock = this.socket;
      this.socket = null;
      sock.removeAllListeners();
      // Swallow late transport errors (e.g. EPIPE/ECONNRESET) emitted while peer writes during teardown
      sock.on('error', () => {});
      if (!sock.destroyed) {
        if (!this.terminalError && sock.writable && !sock.writableEnded) {
          sock.end();
        }
        sock.destroy();
      }
    }
  }
}
