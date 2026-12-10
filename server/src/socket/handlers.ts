import crypto from 'node:crypto';
import type { Readable } from 'node:stream';
import type tls from 'node:tls';
import {
  checkBinaryHashGate,
  checkClientVersionGate,
  computeX25519SharedSecret,
  type CoreContext,
  CoreError,
  CryptoError,
  deriveV2SessionKey,
  encryptAesGcm,
  encryptFileChunk,
  generateX25519KeyPair,
  isValidFingerprintInput,
  type LicenseRecord,
  type Logger,
  type MachineComponentInput,
  MAX_PASSWORD_UTF8_BYTES,
  nowIso,
  parseAndValidateLicenseKey,
  parseIsoMs,
  type PolicyRecord,
  type ProductRecord,
  randomBase64Url,
  sha256Hex,
  STRICT_COLLAPSE_CODES,
  validateHardwareComponents,
  type ValidationCode,
  type X25519KeyPairMaterial,
} from '@sls/core';
import type { ServerConfig } from '../config.js';
import type { ServerMetrics } from '../metrics.js';
import {
  assertLeaseNotBlacklisted,
  checkActiveLeaseMachineStatus,
  verifyActiveClientLease,
} from '../middleware/auth.js';
import { HttpServerError } from '../middleware/error-handler.js';
import {
  precheckMachineActivationReadOnly,
  selectUserLoginCandidateLicense,
} from '../routes/client/helpers.js';
import type { TelemetryBatcherHandle } from '../types.js';
import { encodeFrame, FrameDecoder, FrameDecodeError } from './framing.js';
import {
  buildSignedServerFrame,
  type ClientFrame,
  clientFrameSchema,
  decodeProtocolNonce,
  MAX_INCOMING_FRAME_BYTES,
  PROTOCOL_VERSION,
  type ServerFrameType,
} from './protocol.js';
import type { ManagedTlsConnection, TlsConnectionRegistry } from './registry.js';

const MAX_PENDING_FRAMES = 32;
const MAX_CONSECUTIVE_PROTOCOL_ERRORS = 10;

function strField(obj: Record<string, unknown>, ...keys: string[]): string | undefined {
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === 'string' && v.trim().length > 0) return v.trim();
  }
  return undefined;
}

function numField(obj: Record<string, unknown>, ...keys: string[]): number | undefined {
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === 'number' && Number.isFinite(v)) return v;
  }
  return undefined;
}

function boolField(obj: Record<string, unknown>, ...keys: string[]): boolean | undefined {
  for (const k of keys) {
    const v = obj[k];
    if (typeof v === 'boolean') return v;
  }
  return undefined;
}

function waitForDrainOrClose(socket: tls.TLSSocket): Promise<boolean> {
  return new Promise((resolve) => {
    if (socket.destroyed || !socket.writable) {
      resolve(false);
      return;
    }
    const onDrain = (): void => {
      cleanup();
      resolve(true);
    };
    const onClose = (): void => {
      cleanup();
      resolve(false);
    };
    const cleanup = (): void => {
      socket.off('drain', onDrain);
      socket.off('close', onClose);
      socket.off('error', onClose);
    };
    socket.once('drain', onDrain);
    socket.once('close', onClose);
    socket.once('error', onClose);
  });
}

export class TlsV2ConnectionSession implements ManagedTlsConnection {
  readonly connectionId: string;
  readonly clientIp: string;
  readonly connectedAt: string;
  readonly tlsProtocol: string | null;
  readonly cipherName: string | null;

  authenticated = false;
  revoked = false;
  closed = false;
  leaseId: string | null = null;
  licenseId: string | null = null;
  machineId: string | null = null;
  productId: string | null = null;
  userIds: string[] = [];
  fingerprintHash: string | null = null;
  rawFingerprint: string | null = null;
  componentHashes: string[] = [];
  keyPrefix: string | null = null;
  clientVersion: string | null = null;
  leaseExpiresAtMs: number | null = null;
  lastActivityAt: string;

  private readonly socket: tls.TLSSocket;
  private readonly core: CoreContext;
  private readonly config: ServerConfig;
  private readonly logger: Logger;
  private readonly metrics: ServerMetrics;
  private readonly registry: TlsConnectionRegistry;
  private readonly telemetryBatcher: TelemetryBatcherHandle;
  private readonly isMaintenanceMode: () => boolean;

  private readonly decoder = new FrameDecoder(MAX_INCOMING_FRAME_BYTES);
  private readonly serverNonceRaw: Buffer;
  private readonly serverNonceB64Url: string;
  private readonly ephemeralX25519: X25519KeyPairMaterial;
  private sessionKey: Buffer | null = null;
  private leaseToken: string | null = null;
  private preferredKid: string | null = null;
  private lastSeq = 0;
  private consecutiveErrors = 0;
  private suppressSelfRevoke = false;

  private handshakeTimer: NodeJS.Timeout | null = null;
  private idleTimer: NodeJS.Timeout | null = null;
  private queueChain: Promise<void> = Promise.resolve();
  private pendingFrames = 0;

  constructor(deps: {
    socket: tls.TLSSocket;
    clientIp: string;
    core: CoreContext;
    config: ServerConfig;
    logger: Logger;
    metrics: ServerMetrics;
    registry: TlsConnectionRegistry;
    telemetryBatcher: TelemetryBatcherHandle;
    isMaintenanceMode: () => boolean;
  }) {
    this.connectionId = crypto.randomUUID();
    this.socket = deps.socket;
    this.clientIp = deps.clientIp;
    this.core = deps.core;
    this.config = deps.config;
    this.logger = deps.logger;
    this.metrics = deps.metrics;
    this.registry = deps.registry;
    this.telemetryBatcher = deps.telemetryBatcher;
    this.isMaintenanceMode = deps.isMaintenanceMode;

    const now = nowIso();
    this.connectedAt = now;
    this.lastActivityAt = now;
    this.tlsProtocol = deps.socket.getProtocol?.() ?? null;
    this.cipherName = deps.socket.getCipher?.()?.name ?? null;

    this.serverNonceRaw = crypto.randomBytes(32);
    this.serverNonceB64Url = this.serverNonceRaw.toString('base64url');
    this.ephemeralX25519 = generateX25519KeyPair();
  }

  start(): void {
    this.registry.registerConnection(this);
    this.metrics.recordTlsAccepted();

    this.handshakeTimer = setTimeout(() => {
      if (!this.authenticated && !this.closed) {
        this.sendError('AUTH_TIMEOUT', 'Authentication handshake timed out', this.serverNonceB64Url);
        this.destroySocket();
      }
    }, this.config.tlsHandshakeTimeoutMs);
    this.handshakeTimer.unref();

    this.resetIdleTimer();

    this.socket.on('data', (chunk: Buffer) => {
      if (this.closed || this.revoked) return;
      this.lastActivityAt = nowIso();
      this.resetIdleTimer();

      let decodedFrames: unknown[];
      try {
        decodedFrames = this.decoder.push(chunk);
      } catch (err) {
        const code = err instanceof FrameDecodeError ? err.code : 'MALFORMED_FRAME';
        const msg = err instanceof Error ? err.message : 'Invalid frame encoding';
        this.sendError(code, msg, this.serverNonceB64Url);
        this.destroySocket();
        return;
      }

      for (const raw of decodedFrames) {
        if (this.pendingFrames >= MAX_PENDING_FRAMES) {
          this.sendError('RATE_LIMITED', 'Too many pipelined frames', this.serverNonceB64Url);
          this.destroySocket();
          return;
        }
        this.pendingFrames++;
        this.queueChain = this.queueChain
          .then(async () => {
            if (this.closed || this.revoked) return;
            await this.processDecodedFrame(raw);
          })
          .catch((err) => {
            this.logger.warn({ err, connectionId: this.connectionId }, 'Unhandled TLS frame error');
            if (!this.closed) {
              this.sendError('INTERNAL_ERROR', 'Internal frame processing error', this.serverNonceB64Url);
              this.destroySocket();
            }
          })
          .finally(() => {
            this.pendingFrames = Math.max(0, this.pendingFrames - 1);
          });
      }
    });

    this.socket.on('error', (err) => {
      this.logger.debug({ err, connectionId: this.connectionId }, 'TLS client socket error');
      this.cleanup();
    });

    this.socket.on('close', () => {
      this.cleanup();
    });

    // Immediately push signed SERVER_HELLO upon TLS secureConnection
    const nowMs = Date.now();
    this.writeSignedFrame('SERVER_HELLO', this.serverNonceB64Url, {
      protocol_version: PROTOCOL_VERSION,
      server_nonce: this.serverNonceB64Url,
      server_time: nowMs,
      server_x25519_pub: this.ephemeralX25519.publicKeyB64Url,
    }, nowMs);
  }

  private resetIdleTimer(): void {
    if (this.idleTimer) clearTimeout(this.idleTimer);
    this.idleTimer = setTimeout(() => {
      if (!this.closed) {
        this.forceRevoke('Connection idle timeout', 'IDLE_TIMEOUT');
      }
    }, this.config.tlsIdleTimeoutMs);
    this.idleTimer.unref();
  }

  private writeSignedFrame(
    type: ServerFrameType,
    nonce: string,
    payload: Record<string, unknown>,
    serverTimeMs?: number,
  ): boolean {
    if (this.closed || this.socket.destroyed || !this.socket.writable) return false;
    try {
      const signed = buildSignedServerFrame(this.core.signingKeys, {
        type,
        nonce,
        payload,
        serverTimeMs,
        preferredKid: this.preferredKid,
      });
      if (type !== 'ERROR' && type !== 'SESSION_REVOKED') {
        this.consecutiveErrors = 0;
      }
      const wire = encodeFrame(signed);
      return this.socket.write(wire);
    } catch (err) {
      this.logger.warn({ err, connectionId: this.connectionId, type }, 'Failed to write signed TLS frame');
      return false;
    }
  }

  private sendError(code: string, message: string, nonce: string, extra?: Record<string, unknown>): void {
    this.writeSignedFrame('ERROR', nonce, {
      code,
      message,
      ...(extra ?? {}),
    });
    if (this.authenticated) {
      this.consecutiveErrors++;
      if (this.consecutiveErrors >= MAX_CONSECUTIVE_PROTOCOL_ERRORS) {
        this.destroySocket();
      }
    }
  }

  private sendErrorAndEnforceAuthGate(
    code: string,
    message: string,
    nonce: string,
    extra?: Record<string, unknown>,
  ): void {
    this.sendError(code, message, nonce, extra);
    // Unauthenticated clients MUST NEVER trigger multiple signed ERROR responses (defeats Ed25519 signing amplification!)
    if (!this.authenticated) {
      this.destroySocket();
    }
  }

  forceRevoke(reason: string, code = 'SESSION_REVOKED'): void {
    if (this.suppressSelfRevoke || this.revoked || this.closed) return;
    this.revoked = true;
    const revokeNonce = randomBase64Url(16);
    try {
      // On signing key revocation, prefer the new active key rather than the old preferredKid
      const prevPreferred = this.preferredKid;
      if (code === 'SIGNING_KEY_REVOKED') {
        this.preferredKid = null;
      }
      this.writeSignedFrame('SESSION_REVOKED', revokeNonce, {
        code,
        reason,
      });
      this.preferredKid = prevPreferred;
    } finally {
      this.socket.end();
      const destroyTimer = setTimeout(() => {
        if (!this.socket.destroyed) this.socket.destroy();
      }, 250);
      destroyTimer.unref();
      this.cleanup();
    }
  }

  private destroySocket(): void {
    if (!this.socket.destroyed) {
      this.socket.end();
      const t = setTimeout(() => {
        if (!this.socket.destroyed) this.socket.destroy();
      }, 150);
      t.unref();
    }
    this.cleanup();
  }

  private cleanup(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.handshakeTimer) {
      clearTimeout(this.handshakeTimer);
      this.handshakeTimer = null;
    }
    if (this.idleTimer) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
    if (this.sessionKey) {
      this.sessionKey.fill(0);
      this.sessionKey = null;
    }
    this.rawFingerprint = null;
    this.decoder.reset();
    this.registry.unregisterConnection(this);
  }

  private async processDecodedFrame(raw: unknown): Promise<void> {
    const parsedRes = clientFrameSchema.safeParse(raw);
    if (!parsedRes.success) {
      this.sendErrorAndEnforceAuthGate(
        'MALFORMED_REQUEST',
        'Invalid Protocol v2 frame envelope',
        this.serverNonceB64Url,
      );
      return;
    }
    const frame: ClientFrame = parsedRes.data;
    const nowMs = Date.now();

    // 1. Validate raw base64url nonce (16..64 decoded bytes)
    const clientNonceRaw = decodeProtocolNonce(frame.nonce);
    if (!clientNonceRaw) {
      this.sendErrorAndEnforceAuthGate(
        'MALFORMED_REQUEST',
        'Frame nonce must be canonical base64url encoding 16..64 bytes',
        this.serverNonceB64Url,
      );
      return;
    }

    // 2. Maintenance mode check
    if (this.isMaintenanceMode()) {
      this.sendErrorAndEnforceAuthGate(
        'MAINTENANCE_MODE',
        'Server is currently in maintenance mode',
        frame.nonce,
      );
      return;
    }

    // 3. Monotonic seq enforcement
    if (!this.authenticated) {
      if (frame.type !== 'AUTH_REQUEST') {
        this.sendError('UNAUTHORIZED', 'AUTH_REQUEST must be the first frame', frame.nonce);
        this.destroySocket();
        return;
      }
      if (frame.seq !== 1) {
        this.sendError('INVALID_SEQUENCE', 'AUTH_REQUEST must have seq === 1', frame.nonce);
        this.destroySocket();
        return;
      }
    } else {
      if (frame.type === 'AUTH_REQUEST') {
        this.sendError('ALREADY_AUTHENTICATED', 'Connection is already authenticated', frame.nonce);
        return;
      }
      if (frame.seq <= this.lastSeq) {
        this.sendError(
          'INVALID_SEQUENCE',
          `Monotonic sequence violation: expected > ${this.lastSeq}`,
          frame.nonce,
        );
        this.core.anomalies.observe({
          productId: this.productId,
          licenseId: this.licenseId,
          clientIp: this.clientIp,
          replayOrSkewError: true,
          nowMs,
        });
        return;
      }
    }

    // 4. Timestamp clock-skew enforcement
    if (Math.abs(nowMs - frame.timestamp) > this.config.clockSkewMs) {
      this.core.anomalies.observe({
        productId: this.productId,
        licenseId: this.licenseId,
        clientIp: this.clientIp,
        replayOrSkewError: true,
        nowMs,
      });
      this.sendErrorAndEnforceAuthGate(
        'CLOCK_SKEW',
        'Frame timestamp outside acceptable clock skew window',
        frame.nonce,
        {
          server_time: nowMs,
          max_skew_ms: this.config.clockSkewMs,
        },
      );
      return;
    }

    // 5. Anti-replay nonce check (scoped both globally and per connection)
    const ttlMs = this.config.clockSkewMs * 2 + 60_000;
    const freshGlobal = this.core.nonceStore.checkAndRecord('tls:global', frame.nonce, ttlMs, nowMs);
    if (!freshGlobal) {
      this.core.anomalies.observe({
        productId: this.productId,
        licenseId: this.licenseId,
        clientIp: this.clientIp,
        replayOrSkewError: true,
        nowMs,
      });
      this.sendErrorAndEnforceAuthGate(
        'REPLAY_DETECTED',
        'Frame nonce has already been used',
        frame.nonce,
      );
      return;
    }

    this.lastSeq = frame.seq;

    switch (frame.type) {
      case 'AUTH_REQUEST':
        await this.handleAuthRequest(frame, clientNonceRaw, nowMs);
        break;
      case 'HEARTBEAT':
        await this.handleHeartbeat(frame, nowMs);
        break;
      case 'GET_VARIABLE':
        await this.handleGetVariable(frame, nowMs);
        break;
      case 'DOWNLOAD_REQUEST':
        await this.handleDownloadRequest(frame, nowMs);
        break;
      case 'OFFLINE_LEASE_REQUEST':
        await this.handleOfflineLeaseRequest(frame, nowMs);
        break;
      case 'DEACTIVATE':
        await this.handleDeactivate(frame, nowMs);
        break;
      case 'LOGOUT':
        await this.handleLogout(frame, nowMs);
        break;
    }
  }

  private deriveOptionalSessionKey(
    payload: Record<string, unknown>,
    clientNonceRaw: Buffer,
  ): Buffer | null {
    const clientPub = strField(payload, 'client_x25519_pub', 'clientX25519Pub');
    if (!clientPub) return null;
    const shared = computeX25519SharedSecret(this.ephemeralX25519.privateKey, clientPub);
    try {
      return deriveV2SessionKey(shared, this.serverNonceRaw, clientNonceRaw);
    } finally {
      shared.fill(0);
    }
  }

  private async handleAuthRequest(
    frame: ClientFrame,
    clientNonceRaw: Buffer,
    nowMs: number,
  ): Promise<void> {
    const payload = frame.payload;
    const productSlugOrId = strField(payload, 'product', 'app', 'product_id', 'productId');
    const licenseKey = strField(payload, 'license_key', 'licenseKey', 'key');
    const username = strField(payload, 'username', 'user');
    // Preserve password verbatim without `.trim()` so leading/trailing spaces match Argon2id hash (M2-B14),
    // and enforce 1..128 chars + <= MAX_PASSWORD_UTF8_BYTES (1024) matching HTTP register/login parity (T5-C1-04)
    const password =
      typeof payload.password === 'string' &&
      payload.password.length >= 1 &&
      payload.password.length <= 128 &&
      Buffer.byteLength(payload.password, 'utf8') <= MAX_PASSWORD_UTF8_BYTES
        ? payload.password
        : undefined;
    const fingerprint = strField(payload, 'fingerprint', 'hwid');
    const clientVersion = strField(payload, 'client_version', 'clientVersion');
    const binarySha256 = strField(payload, 'binary_sha256', 'binarySha256');
    const isVm = boolField(payload, 'is_vm', 'isVm') ?? false;
    const machineName = strField(payload, 'machine_name', 'machineName');
    const platform = strField(payload, 'platform');
    const osInfo = strField(payload, 'os_info', 'osInfo');
    const cores = numField(payload, 'cores');
    const memoryBytes = numField(payload, 'memory_bytes', 'memoryBytes');
    const diskBytes = numField(payload, 'disk_bytes', 'diskBytes');
    const instanceId = strField(payload, 'instance_id', 'instanceId');
    const components = Array.isArray(payload.components)
      ? (payload.components as MachineComponentInput[])
      : undefined;
    const conditions =
      payload.conditions && typeof payload.conditions === 'object' && !Array.isArray(payload.conditions)
        ? (payload.conditions as Record<string, unknown>)
        : undefined;
    const meta =
      payload.meta && typeof payload.meta === 'object' && !Array.isArray(payload.meta)
        ? (payload.meta as Record<string, unknown>)
        : undefined;

    if (!productSlugOrId || !fingerprint || (!licenseKey && !(username && password))) {
      this.sendError(
        'MALFORMED_REQUEST',
        'product, fingerprint, and either license_key or username+password are required',
        frame.nonce,
      );
      this.destroySocket();
      return;
    }

    const compCheck = validateHardwareComponents(components);
    if (!compCheck.ok) {
      this.sendError('MALFORMED_REQUEST', compCheck.message, frame.nonce);
      this.destroySocket();
      return;
    }

    // Rate-limit TLS auth attempts per IP
    if (this.config.rateLimitEnabled) {
      const rl = this.core.rateLimiter.consume(
        `tls:auth:ip:${this.clientIp}`,
        this.config.rateLimitAuthRpm,
        60_000,
        1,
        nowMs,
      );
      if (!rl.allowed) {
        this.metrics.recordRateLimitHit();
        this.sendError('RATE_LIMITED', 'Authentication rate limit exceeded', frame.nonce, {
          retry_after_ms: rl.retryAfterMs,
        });
        this.destroySocket();
        return;
      }
    }

    // Derive X25519 + HKDF-SHA256 session key if client_x25519_pub provided
    let derivedKey: Buffer | null = null;
    try {
      derivedKey = this.deriveOptionalSessionKey(payload, clientNonceRaw);
    } catch (err) {
      const code = err instanceof CryptoError ? err.code : 'INVALID_PUBLIC_KEY';
      this.sendError(code, err instanceof Error ? err.message : 'Invalid X25519 key', frame.nonce);
      this.destroySocket();
      return;
    }

    let keyTransferred = false;
    try {
      const failAuth = (
        code: string,
        message: string,
        product?: ProductRecord | null,
        licenseId?: string | null,
      ): void => {
        this.core.anomalies.observe({
          productId: product?.id ?? null,
          licenseId: licenseId ?? null,
          clientIp: this.clientIp,
          failedValidation: true,
          nowMs,
        });
        this.telemetryBatcher.enqueueValidation({
          productId: product?.id ?? null,
          licenseId: licenseId ?? null,
          keyPrefix: null,
          endpoint: 'tls:AUTH_REQUEST',
          code,
          valid: false,
          clientIp: this.clientIp,
          fingerprintHash: null,
          clientVersion: clientVersion ?? null,
          latencyMs: Date.now() - nowMs,
        });
        const collapseStrict =
          product?.enumerationProtection === 'STRICT' &&
          STRICT_COLLAPSE_CODES.has(code as ValidationCode);
        this.writeSignedFrame('AUTH_RESPONSE', frame.nonce, {
          valid: false,
          code: collapseStrict ? 'INVALID_LICENSE' : code,
          message: collapseStrict ? 'License is invalid or unavailable' : message,
        });
        this.destroySocket();
      };

      const product = this.core.products.getByIdOrSlug(productSlugOrId);
      if (!product) {
        failAuth('NOT_FOUND', 'Product not found');
        return;
      }
      this.preferredKid = product.signingKid;

      if (product.killSwitchEnabled) {
        failAuth(
          'KILL_SWITCH_ACTIVE',
          product.killSwitchMessage ?? 'Product kill switch is currently active',
          product,
        );
        return;
      }

      let targetLicense: LicenseRecord;
      let targetPolicy: PolicyRecord;
      let targetUserId: string | null = null;

      if (licenseKey) {
        const lookup = this.core.licenses.lookupByKey(licenseKey, nowMs);
        if (!lookup.formatValid) {
          failAuth('KEY_FORMAT_INVALID', 'License key format or check digits are invalid', product);
          return;
        }
        if (!lookup.bundle) {
          failAuth('NOT_FOUND', 'License not found', product);
          return;
        }
        if (lookup.bundle.license.productId !== product.id) {
          failAuth('PRODUCT_SCOPE_MISMATCH', 'License does not belong to requested product', product);
          return;
        }
        targetLicense = lookup.bundle.license;
        targetPolicy = lookup.bundle.policy;
        targetUserId = lookup.bundle.license.userId;
      } else {
        const maxAttempts = this.core.telemetryAndSettings.getTypedSetting<number>(
          'max_login_attempts',
          5,
        );
        const lockoutSec = this.core.telemetryAndSettings.getTypedSetting<number>(
          'lockout_duration_seconds',
          900,
        );
        const authRes = await this.core.users.authenticate(username!, password!, {
          maxAttempts,
          lockoutSec,
          nowMs,
        });

        // CRITICAL (M2-B10): Abort immediately if client disconnected or was revoked during Argon2id!
        if (this.closed || this.revoked || this.socket.destroyed || !this.socket.writable) {
          return;
        }

        if (!authRes.ok || !authRes.user) {
          // Never enumerate account existence, ban vs bad password, or lockout details!
          failAuth('UNAUTHORIZED', 'Invalid username or password', product);
          return;
        }

        const requestedLicenseId = strField(payload, 'license_id', 'licenseId');
        const selected = selectUserLoginCandidateLicense(
          this.core,
          product.id,
          authRes.user.id,
          nowMs,
          requestedLicenseId,
        );
        if (!selected) {
          const trimmedNoLicFp = fingerprint.trim();
          const noLicFpHash = isValidFingerprintInput(trimmedNoLicFp)
            ? this.core.machinesAndLeases.hashFingerprint(trimmedNoLicFp)
            : null;
          const noLicHwidCandidates: string[] = [];
          if (noLicFpHash) noLicHwidCandidates.push(noLicFpHash);
          if (trimmedNoLicFp.length > 0) noLicHwidCandidates.push(trimmedNoLicFp);
          const noLicCompHashes: string[] = [];
          for (const c of compCheck.normalized) {
            noLicCompHashes.push(this.core.machinesAndLeases.hashComponent(c.type, c.value));
            noLicCompHashes.push(c.value);
          }
          const actorBl = this.core.blacklists.check({
            productId: product.id,
            ip: this.clientIp,
            hwids: noLicHwidCandidates,
            componentHashes: noLicCompHashes,
            userId: authRes.user.id,
            username: authRes.user.username,
            emailHash: sha256Hex(authRes.user.email.trim().toLowerCase()),
            nowMs,
          });
          if (actorBl.blocked) {
            failAuth('BLACKLISTED', actorBl.reason ?? 'Request matched blacklist rule', product);
            return;
          }
          failAuth('NOT_FOUND', 'No active license found for user on this product', product);
          return;
        }
        const loadedLic = this.core.licenses.getById(selected.id);
        const loadedPol = this.core.policies.getById(selected.policyId);
        if (!loadedLic || !loadedPol) {
          failAuth('NOT_FOUND', 'No active license found for user on this product', product);
          return;
        }
        targetLicense = loadedLic;
        targetPolicy = loadedPol;
        targetUserId = authRes.user.id;
      }

      // Steps 8-13 strictly BEFORE Steps 14-15 (VERSION_OUTDATED / CHECKSUM_MISMATCH) per PROJECT.md §5!
      const trimmedFp = fingerprint.trim();
      const fpHash = isValidFingerprintInput(trimmedFp)
        ? this.core.machinesAndLeases.hashFingerprint(trimmedFp)
        : null;
      const incomingCompHashes: string[] = [];
      for (const c of compCheck.normalized) {
        incomingCompHashes.push(this.core.machinesAndLeases.hashComponent(c.type, c.value));
        incomingCompHashes.push(c.value);
      }
      const hwidCandidates: string[] = [];
      if (fpHash) hwidCandidates.push(fpHash);
      if (trimmedFp.length > 0) hwidCandidates.push(trimmedFp);

      const ownerRow = targetLicense.userId
        ? (this.core.db
            .prepare('SELECT id, username, email, status, ban_reason FROM users WHERE id = ?')
            .get(targetLicense.userId) as
            | { id: string; username: string; email: string; status: string; ban_reason: string | null }
            | undefined)
        : undefined;
      const authUserRow =
        targetUserId && targetUserId !== targetLicense.userId
          ? (this.core.db
              .prepare('SELECT id, username, email, status, ban_reason FROM users WHERE id = ?')
              .get(targetUserId) as
              | { id: string; username: string; email: string; status: string; ban_reason: string | null }
              | undefined)
          : ownerRow;
      const primaryUser = ownerRow ?? authUserRow;

      // Step 8: BLACKLISTED
      const bl = this.core.blacklists.check({
        productId: product.id,
        ip: this.clientIp,
        hwids: hwidCandidates,
        componentHashes: incomingCompHashes,
        userId: primaryUser?.id ?? targetLicense.userId,
        username: primaryUser?.username ?? null,
        emailHash: primaryUser ? sha256Hex(primaryUser.email.trim().toLowerCase()) : null,
        keyPrefix: targetLicense.keyPrefix,
        nowMs,
      });
      if (bl.blocked) {
        failAuth('BLACKLISTED', bl.reason ?? 'Request matched blacklist rule', product, targetLicense.id);
        return;
      }
      if (ownerRow && authUserRow && ownerRow.id !== authUserRow.id) {
        const bl2 = this.core.blacklists.check({
          productId: product.id,
          userId: authUserRow.id,
          username: authUserRow.username,
          emailHash: sha256Hex(authUserRow.email.trim().toLowerCase()),
          nowMs,
        });
        if (bl2.blocked) {
          failAuth('BLACKLISTED', bl2.reason ?? 'Request matched blacklist rule', product, targetLicense.id);
          return;
        }
      }

      // Step 9: BANNED
      if (targetLicense.status === 'banned') {
        failAuth('BANNED', targetLicense.revokeReason ?? 'License is banned', product, targetLicense.id);
        return;
      }
      if (ownerRow?.status === 'banned' || authUserRow?.status === 'banned') {
        failAuth(
          'BANNED',
          ownerRow?.ban_reason ?? authUserRow?.ban_reason ?? 'Account is banned',
          product,
          targetLicense.id,
        );
        return;
      }

      // Step 10: REVOKED
      if (targetLicense.status === 'revoked') {
        failAuth('REVOKED', targetLicense.revokeReason ?? 'License has been revoked', product, targetLicense.id);
        return;
      }

      // Step 11: SUSPENDED
      if (targetLicense.status === 'suspended') {
        failAuth('SUSPENDED', 'License is suspended', product, targetLicense.id);
        return;
      }
      if (ownerRow?.status === 'suspended' || authUserRow?.status === 'suspended') {
        failAuth('SUSPENDED', 'Account is suspended', product, targetLicense.id);
        return;
      }

      // Step 12: FROZEN
      if (targetLicense.status === 'frozen') {
        failAuth('FROZEN', 'License is currently frozen', product, targetLicense.id);
        return;
      }

      // Step 13: EXPIRED (starts_at + grace_period_seconds)
      if (targetLicense.startsAt && parseIsoMs(targetLicense.startsAt) > nowMs) {
        failAuth('EXPIRED', 'License validity window has not started yet', product, targetLicense.id);
        return;
      }
      if (
        targetLicense.status === 'expired' ||
        (targetLicense.expiresAt !== null &&
          parseIsoMs(targetLicense.expiresAt) + targetPolicy.gracePeriodSeconds * 1000 <= nowMs)
      ) {
        failAuth('EXPIRED', 'License has expired', product, targetLicense.id);
        return;
      }

      // Step 14 & 15: Version & Binary Hash Gates (strictly AFTER Steps 5-13!)
      const versionGate = checkClientVersionGate(product, clientVersion);
      if (!versionGate.ok) {
        failAuth(
          'VERSION_OUTDATED',
          versionGate.reason ?? 'Client version outdated',
          product,
          targetLicense.id,
        );
        return;
      }

      const binaryGate = checkBinaryHashGate(product, binarySha256);
      if (!binaryGate.ok) {
        failAuth(
          'CHECKSUM_MISMATCH',
          binaryGate.reason ?? 'Client binary checksum mismatch',
          product,
          targetLicense.id,
        );
        return;
      }

      // Steps 16..19: Read-only machine checks strictly BEFORE activate() (and BEFORE Step 20/21 seat checks)
      const machPre = precheckMachineActivationReadOnly(this.core, {
        product,
        policy: targetPolicy,
        license: targetLicense,
        fingerprint,
        components,
        isVm,
        conditions,
      });
      if (!machPre.ok) {
        failAuth(machPre.code, machPre.message, product, targetLicense.id);
        return;
      }

      const targetLicenseId = targetLicense.id;
      const targetKeyPrefix = targetLicense.keyPrefix;

      const actRes = this.core.machinesAndLeases.activate({
        licenseId: targetLicenseId,
        fingerprint,
        components,
        machineName: machineName ?? null,
        platform: platform ?? null,
        osInfo: osInfo ?? null,
        clientIp: this.clientIp,
        clientVersion: clientVersion ?? null,
        cores: cores ?? null,
        memoryBytes: memoryBytes ?? null,
        diskBytes: diskBytes ?? null,
        isVm,
        instanceId: instanceId ?? null,
        sessionType: 'client_tls',
        conditions,
        meta,
        userId: targetUserId,
        nowMs,
      });

      if (!actRes.valid || !actRes.lease || !actRes.leaseToken || !actRes.machine) {
        failAuth(actRes.code, actRes.message, product, targetLicenseId);
        return;
      }

      // Guard before transferring sessionKey & registering session in case socket closed synchronously
      if (this.closed || this.revoked || this.socket.destroyed || !this.socket.writable) {
        return;
      }

      if (this.handshakeTimer) {
        clearTimeout(this.handshakeTimer);
        this.handshakeTimer = null;
      }

      const freshLic = this.core.licenses.getById(targetLicenseId);
      const policy = freshLic ? this.core.policies.getById(freshLic.policyId) : null;
      const compRows = this.core.db
        .prepare('SELECT component_hash FROM machine_components WHERE machine_id = ?')
        .all(actRes.machine.id) as Array<{ component_hash: string }>;

      const userIdsSet = new Set<string>();
      if (actRes.lease.userId) userIdsSet.add(actRes.lease.userId);
      if (freshLic?.userId) userIdsSet.add(freshLic.userId);

      this.authenticated = true;
      this.sessionKey = derivedKey;
      keyTransferred = true;
      this.leaseToken = actRes.leaseToken;
      this.leaseId = actRes.lease.id;
      this.licenseId = targetLicenseId;
      this.machineId = actRes.machine.id;
      this.productId = product.id;
      this.userIds = [...userIdsSet];
      this.fingerprintHash = actRes.machine.fingerprintHash;
      this.rawFingerprint = trimmedFp;
      this.componentHashes = compRows.map((c) => c.component_hash);
      this.keyPrefix = targetKeyPrefix;
      this.clientVersion = clientVersion ?? null;
      this.leaseExpiresAtMs = parseIsoMs(actRes.lease.expiresAt);

      this.registry.indexAuthenticated(this);

      this.telemetryBatcher.enqueueValidation({
        productId: product.id,
        licenseId: targetLicenseId,
        keyPrefix: targetKeyPrefix,
        endpoint: 'tls:AUTH_REQUEST',
        code: 'VALID',
        valid: true,
        clientIp: this.clientIp,
        fingerprintHash: actRes.machine.fingerprintHash,
        clientVersion: clientVersion ?? null,
        latencyMs: Date.now() - nowMs,
      });

      this.core.anomalies.observe({
        productId: product.id,
        licenseId: targetLicenseId,
        clientIp: this.clientIp,
        fingerprintHash: actRes.machine.fingerprintHash,
        maxMachines: freshLic?.maxMachinesOverride ?? policy?.maxMachines ?? null,
        failedValidation: false,
        nowMs,
      });

      this.writeSignedFrame('AUTH_RESPONSE', frame.nonce, {
        valid: true,
        code: 'VALID',
        message: actRes.message,
        lease_id: actRes.lease.id,
        lease_token: actRes.leaseToken,
        license_id: targetLicenseId,
        product_id: product.id,
        machine_id: actRes.machine.id,
        expires_at: actRes.lease.expiresAt,
        heartbeat_interval_seconds: policy?.heartbeatIntervalSeconds ?? 120,
        lease_ttl_seconds: policy?.leaseTtlSeconds ?? 600,
        entitlements: (actRes.entitlements ?? []).filter((e) => e.active).map((e) => e.slug),
        variables: actRes.variables ?? {},
        epoch: actRes.epoch ?? this.core.epochs.get(`license:${targetLicenseId}`),
        session_encrypted: this.sessionKey !== null,
      });
    } finally {
      if (derivedKey && !keyTransferred) {
        derivedKey.fill(0);
      }
    }
  }

  private async handleHeartbeat(frame: ClientFrame, nowMs: number): Promise<void> {
    if (!this.leaseToken) {
      this.sendError('UNAUTHORIZED', 'Not authenticated', frame.nonce);
      return;
    }

    // M2-E06 (C8-04): Enforce raw-HWID blacklist parity strictly BEFORE heartbeat()
    if (this.rawFingerprint) {
      const rawHwidBl = this.core.blacklists.check({
        productId: this.productId,
        hwid: this.rawFingerprint,
        nowMs,
      });
      if (rawHwidBl.blocked) {
        const msg = rawHwidBl.reason ?? 'Hardware is blocked by blacklist rule';
        this.writeSignedFrame('HEARTBEAT_RESPONSE', frame.nonce, {
          valid: false,
          code: 'BLACKLISTED',
          message: msg,
        });
        this.forceRevoke(msg, 'BLACKLISTED');
        return;
      }
    }

    // M2-E03 (C7-03): Reject deactivated/dead machines strictly when lease is still active & unexpired
    const existingLease = this.core.machinesAndLeases.getLeaseByToken(this.leaseToken);
    if (existingLease) {
      const machCheck = checkActiveLeaseMachineStatus(this.core, existingLease, nowMs);
      if (!machCheck.ok) {
        this.writeSignedFrame('HEARTBEAT_RESPONSE', frame.nonce, {
          valid: false,
          code: machCheck.code!,
          message: machCheck.message!,
        });
        this.forceRevoke(machCheck.message!, machCheck.code!);
        return;
      }
    }

    const rotateToken = boolField(frame.payload, 'rotate_token', 'rotateToken') ?? false;
    const clientVersion = strField(frame.payload, 'client_version', 'clientVersion') ?? this.clientVersion;

    const hb = this.core.machinesAndLeases.heartbeat({
      leaseToken: this.leaseToken,
      rotateToken,
      clientIp: this.clientIp,
      clientVersion,
      seq: frame.seq,
      nowMs,
    });

    if (!hb.valid || !hb.lease) {
      this.writeSignedFrame('HEARTBEAT_RESPONSE', frame.nonce, {
        valid: false,
        code: hb.code,
        message: hb.message,
      });
      this.forceRevoke(hb.message, hb.code);
      return;
    }

    if (hb.leaseToken) {
      this.leaseToken = hb.leaseToken;
    }
    this.leaseExpiresAtMs = parseIsoMs(hb.lease.expiresAt);

    this.writeSignedFrame('HEARTBEAT_RESPONSE', frame.nonce, {
      valid: true,
      code: 'VALID',
      message: hb.message,
      expires_at: hb.expiresAt ?? hb.lease.expiresAt,
      ...(rotateToken && hb.leaseToken ? { lease_token: hb.leaseToken } : {}),
      resurrected: Boolean(hb.resurrected),
      entitlements: (hb.entitlements ?? []).filter((e) => e.active).map((e) => e.slug),
      variables: hb.variables ?? {},
      epoch: hb.epoch ?? this.core.epochs.get(`license:${this.licenseId!}`),
    });
  }

  private async handleGetVariable(frame: ClientFrame, nowMs: number): Promise<void> {
    if (!this.leaseToken) {
      this.sendError('UNAUTHORIZED', 'Not authenticated', frame.nonce);
      return;
    }

    let verified;
    try {
      verified = verifyActiveClientLease(
        this.core,
        this.leaseToken,
        this.clientIp,
        nowMs,
        this.rawFingerprint ? [this.rawFingerprint] : undefined,
      );
    } catch (err) {
      const code =
        err instanceof CoreError || err instanceof HttpServerError ? err.code : 'UNAUTHORIZED';
      const msg = err instanceof Error ? err.message : 'Lease is not active';
      this.sendError(code, msg, frame.nonce);
      if (
        [
          'REVOKED',
          'BANNED',
          'SUSPENDED',
          'FROZEN',
          'EXPIRED',
          'BLACKLISTED',
          'KILL_SWITCH_ACTIVE',
          'HEARTBEAT_DEAD',
        ].includes(code)
      ) {
        this.forceRevoke(msg, code);
      }
      return;
    }

    const singleKey = strField(frame.payload, 'key', 'var_key', 'varKey');
    const rawKeys = Array.isArray(frame.payload.keys)
      ? frame.payload.keys.filter((k): k is string => typeof k === 'string' && k.length > 0)
      : undefined;
    const keys = singleKey ? [singleKey] : rawKeys;

    const resolved = this.core.variables.resolveForLease({
      productId: verified.product.id,
      policyId: verified.policy.id,
      licenseId: verified.license.id,
      userId: verified.license.userId ?? verified.lease.userId,
      activeEntitlementSlugs: verified.activeEntitlementSlugs,
      keys,
    });

    const wantEncrypt = boolField(frame.payload, 'encrypt') === true;
    if (wantEncrypt && this.sessionKey) {
      const aad = `tls-var:${verified.product.id}:${verified.lease.id}:${frame.seq}`;
      const sealed = encryptAesGcm(Buffer.from(JSON.stringify(resolved), 'utf8'), this.sessionKey, aad);
      this.writeSignedFrame('VARIABLE_RESPONSE', frame.nonce, {
        encrypted: true,
        aad,
        iv: sealed.iv.toString('base64'),
        auth_tag: sealed.authTag.toString('base64'),
        ciphertext: sealed.ciphertext.toString('base64'),
      });
      return;
    }

    this.writeSignedFrame('VARIABLE_RESPONSE', frame.nonce, {
      encrypted: false,
      ...(singleKey ? { key: singleKey, value: resolved[singleKey] ?? null, found: singleKey in resolved } : {}),
      variables: resolved,
    });
  }

  private async handleDownloadRequest(frame: ClientFrame, nowMs: number): Promise<void> {
    if (!this.leaseToken || !this.productId) {
      this.sendError('UNAUTHORIZED', 'Not authenticated', frame.nonce);
      return;
    }
    if (!this.sessionKey) {
      this.sendError(
        'SESSION_KEY_REQUIRED',
        'X25519 session key (client_x25519_pub in AUTH_REQUEST) is required for encrypted file downloads',
        frame.nonce,
      );
      return;
    }

    const fileid = strField(frame.payload, 'fileid', 'file_id', 'fileId');
    if (!fileid) {
      this.sendError('MALFORMED_REQUEST', 'fileid is required', frame.nonce);
      return;
    }

    let verified;
    try {
      verified = verifyActiveClientLease(
        this.core,
        this.leaseToken,
        this.clientIp,
        nowMs,
        this.rawFingerprint ? [this.rawFingerprint] : undefined,
      );
    } catch (err) {
      const code =
        err instanceof CoreError || err instanceof HttpServerError ? err.code : 'UNAUTHORIZED';
      const msg = err instanceof Error ? err.message : 'Lease is not active';
      this.sendError(code, msg, frame.nonce);
      if (
        [
          'REVOKED',
          'BANNED',
          'SUSPENDED',
          'FROZEN',
          'EXPIRED',
          'BLACKLISTED',
          'KILL_SWITCH_ACTIVE',
          'HEARTBEAT_DEAD',
        ].includes(code)
      ) {
        this.forceRevoke(msg, code);
      }
      return;
    }

    const file = this.core.fileVault.getActiveFileByFileId(verified.product.id, fileid);
    if (!file) {
      this.sendError('NOT_FOUND', `File "${fileid}" not found`, frame.nonce);
      return;
    }

    // Issue + consume internal ticket so FileVaultService atomically enforces
    // kill-switch, entitlement, role, active user/lease, AND FROM_FIRST_DOWNLOAD lazy expiry!
    try {
      const issued = this.core.fileVault.issueDownloadTicket({
        fileId: file.id,
        leaseId: verified.lease.id,
        licenseId: verified.license.id,
        ttlSeconds: 30,
        nowMs,
      });
      this.core.fileVault.consumeDownloadTicket(issued.ticket, file.id, nowMs);
    } catch (err) {
      const code = err instanceof CoreError ? err.code : 'FORBIDDEN';
      const msg = err instanceof Error ? err.message : 'Download not authorized';
      this.sendError(code, msg, frame.nonce);
      return;
    }

    const defaultChunk = this.core.telemetryAndSettings.getTypedSetting<number>(
      'file_chunk_size_default',
      65_536,
    );
    const minChunk = Math.max(
      4_096,
      this.core.telemetryAndSettings.getTypedSetting<number>('file_chunk_size_min', 4_096),
    );
    const maxChunk = Math.min(
      262_144,
      this.core.telemetryAndSettings.getTypedSetting<number>('file_chunk_size_max', 262_144),
    );
    const reqChunk = numField(frame.payload, 'chunk_size', 'chunkSize') ?? defaultChunk;
    const chunkSize = Math.min(maxChunk, Math.max(minChunk, Math.floor(reqChunk)));
    const totalChunks = file.fileSize === 0 ? 0 : Math.ceil(file.fileSize / chunkSize);

    const logId = this.core.fileVault.startDownloadLog({
      fileId: file.id,
      licenseId: verified.license.id,
      userId: verified.license.userId ?? verified.lease.userId,
      leaseId: verified.lease.id,
      clientIp: this.clientIp,
      fileSize: file.fileSize,
    });

    // Open AES-256-GCM decrypt stream inside try/catch BEFORE emitting DOWNLOAD_META (M2-B09)
    let stream: Readable;
    try {
      stream = this.core.fileVault.createDecryptStream(file.id).stream;
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : 'Unable to open encrypted vault artifact';
      this.core.fileVault.failDownloadLog(logId, errMsg, 0, false);
      if (!this.revoked && !this.closed) {
        this.sendError('DOWNLOAD_FAILED', 'File transfer failed', frame.nonce);
      }
      return;
    }

    if (file.fileSize === 0) {
      try {
        // Drain 0-byte decrypt stream so AES-256-GCM verifies the 16-byte authentication tag and vault disk blob!
        for await (const _chunk of stream) {
          if (this.revoked || this.closed) {
            stream.destroy();
            throw new Error('Transfer aborted due to session revocation');
          }
        }
        if (this.revoked || this.closed) {
          throw new Error('Transfer aborted due to session revocation');
        }
        this.writeSignedFrame('DOWNLOAD_META', frame.nonce, {
          fileid: file.fileid,
          filename: file.filename,
          mime_type: file.mimeType,
          version: file.version,
          file_size: file.fileSize,
          sha256: file.sha256Hash,
          chunk_size: chunkSize,
          total_chunks: 0,
        });
        this.core.fileVault.completeDownloadLog(logId, 0);
        this.writeSignedFrame('DOWNLOAD_COMPLETE', frame.nonce, {
          fileid: file.fileid,
          sha256: file.sha256Hash,
          total_bytes: 0,
          total_chunks: 0,
        });
      } catch (err) {
        if (!stream.destroyed) stream.destroy();
        const errMsg = err instanceof Error ? err.message : 'Download integrity verification failed';
        this.core.fileVault.failDownloadLog(logId, errMsg, 0, this.revoked || this.closed);
        if (!this.revoked && !this.closed) {
          this.sendError('DOWNLOAD_FAILED', 'File transfer failed', frame.nonce);
        }
      }
      return;
    }

    this.writeSignedFrame('DOWNLOAD_META', frame.nonce, {
      fileid: file.fileid,
      filename: file.filename,
      mime_type: file.mimeType,
      version: file.version,
      file_size: file.fileSize,
      sha256: file.sha256Hash,
      chunk_size: chunkSize,
      total_chunks: totalChunks,
    });

    let bytesSent = 0;
    let chunkIndex = 0;

    const emitEncryptedChunk = async (plainChunk: Buffer): Promise<void> => {
      if (this.revoked || this.closed || !this.sessionKey) {
        throw new Error('Connection revoked or closed during transfer');
      }
      // CRITICAL: AAD uses client-facing `file.fileid` slug, NOT internal UUID `file.id`!
      const enc = encryptFileChunk(
        plainChunk,
        this.sessionKey,
        file.fileid,
        chunkIndex,
        totalChunks,
      );
      const tagB64 = enc.authTag.toString('base64');
      const ok = this.writeSignedFrame('DOWNLOAD_CHUNK', frame.nonce, {
        fileid: file.fileid,
        chunk_index: chunkIndex,
        total_chunks: totalChunks,
        iv: enc.iv.toString('base64'),
        auth_tag: tagB64,
        tag: tagB64,
        ciphertext: enc.ciphertext.toString('base64'),
      });
      chunkIndex++;
      bytesSent += plainChunk.byteLength;
      if (!ok) {
        const drained = await waitForDrainOrClose(this.socket);
        if (!drained) {
          throw new Error('Socket closed during backpressure wait');
        }
      }
    };

    try {
      let pending: Buffer = Buffer.alloc(0);
      for await (const rawPart of stream) {
        if (this.revoked || this.closed) {
          stream.destroy();
          throw new Error('Transfer aborted due to session revocation');
        }
        const part = Buffer.isBuffer(rawPart) ? rawPart : Buffer.from(rawPart as Uint8Array);
        pending = pending.byteLength > 0 ? Buffer.concat([pending, part]) : part;

        while (pending.byteLength >= chunkSize) {
          const slice = pending.subarray(0, chunkSize);
          pending = pending.subarray(chunkSize);
          await emitEncryptedChunk(slice);
        }
      }

      if (pending.byteLength > 0) {
        await emitEncryptedChunk(pending);
      }

      if (this.revoked || this.closed) {
        throw new Error('Transfer aborted due to session revocation');
      }

      this.core.fileVault.completeDownloadLog(logId, bytesSent);
      this.writeSignedFrame('DOWNLOAD_COMPLETE', frame.nonce, {
        fileid: file.fileid,
        sha256: file.sha256Hash,
        total_bytes: bytesSent,
        total_chunks: chunkIndex,
      });
    } catch (err) {
      if (!stream.destroyed) stream.destroy();
      const errMsg = err instanceof Error ? err.message : 'Download streaming failed';
      this.core.fileVault.failDownloadLog(logId, errMsg, bytesSent, this.revoked || this.closed);
      if (!this.revoked && !this.closed) {
        this.sendError('DOWNLOAD_FAILED', 'File transfer failed', frame.nonce);
      }
    }
  }

  private async handleOfflineLeaseRequest(frame: ClientFrame, nowMs: number): Promise<void> {
    if (!this.leaseToken) {
      this.sendError('UNAUTHORIZED', 'Not authenticated', frame.nonce);
      return;
    }

    const durationSeconds = numField(frame.payload, 'duration_seconds', 'durationSeconds');
    if (!durationSeconds || !Number.isSafeInteger(durationSeconds) || durationSeconds < 60) {
      this.sendError('MALFORMED_REQUEST', 'duration_seconds (>= 60 integer) is required', frame.nonce);
      return;
    }

    const fingerprint = strField(frame.payload, 'fingerprint', 'hwid');
    const extraHwids = [this.rawFingerprint, fingerprint].filter(
      (v): v is string => typeof v === 'string' && v.length > 0,
    );

    // Enforce live request-IP/CIDR, raw-HWID blacklists & active machine/license/user state strictly BEFORE borrow()
    try {
      verifyActiveClientLease(
        this.core,
        this.leaseToken,
        this.clientIp,
        nowMs,
        extraHwids.length > 0 ? extraHwids : undefined,
      );
    } catch (err) {
      const code =
        err instanceof CoreError || err instanceof HttpServerError ? err.code : 'UNAUTHORIZED';
      const msg = err instanceof Error ? err.message : 'Lease is not active';
      this.sendError(code, msg, frame.nonce);
      if (
        [
          'REVOKED',
          'BANNED',
          'SUSPENDED',
          'FROZEN',
          'EXPIRED',
          'BLACKLISTED',
          'KILL_SWITCH_ACTIVE',
          'HEARTBEAT_DEAD',
        ].includes(code)
      ) {
        this.forceRevoke(msg, code);
      }
      return;
    }

    const rawLicenseKey = strField(frame.payload, 'license_key', 'licenseKey');
    let canonicalLicenseKey: string | undefined;
    if (rawLicenseKey) {
      const parsed = parseAndValidateLicenseKey(rawLicenseKey);
      if (!parsed.valid || !parsed.canonicalKey) {
        this.sendError('KEY_FORMAT_INVALID', 'Invalid license_key format', frame.nonce);
        return;
      }
      canonicalLicenseKey = parsed.canonicalKey;
    }

    const algRaw = strField(frame.payload, 'alg');
    const alg =
      algRaw === 'aes-256-gcm+ed25519' || algRaw === 'base64+ed25519' ? algRaw : undefined;

    try {
      const borrowed = this.core.machinesAndLeases.borrow({
        leaseToken: this.leaseToken,
        durationSeconds,
        alg,
        canonicalLicenseKey,
        fingerprint,
        nowMs,
      });
      this.leaseExpiresAtMs = parseIsoMs(borrowed.expiresAt);
      this.writeSignedFrame('OFFLINE_LEASE_RESPONSE', frame.nonce, {
        valid: true,
        lease_id: borrowed.lease.id,
        expires_at: borrowed.expiresAt,
        borrow_cert_pem: borrowed.borrowCertPem,
      });
    } catch (err) {
      const code =
        err instanceof CoreError || err instanceof HttpServerError ? err.code : 'FORBIDDEN';
      const msg = err instanceof Error ? err.message : 'Offline borrow denied';
      this.sendError(code, msg, frame.nonce);
    }
  }

  private async handleDeactivate(frame: ClientFrame, nowMs: number): Promise<void> {
    if (!this.leaseToken) {
      this.sendError('UNAUTHORIZED', 'Not authenticated', frame.nonce);
      return;
    }

    // Enforce multi-dimensional blacklists strictly BEFORE mutating machine or hwid_resets_used
    const existingLease = this.core.machinesAndLeases.getLeaseByToken(this.leaseToken);
    if (existingLease) {
      try {
        assertLeaseNotBlacklisted(
          this.core,
          existingLease,
          this.clientIp,
          nowMs,
          this.rawFingerprint ? [this.rawFingerprint] : undefined,
        );
      } catch (err) {
        const code =
          err instanceof CoreError || err instanceof HttpServerError ? err.code : 'BLACKLISTED';
        const msg = err instanceof Error ? err.message : 'Access blacklisted';
        this.sendError(code, msg, frame.nonce);
        if (code === 'BLACKLISTED') {
          this.forceRevoke(msg, code);
        }
        return;
      }
    }

    const reason = strField(frame.payload, 'reason');
    this.suppressSelfRevoke = true;
    try {
      const res = this.core.machinesAndLeases.deactivate({
        leaseToken: this.leaseToken,
        clientIp: this.clientIp,
        isSelfService: true,
        isAdminOverride: false,
        reason,
        nowMs,
      });
      this.writeSignedFrame('DEACTIVATE_RESPONSE', frame.nonce, {
        deactivated: res.deactivated,
        machine_id: res.machineId ?? this.machineId,
        revoked_leases: res.revokedLeases,
      });
      this.destroySocket();
    } catch (err) {
      this.suppressSelfRevoke = false;
      const code =
        err instanceof CoreError || err instanceof HttpServerError ? err.code : 'FORBIDDEN';
      const msg = err instanceof Error ? err.message : 'Deactivation denied';
      this.sendError(code, msg, frame.nonce);
    }
  }

  private async handleLogout(frame: ClientFrame, nowMs: number): Promise<void> {
    if (!this.leaseToken) {
      this.sendError('UNAUTHORIZED', 'Not authenticated', frame.nonce);
      return;
    }

    // M2-E06 (SEC-R8-02 / C8-03): Enforce multi-dimensional blacklists strictly BEFORE releasing lease
    // or auto-deactivating unprotected floating machine seats!
    const existingLease = this.core.machinesAndLeases.getLeaseByToken(this.leaseToken);
    if (existingLease) {
      try {
        assertLeaseNotBlacklisted(
          this.core,
          existingLease,
          this.clientIp,
          nowMs,
          this.rawFingerprint ? [this.rawFingerprint] : undefined,
        );
      } catch (err) {
        const code =
          err instanceof CoreError || err instanceof HttpServerError ? err.code : 'BLACKLISTED';
        const msg = err instanceof Error ? err.message : 'Access blacklisted';
        this.sendError(code, msg, frame.nonce);
        if (code === 'BLACKLISTED') {
          this.forceRevoke(msg, code);
        }
        return;
      }
    }

    this.suppressSelfRevoke = true;
    const released = this.core.machinesAndLeases.releaseLease({
      leaseToken: this.leaseToken,
      nowMs,
    });

    this.writeSignedFrame('LOGOUT_RESPONSE', frame.nonce, {
      logged_out: true,
      released: released.released,
    });
    this.destroySocket();

    if (released.released && released.lease) {
      const epoch = this.core.epochs.get(`license:${released.lease.licenseId}`);
      this.core.bus.emit({
        type: 'LEASE_REVOKED',
        leaseId: released.lease.id,
        licenseId: released.lease.licenseId,
        productId: released.lease.productId,
        userId: released.lease.userId ?? undefined,
        reason: 'Client logged out',
        epoch,
        at: nowIso(nowMs),
      });
    }
  }
}
