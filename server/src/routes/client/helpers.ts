import crypto from 'node:crypto';
import {
  checkBinaryHashGate,
  checkClientVersionGate,
  computeX25519SharedSecret,
  type CoreContext,
  deriveV2SessionKey,
  type EffectiveEntitlement,
  encryptAesGcm,
  generateX25519KeyPair,
  isValidFingerprintInput,
  type LicenseRecord,
  type MachineComponentInput,
  type MachineRecord,
  parseIsoMs,
  type PolicyRecord,
  type ProductRecord,
  sha256Hex,
  validateHardwareComponents,
  VALIDATION_HTTP_STATUS,
  type ValidationCode,
  type ValidationPipelineResult,
} from '@sls/core';
import { z } from 'zod';
import type { ExtractedRequestReplayMeta } from '../../middleware/envelope.js';
import type { ServerContext } from '../../types.js';

export const componentInputSchema = z
  .object({
    type: z.enum(['cpu_id', 'motherboard', 'disk', 'os_machine_id', 'mac', 'custom']),
    value: z.string().min(1).max(512).optional(),
    hash: z.string().min(1).max(512).optional(),
  })
  .refine(
    (c) => (typeof c.value === 'string' && c.value.length > 0) || (typeof c.hash === 'string' && c.hash.length > 0),
    { message: 'Hardware component requires non-empty value or hash' },
  )
  .transform((c) => ({
    type: c.type,
    value: (c.value ?? c.hash)!,
  }));

export const optionalTimestampSchema = z.union([z.number().finite(), z.string().min(1).max(64)]).optional();

export interface SanitizedClientLicense {
  id: string;
  productId: string;
  policyId: string;
  keyPrefix: string;
  keyLast4: string;
  keyMasked: string;
  status: LicenseRecord['status'];
  model?: PolicyRecord['model'];
  protected: boolean;
  uses: number;
  maxUses: number | null;
  remainingUses: number | null;
  remaining: number | null;
  maxMachines: number | null;
  hwidResetsUsed: number;
  maxHwidResets: number | null;
  lastHwidResetAt: string | null;
  startsAt: string | null;
  expiresAt: string | null;
  firstValidatedAt: string | null;
  firstActivatedAt: string | null;
  metadata: Record<string, unknown> | null;
}

export function sanitizeLicenseForClient(
  license: LicenseRecord,
  policy?: PolicyRecord | null,
): SanitizedClientLicense {
  const maxUses = license.maxUsesOverride ?? policy?.maxUses ?? null;
  const remainingUses = maxUses !== null ? Math.max(0, maxUses - license.uses) : null;
  return {
    id: license.id,
    productId: license.productId,
    policyId: license.policyId,
    keyPrefix: license.keyPrefix,
    keyLast4: license.keyLast4,
    keyMasked: `${license.keyPrefix}-••••-••••-••••-••${license.keyLast4}`,
    status: license.status,
    ...(policy ? { model: policy.model } : {}),
    protected: license.protected !== null ? license.protected : (policy?.protected ?? false),
    uses: license.uses,
    maxUses,
    remainingUses,
    remaining: remainingUses,
    maxMachines: license.maxMachinesOverride ?? policy?.maxMachines ?? null,
    hwidResetsUsed: license.hwidResetsUsed,
    maxHwidResets: policy?.maxHwidResets ?? null,
    lastHwidResetAt: license.lastHwidResetAt,
    startsAt: license.startsAt,
    expiresAt: license.expiresAt,
    firstValidatedAt: license.firstValidatedAt,
    firstActivatedAt: license.firstActivatedAt,
    metadata: license.metadata,
  };
}

export interface SanitizedClientMachine {
  id: string;
  name: string | null;
  platform: string | null;
  osInfo: string | null;
  status: MachineRecord['status'];
  cores: number | null;
  memoryBytes: number | null;
  diskBytes: number | null;
  isVm: boolean;
  activatedAt: string;
  lastSeenAt: string;
  lastHeartbeatAt: string | null;
  deactivatedAt: string | null;
  meta: Record<string, unknown> | null;
}

export function sanitizeMachineForClient(machine: MachineRecord): SanitizedClientMachine {
  return {
    id: machine.id,
    name: machine.name,
    platform: machine.platform,
    osInfo: machine.osInfo,
    status: machine.status,
    cores: machine.cores,
    memoryBytes: machine.memoryBytes,
    diskBytes: machine.diskBytes,
    isVm: machine.isVm,
    activatedAt: machine.activatedAt,
    lastSeenAt: machine.lastSeenAt,
    lastHeartbeatAt: machine.lastHeartbeatAt,
    deactivatedAt: machine.deactivatedAt,
    meta: machine.meta,
  };
}

export interface WrappedX25519Payload {
  alg: 'x25519+hkdf-sha256+aes-256-gcm';
  serverX25519Pub: string;
  serverNonce: string;
  clientNonce: string;
  aad: string;
  iv: string;
  authTag: string;
  ciphertext: string;
}

export interface PreparedX25519Wrapper {
  wrap(plaintextObj: unknown, aad: string): WrappedX25519Payload;
  dispose(): void;
}

/**
 * Validates `clientX25519Pub` encoding and rejects low-order Curve25519 points via
 * `computeX25519SharedSecret`, zeroing the temporary shared secret immediately.
 */
export function assertValidClientX25519Pub(clientX25519Pub: string): void {
  const ephemeral = generateX25519KeyPair();
  const shared = computeX25519SharedSecret(ephemeral.privateKey, clientX25519Pub);
  try {
    // Shared secret derivation & low-order validation succeeded
  } finally {
    shared.fill(0);
  }
}

/**
 * Pre-validates `clientX25519Pub` and pre-derives the ephemeral X25519 shared secret
 * strictly BEFORE mutating seat/lease/activation state (`M2-E04`).
 * Callers MUST invoke `dispose()` in a `finally` block so the shared secret is always zeroed.
 */
export function prepareX25519Wrap(clientX25519Pub: string): PreparedX25519Wrapper {
  const ephemeral = generateX25519KeyPair();
  const serverNonceRaw = crypto.randomBytes(32);
  const clientNonceRaw = crypto.randomBytes(32);
  const shared = computeX25519SharedSecret(ephemeral.privateKey, clientX25519Pub);
  let disposed = false;

  const dispose = (): void => {
    if (!disposed) {
      disposed = true;
      shared.fill(0);
    }
  };

  return {
    wrap(plaintextObj: unknown, aad: string): WrappedX25519Payload {
      if (disposed) {
        throw new Error('Prepared X25519 wrapper already disposed');
      }
      let sessionKey: Buffer | null = null;
      let plaintext: Buffer | null = null;
      try {
        sessionKey = deriveV2SessionKey(shared, serverNonceRaw, clientNonceRaw);
        plaintext = Buffer.from(JSON.stringify(plaintextObj), 'utf8');
        const sealed = encryptAesGcm(plaintext, sessionKey, aad);
        return {
          alg: 'x25519+hkdf-sha256+aes-256-gcm',
          serverX25519Pub: ephemeral.publicKeyB64Url,
          serverNonce: serverNonceRaw.toString('base64url'),
          clientNonce: clientNonceRaw.toString('base64url'),
          aad,
          iv: sealed.iv.toString('base64'),
          authTag: sealed.authTag.toString('base64'),
          ciphertext: sealed.ciphertext.toString('base64'),
        };
      } finally {
        dispose();
        if (sessionKey) sessionKey.fill(0);
        if (plaintext) plaintext.fill(0);
      }
    },
    dispose,
  };
}

/**
 * Ephemerally wraps a JSON-serializable payload using X25519 + HKDF-SHA256 + AES-256-GCM.
 * Explicitly zeroes shared secret & derived key buffers in `finally`.
 */
export function wrapPayloadWithX25519(
  clientX25519Pub: string,
  plaintextObj: unknown,
  aad: string,
): WrappedX25519Payload {
  const prepared = prepareX25519Wrap(clientX25519Pub);
  try {
    return prepared.wrap(plaintextObj, aad);
  } finally {
    prepared.dispose();
  }
}

export interface SimpleWrappedX25519Variables {
  serverX25519Pub: string;
  salt: string;
  info: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

/**
 * Wraps runtime variables via fresh ephemeral X25519 + HKDF-SHA256(shared, salt, info, 32)
 * + AES-256-GCM (12-byte IV, 16-byte tag), zeroing ephemeral key material in `finally`.
 */
export function wrapPayloadSimpleX25519(
  clientX25519Pub: string,
  plaintextObj: unknown,
  info: string = 'sls-v2-variables',
): SimpleWrappedX25519Variables {
  const ephemeral = generateX25519KeyPair();
  const shared = computeX25519SharedSecret(ephemeral.privateKey, clientX25519Pub);
  const salt = crypto.randomBytes(32);
  let aesKey: Buffer | null = null;
  let plaintext: Buffer | null = null;
  try {
    aesKey = Buffer.from(crypto.hkdfSync('sha256', shared, salt, Buffer.from(info, 'utf8'), 32));
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, iv);
    plaintext = Buffer.from(JSON.stringify(plaintextObj), 'utf8');
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      serverX25519Pub: ephemeral.publicKeyB64Url,
      salt: salt.toString('base64url'),
      info,
      iv: iv.toString('base64'),
      tag: authTag.toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };
  } finally {
    shared.fill(0);
    if (aesKey) aesKey.fill(0);
    if (plaintext) plaintext.fill(0);
  }
}

/**
 * Selects the best candidate license for `(userId, productId)` on HTTP `/client/login`
 * and TLS `AUTH_REQUEST` (username+password path).
 *
 * 1. Explicit `requestedLicenseId` matches any license owned by `(userId, productId)` so
 *    Steps 8..13 return exact status codes on `STANDARD` and collapse on `STRICT` with granular logs.
 * 2. Otherwise prefers `status IN ('active', 'inactive')` within `[starts_at, expires_at + grace]`.
 * 3. Falls back to the user's most recent non-usable license on that product so Steps 9..13 report
 *    `BANNED` / `REVOKED` / `SUSPENDED` / `FROZEN` / `EXPIRED` accurately instead of `NOT_FOUND`.
 */
export function selectUserLoginCandidateLicense(
  core: CoreContext,
  productId: string,
  userId: string,
  nowMs: number,
  requestedLicenseId?: string,
): { id: string; policyId: string } | null {
  if (requestedLicenseId) {
    const exact = core.db
      .prepare(
        `SELECT l.id, l.policy_id
         FROM licenses l
         WHERE l.id = ? AND l.product_id = ? AND l.user_id = ?`,
      )
      .get(requestedLicenseId, productId, userId) as
      | { id: string; policy_id: string }
      | undefined;
    return exact ? { id: exact.id, policyId: exact.policy_id } : null;
  }

  const activeCandidates = core.db
    .prepare(
      `SELECT l.id, l.policy_id, l.starts_at, l.expires_at, p.grace_period_seconds
       FROM licenses l
       JOIN policies p ON p.id = l.policy_id
       WHERE l.product_id = ? AND l.user_id = ? AND l.status IN ('active', 'inactive')
       ORDER BY CASE WHEN l.expires_at IS NULL THEN 1 ELSE 0 END DESC, l.expires_at DESC, l.updated_at DESC, l.created_at DESC`,
    )
    .all(productId, userId) as Array<{
    id: string;
    policy_id: string;
    starts_at: string | null;
    expires_at: string | null;
    grace_period_seconds: number;
  }>;

  const usable = activeCandidates.find((c) => {
    if (c.starts_at !== null && parseIsoMs(c.starts_at) > nowMs) return false;
    if (c.expires_at === null) return true;
    return parseIsoMs(c.expires_at) + c.grace_period_seconds * 1000 > nowMs;
  });
  if (usable) {
    return { id: usable.id, policyId: usable.policy_id };
  }

  const fallback = core.db
    .prepare(
      `SELECT l.id, l.policy_id
       FROM licenses l
       WHERE l.product_id = ? AND l.user_id = ?
       ORDER BY l.updated_at DESC, l.created_at DESC
       LIMIT 1`,
    )
    .get(productId, userId) as { id: string; policy_id: string } | undefined;

  return fallback ? { id: fallback.id, policyId: fallback.policy_id } : null;
}

export interface ParsedByteRange {
  start: number;
  end: number;
}

/**
 * Strictly parses a single RFC 9110 `Range: bytes=...` header against `fileSize`.
 * Rejects multi-ranges, non-bytes units, reversed/out-of-bounds ranges, and zero-byte file ranges.
 */
export function parseSingleHttpRangeHeader(
  rawHeader: string,
  fileSize: number,
): { ok: true; range: ParsedByteRange } | { ok: false } {
  if (fileSize <= 0) return { ok: false };
  const trimmed = rawHeader.trim();
  if (!trimmed.toLowerCase().startsWith('bytes=')) return { ok: false };
  const spec = trimmed.slice(6).trim();
  // Reject multi-range requests (e.g. bytes=0-10, 20-30)
  if (!spec || spec.includes(',')) return { ok: false };

  const m = /^(\d*)-(\d*)$/.exec(spec);
  if (!m) return { ok: false };
  const [, startStr, endStr] = m;
  if (startStr === '' && endStr === '') return { ok: false };

  if (startStr === '') {
    // Suffix byte range: bytes=-N (last N bytes)
    const suffix = Number(endStr);
    if (!Number.isSafeInteger(suffix) || suffix <= 0) return { ok: false };
    const start = Math.max(0, fileSize - suffix);
    return { ok: true, range: { start, end: fileSize - 1 } };
  }

  const start = Number(startStr);
  if (!Number.isSafeInteger(start) || start < 0 || start >= fileSize) {
    return { ok: false };
  }

  if (endStr === '') {
    return { ok: true, range: { start, end: fileSize - 1 } };
  }

  const rawEnd = Number(endStr);
  if (!Number.isSafeInteger(rawEnd) || rawEnd < start) {
    return { ok: false };
  }
  const end = Math.min(fileSize - 1, rawEnd);
  return { ok: true, range: { start, end } };
}

export interface ReplaySkewFailure {
  statusCode: number;
  code: 'MALFORMED_REQUEST' | 'CLOCK_SKEW' | 'REPLAY_DETECTED';
  message: string;
  data: Record<string, unknown> | null;
}

/**
 * Uniform anti-replay, malformed-nonce, and clock-skew enforcement helper for all signed
 * client and server RPC routes (`PROJECT.md § F5`).
 */
export function enforceOptionalReplayAndSkew(
  ctx: ServerContext,
  scope: string,
  replay: ExtractedRequestReplayMeta,
  clientIp: string,
  nowMs: number,
  opts?: { skipNonceRecord?: boolean },
): ReplaySkewFailure | null {
  if (replay.nonceInvalid) {
    return {
      statusCode: 400,
      code: 'MALFORMED_REQUEST',
      message: 'Request nonce must be 16..128 safe ASCII characters',
      data: null,
    };
  }
  if (replay.timestampInvalid) {
    return {
      statusCode: 400,
      code: 'MALFORMED_REQUEST',
      message: 'Invalid request timestamp',
      data: null,
    };
  }
  if (
    replay.timestampMs !== null &&
    Math.abs(nowMs - replay.timestampMs) > ctx.config.clockSkewMs
  ) {
    ctx.core.anomalies.observe({
      clientIp,
      replayOrSkewError: true,
      nowMs,
    });
    return {
      statusCode: 400,
      code: 'CLOCK_SKEW',
      message: 'Request timestamp outside acceptable clock skew window',
      data: { serverTime: nowMs, maxSkewMs: ctx.config.clockSkewMs },
    };
  }
  if (!opts?.skipNonceRecord && replay.rawNonce !== null) {
    const fresh = ctx.core.nonceStore.checkAndRecord(
      scope,
      replay.rawNonce,
      ctx.config.clockSkewMs * 2 + 60_000,
      nowMs,
    );
    if (!fresh) {
      ctx.core.anomalies.observe({
        clientIp,
        replayOrSkewError: true,
        nowMs,
      });
      return {
        statusCode: 409,
        code: 'REPLAY_DETECTED',
        message: 'Request nonce has already been used',
        data: null,
      };
    }
  }
  return null;
}

export interface ActivationPrecheckInput {
  productIdOrSlug: string;
  licenseKey: string;
  clientIp: string;
  fingerprint?: string | null;
  clientVersion?: string | null;
  binarySha256?: string | null;
  isVm?: boolean;
  conditions?: Record<string, unknown>;
  requiredEntitlements?: string[];
  nonce?: string | null;
  challengeNonce?: string | null;
  nonceInvalid?: boolean;
  timestampMs?: number | null;
  timestampInvalid?: boolean;
  components?: MachineComponentInput[];
  actorUserId?: string | null;
  actorUsername?: string | null;
  actorEmailHash?: string | null;
  skipRateLimit?: boolean;
  skipReplayCheck?: boolean;
  skipClockSkewCheck?: boolean;
  skipVersionAndBinaryGate?: boolean;
  checkActivationMachineGates?: boolean;
  replayScopePrefix?: string;
  nowMs: number;
}

export type ActivationPrecheckResult =
  | {
      ok: true;
      product: ProductRecord;
      policy: PolicyRecord;
      license: LicenseRecord;
      entitlements: EffectiveEntitlement[];
      canonicalKey: string;
    }
  | {
      ok: false;
      pipelineResult: ValidationPipelineResult;
      retryAfterMs?: number;
    };

function failPrecheck(
  code: ValidationCode,
  message: string,
  extra?: Partial<ValidationPipelineResult>,
  retryAfterMs?: number,
): ActivationPrecheckResult {
  return {
    ok: false,
    pipelineResult: {
      valid: false,
      code,
      httpStatus: VALIDATION_HTTP_STATUS[code],
      message,
      ...extra,
    },
    retryAfterMs,
  };
}

export interface MachineActivationPrecheckInput {
  product: ProductRecord;
  policy: PolicyRecord;
  license: LicenseRecord;
  fingerprint?: string | null;
  components?: MachineComponentInput[];
  isVm?: boolean;
  conditions?: Record<string, unknown>;
  /**
   * When true (used by precheckActivationReadOnly prior to Step 27 entitlement checks),
   * also evaluates Step 20 `TRIAL_ALREADY_USED`.
   */
  includeHardwareUniqueness?: boolean;
}

export type MachineActivationPrecheckResult =
  | { ok: true; matchedMachine: MachineRecord | null }
  | {
      ok: false;
      code: ValidationCode;
      message: string;
      machine?: MachineRecord;
    };

/**
 * Read-only Step 16..19 (and optional Step 20) activation machine checks executed
 * strictly BEFORE `core.machinesAndLeases.activate()` (and BEFORE Step 21 `TOO_MANY_MACHINES`
 * or Step 27 `ENTITLEMENT_MISSING`) so revoked machines and stored activation `conditions`
 * never leak seat occupancy or entitlement state across HTTP `/activate`, HTTP `/login`,
 * HTTP `/offline/activate`, and TLS `AUTH_REQUEST`.
 */
export function precheckMachineActivationReadOnly(
  core: CoreContext,
  input: MachineActivationPrecheckInput,
): MachineActivationPrecheckResult {
  const { product, policy, license } = input;

  // Step 16. VM_NOT_ALLOWED
  if (policy.blockVms && input.isVm) {
    return {
      ok: false,
      code: 'VM_NOT_ALLOWED',
      message: 'Virtual machines are not allowed for this policy',
    };
  }

  // Step 17. FINGERPRINT_SCOPE_REQUIRED
  if (!input.fingerprint || !isValidFingerprintInput(input.fingerprint)) {
    return {
      ok: false,
      code: 'FINGERPRINT_SCOPE_REQUIRED',
      message: 'A valid non-placeholder hardware fingerprint is required',
    };
  }

  const fpHash = core.machinesAndLeases.hashFingerprint(input.fingerprint);
  const compCheck = validateHardwareComponents(input.components);
  const incomingComponents = compCheck.ok
    ? compCheck.normalized.map((c) => ({
        componentType: c.type,
        componentHash: core.machinesAndLeases.hashComponent(c.type, c.value),
      }))
    : [];

  // Steps 18..19. Existing revoked machine & activation condition checks
  let matchedMachine: MachineRecord | null = null;
  const found = core.machinesAndLeases.findMatchingMachine(
    license.id,
    policy.hwidMatchingStrategy,
    fpHash,
    incomingComponents,
    ['active', 'dead', 'deactivated', 'revoked'],
  );

  if (found) {
    if (found.machine.status === 'revoked') {
      return {
        ok: false,
        code: 'REVOKED',
        message: 'This machine has been revoked for this license',
        machine: found.machine,
      };
    }
    if (found.machine.status === 'active') {
      matchedMachine = found.machine;
    }
    if (found.machine.conditions && Object.keys(found.machine.conditions).length > 0) {
      const incomingCond = input.conditions;
      for (const [k, v] of Object.entries(found.machine.conditions)) {
        if (
          !incomingCond ||
          !Object.prototype.hasOwnProperty.call(incomingCond, k) ||
          incomingCond[k] !== v
        ) {
          return {
            ok: false,
            code: 'CONDITION_MISMATCH',
            message: `Machine condition "${k}" did not match`,
            machine: found.machine,
          };
        }
      }
    }
  }

  // Optional Step 20. TRIAL_ALREADY_USED
  if (input.includeHardwareUniqueness && !matchedMachine) {
    const uniq = core.machinesAndLeases.checkHardwareUniqueness({
      strategy: policy.hwidUniquenessStrategy,
      licenseId: license.id,
      policyId: policy.id,
      productId: product.id,
      fingerprintHash: fpHash,
      componentHashes: incomingComponents,
    });
    if (!uniq.allowed) {
      return {
        ok: false,
        code: 'TRIAL_ALREADY_USED',
        message: 'Hardware fingerprint already consumed a license under this uniqueness scope',
      };
    }
  }

  return { ok: true, matchedMachine };
}

/**
 * Read-only pre-activation validator.
 * Explicitly avoids calling `validationPipeline.evaluate()` so `status='active'`
 * and `first_validated_at` are NEVER mutated before atomic seat checkout succeeds!
 */
export function precheckActivationReadOnly(
  ctx: ServerContext,
  input: ActivationPrecheckInput,
): ActivationPrecheckResult {
  const { core, config } = ctx;
  const nowMs = input.nowMs;

  // 0. Malformed transport/component checks
  if (input.nonceInvalid) {
    return failPrecheck(
      'MALFORMED_REQUEST',
      'Request nonce must be 16..128 safe ASCII characters',
    );
  }
  if (input.timestampInvalid) {
    return failPrecheck('MALFORMED_REQUEST', 'Invalid request timestamp');
  }
  const compCheck = validateHardwareComponents(input.components);
  if (!compCheck.ok) {
    return failPrecheck('MALFORMED_REQUEST', compCheck.message);
  }

  // 1. Rate limit
  if (config.rateLimitEnabled && !input.skipRateLimit) {
    const rl = core.rateLimiter.consume(
      `validate:ip:${input.clientIp}`,
      config.rateLimitValidateRpm,
      60_000,
      1,
      nowMs,
    );
    if (!rl.allowed) {
      ctx.metrics.recordRateLimitHit();
      return failPrecheck(
        'RATE_LIMITED',
        'Activation rate limit exceeded',
        { details: { retryAfterMs: rl.retryAfterMs } },
        rl.retryAfterMs,
      );
    }
  }

  // 2. Clock skew
  if (!input.skipClockSkewCheck && input.timestampMs !== undefined && input.timestampMs !== null) {
    if (Math.abs(nowMs - input.timestampMs) > config.clockSkewMs) {
      return failPrecheck('CLOCK_SKEW', 'Request timestamp outside acceptable clock skew window', {
        details: { serverTime: nowMs, maxSkewMs: config.clockSkewMs },
      });
    }
  }

  // 3. Anti-replay nonce
  if (!input.skipReplayCheck) {
    if (input.challengeNonce !== undefined && input.challengeNonce !== null) {
      const consumed = core.nonceStore.consumeChallenge(
        input.challengeNonce,
        'challenge',
        nowMs,
      );
      if (!consumed) {
        return failPrecheck(
          'REPLAY_DETECTED',
          'Challenge nonce is invalid, expired, or already consumed',
        );
      }
    }
    if (
      input.nonce !== undefined &&
      input.nonce !== null &&
      input.nonce !== input.challengeNonce
    ) {
      if (input.nonce.length < 16 || input.nonce.length > 128) {
        return failPrecheck('MALFORMED_REQUEST', 'Request nonce must be 16..128 characters');
      }
      const scope = `${input.replayScopePrefix ?? 'activate'}:${input.productIdOrSlug}`;
      const fresh = core.nonceStore.checkAndRecord(
        scope,
        input.nonce,
        config.clockSkewMs * 2 + 60_000,
        nowMs,
      );
      if (!fresh) {
        return failPrecheck('REPLAY_DETECTED', 'Request nonce has already been used');
      }
    }
  }

  // 4. Product & kill-switch
  const requestedProduct = core.products.getByIdOrSlug(input.productIdOrSlug);
  if (requestedProduct?.killSwitchEnabled) {
    return failPrecheck(
      'KILL_SWITCH_ACTIVE',
      requestedProduct.killSwitchMessage ?? 'Product kill switch is currently active',
      { product: requestedProduct },
    );
  }

  // 5. Key format + lookup
  const lookup = core.licenses.lookupByKey(input.licenseKey, nowMs);
  if (!lookup.formatValid || !lookup.canonicalKey) {
    return failPrecheck('KEY_FORMAT_INVALID', 'License key format or check digits are invalid', {
      product: requestedProduct ?? undefined,
    });
  }

  // 6. Existence
  if (!requestedProduct || !lookup.bundle) {
    return failPrecheck('NOT_FOUND', 'License or product not found', {
      product: requestedProduct ?? undefined,
    });
  }

  const { license, policy, product, entitlements } = lookup.bundle;

  // 7. Product scope isolation
  if (license.productId !== requestedProduct.id) {
    return failPrecheck('PRODUCT_SCOPE_MISMATCH', 'License does not belong to requested product', {
      product: requestedProduct,
    });
  }

  if (product.killSwitchEnabled) {
    return failPrecheck(
      'KILL_SWITCH_ACTIVE',
      product.killSwitchMessage ?? 'Product kill switch is currently active',
      { product },
    );
  }

  // Policy per-license rate limit
  if (
    config.rateLimitEnabled &&
    !input.skipRateLimit &&
    policy.rateLimitRpm !== null &&
    policy.rateLimitRpm > 0
  ) {
    const licRl = core.rateLimiter.consume(
      `validate:lic:${license.id}`,
      policy.rateLimitRpm,
      60_000,
      1,
      nowMs,
    );
    if (!licRl.allowed) {
      ctx.metrics.recordRateLimitHit();
      return failPrecheck(
        'RATE_LIMITED',
        'License policy rate limit exceeded',
        { product, policy, license, details: { retryAfterMs: licRl.retryAfterMs } },
        licRl.retryAfterMs,
      );
    }
  }

  // 8. BLACKLISTED (strictly BEFORE Steps 14-15 & 27 per PROJECT.md §5!)
  const trimmedFp = input.fingerprint ? input.fingerprint.trim() : '';
  const fpHash =
    input.fingerprint && isValidFingerprintInput(input.fingerprint)
      ? core.machinesAndLeases.hashFingerprint(input.fingerprint)
      : null;
  const incomingComponents = compCheck.normalized.map((c) => ({
    componentType: c.type,
    componentHash: core.machinesAndLeases.hashComponent(c.type, c.value),
  }));

  let ownerRow:
    | { username: string; email: string; status: string; ban_reason: string | null }
    | undefined;
  if (license.userId) {
    ownerRow = core.db
      .prepare('SELECT username, email, status, ban_reason FROM users WHERE id = ?')
      .get(license.userId) as
      | { username: string; email: string; status: string; ban_reason: string | null }
      | undefined;
  }

  const hwidCandidates: string[] = [];
  if (fpHash) hwidCandidates.push(fpHash);
  if (trimmedFp.length > 0) hwidCandidates.push(trimmedFp);

  const componentHashCandidates: string[] = [];
  for (let i = 0; i < incomingComponents.length; i++) {
    componentHashCandidates.push(incomingComponents[i].componentHash);
    componentHashCandidates.push(compCheck.normalized[i].value);
  }

  const bl = core.blacklists.check({
    productId: product.id,
    ip: input.clientIp,
    hwids: hwidCandidates,
    componentHashes: componentHashCandidates,
    userId: license.userId,
    username: ownerRow?.username ?? null,
    emailHash: ownerRow ? sha256Hex(ownerRow.email.trim().toLowerCase()) : null,
    keyPrefix: license.keyPrefix,
    nowMs,
  });
  if (bl.blocked) {
    return failPrecheck('BLACKLISTED', bl.reason ?? 'Request matched blacklist rule', {
      product,
      policy,
      license,
    });
  }

  if (input.actorUserId || input.actorUsername || input.actorEmailHash) {
    const actorBl = core.blacklists.check({
      productId: product.id,
      userId: input.actorUserId ?? undefined,
      username: input.actorUsername ?? undefined,
      emailHash: input.actorEmailHash ?? undefined,
      nowMs,
    });
    if (actorBl.blocked) {
      return failPrecheck('BLACKLISTED', actorBl.reason ?? 'Request matched blacklist rule', {
        product,
        policy,
        license,
      });
    }
  }

  // 9. BANNED (license OR owner user)
  if (license.status === 'banned') {
    return failPrecheck('BANNED', license.revokeReason ?? 'License is banned', {
      product,
      policy,
      license,
    });
  }
  if (ownerRow && ownerRow.status === 'banned') {
    return failPrecheck('BANNED', ownerRow.ban_reason ?? 'License owner account is banned', {
      product,
      policy,
      license,
    });
  }

  // 10. REVOKED
  if (license.status === 'revoked') {
    return failPrecheck('REVOKED', license.revokeReason ?? 'License has been revoked', {
      product,
      policy,
      license,
    });
  }

  // 11. SUSPENDED (license OR owner user)
  if (license.status === 'suspended') {
    return failPrecheck('SUSPENDED', 'License is suspended', { product, policy, license });
  }
  if (ownerRow && ownerRow.status === 'suspended') {
    return failPrecheck('SUSPENDED', 'License owner account is suspended', {
      product,
      policy,
      license,
    });
  }

  // 12. FROZEN
  if (license.status === 'frozen') {
    return failPrecheck('FROZEN', 'License is currently frozen', { product, policy, license });
  }

  // 13. EXPIRED (honors starts_at and grace_period_seconds)
  if (license.startsAt && parseIsoMs(license.startsAt) > nowMs) {
    return failPrecheck('EXPIRED', 'License validity window has not started yet', {
      product,
      policy,
      license,
    });
  }
  if (
    license.status === 'expired' ||
    (license.expiresAt !== null &&
      parseIsoMs(license.expiresAt) + policy.gracePeriodSeconds * 1000 <= nowMs)
  ) {
    return failPrecheck('EXPIRED', 'License has expired', { product, policy, license });
  }

  // 14 & 15. Client version & binary checksum gates (skipped on deactivate/upgrade)
  if (!input.skipVersionAndBinaryGate) {
    const versionCheck = checkClientVersionGate(product, input.clientVersion);
    if (!versionCheck.ok) {
      return failPrecheck('VERSION_OUTDATED', versionCheck.reason ?? 'Client version outdated', {
        product,
        policy,
        license,
        details: {
          minClientVersion: product.minClientVersion,
          latestClientVersion: product.latestClientVersion,
          updateUrl: product.updateUrl,
        },
      });
    }

    const binCheck = checkBinaryHashGate(product, input.binarySha256);
    if (!binCheck.ok) {
      return failPrecheck(
        'CHECKSUM_MISMATCH',
        binCheck.reason ?? 'Client binary checksum mismatch',
        {
          product,
          policy,
          license,
        },
      );
    }
  }

  // 16..20. Read-only activation machine gates strictly BEFORE Step 27 ENTITLEMENT_MISSING
  if (input.checkActivationMachineGates) {
    const machPre = precheckMachineActivationReadOnly(core, {
      product,
      policy,
      license,
      fingerprint: input.fingerprint,
      components: input.components,
      isVm: input.isVm,
      conditions: input.conditions,
      includeHardwareUniqueness: true,
    });
    if (!machPre.ok) {
      return failPrecheck(machPre.code, machPre.message, {
        product,
        policy,
        license,
        ...(machPre.machine ? { machine: machPre.machine } : {}),
      });
    }
  }

  // 27. Optional required entitlements gate
  if (input.requiredEntitlements && input.requiredEntitlements.length > 0) {
    const activeSlugs = new Set(entitlements.filter((e) => e.active).map((e) => e.slug));
    for (const slug of input.requiredEntitlements) {
      if (!activeSlugs.has(slug)) {
        return failPrecheck(
          'ENTITLEMENT_MISSING',
          `Required entitlement "${slug}" is missing or expired`,
          { product, policy, license },
        );
      }
    }
  }

  return {
    ok: true,
    product,
    policy,
    license,
    entitlements,
    canonicalKey: lookup.canonicalKey,
  };
}
