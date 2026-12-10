import crypto from 'node:crypto';
import { canonicalizeJson } from './canonical-json.js';
import {
  decodeCanonicalBase64Strict,
  decodeStrictEd25519SignatureBase64,
  decryptAes256Gcm,
  ed25519Verify,
  parseAndValidateLicenseKey,
  randomBase64Url,
  safeEqual,
} from './crypto.js';
import { ClockRollbackError } from './errors.js';
import { Ed25519KeyRing } from './key-ring.js';
import type {
  OfflineActivationReqPayload,
  OfflineCertAlg,
  OfflineCertDomain,
  OfflineCertPayload,
  SignedCrlDocument,
  VerifyOfflineCertObjectInput,
  VerifyOfflineCertOptions,
  VerifyOfflineCertResult,
} from './types.js';

const DOMAIN_BY_PEM_LABEL: Record<string, OfflineCertDomain> = {
  'LICENSE CERTIFICATE': 'license',
  'LICENSE FILE': 'license',
  'MACHINE CERTIFICATE': 'machine',
  'MACHINE FILE': 'machine',
  'BORROW CERTIFICATE': 'borrow',
  'BORROW FILE': 'borrow',
  'REFRESH CERTIFICATE': 'refresh',
  'REFRESH FILE': 'refresh',
};
const OFFLINE_PEM_RE =
  /^-----BEGIN ((?:LICENSE|MACHINE|BORROW|REFRESH) (?:CERTIFICATE|FILE))-----\r?\n([\s\S]+?)\r?\n-----END \1-----$/;
const STRICT_ISO_8601_UTC_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/;
const ALL_DOMAINS: readonly OfflineCertDomain[] = ['license', 'machine', 'borrow', 'refresh'];

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 2:
      return isLeapYear(year) ? 29 : 28;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    default:
      return 31;
  }
}

function parseOptionalNonNegSafeIntMs(
  value: unknown,
): { ok: true; value: number | null } | { ok: false } {
  if (value === null || value === undefined) {
    return { ok: true, value: null };
  }
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) {
    return { ok: true, value };
  }
  return { ok: false };
}

function parseStrictIso8601UtcMs(value: string): number | null {
  const match = STRICT_ISO_8601_UTC_RE.exec(value);
  if (!match) {
    return null;
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > daysInMonth(year, month) ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  ) {
    return null;
  }
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function parseCertTimestampMs(value: unknown): { ok: true; value: number | null } | { ok: false } {
  if (value === null || value === undefined) {
    return { ok: true, value: null };
  }
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value >= 0 ? { ok: true, value } : { ok: false };
  }
  if (typeof value === 'string') {
    const parsed = parseStrictIso8601UtcMs(value);
    return parsed !== null ? { ok: true, value: parsed } : { ok: false };
  }
  return { ok: false };
}

function deriveOfflineCertKey(
  domain: OfflineCertDomain,
  kid: string,
  canonicalLicenseKey: string,
  fingerprint?: string,
): Buffer {
  const ikmStr =
    domain === 'machine' || domain === 'borrow'
      ? `${canonicalLicenseKey}:${fingerprint ?? ''}`
      : canonicalLicenseKey;
  const derived = crypto.hkdfSync(
    'sha256',
    Buffer.from(ikmStr, 'utf8'),
    Buffer.from(kid, 'utf8'),
    Buffer.from(`sls-${domain}-cert-v1`, 'utf8'),
    32,
  );
  return Buffer.from(derived);
}

function failOfflineCert(
  reason: string,
  extra?: Omit<VerifyOfflineCertResult, 'valid' | 'reason' | 'code'>,
): VerifyOfflineCertResult {
  return extra
    ? { valid: false, ...extra, reason, code: reason }
    : { valid: false, reason, code: reason };
}

/**
 * Verifies a signed CRL document against an Ed25519KeyRing.
 */
export function verifySignedCrl(
  crl: SignedCrlDocument,
  keyRing: Ed25519KeyRing,
  options?: { nowMs?: number; clockSkewMs?: number },
): { valid: boolean; reason?: string; code?: string } {
  if (
    !crl ||
    typeof crl !== 'object' ||
    Array.isArray(crl) ||
    typeof crl.productId !== 'string' ||
    crl.productId.trim().length === 0 ||
    typeof crl.epoch !== 'number' ||
    !Number.isSafeInteger(crl.epoch) ||
    crl.epoch < 0 ||
    typeof crl.generatedAt !== 'string' ||
    typeof crl.nextUpdate !== 'string' ||
    !Array.isArray(crl.revokedLicenseIds) ||
    typeof crl.kid !== 'string' ||
    crl.kid.trim().length === 0 ||
    typeof crl.signature !== 'string' ||
    crl.signature.trim().length === 0
  ) {
    return { valid: false, reason: 'MALFORMED_CRL', code: 'MALFORMED_CRL' };
  }

  for (let i = 0; i < crl.revokedLicenseIds.length; i++) {
    if (typeof crl.revokedLicenseIds[i] !== 'string') {
      return { valid: false, reason: 'MALFORMED_CRL', code: 'MALFORMED_CRL' };
    }
  }

  const generatedAtMs = parseStrictIso8601UtcMs(crl.generatedAt);
  const nextUpdateMs = parseStrictIso8601UtcMs(crl.nextUpdate);
  if (generatedAtMs === null || nextUpdateMs === null) {
    return { valid: false, reason: 'MALFORMED_CRL', code: 'MALFORMED_CRL' };
  }

  const sigBuf = decodeStrictEd25519SignatureBase64(crl.signature);
  if (!sigBuf) {
    return { valid: false, reason: 'MALFORMED_CRL_SIGNATURE', code: 'MALFORMED_CRL_SIGNATURE' };
  }

  if (!keyRing || typeof keyRing.resolve !== 'function') {
    return { valid: false, reason: 'UNKNOWN_CRL_KID', code: 'UNKNOWN_CRL_KID' };
  }

  const pubKey = keyRing.resolve(crl.kid);
  if (!pubKey) {
    return { valid: false, reason: 'UNKNOWN_CRL_KID', code: 'UNKNOWN_CRL_KID' };
  }

  const payloadToSign = {
    productId: crl.productId,
    epoch: crl.epoch,
    generatedAt: crl.generatedAt,
    nextUpdate: crl.nextUpdate,
    revokedLicenseIds: crl.revokedLicenseIds,
    kid: crl.kid,
  };
  let canonical: Buffer;
  try {
    canonical = Buffer.from(canonicalizeJson(payloadToSign), 'utf8');
  } catch {
    return { valid: false, reason: 'MALFORMED_CRL', code: 'MALFORMED_CRL' };
  }
  if (!ed25519Verify(canonical, sigBuf, pubKey)) {
    return { valid: false, reason: 'INVALID_CRL_SIGNATURE', code: 'INVALID_CRL_SIGNATURE' };
  }

  const nowMs = options?.nowMs ?? Date.now();
  const skewMs = options?.clockSkewMs ?? 300_000;
  if (nowMs - skewMs > nextUpdateMs) {
    return { valid: false, reason: 'CRL_EXPIRED', code: 'CRL_EXPIRED' };
  }

  return { valid: true };
}

export function verifyOfflineCert(
  pemOrInput: string | VerifyOfflineCertObjectInput,
  maybeOptions?: VerifyOfflineCertOptions,
): VerifyOfflineCertResult {
  if (typeof pemOrInput === 'string') {
    return verifyOfflineLicenseCert(pemOrInput, maybeOptions ?? {});
  }
  if (!pemOrInput || typeof pemOrInput !== 'object' || Array.isArray(pemOrInput)) {
    return failOfflineCert('MALFORMED_PEM');
  }
  const pem = pemOrInput.pem ?? pemOrInput.cert ?? pemOrInput.pemText ?? pemOrInput.certificate;
  if (typeof pem !== 'string' || pem.trim().length === 0) {
    return failOfflineCert('MALFORMED_PEM');
  }
  return verifyOfflineLicenseCert(pem, pemOrInput);
}

/**
 * Standalone zero-dependency verifier for PEM-armored offline `.lic` certificates.
 * Supports all 4 domains (`license`, `machine`, `borrow`, `refresh`), both algorithms
 * (`aes-256-gcm+ed25519` and `base64+ed25519`), Crockford Base32 license key normalization,
 * monotonic ClockGuard rollback detection, and optional signed CRL checking.
 */
export function verifyOfflineLicenseCert(
  pemCert: string,
  options: VerifyOfflineCertOptions,
): VerifyOfflineCertResult {
  if (typeof pemCert !== 'string') {
    return failOfflineCert('MALFORMED_PEM');
  }
  const trimmed = pemCert.trim();
  const pemMatch = OFFLINE_PEM_RE.exec(trimmed);
  if (!pemMatch) {
    return failOfflineCert('MALFORMED_PEM');
  }
  const pemDomain = DOMAIN_BY_PEM_LABEL[pemMatch[1]];
  if (!pemDomain) {
    return failOfflineCert('MALFORMED_PEM');
  }

  const innerB64 = pemMatch[2].replace(/\s+/g, '');
  const envRaw = decodeCanonicalBase64Strict(innerB64);
  if (!envRaw || envRaw.byteLength === 0) {
    return failOfflineCert('MALFORMED_PEM');
  }

  let envObj: unknown;
  try {
    envObj = JSON.parse(envRaw.toString('utf8'));
  } catch {
    return failOfflineCert('MALFORMED_ENVELOPE');
  }

  if (!envObj || typeof envObj !== 'object' || Array.isArray(envObj)) {
    return failOfflineCert('MALFORMED_ENVELOPE');
  }

  const { alg, kid, enc, sig } = envObj as Record<string, unknown>;
  if (
    typeof alg !== 'string' ||
    typeof kid !== 'string' ||
    typeof enc !== 'string' ||
    typeof sig !== 'string' ||
    !kid ||
    !enc ||
    !sig
  ) {
    return failOfflineCert('MALFORMED_ENVELOPE');
  }

  if (alg !== 'aes-256-gcm+ed25519' && alg !== 'base64+ed25519') {
    return failOfflineCert('UNSUPPORTED_ALG', { kid });
  }
  const certAlg: OfflineCertAlg = alg;

  const sigBuf = decodeStrictEd25519SignatureBase64(sig);
  if (!sigBuf) {
    return failOfflineCert('MALFORMED_ENVELOPE', { alg: certAlg, kid });
  }

  const opts: VerifyOfflineCertOptions =
    options && typeof options === 'object' ? options : {};

  const keyRing = new Ed25519KeyRing({
    publicKey: opts.publicKey ?? opts.publicKeyB64Url,
    jwks: opts.jwks,
  });
  const pubKey = keyRing.resolve(kid);
  if (!pubKey) {
    return failOfflineCert('UNKNOWN_KID', { alg: certAlg, kid });
  }

  // Sign-then-decrypt across expected domain or all 4 domains
  const expectedDomain = opts.expectedDomain ?? opts.domain ?? 'auto';
  const candidates: readonly OfflineCertDomain[] =
    expectedDomain === 'auto' ? ALL_DOMAINS : [expectedDomain];

  let verifiedDomain: OfflineCertDomain | null = null;
  for (const dom of candidates) {
    const signingInput = Buffer.from(`${dom}/${kid}/${enc}`, 'utf8');
    if (ed25519Verify(signingInput, sigBuf, pubKey)) {
      verifiedDomain = dom;
      break;
    }
  }

  if (!verifiedDomain) {
    if (expectedDomain !== 'auto') {
      for (const other of ALL_DOMAINS) {
        if (other === expectedDomain) continue;
        if (ed25519Verify(Buffer.from(`${other}/${kid}/${enc}`, 'utf8'), sigBuf, pubKey)) {
          return failOfflineCert('DOMAIN_MISMATCH', { alg: certAlg, kid });
        }
      }
    }
    return failOfflineCert('INVALID_SIGNATURE', { alg: certAlg, kid });
  }

  if (pemDomain !== verifiedDomain) {
    return failOfflineCert('DOMAIN_MISMATCH', { domain: verifiedDomain, alg: certAlg, kid });
  }

  // Decrypt / decode payload
  let payloadStr: string;
  if (certAlg === 'aes-256-gcm+ed25519') {
    if (!opts.licenseKey) {
      return failOfflineCert('MISSING_DECRYPTION_KEY', { domain: verifiedDomain, alg: certAlg, kid });
    }
    if (
      (verifiedDomain === 'machine' || verifiedDomain === 'borrow') &&
      (!opts.fingerprint || opts.fingerprint.trim().length === 0)
    ) {
      return failOfflineCert('MISSING_DECRYPTION_KEY', { domain: verifiedDomain, alg: certAlg, kid });
    }

    const parsedKey = parseAndValidateLicenseKey(opts.licenseKey);
    const canonicalKey = parsedKey.valid && parsedKey.canonicalKey
      ? parsedKey.canonicalKey
      : opts.licenseKey.trim();

    const parts = enc.split('.');
    if (parts.length !== 3) {
      return failOfflineCert('MALFORMED_ENVELOPE', { domain: verifiedDomain, alg: certAlg, kid });
    }
    const ct = decodeCanonicalBase64Strict(parts[0]);
    const iv = decodeCanonicalBase64Strict(parts[1]);
    const tag = decodeCanonicalBase64Strict(parts[2]);
    if (!ct || !iv || !tag || iv.byteLength !== 12 || tag.byteLength !== 16) {
      return failOfflineCert('MALFORMED_ENVELOPE', { domain: verifiedDomain, alg: certAlg, kid });
    }

    const key32 = deriveOfflineCertKey(
      verifiedDomain,
      kid,
      canonicalKey,
      opts.fingerprint?.trim(),
    );
    try {
      const aad = Buffer.from(`${verifiedDomain}/${kid}/aes-256-gcm+ed25519`, 'utf8');
      const pt = decryptAes256Gcm(ct, key32, iv, tag, aad);
      payloadStr = pt.toString('utf8');
    } catch {
      return failOfflineCert('DECRYPTION_FAILED', { domain: verifiedDomain, alg: certAlg, kid });
    } finally {
      key32.fill(0);
    }
  } else {
    const raw = decodeCanonicalBase64Strict(enc);
    if (!raw) {
      return failOfflineCert('MALFORMED_ENVELOPE', { domain: verifiedDomain, alg: certAlg, kid });
    }
    payloadStr = raw.toString('utf8');
  }

  let payload: OfflineCertPayload;
  try {
    payload = JSON.parse(payloadStr) as OfflineCertPayload;
  } catch {
    return failOfflineCert('MALFORMED_ENVELOPE', { domain: verifiedDomain, alg: certAlg, kid });
  }

  if (
    !payload ||
    typeof payload !== 'object' ||
    Array.isArray(payload) ||
    payload.type !== verifiedDomain
  ) {
    return failOfflineCert('DOMAIN_MISMATCH', { domain: verifiedDomain, alg: certAlg, kid });
  }

  const rawPayload = payload as unknown as Record<string, unknown>;
  const issuedAt = rawPayload.issued_at;
  const revocationEpoch = rawPayload.revocation_epoch;
  if (
    typeof issuedAt !== 'number' ||
    !Number.isSafeInteger(issuedAt) ||
    issuedAt < 0 ||
    typeof revocationEpoch !== 'number' ||
    !Number.isSafeInteger(revocationEpoch) ||
    revocationEpoch < 0
  ) {
    return failOfflineCert('MALFORMED_ENVELOPE', { domain: verifiedDomain, alg: certAlg, kid, payload });
  }

  const parsedCertTtl = parseOptionalNonNegSafeIntMs(rawPayload.cert_ttl_expires_at);
  const parsedExpiresAt = parseCertTimestampMs(rawPayload.expires_at);
  const parsedConsumableUntil = parseOptionalNonNegSafeIntMs(rawPayload.consumable_until);
  if (!parsedCertTtl.ok || !parsedExpiresAt.ok || !parsedConsumableUntil.ok) {
    return failOfflineCert('MALFORMED_ENVELOPE', { domain: verifiedDomain, alg: certAlg, kid, payload });
  }

  const nowMs = opts.nowMs ?? Date.now();
  const clockSkewMs = opts.clockSkewMs ?? 300_000;

  if (
    opts.lastSeenUtcMs !== undefined &&
    opts.lastSeenUtcMs !== null &&
    nowMs + clockSkewMs < opts.lastSeenUtcMs
  ) {
    return failOfflineCert('CLOCK_ROLLBACK_DETECTED', { domain: verifiedDomain, alg: certAlg, kid, payload });
  }

  if (opts.clockGuard) {
    try {
      opts.clockGuard.checkAndAdvanceLocalWallClock(nowMs);
    } catch (err) {
      if (err instanceof ClockRollbackError) {
        return failOfflineCert('CLOCK_ROLLBACK_DETECTED', { domain: verifiedDomain, alg: certAlg, kid, payload });
      }
      throw err;
    }
  }

  if (issuedAt > nowMs + clockSkewMs) {
    return failOfflineCert('FUTURE_ISSUED', { domain: verifiedDomain, alg: certAlg, kid, payload });
  }

  if (parsedCertTtl.value !== null && nowMs > parsedCertTtl.value) {
    return failOfflineCert('CERT_EXPIRED', { domain: verifiedDomain, alg: certAlg, kid, payload });
  }

  if (parsedExpiresAt.value !== null && nowMs > parsedExpiresAt.value) {
    return failOfflineCert('LICENSE_EXPIRED', { domain: verifiedDomain, alg: certAlg, kid, payload });
  }

  if (parsedConsumableUntil.value !== null && nowMs > parsedConsumableUntil.value) {
    return failOfflineCert('RESPONSE_EXPIRED', { domain: verifiedDomain, alg: certAlg, kid, payload });
  }

  if (
    opts.minRevocationEpoch !== undefined &&
    payload.revocation_epoch < opts.minRevocationEpoch
  ) {
    return failOfflineCert('REVOKED_BY_EPOCH', { domain: verifiedDomain, alg: certAlg, kid, payload });
  }

  if (
    verifiedDomain === 'refresh' &&
    opts.lastRefreshSeq !== undefined &&
    (typeof payload.refresh_seq !== 'number' ||
      !Number.isSafeInteger(payload.refresh_seq) ||
      payload.refresh_seq < 0 ||
      payload.refresh_seq <= opts.lastRefreshSeq)
  ) {
    return failOfflineCert('STALE_REFRESH_SEQ', { domain: verifiedDomain, alg: certAlg, kid, payload });
  }

  if (payload.machine_fingerprint !== null) {
    if (
      typeof payload.machine_fingerprint !== 'string' ||
      typeof opts.fingerprint !== 'string' ||
      !safeEqual(payload.machine_fingerprint, opts.fingerprint.trim())
    ) {
      return failOfflineCert('FINGERPRINT_MISMATCH', { domain: verifiedDomain, alg: certAlg, kid, payload });
    }
  }

  // Optional verified CRL enforcement
  if (opts.crl) {
    const crlCheck = verifySignedCrl(opts.crl, keyRing, { nowMs, clockSkewMs });
    if (!crlCheck.valid) {
      return failOfflineCert(crlCheck.reason ?? 'INVALID_CRL', { domain: verifiedDomain, alg: certAlg, kid, payload });
    }
    if (opts.crl.productId !== payload.product_id) {
      return failOfflineCert('CRL_PRODUCT_MISMATCH', { domain: verifiedDomain, alg: certAlg, kid, payload });
    }
    if (opts.crl.revokedLicenseIds.includes(payload.license_id)) {
      return failOfflineCert('REVOKED_BY_CRL', { domain: verifiedDomain, alg: certAlg, kid, payload });
    }
  }

  return {
    valid: true,
    domain: verifiedDomain,
    alg: certAlg,
    kid,
    payload,
  };
}

/**
 * Creates an air-gapped offline activation `.req` payload (both structured object and base64 wire string).
 */
export function createOfflineActivationRequest(
  input: Omit<OfflineActivationReqPayload, 'nonce' | 'timestamp'> & {
    nonce?: string;
    timestamp?: number;
  },
): { payload: OfflineActivationReqPayload; reqBase64: string; reqJson: string } {
  const payload: OfflineActivationReqPayload = {
    ...input,
    nonce: input.nonce ?? randomBase64Url(24),
    timestamp: input.timestamp ?? Date.now(),
  };
  const reqJson = JSON.stringify(payload);
  const reqBase64 = Buffer.from(reqJson, 'utf8').toString('base64');
  return { payload, reqBase64, reqJson };
}
