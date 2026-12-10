import crypto from 'node:crypto';
import { decryptAesGcm, encryptAesGcm } from './aead.js';
import { canonicalizeJson } from './canonical-json.js';
import { ed25519Sign, ed25519Verify } from './ed25519.js';
import { CryptoError } from './errors.js';
import { safeEqual } from './hmac.js';

const PEM_LABEL_BY_DOMAIN: Record<OfflineCertDomain, string> = {
  license: 'LICENSE CERTIFICATE',
  machine: 'MACHINE CERTIFICATE',
  borrow: 'BORROW CERTIFICATE',
  refresh: 'REFRESH CERTIFICATE',
};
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
const ALL_DOMAINS: readonly OfflineCertDomain[] = [
  'license',
  'machine',
  'borrow',
  'refresh',
];

export type OfflineCertDomain = 'license' | 'machine' | 'borrow' | 'refresh';
export type OfflineCertAlg = 'aes-256-gcm+ed25519' | 'base64+ed25519';

export interface OfflineCertPayload {
  schema: 1;
  type: OfflineCertDomain;
  issued_at: number;
  expires_at: number | string | null;
  cert_ttl_expires_at: number | null;
  consumable_until?: number | null;
  refresh_seq?: number;
  revocation_epoch: number;
  license_id: string;
  product_id: string;
  policy_id: string;
  license_type: string;
  entitlements: string[];
  variables: Record<string, unknown>;
  machine_fingerprint: string | null;
  max_uses: number | null;
  nonce: string;
}

export interface OfflineCertVerifyOptions {
  expectedDomain?: OfflineCertDomain | 'auto';
  canonicalLicenseKey?: string;
  fingerprint?: string;
  nowMs?: number;
  clockSkewMs?: number;
  lastSeenUtcMs?: number | null;
  minRevocationEpoch?: number;
  lastRefreshSeq?: number;
}

export interface OfflineCertVerifyResult {
  valid: boolean;
  domain?: OfflineCertDomain;
  alg?: OfflineCertAlg;
  kid?: string;
  payload?: OfflineCertPayload;
  reason?:
    | 'MALFORMED_PEM'
    | 'MALFORMED_ENVELOPE'
    | 'UNSUPPORTED_ALG'
    | 'UNKNOWN_KID'
    | 'INVALID_SIGNATURE'
    | 'MISSING_DECRYPTION_KEY'
    | 'DECRYPTION_FAILED'
    | 'DOMAIN_MISMATCH'
    | 'FUTURE_ISSUED'
    | 'CLOCK_ROLLBACK_DETECTED'
    | 'CERT_EXPIRED'
    | 'LICENSE_EXPIRED'
    | 'RESPONSE_EXPIRED'
    | 'REVOKED_BY_EPOCH'
    | 'STALE_REFRESH_SEQ'
    | 'FINGERPRINT_MISMATCH';
}

interface OfflineCertEnvelope {
  alg: OfflineCertAlg;
  kid: string;
  enc: string;
  sig: string;
}

function wrapBase64Lines(b64: string, width = 64): string {
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += width) {
    lines.push(b64.slice(i, i + width));
  }
  return lines.join('\n');
}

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

function parseCertTimestampMs(value: unknown): { ok: true; value: number | null } | { ok: false } {
  if (value === null || value === undefined) {
    return { ok: true, value: null };
  }
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value >= 0 ? { ok: true, value } : { ok: false };
  }
  if (typeof value === 'string') {
    const match = STRICT_ISO_8601_UTC_RE.exec(value);
    if (!match) {
      return { ok: false };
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
      return { ok: false };
    }
    const parsed = Date.parse(value);
    return Number.isFinite(parsed) ? { ok: true, value: parsed } : { ok: false };
  }
  return { ok: false };
}

export function deriveOfflineCertKey(
  domain: OfflineCertDomain,
  kid: string,
  canonicalLicenseKey: string,
  fingerprint?: string,
): Buffer {
  if (!canonicalLicenseKey) {
    throw new CryptoError(
      'INVALID_OFFLINE_CERT',
      'canonicalLicenseKey is required for encrypted offline certificates',
    );
  }
  let ikmStr: string;
  if (domain === 'machine' || domain === 'borrow') {
    if (!fingerprint) {
      throw new CryptoError(
        'INVALID_OFFLINE_CERT',
        `fingerprint is required for encrypted "${domain}" offline certificates`,
      );
    }
    ikmStr = `${canonicalLicenseKey}:${fingerprint}`;
  } else {
    ikmStr = canonicalLicenseKey;
  }

  const derived = crypto.hkdfSync(
    'sha256',
    Buffer.from(ikmStr, 'utf8'),
    Buffer.from(kid, 'utf8'),
    Buffer.from(`sls-${domain}-cert-v1`, 'utf8'),
    32,
  );
  return Buffer.from(derived);
}

export function createOfflineCert(
  payload: OfflineCertPayload,
  signingKey: { kid: string; privateKey: crypto.KeyObject },
  options: { alg: OfflineCertAlg; canonicalLicenseKey?: string; iv12?: Buffer },
): string {
  const domain = payload.type;
  if (!ALL_DOMAINS.includes(domain)) {
    throw new CryptoError('INVALID_OFFLINE_CERT', `Invalid offline cert domain: "${String(domain)}"`);
  }

  const canonicalPayload = canonicalizeJson(payload);
  let enc: string;

  if (options.alg === 'aes-256-gcm+ed25519') {
    if (!options.canonicalLicenseKey) {
      throw new CryptoError(
        'INVALID_OFFLINE_CERT',
        'canonicalLicenseKey is required for aes-256-gcm+ed25519 certificates',
      );
    }
    const key32 = deriveOfflineCertKey(
      domain,
      signingKey.kid,
      options.canonicalLicenseKey,
      payload.machine_fingerprint ?? undefined,
    );
    try {
      const aad = Buffer.from(`${domain}/${signingKey.kid}/aes-256-gcm+ed25519`, 'utf8');
      const { iv, ciphertext, authTag } = encryptAesGcm(
        Buffer.from(canonicalPayload, 'utf8'),
        key32,
        aad,
        options.iv12,
      );
      enc = `${ciphertext.toString('base64')}.${iv.toString('base64')}.${authTag.toString('base64')}`;
    } finally {
      key32.fill(0);
    }
  } else if (options.alg === 'base64+ed25519') {
    enc = Buffer.from(canonicalPayload, 'utf8').toString('base64');
  } else {
    throw new CryptoError(
      'INVALID_OFFLINE_CERT',
      `Unsupported offline cert alg: "${String(options.alg)}"`,
    );
  }

  const signingInput = Buffer.from(`${domain}/${signingKey.kid}/${enc}`, 'utf8');
  const sig = ed25519Sign(signingInput, signingKey.privateKey).toString('base64');

  const envelope: OfflineCertEnvelope = {
    alg: options.alg,
    kid: signingKey.kid,
    enc,
    sig,
  };
  const envelopeB64 = Buffer.from(canonicalizeJson(envelope), 'utf8').toString('base64');
  const label = PEM_LABEL_BY_DOMAIN[domain];
  return `-----BEGIN ${label}-----\n${wrapBase64Lines(envelopeB64)}\n-----END ${label}-----\n`;
}

export function verifyOfflineCert(
  pemCert: string,
  resolvePublicKey: (kid: string) => crypto.KeyObject | null,
  options: OfflineCertVerifyOptions = {},
): OfflineCertVerifyResult {
  if (typeof pemCert !== 'string') {
    return { valid: false, reason: 'MALFORMED_PEM' };
  }

  const trimmed = pemCert.trim();
  const pemMatch = OFFLINE_PEM_RE.exec(trimmed);
  if (!pemMatch) {
    return { valid: false, reason: 'MALFORMED_PEM' };
  }
  const pemDomain = DOMAIN_BY_PEM_LABEL[pemMatch[1]];
  if (!pemDomain) {
    return { valid: false, reason: 'MALFORMED_PEM' };
  }

  const innerB64 = pemMatch[2].replace(/\s+/g, '');
  if (!innerB64 || !/^[A-Za-z0-9+/]+={0,2}$/.test(innerB64)) {
    return { valid: false, reason: 'MALFORMED_PEM' };
  }

  let envObj: unknown;
  try {
    envObj = JSON.parse(Buffer.from(innerB64, 'base64').toString('utf8'));
  } catch {
    return { valid: false, reason: 'MALFORMED_ENVELOPE' };
  }

  if (!envObj || typeof envObj !== 'object' || Array.isArray(envObj)) {
    return { valid: false, reason: 'MALFORMED_ENVELOPE' };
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
    return { valid: false, reason: 'MALFORMED_ENVELOPE' };
  }

  if (alg !== 'aes-256-gcm+ed25519' && alg !== 'base64+ed25519') {
    return { valid: false, kid, reason: 'UNSUPPORTED_ALG' };
  }

  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(sig)) {
    return { valid: false, alg, kid, reason: 'MALFORMED_ENVELOPE' };
  }
  const sigBuf = Buffer.from(sig, 'base64');
  if (sigBuf.byteLength !== 64 || sigBuf.toString('base64') !== sig) {
    return { valid: false, alg, kid, reason: 'MALFORMED_ENVELOPE' };
  }

  const publicKey = resolvePublicKey(kid);
  if (!publicKey) {
    return { valid: false, alg, kid, reason: 'UNKNOWN_KID' };
  }

  // Sign-then-decrypt: verify domain-separated Ed25519 signature BEFORE decrypting or parsing payload
  const expectedDomain = options.expectedDomain ?? 'auto';
  const candidateDomains: readonly OfflineCertDomain[] =
    expectedDomain === 'auto' ? ALL_DOMAINS : [expectedDomain];

  let verifiedDomain: OfflineCertDomain | null = null;
  for (const dom of candidateDomains) {
    const signingInput = Buffer.from(`${dom}/${kid}/${enc}`, 'utf8');
    if (ed25519Verify(signingInput, sigBuf, publicKey)) {
      verifiedDomain = dom;
      break;
    }
  }

  if (!verifiedDomain) {
    // Check if signature actually belonged to another domain when a specific domain was expected
    if (expectedDomain !== 'auto') {
      for (const otherDom of ALL_DOMAINS) {
        if (otherDom === expectedDomain) continue;
        const otherInput = Buffer.from(`${otherDom}/${kid}/${enc}`, 'utf8');
        if (ed25519Verify(otherInput, sigBuf, publicKey)) {
          return { valid: false, alg, kid, reason: 'DOMAIN_MISMATCH' };
        }
      }
    }
    return { valid: false, alg, kid, reason: 'INVALID_SIGNATURE' };
  }

  if (pemDomain !== verifiedDomain) {
    return { valid: false, domain: verifiedDomain, alg, kid, reason: 'DOMAIN_MISMATCH' };
  }

  // Signature is valid for `verifiedDomain`; now decode/decrypt payload
  let payloadJsonStr: string;
  if (alg === 'aes-256-gcm+ed25519') {
    if (!options.canonicalLicenseKey) {
      return { valid: false, domain: verifiedDomain, alg, kid, reason: 'MISSING_DECRYPTION_KEY' };
    }
    const trimmedFingerprint = options.fingerprint?.trim();
    if (
      (verifiedDomain === 'machine' || verifiedDomain === 'borrow') &&
      !trimmedFingerprint
    ) {
      return { valid: false, domain: verifiedDomain, alg, kid, reason: 'MISSING_DECRYPTION_KEY' };
    }

    const parts = enc.split('.');
    if (parts.length !== 3) {
      return { valid: false, domain: verifiedDomain, alg, kid, reason: 'MALFORMED_ENVELOPE' };
    }
    const ct = Buffer.from(parts[0], 'base64');
    const iv = Buffer.from(parts[1], 'base64');
    const tag = Buffer.from(parts[2], 'base64');
    if (iv.byteLength !== 12 || tag.byteLength !== 16) {
      return { valid: false, domain: verifiedDomain, alg, kid, reason: 'MALFORMED_ENVELOPE' };
    }

    let key32: Buffer;
    try {
      key32 = deriveOfflineCertKey(
        verifiedDomain,
        kid,
        options.canonicalLicenseKey,
        trimmedFingerprint,
      );
    } catch {
      return { valid: false, domain: verifiedDomain, alg, kid, reason: 'MISSING_DECRYPTION_KEY' };
    }

    try {
      const aad = Buffer.from(`${verifiedDomain}/${kid}/aes-256-gcm+ed25519`, 'utf8');
      const pt = decryptAesGcm(ct, key32, iv, tag, aad);
      payloadJsonStr = pt.toString('utf8');
    } catch {
      return { valid: false, domain: verifiedDomain, alg, kid, reason: 'DECRYPTION_FAILED' };
    } finally {
      key32.fill(0);
    }
  } else {
    payloadJsonStr = Buffer.from(enc, 'base64').toString('utf8');
  }

  let payload: OfflineCertPayload;
  try {
    payload = JSON.parse(payloadJsonStr) as OfflineCertPayload;
  } catch {
    return { valid: false, domain: verifiedDomain, alg, kid, reason: 'MALFORMED_ENVELOPE' };
  }

  if (
    !payload ||
    typeof payload !== 'object' ||
    Array.isArray(payload) ||
    payload.type !== verifiedDomain
  ) {
    return { valid: false, domain: verifiedDomain, alg, kid, reason: 'DOMAIN_MISMATCH' };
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
    return {
      valid: false,
      domain: verifiedDomain,
      alg,
      kid,
      payload,
      reason: 'MALFORMED_ENVELOPE',
    };
  }

  const parsedCertTtl = parseOptionalNonNegSafeIntMs(rawPayload.cert_ttl_expires_at);
  const parsedExpiresAt = parseCertTimestampMs(rawPayload.expires_at);
  const parsedConsumableUntil = parseOptionalNonNegSafeIntMs(rawPayload.consumable_until);
  if (!parsedCertTtl.ok || !parsedExpiresAt.ok || !parsedConsumableUntil.ok) {
    return {
      valid: false,
      domain: verifiedDomain,
      alg,
      kid,
      payload,
      reason: 'MALFORMED_ENVELOPE',
    };
  }

  const nowMs = options.nowMs ?? Date.now();
  const clockSkewMs = options.clockSkewMs ?? 300_000;

  if (
    options.lastSeenUtcMs !== undefined &&
    options.lastSeenUtcMs !== null &&
    nowMs + clockSkewMs < options.lastSeenUtcMs
  ) {
    return {
      valid: false,
      domain: verifiedDomain,
      alg,
      kid,
      payload,
      reason: 'CLOCK_ROLLBACK_DETECTED',
    };
  }

  if (issuedAt > nowMs + clockSkewMs) {
    return {
      valid: false,
      domain: verifiedDomain,
      alg,
      kid,
      payload,
      reason: 'FUTURE_ISSUED',
    };
  }

  if (parsedCertTtl.value !== null && nowMs > parsedCertTtl.value) {
    return {
      valid: false,
      domain: verifiedDomain,
      alg,
      kid,
      payload,
      reason: 'CERT_EXPIRED',
    };
  }

  if (parsedExpiresAt.value !== null && nowMs > parsedExpiresAt.value) {
    return {
      valid: false,
      domain: verifiedDomain,
      alg,
      kid,
      payload,
      reason: 'LICENSE_EXPIRED',
    };
  }

  if (parsedConsumableUntil.value !== null && nowMs > parsedConsumableUntil.value) {
    return {
      valid: false,
      domain: verifiedDomain,
      alg,
      kid,
      payload,
      reason: 'RESPONSE_EXPIRED',
    };
  }

  if (
    options.minRevocationEpoch !== undefined &&
    payload.revocation_epoch < options.minRevocationEpoch
  ) {
    return {
      valid: false,
      domain: verifiedDomain,
      alg,
      kid,
      payload,
      reason: 'REVOKED_BY_EPOCH',
    };
  }

  if (
    verifiedDomain === 'refresh' &&
    options.lastRefreshSeq !== undefined &&
    (typeof payload.refresh_seq !== 'number' ||
      !Number.isSafeInteger(payload.refresh_seq) ||
      payload.refresh_seq < 0 ||
      payload.refresh_seq <= options.lastRefreshSeq)
  ) {
    return {
      valid: false,
      domain: verifiedDomain,
      alg,
      kid,
      payload,
      reason: 'STALE_REFRESH_SEQ',
    };
  }

  if (payload.machine_fingerprint !== null) {
    if (
      typeof payload.machine_fingerprint !== 'string' ||
      typeof options.fingerprint !== 'string' ||
      !safeEqual(payload.machine_fingerprint, options.fingerprint.trim())
    ) {
      return {
        valid: false,
        domain: verifiedDomain,
        alg,
        kid,
        payload,
        reason: 'FINGERPRINT_MISMATCH',
      };
    }
  }

  return {
    valid: true,
    domain: verifiedDomain,
    alg,
    kid,
    payload,
  };
}
