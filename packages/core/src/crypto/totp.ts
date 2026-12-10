import crypto from 'node:crypto';
import { CryptoError } from './errors.js';
import { hmacSha256Hex, safeEqual } from './hmac.js';
import { CROCKFORD_ALPHABET } from './license-key.js';

const RFC4648_BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const BASE32_LOOKUP = new Map<string, number>();
for (let i = 0; i < RFC4648_BASE32.length; i++) {
  BASE32_LOOKUP.set(RFC4648_BASE32[i], i);
}

export type TotpAlgorithm = 'sha1' | 'sha256' | 'sha512';

export interface BackupCodeRecord {
  hash: string;
  usedAt: string | null;
}

export function base32EncodeRfc4648(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';

  for (let i = 0; i < buf.length; i++) {
    value = (value << 8) | buf[i];
    bits += 8;
    while (bits >= 5) {
      output += RFC4648_BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += RFC4648_BASE32[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32DecodeRfc4648(input: string): Buffer {
  const cleaned = input.replace(/[\s-]+/g, '').toUpperCase().replace(/=+$/, '');
  if (cleaned.length === 0) {
    return Buffer.alloc(0);
  }

  let bits = 0;
  let value = 0;
  const bytes: number[] = [];

  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    const idx = BASE32_LOOKUP.get(ch);
    if (idx === undefined) {
      throw new CryptoError('INVALID_BASE32', `Invalid RFC 4648 Base32 character: "${ch}"`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}

export function generateTotpSecret(byteLength = 20): string {
  if (byteLength < 16 || byteLength > 64) {
    throw new CryptoError('INVALID_KEY_LENGTH', 'TOTP secret byteLength must be 16..64');
  }
  return base32EncodeRfc4648(crypto.randomBytes(byteLength));
}

function resolveSecretBuffer(secret: Buffer | string): Buffer {
  return Buffer.isBuffer(secret) ? secret : base32DecodeRfc4648(secret);
}

export function generateHotp(
  secret: Buffer | string,
  counter: number | bigint,
  digits = 6,
  algorithm: TotpAlgorithm = 'sha1',
): string {
  if (digits < 6 || digits > 10) {
    throw new CryptoError('INVALID_KEY_LENGTH', 'HOTP digits must be between 6 and 10');
  }
  const secretBuf = resolveSecretBuffer(secret);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter), 0);

  const digest = crypto.createHmac(algorithm, secretBuf).update(counterBuf).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);

  const mod = 10 ** digits;
  return String(binary % mod).padStart(digits, '0');
}

export function generateTotp(
  secret: Buffer | string,
  options: {
    timestampMs?: number;
    periodSec?: number;
    digits?: number;
    algorithm?: TotpAlgorithm;
  } = {},
): { code: string; step: number } {
  const timestampMs = options.timestampMs ?? Date.now();
  const periodSec = options.periodSec ?? 30;
  const digits = options.digits ?? 6;
  const algorithm = options.algorithm ?? 'sha1';

  const step = Math.floor(timestampMs / 1000 / periodSec);
  const code = generateHotp(secret, step, digits, algorithm);
  return { code, step };
}

export function verifyTotp(input: {
  secret: Buffer | string;
  code: string;
  timestampMs?: number;
  periodSec?: number;
  digits?: number;
  window?: number;
  algorithm?: TotpAlgorithm;
  lastUsedStep?: number | null;
}): {
  valid: boolean;
  matchedStep: number | null;
  reason?: 'INVALID_FORMAT' | 'REPLAYED_STEP' | 'MISMATCH';
} {
  const digits = input.digits ?? 6;
  const periodSec = input.periodSec ?? 30;
  const windowSize = input.window ?? 1;
  const algorithm = input.algorithm ?? 'sha1';
  const timestampMs = input.timestampMs ?? Date.now();

  if (typeof input.code !== 'string') {
    return { valid: false, matchedStep: null, reason: 'INVALID_FORMAT' };
  }
  const normalized = input.code.replace(/[\s-]+/g, '');
  if (!new RegExp(`^\\d{${digits}}$`).test(normalized)) {
    return { valid: false, matchedStep: null, reason: 'INVALID_FORMAT' };
  }

  const secretBuf = resolveSecretBuffer(input.secret);
  const currentStep = Math.floor(timestampMs / 1000 / periodSec);

  // Scan ALL steps in drift window via safeEqual so timing never leaks drift offset
  let matchedStep: number | null = null;
  for (let delta = -windowSize; delta <= windowSize; delta++) {
    const candidateStep = currentStep + delta;
    if (candidateStep < 0) continue;
    const expected = generateHotp(secretBuf, candidateStep, digits, algorithm);
    if (safeEqual(normalized, expected) && matchedStep === null) {
      matchedStep = candidateStep;
    }
  }

  if (matchedStep === null) {
    return { valid: false, matchedStep: null, reason: 'MISMATCH' };
  }

  if (
    input.lastUsedStep !== undefined &&
    input.lastUsedStep !== null &&
    matchedStep <= input.lastUsedStep
  ) {
    return { valid: false, matchedStep, reason: 'REPLAYED_STEP' };
  }

  return { valid: true, matchedStep };
}

export function buildOtpauthUri(params: {
  issuer: string;
  accountName: string;
  secret: string;
  digits?: number;
  periodSec?: number;
  algorithm?: 'SHA1' | 'SHA256' | 'SHA512';
}): string {
  const issuerEnc = encodeURIComponent(params.issuer);
  const accountEnc = encodeURIComponent(params.accountName);
  const query = new URLSearchParams({
    secret: params.secret.replace(/[\s-]+/g, '').toUpperCase(),
    issuer: params.issuer,
    algorithm: params.algorithm ?? 'SHA1',
    digits: String(params.digits ?? 6),
    period: String(params.periodSec ?? 30),
  });
  return `otpauth://totp/${issuerEnc}:${accountEnc}?${query.toString()}`;
}

function normalizeBackupCode(raw: string): string {
  return raw
    .replace(/[\s-]+/g, '')
    .toUpperCase()
    .replace(/[IL]/g, '1')
    .replace(/O/g, '0');
}

function generateOneBackupCode(): string {
  // 12 Crockford chars = 60 bits from 8 CSPRNG bytes
  const bytes = crypto.randomBytes(8);
  let val = 0n;
  for (let i = 0; i < 8; i++) {
    val = (val << 8n) | BigInt(bytes[i]);
  }
  val >>= 4n; // top 60 bits
  const chars = new Array<string>(12);
  for (let i = 11; i >= 0; i--) {
    chars[i] = CROCKFORD_ALPHABET[Number(val & 31n)];
    val >>= 5n;
  }
  const full = chars.join('');
  return `${full.slice(0, 4)}-${full.slice(4, 8)}-${full.slice(8, 12)}`;
}

export function generateBackupCodes(
  userId: string,
  tokenPepper: Buffer | string,
  count = 10,
): { plaintextCodes: string[]; records: BackupCodeRecord[] } {
  const plaintextCodes: string[] = [];
  const records: BackupCodeRecord[] = [];
  const seen = new Set<string>();

  while (plaintextCodes.length < count) {
    const code = generateOneBackupCode();
    const norm = normalizeBackupCode(code);
    if (seen.has(norm)) continue;
    seen.add(norm);
    plaintextCodes.push(code);
    records.push({
      hash: hmacSha256Hex(tokenPepper, `backup:${userId}:${norm}`),
      usedAt: null,
    });
  }

  return { plaintextCodes, records };
}

export function verifyBackupCode(
  code: string,
  userId: string,
  tokenPepper: Buffer | string,
  records: readonly BackupCodeRecord[],
): { valid: boolean; matchedIndex: number } {
  if (typeof code !== 'string') {
    return { valid: false, matchedIndex: -1 };
  }
  const norm = normalizeBackupCode(code);
  if (norm.length < 8) {
    return { valid: false, matchedIndex: -1 };
  }
  const candidateHash = hmacSha256Hex(tokenPepper, `backup:${userId}:${norm}`);

  // Constant-time scan over all records
  let matchedIndex = -1;
  for (let i = 0; i < records.length; i++) {
    const rec = records[i];
    const isMatch = safeEqual(candidateHash, rec.hash);
    if (isMatch && rec.usedAt === null && matchedIndex === -1) {
      matchedIndex = i;
    }
  }

  return { valid: matchedIndex !== -1, matchedIndex };
}
