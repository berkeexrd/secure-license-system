import crypto from 'node:crypto';
import { CryptoError } from './errors.js';
import { hmacSha256Hex } from './hmac.js';

export const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const UNIFIED_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZILOU';
const PREFIX_REGEX = /^[A-Z0-9]{2,6}$/;

const CROCKFORD_SET = new Set(CROCKFORD_ALPHABET.split(''));
const UNIFIED_VAL = new Map<string, number>();
for (let i = 0; i < UNIFIED_ALPHABET.length; i++) {
  UNIFIED_VAL.set(UNIFIED_ALPHABET[i], i);
}

const MOD_PRIME = 1021;
const POLY_BASE = 37;

export interface GeneratedLicenseKey {
  canonicalKey: string; // e.g. "SLS-008J4-CT4AN-K7F24-SNAXW-SQFEZ-QC"
  prefix: string; // e.g. "SLS"
  keyPrefix: string; // e.g. "SLS"
  keyLast4: string; // e.g. "EZQC"
  keyHash: string; // HMAC-SHA256 hex
}

export interface ParsedLicenseKey {
  valid: boolean;
  canonicalKey?: string;
  prefix?: string;
  body?: string;
  check?: string;
  keyPrefix?: string;
  keyLast4?: string;
  reason?: 'INVALID_LENGTH' | 'INVALID_PREFIX' | 'INVALID_CHARACTER' | 'INVALID_CHECKSUM';
}

/**
 * Encodes the top 125 bits of a 16-byte CSPRNG buffer into 25 Crockford Base32 characters
 * with zero modulo bias.
 */
export function encodeCrockford125Bits(entropy16Bytes: Buffer): string {
  if (!Buffer.isBuffer(entropy16Bytes) || entropy16Bytes.byteLength !== 16) {
    throw new CryptoError(
      'INVALID_KEY_LENGTH',
      'License key entropy must be strictly 16 bytes (128 bits -> top 125 bits)',
    );
  }

  let value = 0n;
  for (let i = 0; i < 16; i++) {
    value = (value << 8n) | BigInt(entropy16Bytes[i]);
  }
  // Drop lowest 3 bits -> exact 125 bits = 25 * 5-bit symbols
  value >>= 3n;

  const chars = new Array<string>(25);
  for (let i = 24; i >= 0; i--) {
    chars[i] = CROCKFORD_ALPHABET[Number(value & 31n)];
    value >>= 5n;
  }
  return chars.join('');
}

/**
 * Computes 2 Crockford Base32 check digits via MOD 1021 polynomial hash over `prefix + body25`.
 * Guarantees 100% detection of single-char substitutions, adjacent transpositions (including
 * boundary and check-digit swaps), distance-2 transpositions, and twin errors.
 */
export function computeLicenseKeyCheck(prefix: string, body25: string): string {
  const upperPrefix = prefix.toUpperCase();
  if (!PREFIX_REGEX.test(upperPrefix)) {
    throw new CryptoError(
      'INVALID_LICENSE_PREFIX',
      `License prefix "${prefix}" must match ${PREFIX_REGEX.source}`,
    );
  }
  if (body25.length !== 25) {
    throw new CryptoError('INVALID_KEY_LENGTH', 'License body must be 25 Crockford chars');
  }

  let acc = 1;
  const combined = upperPrefix + body25;
  for (let i = 0; i < combined.length; i++) {
    const val = UNIFIED_VAL.get(combined[i]);
    if (val === undefined) {
      throw new CryptoError(
        'INVALID_LICENSE_PREFIX',
        `Illegal character "${combined[i]}" in license key check computation`,
      );
    }
    acc = (acc * POLY_BASE + val) % MOD_PRIME;
  }
  acc = (acc * POLY_BASE) % MOD_PRIME;

  return CROCKFORD_ALPHABET[acc >> 5] + CROCKFORD_ALPHABET[acc & 31];
}

function formatCanonicalKey(prefix: string, body25: string, check2: string): string {
  return [
    prefix,
    body25.slice(0, 5),
    body25.slice(5, 10),
    body25.slice(10, 15),
    body25.slice(15, 20),
    body25.slice(20, 25),
    check2,
  ].join('-');
}

export function hashLicenseKey(canonicalKey: string, keyPepper: Buffer | string): string {
  return hmacSha256Hex(keyPepper, canonicalKey);
}

export function generateLicenseKey(
  prefix: string,
  keyPepper: Buffer | string,
  entropy16Bytes?: Buffer,
): GeneratedLicenseKey {
  const normPrefix = prefix.trim().toUpperCase();
  if (!PREFIX_REGEX.test(normPrefix)) {
    throw new CryptoError(
      'INVALID_LICENSE_PREFIX',
      `License key prefix "${prefix}" must be 2-6 uppercase ASCII alphanumeric chars`,
    );
  }

  const entropy = entropy16Bytes ?? crypto.randomBytes(16);
  const body = encodeCrockford125Bits(entropy);
  const check = computeLicenseKeyCheck(normPrefix, body);
  const canonicalKey = formatCanonicalKey(normPrefix, body, check);
  const keyPrefix = normPrefix;
  const keyLast4 = `${body.slice(-2)}${check}`;
  const keyHash = hashLicenseKey(canonicalKey, keyPepper);

  return {
    canonicalKey,
    prefix: normPrefix,
    keyPrefix,
    keyLast4,
    keyHash,
  };
}

/**
 * Normalizes and validates a user-supplied license key pre-DB.
 * Preserves product prefix letters (e.g., SLS, PRO, LIC, ULT) by splitting from the right
 * at fixed offset -27 (25 body + 2 check), then normalizing I/L->1 and O->0 ONLY in the body/check.
 */
export function parseAndValidateLicenseKey(input: string): ParsedLicenseKey {
  if (typeof input !== 'string') {
    return { valid: false, reason: 'INVALID_LENGTH' };
  }

  // Strip whitespace and hyphens, uppercase
  const compact = input.replace(/[\s-]+/g, '').toUpperCase();
  // Prefix is 2..6 chars, suffix (body + check) is strictly 27 chars -> total 29..33
  if (compact.length < 29 || compact.length > 33) {
    return { valid: false, reason: 'INVALID_LENGTH' };
  }

  const prefix = compact.slice(0, -27);
  if (!PREFIX_REGEX.test(prefix)) {
    return { valid: false, reason: 'INVALID_PREFIX' };
  }

  const rawSuffix = compact.slice(-27);
  let normalizedSuffix = '';
  for (let i = 0; i < rawSuffix.length; i++) {
    let ch = rawSuffix[i];
    if (ch === 'I' || ch === 'L') ch = '1';
    else if (ch === 'O') ch = '0';
    if (!CROCKFORD_SET.has(ch)) {
      return { valid: false, reason: 'INVALID_CHARACTER' };
    }
    normalizedSuffix += ch;
  }

  const body = normalizedSuffix.slice(0, 25);
  const check = normalizedSuffix.slice(25, 27);
  const expectedCheck = computeLicenseKeyCheck(prefix, body);

  if (check !== expectedCheck) {
    return { valid: false, reason: 'INVALID_CHECKSUM' };
  }

  const canonicalKey = formatCanonicalKey(prefix, body, check);
  return {
    valid: true,
    canonicalKey,
    prefix,
    body,
    check,
    keyPrefix: prefix,
    keyLast4: `${body.slice(-2)}${check}`,
  };
}
