import crypto from 'node:crypto';
import { hmacSha256Hex, safeEqual } from './hmac.js';

export type ApiKeyEnv = 'live' | 'test';

const PUBLIC_ID_ALPHABET = '0123456789abcdefghijklmnopqrstuvwxyz';
const API_KEY_REGEX = /^slsk_(live|test)_([a-z0-9]{8})_([A-Za-z0-9_-]{43})$/;

export interface GeneratedApiKey {
  fullKey: string; // returned ONCE at creation
  environment: ApiKeyEnv;
  publicId: string; // 8-char [a-z0-9] indexed DB lookup ID
  displayPrefix: string; // "slsk_<env>_<publicId8>"
  keyHash: string; // HMAC-SHA256 hex
}

export interface ParsedApiKey {
  environment: ApiKeyEnv;
  publicId: string;
  displayPrefix: string;
  secret: string;
}

/**
 * Generates an unbiased 8-char [a-z0-9] public ID using rejection sampling.
 */
function generatePublicId8(): string {
  const alphabetLen = PUBLIC_ID_ALPHABET.length; // 36
  const maxUnbiased = Math.floor(256 / alphabetLen) * alphabetLen; // 252
  let out = '';
  while (out.length < 8) {
    const bytes = crypto.randomBytes(16);
    for (let i = 0; i < bytes.length && out.length < 8; i++) {
      if (bytes[i] < maxUnbiased) {
        out += PUBLIC_ID_ALPHABET[bytes[i] % alphabetLen];
      }
    }
  }
  return out;
}

export function hashApiKey(fullKey: string, tokenPepper: Buffer | string): string {
  return hmacSha256Hex(tokenPepper, `apikey:${fullKey}`);
}

export function generateApiKey(
  environment: ApiKeyEnv,
  tokenPepper: Buffer | string,
  options?: { publicId?: string; secretBytes?: Buffer },
): GeneratedApiKey {
  const publicId = options?.publicId ?? generatePublicId8();
  if (!/^[a-z0-9]{8}$/.test(publicId)) {
    throw new Error('API key publicId must be 8 lowercase alphanumeric chars');
  }
  const secretBuf = options?.secretBytes ?? crypto.randomBytes(32);
  if (secretBuf.byteLength !== 32) {
    throw new Error('API key secretBytes must be 32 bytes');
  }
  const secret = secretBuf.toString('base64url');
  const displayPrefix = `slsk_${environment}_${publicId}`;
  const fullKey = `${displayPrefix}_${secret}`;
  const keyHash = hashApiKey(fullKey, tokenPepper);

  return {
    fullKey,
    environment,
    publicId,
    displayPrefix,
    keyHash,
  };
}

/**
 * Parses `slsk_<env>_<publicId8>_<secret43_b64url>` using an anchored regex
 * (never `.split('_')`, since base64url secrets legitimately contain `_`).
 */
export function parseApiKey(rawKey: string): ParsedApiKey | null {
  if (typeof rawKey !== 'string') return null;
  const match = API_KEY_REGEX.exec(rawKey);
  if (!match) return null;
  const environment = match[1] as ApiKeyEnv;
  const publicId = match[2];
  const secret = match[3];
  return {
    environment,
    publicId,
    displayPrefix: `slsk_${environment}_${publicId}`,
    secret,
  };
}

export function extractApiKeyPrefix(rawKey: string): string | null {
  const parsed = parseApiKey(rawKey);
  return parsed ? parsed.displayPrefix : null;
}

export function verifyApiKeyHash(
  fullKey: string,
  expectedHashHex: string,
  tokenPepper: Buffer | string,
): boolean {
  if (!parseApiKey(fullKey)) return false;
  const computed = hashApiKey(fullKey, tokenPepper);
  return safeEqual(computed, expectedHashHex);
}
