import crypto from 'node:crypto';
import { CryptoError } from './errors.js';
import { hmacSha256Base64, safeEqual } from './hmac.js';

const WHSEC_PREFIX = 'whsec_';

export function generateWebhookSecret(): string {
  return `${WHSEC_PREFIX}${crypto.randomBytes(32).toString('base64')}`;
}

export function decodeWebhookSecret(whsec: string): Buffer {
  if (typeof whsec !== 'string' || !whsec.startsWith(WHSEC_PREFIX)) {
    throw new CryptoError(
      'INVALID_WEBHOOK_SECRET',
      'Webhook secret must start with "whsec_"',
    );
  }
  const b64 = whsec.slice(WHSEC_PREFIX.length);
  if (!b64 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    throw new CryptoError(
      'INVALID_WEBHOOK_SECRET',
      'Webhook secret contains invalid base64 characters',
    );
  }
  const decoded = Buffer.from(b64, 'base64');
  if (decoded.byteLength < 16 || decoded.byteLength > 64) {
    throw new CryptoError(
      'INVALID_WEBHOOK_SECRET',
      'Decoded webhook secret must be between 16 and 64 bytes',
    );
  }
  return decoded;
}

function buildSigningBytes(
  messageId: string,
  timestampSec: string | number,
  rawBody: string | Buffer,
): Buffer {
  const prefix = Buffer.from(`${messageId}.${String(timestampSec)}.`, 'utf8');
  const bodyBuf = typeof rawBody === 'string' ? Buffer.from(rawBody, 'utf8') : rawBody;
  return Buffer.concat([prefix, bodyBuf]);
}

export function signStandardWebhook(input: {
  messageId: string;
  timestampSec: number;
  rawBody: string | Buffer;
  secret: string;
  previousSecret?: string | null;
}): {
  'webhook-id': string;
  'webhook-timestamp': string;
  'webhook-signature': string;
} {
  const tsStr = String(Math.floor(input.timestampSec));
  const payload = buildSigningBytes(input.messageId, tsStr, input.rawBody);

  const signatures: string[] = [];
  const primaryKey = decodeWebhookSecret(input.secret);
  signatures.push(`v1,${hmacSha256Base64(primaryKey, payload)}`);

  if (input.previousSecret) {
    const prevKey = decodeWebhookSecret(input.previousSecret);
    signatures.push(`v1,${hmacSha256Base64(prevKey, payload)}`);
  }

  return {
    'webhook-id': input.messageId,
    'webhook-timestamp': tsStr,
    'webhook-signature': signatures.join(' '),
  };
}

export function verifyStandardWebhook(input: {
  messageId: string;
  timestamp: string | number;
  rawBody: string | Buffer;
  signatureHeader: string;
  secrets: string[];
  nowSec?: number;
  toleranceSec?: number;
}): {
  valid: boolean;
  reason?: 'INVALID_TIMESTAMP' | 'TIMESTAMP_OUT_OF_RANGE' | 'INVALID_SIGNATURE';
} {
  const tsStr = String(input.timestamp).trim();
  if (!/^\d+$/.test(tsStr)) {
    return { valid: false, reason: 'INVALID_TIMESTAMP' };
  }
  const tsNum = Number(tsStr);
  if (!Number.isSafeInteger(tsNum)) {
    return { valid: false, reason: 'INVALID_TIMESTAMP' };
  }

  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const toleranceSec = input.toleranceSec ?? 300;
  if (Math.abs(nowSec - tsNum) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_RANGE' };
  }

  if (typeof input.signatureHeader !== 'string' || input.signatureHeader.trim() === '') {
    return { valid: false, reason: 'INVALID_SIGNATURE' };
  }

  const tokens = input.signatureHeader.trim().split(/\s+/);
  const v1Candidates: string[] = [];
  for (const tok of tokens) {
    const commaIdx = tok.indexOf(',');
    if (commaIdx === -1) continue;
    const version = tok.slice(0, commaIdx);
    const sigVal = tok.slice(commaIdx + 1);
    if (version === 'v1' && sigVal.length > 0) {
      v1Candidates.push(sigVal);
    }
  }

  if (v1Candidates.length === 0 || input.secrets.length === 0) {
    return { valid: false, reason: 'INVALID_SIGNATURE' };
  }

  const payload = buildSigningBytes(input.messageId, tsStr, input.rawBody);

  let matched = false;
  for (const sec of input.secrets) {
    let keyBuf: Buffer;
    try {
      keyBuf = decodeWebhookSecret(sec);
    } catch {
      continue;
    }
    const expectedB64 = hmacSha256Base64(keyBuf, payload);
    for (const candidate of v1Candidates) {
      if (safeEqual(candidate, expectedB64)) {
        matched = true;
      }
    }
  }

  return matched ? { valid: true } : { valid: false, reason: 'INVALID_SIGNATURE' };
}
