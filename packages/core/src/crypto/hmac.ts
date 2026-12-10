import crypto from 'node:crypto';

export type OpaqueTokenDomain =
  | 'lease'
  | 'session'
  | 'csrf'
  | 'ticket'
  | 'nonce'
  | 'portal';

export function sha256(data: string | Buffer | Uint8Array): Buffer {
  return crypto.createHash('sha256').update(data).digest();
}

export function sha256Hex(data: string | Buffer | Uint8Array): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function sha256Base64(data: string | Buffer | Uint8Array): string {
  return crypto.createHash('sha256').update(data).digest('base64');
}

export function sha256Base64Url(data: string | Buffer | Uint8Array): string {
  return crypto.createHash('sha256').update(data).digest('base64url');
}

export function hmacSha256(
  key: string | Buffer,
  data: string | Buffer | Uint8Array,
): Buffer {
  return crypto.createHmac('sha256', key).update(data).digest();
}

export function hmacSha256Hex(
  key: string | Buffer,
  data: string | Buffer | Uint8Array,
): string {
  return crypto.createHmac('sha256', key).update(data).digest('hex');
}

export function hmacSha256Base64(
  key: string | Buffer,
  data: string | Buffer | Uint8Array,
): string {
  return crypto.createHmac('sha256', key).update(data).digest('base64');
}

export function hmacSha256Base64Url(
  key: string | Buffer,
  data: string | Buffer | Uint8Array,
): string {
  return crypto.createHmac('sha256', key).update(data).digest('base64url');
}

function toBuffer(input: string | Buffer | Uint8Array): Buffer {
  if (typeof input === 'string') {
    return Buffer.from(input, 'utf8');
  }
  if (Buffer.isBuffer(input)) {
    return input;
  }
  return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
}

/**
 * Byte-length-safe constant-time comparison.
 * Avoids RangeError on differing lengths or multi-byte UTF-8 strings by performing
 * a fixed-size SHA-256 timingSafeEqual dummy work before returning false.
 */
export function safeEqual(
  a: string | Buffer | Uint8Array,
  b: string | Buffer | Uint8Array,
): boolean {
  const bufA = toBuffer(a);
  const bufB = toBuffer(b);
  if (bufA.byteLength !== bufB.byteLength) {
    // Perform constant-time work on equal-length hashes to avoid early return timing leaks
    crypto.timingSafeEqual(sha256(bufA), sha256(bufB));
    return false;
  }
  if (bufA.byteLength === 0) {
    return true;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export function randomBytes(size: number): Buffer {
  return crypto.randomBytes(size);
}

export function randomHex(byteLength: number): string {
  return crypto.randomBytes(byteLength).toString('hex');
}

export function randomBase64Url(byteLength: number): string {
  return crypto.randomBytes(byteLength).toString('base64url');
}

export function hashOpaqueToken(
  token: string,
  tokenPepper: Buffer | string,
  domain: OpaqueTokenDomain,
): string {
  return hmacSha256Hex(tokenPepper, `${domain}:${token}`);
}
