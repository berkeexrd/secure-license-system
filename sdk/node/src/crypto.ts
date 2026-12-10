import crypto from 'node:crypto';
import { IntegrityError, ProtocolError, SignatureVerificationError } from './errors.js';
import type { WrappedX25519Payload } from './types.js';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const V2_SESSION_INFO = Buffer.from('sls-v2-session', 'utf8');

// Ed25519 subgroup order L = 2^252 + 27742317777372353535851937790883648493
export const ED25519_ORDER_L =
  7237005577332262213973186563042994240857116359379907606001950938285454250989n;

export const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const UNIFIED_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZILOU';
const PREFIX_REGEX = /^[A-Z0-9]{2,6}$/;
const CROCKFORD_SET = new Set(CROCKFORD_ALPHABET.split(''));
const UNIFIED_VAL = new Map<string, number>();
for (let i = 0; i < UNIFIED_ALPHABET.length; i++) {
  UNIFIED_VAL.set(UNIFIED_ALPHABET[i], i);
}

function leBytesToBigInt(bytes: Uint8Array): bigint {
  let result = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    result = (result << 8n) | BigInt(bytes[i]);
  }
  return result;
}

export function safeEqual(a: string | Buffer, b: string | Buffer): boolean {
  const bufA = Buffer.isBuffer(a) ? a : Buffer.from(a, 'utf8');
  const bufB = Buffer.isBuffer(b) ? b : Buffer.from(b, 'utf8');
  if (bufA.byteLength !== bufB.byteLength) return false;
  if (bufA.byteLength === 0) return true;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function sha256Hex(data: Buffer | Uint8Array | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function sha256Base64(data: Buffer | Uint8Array | string): string {
  return crypto.createHash('sha256').update(data).digest('base64');
}

export function sha256Base64Url(data: Buffer | Uint8Array | string): string {
  return crypto.createHash('sha256').update(data).digest('base64url');
}

export function hmacSha256Hex(key: Buffer | string, data: Buffer | string): string {
  return crypto.createHmac('sha256', key).update(data).digest('hex');
}

export function randomBase64Url(rawBytes = 24): string {
  return crypto.randomBytes(rawBytes).toString('base64url');
}

export function decodeCanonicalBase64Strict(b64: string): Buffer | null {
  if (typeof b64 !== 'string') return null;
  if (b64.length === 0) return Buffer.alloc(0);
  if (b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    return null;
  }
  const buf = Buffer.from(b64, 'base64');
  if (buf.toString('base64') !== b64) return null;
  return buf;
}

export function decodeCanonicalBase64UrlStrict(b64url: string): Buffer | null {
  if (typeof b64url !== 'string') return null;
  if (b64url.length === 0) return Buffer.alloc(0);
  if (b64url.length % 4 === 1 || !/^[A-Za-z0-9_-]+$/.test(b64url)) {
    return null;
  }
  const buf = Buffer.from(b64url, 'base64url');
  if (buf.toString('base64url') !== b64url) return null;
  return buf;
}

export function decodeStrictEd25519SignatureBase64(signatureB64: string): Buffer | null {
  if (signatureB64.length !== 88 || !/^[A-Za-z0-9+/]{86}==$/.test(signatureB64)) {
    return null;
  }
  const buf = Buffer.from(signatureB64, 'base64');
  if (buf.byteLength !== 64 || buf.toString('base64') !== signatureB64) {
    return null;
  }
  return buf;
}

export function isCanonicalEd25519Signature(signature: Buffer): boolean {
  if (!Buffer.isBuffer(signature) || signature.byteLength !== 64) {
    return false;
  }
  const sScalar = leBytesToBigInt(signature.subarray(32, 64));
  return sScalar < ED25519_ORDER_L;
}

export function ed25519PublicKeyToRaw(publicKey: crypto.KeyObject): Buffer {
  if (publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519') {
    throw new SignatureVerificationError('INVALID_PUBLIC_KEY', 'KeyObject is not an Ed25519 public key');
  }
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  if (spki.byteLength !== 44 || !spki.subarray(0, 12).equals(ED25519_SPKI_PREFIX)) {
    throw new SignatureVerificationError('INVALID_PUBLIC_KEY', 'Unexpected Ed25519 SPKI DER layout');
  }
  return Buffer.from(spki.subarray(12));
}

export function ed25519PublicKeyFromInput(
  input: crypto.KeyObject | Buffer | string,
): crypto.KeyObject {
  if (input instanceof crypto.KeyObject) {
    if (input.type !== 'public' || input.asymmetricKeyType !== 'ed25519') {
      throw new SignatureVerificationError('INVALID_PUBLIC_KEY', 'KeyObject is not an Ed25519 public key');
    }
    return input;
  }
  if (Buffer.isBuffer(input)) {
    if (input.byteLength !== 32) {
      throw new SignatureVerificationError('INVALID_PUBLIC_KEY', 'Raw Ed25519 public key must be 32 bytes');
    }
    return crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, input]),
      format: 'der',
      type: 'spki',
    });
  }
  const trimmed = input.trim();
  if (trimmed.startsWith('-----BEGIN PUBLIC KEY-----')) {
    let key: crypto.KeyObject;
    try {
      key = crypto.createPublicKey(trimmed);
    } catch (err) {
      throw new SignatureVerificationError('INVALID_PUBLIC_KEY', 'Malformed Ed25519 PEM public key', undefined, {
        cause: err,
      });
    }
    if (key.asymmetricKeyType !== 'ed25519') {
      throw new SignatureVerificationError('INVALID_PUBLIC_KEY', 'PEM key is not Ed25519');
    }
    return key;
  }
  let raw: Buffer | null = null;
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    raw = Buffer.from(trimmed, 'hex');
  } else if (/^[A-Za-z0-9_-]{43}$/.test(trimmed)) {
    raw = decodeCanonicalBase64UrlStrict(trimmed);
  } else if (/^[A-Za-z0-9+/]{43}=$/.test(trimmed)) {
    raw = decodeCanonicalBase64Strict(trimmed);
  }
  if (!raw || raw.byteLength !== 32) {
    throw new SignatureVerificationError(
      'INVALID_PUBLIC_KEY',
      'Expected Ed25519 public key as PEM, 64-hex, 43-char base64url, 44-char base64, 32-byte Buffer, or KeyObject',
    );
  }
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
}

export function computeEd25519Kid(publicKeyOrRaw: crypto.KeyObject | Buffer | string): string {
  const keyObj = ed25519PublicKeyFromInput(publicKeyOrRaw);
  const raw = ed25519PublicKeyToRaw(keyObj);
  const b64Url = raw.toString('base64url');
  return sha256Base64Url(`{"crv":"Ed25519","kty":"OKP","x":"${b64Url}"}`);
}

export function ed25519Verify(
  data: Buffer | Uint8Array | string,
  signature: Buffer,
  publicKey: crypto.KeyObject,
): boolean {
  if (!isCanonicalEd25519Signature(signature)) {
    return false;
  }
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  try {
    return crypto.verify(null, buf, publicKey, signature);
  } catch {
    return false;
  }
}

export interface X25519KeyPairMaterial {
  publicKey: crypto.KeyObject;
  privateKey: crypto.KeyObject;
  publicKeyRaw: Buffer;
  publicKeyB64Url: string;
}

export function generateX25519KeyPair(): X25519KeyPairMaterial {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  if (spki.byteLength !== 44 || !spki.subarray(0, 12).equals(X25519_SPKI_PREFIX)) {
    throw new ProtocolError('KEYGEN_FAILED', 'Unexpected X25519 SPKI layout');
  }
  const publicKeyRaw = Buffer.from(spki.subarray(12));
  return {
    publicKey,
    privateKey,
    publicKeyRaw,
    publicKeyB64Url: publicKeyRaw.toString('base64url'),
  };
}

export function x25519PublicKeyFromB64Url(b64url: string): crypto.KeyObject {
  const raw = decodeCanonicalBase64UrlStrict(b64url);
  if (!raw || raw.byteLength !== 32) {
    throw new ProtocolError('INVALID_PUBLIC_KEY', 'X25519 peer public key must be 43-char canonical base64url (32 bytes)');
  }
  return crypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
}

export function computeX25519SharedSecret(
  privateKey: crypto.KeyObject,
  peerPublicKey: crypto.KeyObject | string,
): Buffer {
  const peerKey =
    typeof peerPublicKey === 'string'
      ? x25519PublicKeyFromB64Url(peerPublicKey)
      : peerPublicKey;

  let shared: Buffer;
  try {
    shared = crypto.diffieHellman({ privateKey, publicKey: peerKey });
  } catch (err) {
    throw new ProtocolError('WEAK_SHARED_SECRET', 'X25519 derivation rejected peer key', { cause: err });
  }

  let acc = 0;
  for (let i = 0; i < shared.byteLength; i++) {
    acc |= shared[i];
  }
  if (shared.byteLength !== 32 || acc === 0) {
    shared.fill(0);
    throw new ProtocolError('WEAK_SHARED_SECRET', 'X25519 produced an all-zero shared secret');
  }
  return shared;
}

export function deriveV2SessionKey(
  sharedSecret32: Buffer,
  serverNonceRaw: Buffer,
  clientNonceRaw: Buffer,
): Buffer {
  if (sharedSecret32.byteLength !== 32) {
    throw new ProtocolError('INVALID_KEY_LENGTH', 'X25519 shared secret must be 32 bytes');
  }
  if (serverNonceRaw.byteLength < 16 || clientNonceRaw.byteLength < 16) {
    throw new ProtocolError('INVALID_NONCE', 'Nonces must be at least 16 raw bytes');
  }
  const salt = Buffer.concat([serverNonceRaw, clientNonceRaw]);
  try {
    return Buffer.from(crypto.hkdfSync('sha256', sharedSecret32, salt, V2_SESSION_INFO, 32));
  } finally {
    salt.fill(0);
  }
}

export function decryptAes256Gcm(
  ciphertext: Buffer,
  key32: Buffer,
  iv12: Buffer,
  authTag16: Buffer,
  aad?: Buffer | string,
): Buffer {
  if (key32.byteLength !== 32 || iv12.byteLength !== 12 || authTag16.byteLength !== 16) {
    throw new IntegrityError('INVALID_AEAD_PARAMS', 'Invalid AES-256-GCM key, IV, or auth tag length');
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', key32, iv12, { authTagLength: 16 });
  if (aad !== undefined) {
    decipher.setAAD(typeof aad === 'string' ? Buffer.from(aad, 'utf8') : aad);
  }
  decipher.setAuthTag(authTag16);
  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch (err) {
    throw new IntegrityError('DECRYPTION_FAILED', 'AES-256-GCM authentication failed', { cause: err });
  }
}

export function unwrapX25519Payload<T = Record<string, unknown>>(
  wrapped: WrappedX25519Payload,
  clientPrivateKey: crypto.KeyObject,
  expectedAad?: string,
): T {
  if (!wrapped || typeof wrapped !== 'object' || wrapped.alg !== 'x25519+hkdf-sha256+aes-256-gcm') {
    throw new ProtocolError('UNSUPPORTED_ALG', 'Unsupported X25519 payload algorithm');
  }
  if (typeof wrapped.aad !== 'string' || wrapped.aad.length === 0) {
    throw new IntegrityError('AAD_MISMATCH', 'Encrypted payload missing required string AAD');
  }
  if (expectedAad !== undefined && !safeEqual(wrapped.aad, expectedAad)) {
    throw new IntegrityError('AAD_MISMATCH', 'Encrypted payload AAD does not match expected context');
  }
  const serverNonceRaw = decodeCanonicalBase64UrlStrict(wrapped.serverNonce);
  const clientNonceRaw = decodeCanonicalBase64UrlStrict(wrapped.clientNonce);
  const iv = decodeCanonicalBase64Strict(wrapped.iv);
  const authTag = decodeCanonicalBase64Strict(wrapped.authTag);
  const ciphertext = decodeCanonicalBase64Strict(wrapped.ciphertext);

  if (!serverNonceRaw || !clientNonceRaw || !iv || !authTag || !ciphertext) {
    throw new ProtocolError('MALFORMED_ENVELOPE', 'Malformed base64/base64url fields in X25519 envelope');
  }

  let shared: Buffer | null = null;
  let sessionKey: Buffer | null = null;
  try {
    shared = computeX25519SharedSecret(clientPrivateKey, wrapped.serverX25519Pub);
    sessionKey = deriveV2SessionKey(shared, serverNonceRaw, clientNonceRaw);
    const plainBuf = decryptAes256Gcm(ciphertext, sessionKey, iv, authTag, wrapped.aad);
    return JSON.parse(plainBuf.toString('utf8')) as T;
  } catch (err) {
    if (err instanceof IntegrityError || err instanceof ProtocolError) throw err;
    throw new IntegrityError('DECRYPTION_FAILED', 'Failed to unwrap X25519 payload', { cause: err });
  } finally {
    if (shared) shared.fill(0);
    if (sessionKey) sessionKey.fill(0);
  }
}

export function computeLicenseKeyCheck(prefix: string, body25: string): string {
  const upperPrefix = prefix.toUpperCase();
  if (!PREFIX_REGEX.test(upperPrefix) || body25.length !== 25) {
    throw new ProtocolError('INVALID_LICENSE_KEY', 'Invalid license prefix or body length');
  }
  let acc = 1;
  const combined = upperPrefix + body25;
  for (let i = 0; i < combined.length; i++) {
    const val = UNIFIED_VAL.get(combined[i]);
    if (val === undefined) {
      throw new ProtocolError('INVALID_LICENSE_KEY', `Illegal character "${combined[i]}"`);
    }
    acc = (acc * 37 + val) % 1021;
  }
  acc = (acc * 37) % 1021;
  return CROCKFORD_ALPHABET[acc >> 5] + CROCKFORD_ALPHABET[acc & 31];
}

export interface ParsedLicenseKey {
  valid: boolean;
  canonicalKey?: string;
  prefix?: string;
  body?: string;
  check?: string;
  reason?: 'INVALID_LENGTH' | 'INVALID_PREFIX' | 'INVALID_CHARACTER' | 'INVALID_CHECKSUM';
}

export function parseAndValidateLicenseKey(input: string): ParsedLicenseKey {
  if (typeof input !== 'string') {
    return { valid: false, reason: 'INVALID_LENGTH' };
  }
  const compact = input.replace(/[\s-]+/g, '').toUpperCase();
  if (compact.length < 29 || compact.length > 33) {
    return { valid: false, reason: 'INVALID_LENGTH' };
  }
  const prefix = compact.slice(0, -27);
  if (!PREFIX_REGEX.test(prefix)) {
    return { valid: false, reason: 'INVALID_PREFIX' };
  }
  const rawSuffix = compact.slice(-27);
  let normSuffix = '';
  for (let i = 0; i < rawSuffix.length; i++) {
    let ch = rawSuffix[i];
    if (ch === 'I' || ch === 'L') ch = '1';
    else if (ch === 'O') ch = '0';
    if (!CROCKFORD_SET.has(ch)) {
      return { valid: false, reason: 'INVALID_CHARACTER' };
    }
    normSuffix += ch;
  }
  const body = normSuffix.slice(0, 25);
  const check = normSuffix.slice(25, 27);
  const expected = computeLicenseKeyCheck(prefix, body);
  if (check !== expected) {
    return { valid: false, reason: 'INVALID_CHECKSUM' };
  }
  const canonicalKey = [
    prefix,
    body.slice(0, 5),
    body.slice(5, 10),
    body.slice(10, 15),
    body.slice(15, 20),
    body.slice(20, 25),
    check,
  ].join('-');
  return { valid: true, canonicalKey, prefix, body, check };
}
