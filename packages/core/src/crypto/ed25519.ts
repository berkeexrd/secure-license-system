import crypto from 'node:crypto';
import { deriveMasterSubkey, openEnvelope, sealEnvelope } from './aead.js';
import { CryptoError } from './errors.js';
import { sha256Base64Url } from './hmac.js';

// RFC 8410 Ed25519 ASN.1 DER prefixes
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex'); // 12 bytes
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex'); // 16 bytes

// Ed25519 subgroup order L = 2^252 + 27742317777372353535851937790883648493
export const ED25519_ORDER_L =
  7237005577332262213973186563042994240857116359379907606001950938285454250989n;

export interface Ed25519KeyPairMaterial {
  kid: string; // 43-char RFC 7638 SHA-256 thumbprint
  publicKey: crypto.KeyObject;
  privateKey: crypto.KeyObject;
  publicKeyRaw: Buffer; // 32 bytes
  publicKeyB64Url: string; // 43 chars (JWK x)
  publicKeyHex: string; // 64 hex chars
  privateKeyPkcs8Der: Buffer; // 48 bytes
}

export interface Ed25519Jwk {
  kty: 'OKP';
  crv: 'Ed25519';
  use: 'sig';
  alg: 'EdDSA';
  kid: string;
  x: string;
  status?: 'active' | 'retiring' | 'revoked';
  not_before?: string | null;
  expires_at?: string | null;
}

export interface JwksDocument {
  keys: Ed25519Jwk[];
}

function leBytesToBigInt(bytes: Uint8Array): bigint {
  let result = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    result = (result << 8n) | BigInt(bytes[i]);
  }
  return result;
}

export function ed25519PublicKeyToRaw(publicKey: crypto.KeyObject): Buffer {
  if (publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519') {
    throw new CryptoError('INVALID_PUBLIC_KEY', 'KeyObject is not an Ed25519 public key');
  }
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  if (
    spki.byteLength !== 44 ||
    !spki.subarray(0, 12).equals(ED25519_SPKI_PREFIX)
  ) {
    throw new CryptoError('INVALID_PUBLIC_KEY', 'Unexpected Ed25519 SPKI DER layout');
  }
  return Buffer.from(spki.subarray(12));
}

export function ed25519PublicKeyFromRaw(rawOrHexOrB64Url: Buffer | string): crypto.KeyObject {
  if (typeof rawOrHexOrB64Url === 'string') {
    const trimmed = rawOrHexOrB64Url.trim();
    if (trimmed.startsWith('-----BEGIN PUBLIC KEY-----')) {
      let key: crypto.KeyObject;
      try {
        key = crypto.createPublicKey(trimmed);
      } catch (err) {
        throw new CryptoError('INVALID_PUBLIC_KEY', 'Malformed Ed25519 PEM public key', {
          cause: err,
        });
      }
      if (key.asymmetricKeyType !== 'ed25519') {
        throw new CryptoError('INVALID_PUBLIC_KEY', 'PEM public key is not Ed25519');
      }
      return key;
    }
    let raw: Buffer;
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      raw = Buffer.from(trimmed, 'hex');
    } else if (/^[A-Za-z0-9_-]{43}={0,2}$/.test(trimmed)) {
      raw = Buffer.from(trimmed, 'base64url');
    } else {
      throw new CryptoError(
        'INVALID_PUBLIC_KEY',
        'Expected 32-byte raw Ed25519 public key (Buffer, 64-hex, 43-char base64url, or PEM)',
      );
    }
    if (raw.byteLength !== 32) {
      throw new CryptoError('INVALID_PUBLIC_KEY', 'Decoded Ed25519 public key must be 32 bytes');
    }
    return crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
      format: 'der',
      type: 'spki',
    });
  }

  if (!Buffer.isBuffer(rawOrHexOrB64Url) || rawOrHexOrB64Url.byteLength !== 32) {
    throw new CryptoError('INVALID_PUBLIC_KEY', 'Raw Ed25519 public key Buffer must be 32 bytes');
  }
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, rawOrHexOrB64Url]),
    format: 'der',
    type: 'spki',
  });
}

export function ed25519PrivateKeyFromSeed(seed32: Buffer): crypto.KeyObject {
  if (!Buffer.isBuffer(seed32) || seed32.byteLength !== 32) {
    throw new CryptoError('INVALID_PRIVATE_KEY', 'Ed25519 seed must be strictly 32 bytes');
  }
  const der = Buffer.concat([ED25519_PKCS8_PREFIX, seed32]);
  try {
    return crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  } finally {
    der.fill(0);
  }
}

export function ed25519PrivateKeyFromPkcs8Der(der: Buffer): crypto.KeyObject {
  if (!Buffer.isBuffer(der) || der.byteLength !== 48) {
    throw new CryptoError('INVALID_PRIVATE_KEY', 'Ed25519 PKCS#8 DER must be 48 bytes');
  }
  let key: crypto.KeyObject;
  try {
    key = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  } catch (err) {
    throw new CryptoError('INVALID_PRIVATE_KEY', 'Malformed Ed25519 PKCS#8 DER private key', {
      cause: err,
    });
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new CryptoError('INVALID_PRIVATE_KEY', 'PKCS#8 key is not Ed25519');
  }
  return key;
}

/**
 * Computes RFC 7638 JWK SHA-256 thumbprint (`kid`) for an Ed25519 public key.
 */
export function computeEd25519Kid(publicKeyRawOrB64Url: Buffer | string): string {
  let b64Url: string;
  if (Buffer.isBuffer(publicKeyRawOrB64Url)) {
    if (publicKeyRawOrB64Url.byteLength !== 32) {
      throw new CryptoError('INVALID_PUBLIC_KEY', 'Ed25519 public key Buffer must be 32 bytes');
    }
    b64Url = publicKeyRawOrB64Url.toString('base64url');
  } else {
    const keyObj = ed25519PublicKeyFromRaw(publicKeyRawOrB64Url);
    b64Url = ed25519PublicKeyToRaw(keyObj).toString('base64url');
  }
  // Lexicographically sorted JWK members per RFC 7638 §3.2 for OKP: crv, kty, x
  const thumbprintInput = `{"crv":"Ed25519","kty":"OKP","x":"${b64Url}"}`;
  return sha256Base64Url(thumbprintInput);
}

export function generateEd25519KeyPair(): Ed25519KeyPairMaterial {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyRaw = ed25519PublicKeyToRaw(publicKey);
  const publicKeyB64Url = publicKeyRaw.toString('base64url');
  const publicKeyHex = publicKeyRaw.toString('hex');
  const kid = computeEd25519Kid(publicKeyRaw);
  const privateKeyPkcs8Der = privateKey.export({ type: 'pkcs8', format: 'der' });

  return {
    kid,
    publicKey,
    privateKey,
    publicKeyRaw,
    publicKeyB64Url,
    publicKeyHex,
    privateKeyPkcs8Der,
  };
}

export function wrapEd25519PrivateKey(
  pkcs8Der: Buffer,
  kid: string,
  masterKek: Buffer,
): string {
  if (!Buffer.isBuffer(pkcs8Der) || pkcs8Der.byteLength !== 48) {
    throw new CryptoError('INVALID_PRIVATE_KEY', 'Ed25519 PKCS#8 DER must be 48 bytes');
  }
  const subkey = deriveMasterSubkey(masterKek, 'ed25519');
  try {
    return sealEnvelope(pkcs8Der, subkey, `ed25519-key:${kid}`);
  } finally {
    subkey.fill(0);
  }
}

export function unwrapEd25519PrivateKey(
  wrapped: string,
  kid: string,
  masterKek: Buffer,
): crypto.KeyObject {
  const subkey = deriveMasterSubkey(masterKek, 'ed25519');
  let der: Buffer | undefined;
  try {
    der = openEnvelope(wrapped, subkey, `ed25519-key:${kid}`);
    return ed25519PrivateKeyFromPkcs8Der(der);
  } finally {
    subkey.fill(0);
    if (der) der.fill(0);
  }
}

/**
 * Double-guarded RFC 8032 canonical scalar check: asserts `sig.byteLength === 64`
 * and little-endian unsigned scalar `S < L` to reject malleable signatures `S' = S + L`.
 */
export function isCanonicalEd25519Signature(signature: Buffer): boolean {
  if (!Buffer.isBuffer(signature) || signature.byteLength !== 64) {
    return false;
  }
  const sScalar = leBytesToBigInt(signature.subarray(32, 64));
  return sScalar < ED25519_ORDER_L;
}

export function ed25519Sign(
  data: Buffer | Uint8Array | string,
  privateKey: crypto.KeyObject,
): Buffer {
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  return crypto.sign(null, buf, privateKey);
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

export function buildEd25519Jwk(input: {
  publicKeyB64Url: string;
  kid?: string;
  status?: 'active' | 'retiring' | 'revoked';
  notBefore?: string | null;
  expiresAt?: string | null;
}): Ed25519Jwk {
  const computedKid = computeEd25519Kid(input.publicKeyB64Url);
  if (input.kid !== undefined && input.kid !== computedKid) {
    throw new CryptoError(
      'INVALID_PUBLIC_KEY',
      `Supplied kid "${input.kid}" does not match RFC 7638 thumbprint "${computedKid}"`,
    );
  }
  const jwk: Ed25519Jwk = {
    kty: 'OKP',
    crv: 'Ed25519',
    use: 'sig',
    alg: 'EdDSA',
    kid: computedKid,
    x: input.publicKeyB64Url,
  };
  if (input.status !== undefined) jwk.status = input.status;
  if (input.notBefore !== undefined) jwk.not_before = input.notBefore;
  if (input.expiresAt !== undefined) jwk.expires_at = input.expiresAt;
  return jwk;
}

/**
 * Returns true when a `retiring` Ed25519 signing key has reached or passed its `expires_at` deadline
 * (or carries an unparseable non-null `expires_at`).
 */
export function isSigningKeyExpiredRetiring(
  status: 'active' | 'retiring' | 'revoked',
  expiresAt: string | null | undefined,
  nowMs: number = Date.now(),
): boolean {
  if (status !== 'retiring' || expiresAt === null || expiresAt === undefined) {
    return false;
  }
  const expMs = Date.parse(expiresAt);
  return !Number.isFinite(expMs) || expMs <= nowMs;
}

/**
 * Builds an RFC 7517/8037 JWKS document, automatically excluding revoked and expired retiring keys.
 */
export function buildJwks(
  keys: Array<{
    publicKeyB64Url: string;
    kid: string;
    status: 'active' | 'retiring' | 'revoked';
    notBefore?: string | null;
    expiresAt?: string | null;
  }>,
  nowMs: number = Date.now(),
): JwksDocument {
  const activeAndRetiring = keys.filter(
    (k) => k.status !== 'revoked' && !isSigningKeyExpiredRetiring(k.status, k.expiresAt, nowMs),
  );
  return {
    keys: activeAndRetiring.map((k) =>
      buildEd25519Jwk({
        publicKeyB64Url: k.publicKeyB64Url,
        kid: k.kid,
        status: k.status,
        notBefore: k.notBefore,
        expiresAt: k.expiresAt,
      }),
    ),
  };
}
