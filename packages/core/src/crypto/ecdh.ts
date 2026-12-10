import crypto from 'node:crypto';
import { type AesGcmCiphertext, decryptAesGcm, encryptAesGcm } from './aead.js';
import { CryptoError } from './errors.js';

// RFC 8410 X25519 ASN.1 DER prefixes
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex'); // 12 bytes
const X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex'); // 16 bytes
const V2_SESSION_INFO = Buffer.from('sls-v2-session', 'utf8');

export interface X25519KeyPairMaterial {
  publicKey: crypto.KeyObject;
  privateKey: crypto.KeyObject;
  publicKeyRaw: Buffer; // 32 bytes
  publicKeyB64Url: string; // 43 chars
}

export function x25519PublicKeyToRaw(publicKey: crypto.KeyObject): Buffer {
  if (publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'x25519') {
    throw new CryptoError('INVALID_PUBLIC_KEY', 'KeyObject is not an X25519 public key');
  }
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  if (spki.byteLength !== 44 || !spki.subarray(0, 12).equals(X25519_SPKI_PREFIX)) {
    throw new CryptoError('INVALID_PUBLIC_KEY', 'Unexpected X25519 SPKI DER layout');
  }
  return Buffer.from(spki.subarray(12));
}

export function x25519PublicKeyFromRaw(rawOrB64UrlOrHex: Buffer | string): crypto.KeyObject {
  let raw: Buffer;
  if (typeof rawOrB64UrlOrHex === 'string') {
    const trimmed = rawOrB64UrlOrHex.trim();
    if (trimmed.startsWith('-----BEGIN PUBLIC KEY-----')) {
      let key: crypto.KeyObject;
      try {
        key = crypto.createPublicKey(trimmed);
      } catch (err) {
        throw new CryptoError('INVALID_PUBLIC_KEY', 'Malformed X25519 PEM public key', {
          cause: err,
        });
      }
      if (key.asymmetricKeyType !== 'x25519') {
        throw new CryptoError('INVALID_PUBLIC_KEY', 'PEM public key is not X25519');
      }
      return key;
    }
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      raw = Buffer.from(trimmed, 'hex');
    } else if (/^[A-Za-z0-9_-]{43}={0,2}$/.test(trimmed)) {
      raw = Buffer.from(trimmed, 'base64url');
    } else {
      throw new CryptoError(
        'INVALID_PUBLIC_KEY',
        'Expected 32-byte raw X25519 public key (Buffer, 64-hex, 43-char base64url, or PEM)',
      );
    }
  } else if (Buffer.isBuffer(rawOrB64UrlOrHex)) {
    raw = rawOrB64UrlOrHex;
  } else {
    throw new CryptoError('INVALID_PUBLIC_KEY', 'Invalid X25519 public key input');
  }

  if (raw.byteLength !== 32) {
    throw new CryptoError('INVALID_PUBLIC_KEY', 'X25519 public key must be 32 bytes');
  }
  return crypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, raw]),
    format: 'der',
    type: 'spki',
  });
}

export function x25519PrivateKeyFromRaw(raw32: Buffer): crypto.KeyObject {
  if (!Buffer.isBuffer(raw32) || raw32.byteLength !== 32) {
    throw new CryptoError('INVALID_PRIVATE_KEY', 'X25519 private key must be 32 bytes');
  }
  const der = Buffer.concat([X25519_PKCS8_PREFIX, raw32]);
  try {
    return crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  } finally {
    der.fill(0);
  }
}

export function generateX25519KeyPair(): X25519KeyPairMaterial {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const publicKeyRaw = x25519PublicKeyToRaw(publicKey);
  return {
    publicKey,
    privateKey,
    publicKeyRaw,
    publicKeyB64Url: publicKeyRaw.toString('base64url'),
  };
}

/**
 * Computes RFC 7748 X25519 shared secret with low-order point rejection
 * and constant-time all-zero output guard.
 */
export function computeX25519SharedSecret(
  privateKey: crypto.KeyObject,
  peerPublicKey: crypto.KeyObject | Buffer | string,
): Buffer {
  if (privateKey.type !== 'private' || privateKey.asymmetricKeyType !== 'x25519') {
    throw new CryptoError('INVALID_PRIVATE_KEY', 'KeyObject is not an X25519 private key');
  }
  const peerKeyObj =
    peerPublicKey instanceof crypto.KeyObject
      ? peerPublicKey
      : x25519PublicKeyFromRaw(peerPublicKey);

  let shared: Buffer;
  try {
    shared = crypto.diffieHellman({ privateKey, publicKey: peerKeyObj });
  } catch (err) {
    throw new CryptoError(
      'WEAK_SHARED_SECRET',
      'X25519 derivation rejected low-order or invalid peer public key',
      { cause: err },
    );
  }

  // Constant-time bitwise OR across all 32 bytes to reject all-zero shared secrets
  let acc = 0;
  for (let i = 0; i < shared.byteLength; i++) {
    acc |= shared[i];
  }
  if (shared.byteLength !== 32 || acc === 0) {
    shared.fill(0);
    throw new CryptoError('WEAK_SHARED_SECRET', 'X25519 produced an all-zero shared secret');
  }

  return shared;
}

/**
 * Derives the 32-byte Protocol v2 ephemeral AES-256-GCM session key:
 * HKDF-SHA256(ikm=sharedSecret32, salt=serverNonceRaw||clientNonceRaw, info="sls-v2-session", len=32)
 */
export function deriveV2SessionKey(
  sharedSecret32: Buffer,
  serverNonceRaw: Buffer,
  clientNonceRaw: Buffer,
): Buffer {
  if (!Buffer.isBuffer(sharedSecret32) || sharedSecret32.byteLength !== 32) {
    throw new CryptoError('INVALID_KEY_LENGTH', 'X25519 shared secret must be 32 bytes');
  }
  if (!Buffer.isBuffer(serverNonceRaw) || serverNonceRaw.byteLength < 16) {
    throw new CryptoError('INVALID_NONCE', 'serverNonceRaw must be at least 16 bytes');
  }
  if (!Buffer.isBuffer(clientNonceRaw) || clientNonceRaw.byteLength < 16) {
    throw new CryptoError('INVALID_NONCE', 'clientNonceRaw must be at least 16 bytes');
  }

  const salt = Buffer.concat([serverNonceRaw, clientNonceRaw]);
  const derived = crypto.hkdfSync('sha256', sharedSecret32, salt, V2_SESSION_INFO, 32);
  return Buffer.from(derived);
}

export function encryptFileChunk(
  chunk: Buffer,
  sessionKey32: Buffer,
  fileId: string,
  chunkIndex: number,
  totalChunks: number,
): AesGcmCiphertext {
  const aad = Buffer.from(`${fileId}|${chunkIndex}|${totalChunks}`, 'utf8');
  return encryptAesGcm(chunk, sessionKey32, aad);
}

export function decryptFileChunk(
  ciphertext: Buffer,
  iv12: Buffer,
  authTag16: Buffer,
  sessionKey32: Buffer,
  fileId: string,
  chunkIndex: number,
  totalChunks: number,
): Buffer {
  const aad = Buffer.from(`${fileId}|${chunkIndex}|${totalChunks}`, 'utf8');
  return decryptAesGcm(ciphertext, sessionKey32, iv12, authTag16, aad);
}
