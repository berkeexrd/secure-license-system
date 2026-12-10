import crypto from 'node:crypto';
import { CryptoError } from './errors.js';

export type KekDomain = 'ed25519' | 'file-dek' | 'variable' | 'totp' | 'webhook';

const KEK_DOMAIN_INFO: Readonly<Record<KekDomain, string>> = Object.freeze({
  ed25519: 'sls-kek-ed25519-v1',
  'file-dek': 'sls-kek-file-dek-v1',
  variable: 'sls-kek-variable-v1',
  totp: 'sls-kek-totp-v1',
  webhook: 'sls-kek-webhook-v1',
});

export interface AesGcmCiphertext {
  iv: Buffer; // 12 bytes
  ciphertext: Buffer;
  authTag: Buffer; // 16 bytes
}

export interface StreamingEncryptHandle {
  transform: crypto.CipherGCM;
  iv: Buffer; // 12 bytes
  getAuthTag: () => Buffer; // call AFTER stream finishes (16 bytes)
}

function assertKey32(key: Buffer, label = 'key'): void {
  if (!Buffer.isBuffer(key) || key.byteLength !== 32) {
    throw new CryptoError(
      'INVALID_KEY_LENGTH',
      `${label} must be strictly 32 bytes (AES-256)`,
    );
  }
}

function assertIv12(iv: Buffer): void {
  if (!Buffer.isBuffer(iv) || iv.byteLength !== 12) {
    throw new CryptoError('INVALID_IV_LENGTH', 'AES-256-GCM IV must be strictly 12 bytes');
  }
}

function assertAuthTag16(authTag: Buffer): void {
  if (!Buffer.isBuffer(authTag) || authTag.byteLength !== 16) {
    throw new CryptoError(
      'INVALID_AUTH_TAG_LENGTH',
      'AES-256-GCM authTag must be strictly 16 bytes',
    );
  }
}

function toAadBuffer(aad?: Buffer | string): Buffer | undefined {
  if (aad === undefined) return undefined;
  return typeof aad === 'string' ? Buffer.from(aad, 'utf8') : aad;
}

/**
 * Derives a cryptographically isolated 32-byte subkey from MASTER_KEK using HKDF-SHA256.
 */
export function deriveMasterSubkey(masterKek: Buffer, domain: KekDomain): Buffer {
  assertKey32(masterKek, 'masterKek');
  const info = KEK_DOMAIN_INFO[domain];
  const derived = crypto.hkdfSync(
    'sha256',
    masterKek,
    Buffer.alloc(0),
    Buffer.from(info, 'utf8'),
    32,
  );
  return Buffer.from(derived);
}

export function encryptAesGcm(
  plaintext: Buffer | string,
  key32: Buffer,
  aad?: Buffer | string,
  iv12?: Buffer,
): AesGcmCiphertext {
  assertKey32(key32);
  const iv = iv12 ?? crypto.randomBytes(12);
  assertIv12(iv);

  const cipher = crypto.createCipheriv('aes-256-gcm', key32, iv, {
    authTagLength: 16,
  });
  const aadBuf = toAadBuffer(aad);
  if (aadBuf !== undefined) {
    cipher.setAAD(aadBuf);
  }

  const ptBuf = typeof plaintext === 'string' ? Buffer.from(plaintext, 'utf8') : plaintext;
  const ciphertext = Buffer.concat([cipher.update(ptBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return { iv, ciphertext, authTag };
}

export function decryptAesGcm(
  ciphertext: Buffer,
  key32: Buffer,
  iv12: Buffer,
  authTag16: Buffer,
  aad?: Buffer | string,
): Buffer {
  assertKey32(key32);
  assertIv12(iv12);
  assertAuthTag16(authTag16);

  const decipher = crypto.createDecipheriv('aes-256-gcm', key32, iv12, {
    authTagLength: 16,
  });
  decipher.setAuthTag(authTag16);
  const aadBuf = toAadBuffer(aad);
  if (aadBuf !== undefined) {
    decipher.setAAD(aadBuf);
  }

  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch (err) {
    throw new CryptoError(
      'DECRYPTION_FAILED',
      'AES-256-GCM authentication or decryption failed',
      { cause: err },
    );
  }
}

/**
 * Encrypts plaintext into a versioned DB text envelope:
 * `v1:<iv_12B_b64url>.<ct_b64url>.<tag_16B_b64url>`
 */
export function sealEnvelope(
  plaintext: Buffer | string,
  key32: Buffer,
  aad?: Buffer | string,
): string {
  const { iv, ciphertext, authTag } = encryptAesGcm(plaintext, key32, aad);
  return `v1:${iv.toString('base64url')}.${ciphertext.toString('base64url')}.${authTag.toString('base64url')}`;
}

export function openEnvelope(
  envelope: string,
  key32: Buffer,
  aad?: Buffer | string,
): Buffer {
  if (typeof envelope !== 'string' || !envelope.startsWith('v1:')) {
    throw new CryptoError('INVALID_ENVELOPE', 'Envelope must begin with "v1:"');
  }

  const body = envelope.slice(3);
  const parts = body.split('.');
  if (parts.length !== 3) {
    throw new CryptoError(
      'INVALID_ENVELOPE',
      'Envelope must contain exactly 3 dot-separated base64url segments',
    );
  }

  const [ivB64, ctB64, tagB64] = parts;
  const b64UrlRe = /^[A-Za-z0-9_-]*$/;
  if (
    !ivB64 ||
    !tagB64 ||
    !b64UrlRe.test(ivB64) ||
    !b64UrlRe.test(ctB64) ||
    !b64UrlRe.test(tagB64)
  ) {
    throw new CryptoError('INVALID_ENVELOPE', 'Envelope contains invalid base64url characters');
  }

  const iv = Buffer.from(ivB64, 'base64url');
  const ciphertext = Buffer.from(ctB64, 'base64url');
  const authTag = Buffer.from(tagB64, 'base64url');

  if (iv.byteLength !== 12) {
    throw new CryptoError('INVALID_IV_LENGTH', 'Envelope IV must decode to 12 bytes');
  }
  if (authTag.byteLength !== 16) {
    throw new CryptoError('INVALID_AUTH_TAG_LENGTH', 'Envelope authTag must decode to 16 bytes');
  }

  return decryptAesGcm(ciphertext, key32, iv, authTag, aad);
}

export function generateFileDek(): Buffer {
  return crypto.randomBytes(32);
}

export function wrapFileDek(dek32: Buffer, fileId: string, masterKek: Buffer): string {
  assertKey32(dek32, 'file DEK');
  const subkey = deriveMasterSubkey(masterKek, 'file-dek');
  try {
    return sealEnvelope(dek32, subkey, `file:${fileId}`);
  } finally {
    subkey.fill(0);
  }
}

export function unwrapFileDek(wrapped: string, fileId: string, masterKek: Buffer): Buffer {
  const subkey = deriveMasterSubkey(masterKek, 'file-dek');
  try {
    const dek = openEnvelope(wrapped, subkey, `file:${fileId}`);
    if (dek.byteLength !== 32) {
      dek.fill(0);
      throw new CryptoError('INVALID_KEY_LENGTH', 'Unwrapped file DEK is not 32 bytes');
    }
    return dek;
  } finally {
    subkey.fill(0);
  }
}

export function createAesGcmEncryptStream(
  key32: Buffer,
  aad?: Buffer | string,
  iv12?: Buffer,
): StreamingEncryptHandle {
  assertKey32(key32);
  const iv = iv12 ?? crypto.randomBytes(12);
  assertIv12(iv);

  const transform = crypto.createCipheriv('aes-256-gcm', key32, iv, {
    authTagLength: 16,
  });
  const aadBuf = toAadBuffer(aad);
  if (aadBuf !== undefined) {
    transform.setAAD(aadBuf);
  }

  return {
    transform,
    iv,
    getAuthTag: () => transform.getAuthTag(),
  };
}

export function createAesGcmDecryptStream(
  key32: Buffer,
  iv12: Buffer,
  authTag16: Buffer,
  aad?: Buffer | string,
): crypto.DecipherGCM {
  assertKey32(key32);
  assertIv12(iv12);
  assertAuthTag16(authTag16);

  const decipher = crypto.createDecipheriv('aes-256-gcm', key32, iv12, {
    authTagLength: 16,
  });
  decipher.setAuthTag(authTag16);
  const aadBuf = toAadBuffer(aad);
  if (aadBuf !== undefined) {
    decipher.setAAD(aadBuf);
  }
  return decipher;
}
