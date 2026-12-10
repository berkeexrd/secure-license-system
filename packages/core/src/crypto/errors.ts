export type CryptoErrorCode =
  | 'INVALID_KEY_LENGTH'
  | 'INVALID_IV_LENGTH'
  | 'INVALID_AUTH_TAG_LENGTH'
  | 'INVALID_ENVELOPE'
  | 'DECRYPTION_FAILED'
  | 'INVALID_PUBLIC_KEY'
  | 'INVALID_PRIVATE_KEY'
  | 'WEAK_SHARED_SECRET'
  | 'INVALID_NONCE'
  | 'HEADER_INJECTION'
  | 'INVALID_LICENSE_PREFIX'
  | 'INVALID_BASE32'
  | 'INVALID_WEBHOOK_SECRET'
  | 'INVALID_OFFLINE_CERT'
  | 'INVALID_PASSWORD_INPUT';

export class CryptoError extends Error {
  readonly code: CryptoErrorCode;

  constructor(code: CryptoErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'CryptoError';
    this.code = code;
  }
}
