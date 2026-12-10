import { argon2id, hash as argon2Hash, verify as argon2Verify } from 'argon2';
import { CryptoError } from './errors.js';

export const MIN_ARGON2_MEMORY_KIB = 19_456;
export const MIN_ARGON2_TIME_COST = 2;
export const MIN_ARGON2_PARALLELISM = 1;
export const MIN_ARGON2_HASH_LENGTH = 32;
export const MAX_PASSWORD_UTF8_BYTES = 1024;

/**
 * Precomputed valid Argon2id PHC string (m=19456, t=2, p=1) derived from random entropy
 * so login checks for non-existent accounts burn identical CPU/memory time.
 */
export const DUMMY_PASSWORD_HASH =
  '$argon2id$v=19$m=19456,t=2,p=1$fVn3IWZpr8tdG7hKTtOsPw$J/7wZ95tXCJFIqpYP2P5cSPFlXx86hQbwOFVIEO4vY8';

export interface PasswordPolicyResult {
  valid: boolean;
  errors: string[];
}

export interface HashPasswordOptions {
  memoryCost?: number;
  timeCost?: number;
  parallelism?: number;
  hashLength?: number;
}

export function validatePasswordStrength(password: string): PasswordPolicyResult {
  const errors: string[] = [];
  if (typeof password !== 'string') {
    return { valid: false, errors: ['Password must be a string'] };
  }
  if (password.length < 12) {
    errors.push('Password must be at least 12 characters long');
  }
  if (password.length > 128) {
    errors.push('Password must be at most 128 characters long');
  }
  if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_UTF8_BYTES) {
    errors.push(`Password must not exceed ${MAX_PASSWORD_UTF8_BYTES} UTF-8 bytes`);
  }
  if (!/[a-z]/.test(password)) {
    errors.push('Password must include at least one lowercase letter');
  }
  if (!/[A-Z]/.test(password)) {
    errors.push('Password must include at least one uppercase letter');
  }
  if (!/[0-9]/.test(password)) {
    errors.push('Password must include at least one digit');
  }
  if (!/[^A-Za-z0-9\s]/.test(password)) {
    errors.push('Password must include at least one symbol');
  }
  return { valid: errors.length === 0, errors };
}

export async function hashPassword(
  password: string,
  opts: HashPasswordOptions = {},
): Promise<string> {
  if (typeof password !== 'string' || password.length === 0) {
    throw new CryptoError('INVALID_PASSWORD_INPUT', 'Password must be a non-empty string');
  }
  if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_UTF8_BYTES) {
    throw new CryptoError(
      'INVALID_PASSWORD_INPUT',
      `Password exceeds maximum length of ${MAX_PASSWORD_UTF8_BYTES} UTF-8 bytes`,
    );
  }

  const memoryCost = Math.max(MIN_ARGON2_MEMORY_KIB, opts.memoryCost ?? MIN_ARGON2_MEMORY_KIB);
  const timeCost = Math.max(MIN_ARGON2_TIME_COST, opts.timeCost ?? MIN_ARGON2_TIME_COST);
  const parallelism = Math.max(
    MIN_ARGON2_PARALLELISM,
    opts.parallelism ?? MIN_ARGON2_PARALLELISM,
  );
  const hashLength = Math.max(
    MIN_ARGON2_HASH_LENGTH,
    opts.hashLength ?? MIN_ARGON2_HASH_LENGTH,
  );

  return argon2Hash(password, {
    type: argon2id,
    memoryCost,
    timeCost,
    parallelism,
    hashLength,
  });
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  if (
    typeof password !== 'string' ||
    typeof storedHash !== 'string' ||
    !storedHash.startsWith('$argon2id$') ||
    Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_UTF8_BYTES
  ) {
    return false;
  }
  try {
    return await argon2Verify(storedHash, password);
  } catch {
    return false;
  }
}

/**
 * Constant-time password verification: when `storedHash` is null/undefined, still runs
 * Argon2id verification against `DUMMY_PASSWORD_HASH` and always returns `false`.
 */
export async function verifyPasswordOrDummy(
  password: string,
  storedHash: string | null | undefined,
): Promise<boolean> {
  if (typeof password !== 'string' || Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_UTF8_BYTES) {
    return false;
  }
  if (!storedHash || !storedHash.startsWith('$argon2id$')) {
    try {
      await argon2Verify(DUMMY_PASSWORD_HASH, password);
    } catch {
      // ignore
    }
    return false;
  }
  return verifyPassword(password, storedHash);
}
