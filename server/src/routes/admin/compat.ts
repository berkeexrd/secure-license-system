import { okEnvelope, type StandardSuccessEnvelope } from '../../middleware/envelope.js';

const FORBIDDEN_INPUT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Strict secret/internal field denylist — NEVER emitted or aliased in admin API responses.
 */
const FORBIDDEN_RESPONSE_KEYS = new Set([
  'dek_wrapped',
  'dekWrapped',
  'storage_name',
  'storageName',
  'iv_hex',
  'ivHex',
  'auth_tag_hex',
  'authTagHex',
  'key_hash',
  'keyHash',
  'pepper_version',
  'pepperVersion',
  'token_hash',
  'tokenHash',
  'var_value_enc',
  'varValueEnc',
  'password_hash',
  'passwordHash',
  'totp_secret',
  'totpSecret',
  'totp_secret_enc',
  'totpSecretEnc',
  'private_key',
  'privateKey',
  'private_key_enc',
  'privateKeyEnc',
  'secret_enc',
  'secretEnc',
  'prev_secret_enc',
  'prevSecretEnc',
  'headers_enc',
  'headersEnc',
  'csrf_token_hash',
  'csrfTokenHash',
  'encrypted_path',
  'encryptedPath',
  '__proto__',
  'constructor',
  'prototype',
]);

/**
 * User-defined map properties whose internal keys must be preserved verbatim (never aliased).
 */
const PASSTHROUGH_MAP_KEYS = new Set([
  'metadata',
  'meta',
  'conditions',
  'headers',
  'variables',
  'details',
  'payload',
  'oldState',
  'newState',
  'old_state',
  'new_state',
  'settingValue',
  'setting_value',
]);

export function snakeToCamel(key: string): string {
  return key.replace(/_([a-z0-9])/g, (_, ch: string) => ch.toUpperCase());
}

export function camelToSnake(key: string): string {
  return key
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .toLowerCase();
}

export interface NormalizeInputOptions {
  /** Explicit alias overrides applied before generic snake_case -> camelCase mapping. */
  aliases?: Readonly<Record<string, string>>;
  /** Array fields whose object elements should also have their keys normalized. */
  nestedArrayFields?: readonly string[];
}

/**
 * Normalizes `snake_case` (and explicit alias) top-level keys on admin request bodies and
 * query parameter objects to `camelCase` while preserving explicit `camelCase` fields and
 * strictly ignoring prototype-pollution keys (`__proto__`, `constructor`, `prototype`).
 */
export function normalizeAdminInput(
  input: unknown,
  options?: NormalizeInputOptions,
): unknown {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return input;
  }

  const src = input as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  const aliases = options?.aliases;

  // Pass 1: preserve explicit non-snake keys (camelCase & single-word keys) first so they win
  for (const key of Object.keys(src)) {
    if (FORBIDDEN_INPUT_KEYS.has(key)) continue;
    const isExplicitAlias = aliases !== undefined && Object.prototype.hasOwnProperty.call(aliases, key);
    if (!isExplicitAlias && !key.includes('_')) {
      out[key] = src[key];
    }
  }

  // Pass 2: apply explicit aliases and snake_case -> camelCase mappings when target is not already set
  for (const key of Object.keys(src)) {
    if (FORBIDDEN_INPUT_KEYS.has(key)) continue;

    if (aliases !== undefined && Object.prototype.hasOwnProperty.call(aliases, key)) {
      const target = aliases[key];
      if (!FORBIDDEN_INPUT_KEYS.has(target) && !Object.prototype.hasOwnProperty.call(out, target)) {
        out[target] = src[key];
      }
      continue;
    }

    if (key.includes('_')) {
      const camel = snakeToCamel(key);
      if (!FORBIDDEN_INPUT_KEYS.has(camel) && !Object.prototype.hasOwnProperty.call(out, camel)) {
        out[camel] = src[key];
      }
    }
  }

  if (options?.nestedArrayFields) {
    for (const field of options.nestedArrayFields) {
      const val = out[field];
      if (Array.isArray(val)) {
        out[field] = val.map((item) => normalizeAdminInput(item));
      }
    }
  }

  return out;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== 'object') return false;
  if (Array.isArray(value) || value instanceof Date || Buffer.isBuffer(value)) return false;
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

/**
 * Adds `snake_case` sibling aliases alongside existing `camelCase` DTO fields recursively
 * while strictly stripping any key in `FORBIDDEN_RESPONSE_KEYS` and leaving user-defined
 * map fields (`metadata`, `variables`, `headers`, etc.) untouched.
 */
export function withSnakeCaseAliases<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => withSnakeCaseAliases(item)) as unknown as T;
  }
  if (!isPlainRecord(value)) {
    return value;
  }

  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_RESPONSE_KEYS.has(key)) continue;
    const rawVal = value[key];
    const nextVal = PASSTHROUGH_MAP_KEYS.has(key) ? rawVal : withSnakeCaseAliases(rawVal);
    out[key] = nextVal;

    if (/[A-Z]/.test(key)) {
      const snake = camelToSnake(key);
      if (
        snake !== key &&
        !FORBIDDEN_RESPONSE_KEYS.has(snake) &&
        !Object.prototype.hasOwnProperty.call(out, snake) &&
        !Object.prototype.hasOwnProperty.call(value, snake)
      ) {
        out[snake] = nextVal;
      }
    }
  }

  // RuntimeVariableDto compatibility: expose `var_value` mirroring already-masked/revealed `value`
  if (
    Object.prototype.hasOwnProperty.call(value, 'varKey') &&
    Object.prototype.hasOwnProperty.call(value, 'value') &&
    Object.prototype.hasOwnProperty.call(value, 'isSecret') &&
    !Object.prototype.hasOwnProperty.call(out, 'var_value')
  ) {
    out.var_value = out.value;
  }

  return out as T;
}

export function adminOkEnvelope<T>(
  data: T,
  meta?: StandardSuccessEnvelope<T>['meta'],
): StandardSuccessEnvelope<T> {
  return okEnvelope(withSnakeCaseAliases(data), meta);
}
