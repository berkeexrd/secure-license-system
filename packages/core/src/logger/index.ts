import {
  pino,
  type Bindings,
  type ChildLoggerOptions,
  type DestinationStream,
  type Logger,
  type LoggerOptions,
} from 'pino';
import type { LogLevel } from '../config/index.js';

export type { DestinationStream, Logger, LoggerOptions };

const SENSITIVE_FIELDS = [
  // Passwords
  'password',
  'newPassword',
  'currentPassword',
  'oldPassword',
  'passwordHash',
  'password_hash',
  'adminBootstrapPassword',
  'ADMIN_BOOTSTRAP_PASSWORD',
  // Keys & credentials
  'licenseKey',
  'license_key',
  'apiKey',
  'api_key',
  'rawKey',
  'raw_key',
  // Tokens & tickets
  'token',
  'leaseToken',
  'lease_token',
  'sessionToken',
  'session_token',
  'portalToken',
  'portal_token',
  'csrfToken',
  'csrf_token',
  'refreshToken',
  'refresh_token',
  'ticket',
  'metricsToken',
  'METRICS_TOKEN',
  // Secrets & 2FA
  'secret',
  'totpSecret',
  'totp_secret',
  'totp_secret_enc',
  'secret_enc',
  'prev_secret_enc',
  'webhookSecret',
  'webhook_secret',
  'backupCodes',
  'backup_codes',
  'backup_codes_json',
  // Headers / auth
  'authorization',
  'Authorization',
  'cookie',
  'Cookie',
  'setCookie',
  // Crypto material
  'privateKey',
  'private_key',
  'private_key_enc',
  'privateKeyPem',
  'dek',
  'dek_wrapped',
  'kek',
  'masterKek',
  'masterKekBuf',
  'master_kek',
  'MASTER_KEK',
  'keyPepper',
  'keyPepperBuf',
  'key_pepper',
  'KEY_PEPPER',
  'tokenPepper',
  'tokenPepperBuf',
  'token_pepper',
  'TOKEN_PEPPER',
  'pepper',
  'encryption_key',
  'encryptionKey',
  'sessionKey',
  'session_key',
  'var_value_enc',
  'headers_enc',
] as const;

const SENSITIVE_HEADER_KEYS = [
  'authorization',
  'cookie',
  'set-cookie',
  'x-csrf-token',
  'x-api-key',
  'x-license-key',
  'x-lease-token',
] as const;

const SENSITIVE_KEYS_LOWER = new Set<string>([
  ...SENSITIVE_FIELDS.map((f) => f.toLowerCase()),
  ...SENSITIVE_HEADER_KEYS,
]);

const EXPLICIT_HEADER_REDACT_PATHS = [
  'req.headers.authorization',
  'req.headers.Authorization',
  'req.headers.cookie',
  'req.headers.Cookie',
  'req.headers["x-csrf-token"]',
  'req.headers["X-CSRF-Token"]',
  'req.headers["x-api-key"]',
  'req.headers["X-API-Key"]',
  'req.headers["x-license-key"]',
  'req.headers["x-lease-token"]',
  'res.headers["set-cookie"]',
  'res.headers["Set-Cookie"]',
  'headers.authorization',
  'headers.Authorization',
  'headers.cookie',
  'headers.Cookie',
  'headers["set-cookie"]',
  'headers["Set-Cookie"]',
  'headers["x-csrf-token"]',
  'headers["X-CSRF-Token"]',
  'headers["x-api-key"]',
  'headers["x-lease-token"]',
  'err.config.headers.authorization',
] as const;

/**
 * Single-level fast-redact paths (no `*.*` wildcards that crash V8 `%TypedArray%.prototype.buffer`
 * when logging Buffer/Uint8Array properties) paired with deep recursive sanitization in `hooks.logMethod`.
 */
export const REDACT_PATHS: readonly string[] = Object.freeze([
  ...SENSITIVE_FIELDS,
  ...EXPLICIT_HEADER_REDACT_PATHS,
]);

const MAX_SANITIZE_DEPTH = 20;
const SIMPLE_KEY_REGEX = /^[A-Za-z0-9_-]+$/;

function safeInstanceOf<T>(
  value: unknown,
  ctor: abstract new (...args: never[]) => T,
): value is T {
  try {
    return value instanceof ctor;
  } catch {
    return false;
  }
}

function isErrorLike(value: unknown): value is Error {
  return safeInstanceOf(value, Error);
}

function safeIsArray(value: unknown): value is unknown[] {
  try {
    return Array.isArray(value);
  } catch {
    return false;
  }
}

function readSafeErrorProp(
  err: Error,
  prop: string,
  extraSensitiveKeysLower: ReadonlySet<string>,
  ancestors: Set<object>,
  depth: number,
): { present: boolean; value: unknown } {
  const lower = prop.toLowerCase();
  if (SENSITIVE_KEYS_LOWER.has(lower) || extraSensitiveKeysLower.has(lower)) {
    let hasProp = false;
    try {
      hasProp = prop in err;
    } catch {
      return { present: true, value: '[Unserializable]' };
    }
    return hasProp ? { present: true, value: '[Redacted]' } : { present: false, value: undefined };
  }
  let raw: unknown;
  try {
    raw = (err as unknown as Record<string, unknown>)[prop];
  } catch {
    return { present: true, value: '[Unserializable]' };
  }
  if (raw === undefined) {
    return { present: false, value: undefined };
  }
  return {
    present: true,
    value: sanitizeLogValue(raw, extraSensitiveKeysLower, ancestors, depth + 1),
  };
}

function sanitizeLogValue(
  value: unknown,
  extraSensitiveKeysLower: ReadonlySet<string>,
  ancestors: Set<object>,
  depth: number,
): unknown {
  if (
    value === null ||
    value === undefined ||
    typeof value === 'boolean' ||
    typeof value === 'number' ||
    typeof value === 'string'
  ) {
    return value;
  }
  if (typeof value === 'bigint') {
    return value.toString();
  }
  if (typeof value === 'symbol' || typeof value === 'function') {
    return undefined;
  }

  try {
    if (Buffer.isBuffer(value)) {
      return `[Buffer ${value.byteLength}B]`;
    }
    if (ArrayBuffer.isView(value)) {
      return `[TypedArray ${value.byteLength}B]`;
    }
  } catch {
    return '[Unserializable]';
  }
  if (safeInstanceOf(value, ArrayBuffer)) {
    try {
      return `[ArrayBuffer ${value.byteLength}B]`;
    } catch {
      return '[Unserializable]';
    }
  }
  if (safeInstanceOf(value, Date)) {
    try {
      return Number.isNaN(value.getTime()) ? '[Invalid Date]' : value.toISOString();
    } catch {
      return '[Unserializable]';
    }
  }

  const obj = value as object;
  if (depth > MAX_SANITIZE_DEPTH) {
    return '[MaxDepth]';
  }
  if (ancestors.has(obj)) {
    return '[Circular]';
  }

  ancestors.add(obj);
  try {
    if (isErrorLike(value)) {
      const nameProp = readSafeErrorProp(value, 'name', extraSensitiveKeysLower, ancestors, depth);
      const messageProp = readSafeErrorProp(
        value,
        'message',
        extraSensitiveKeysLower,
        ancestors,
        depth,
      );
      const stackProp = readSafeErrorProp(
        value,
        'stack',
        extraSensitiveKeysLower,
        ancestors,
        depth,
      );
      const errOut: Record<string, unknown> = {
        type: nameProp.value,
        message: messageProp.value,
        stack: stackProp.value,
      };
      let errKeys: string[] = [];
      try {
        errKeys = Object.keys(value);
      } catch {
        errKeys = [];
      }
      for (const key of errKeys) {
        if (key === 'message' || key === 'stack' || key === 'code' || key === 'cause') {
          continue;
        }
        let sanitized: unknown;
        if (key === 'name') {
          sanitized = nameProp.value;
        } else {
          const lower = key.toLowerCase();
          if (SENSITIVE_KEYS_LOWER.has(lower) || extraSensitiveKeysLower.has(lower)) {
            sanitized = '[Redacted]';
          } else {
            let propVal: unknown;
            let readFailed = false;
            try {
              propVal = (value as unknown as Record<string, unknown>)[key];
            } catch {
              readFailed = true;
            }
            sanitized = readFailed
              ? '[Unserializable]'
              : sanitizeLogValue(propVal, extraSensitiveKeysLower, ancestors, depth + 1);
          }
        }
        Object.defineProperty(errOut, key, {
          value: sanitized,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      const codeProp = readSafeErrorProp(value, 'code', extraSensitiveKeysLower, ancestors, depth);
      if (codeProp.present) {
        Object.defineProperty(errOut, 'code', {
          value: codeProp.value,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      const causeProp = readSafeErrorProp(
        value,
        'cause',
        extraSensitiveKeysLower,
        ancestors,
        depth,
      );
      if (causeProp.present) {
        Object.defineProperty(errOut, 'cause', {
          value: causeProp.value,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return errOut;
    }

    let maybeToJson: unknown;
    try {
      maybeToJson = (obj as { toJSON?: unknown }).toJSON;
    } catch {
      return '[Unserializable]';
    }
    if (typeof maybeToJson === 'function') {
      let converted: unknown;
      try {
        converted = (maybeToJson as () => unknown).call(obj);
      } catch {
        return '[Unserializable]';
      }
      return sanitizeLogValue(converted, extraSensitiveKeysLower, ancestors, depth + 1);
    }

    if (safeIsArray(obj)) {
      const outArr: unknown[] = new Array(obj.length);
      for (let i = 0; i < obj.length; i++) {
        let item: unknown;
        try {
          item = obj[i];
        } catch {
          outArr[i] = '[Unserializable]';
          continue;
        }
        outArr[i] = sanitizeLogValue(item, extraSensitiveKeysLower, ancestors, depth + 1);
      }
      return outArr;
    }

    const record = obj as Record<string, unknown>;
    let keys: string[];
    try {
      keys = Object.keys(record);
    } catch {
      return '[Unserializable]';
    }
    const out: Record<string, unknown> = {};
    for (const key of keys) {
      const lower = key.toLowerCase();
      if (SENSITIVE_KEYS_LOWER.has(lower) || extraSensitiveKeysLower.has(lower)) {
        Object.defineProperty(out, key, {
          value: '[Redacted]',
          enumerable: true,
          writable: true,
          configurable: true,
        });
      } else {
        let propVal: unknown;
        let readFailed = false;
        try {
          propVal = record[key];
        } catch {
          readFailed = true;
        }
        Object.defineProperty(out, key, {
          value: readFailed
            ? '[Unserializable]'
            : sanitizeLogValue(propVal, extraSensitiveKeysLower, ancestors, depth + 1),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }
    return out;
  } finally {
    ancestors.delete(obj);
  }
}

export interface CreateLoggerOptions {
  level?: LogLevel;
  service?: string;
  env?: string;
  destination?: DestinationStream;
  redactExtra?: readonly string[];
}

export function createLogger(options: CreateLoggerOptions = {}): Logger {
  const redactPaths = options.redactExtra?.length
    ? [...REDACT_PATHS, ...options.redactExtra]
    : [...REDACT_PATHS];

  const extraSensitiveKeysLower = new Set<string>();
  if (options.redactExtra) {
    for (const p of options.redactExtra) {
      if (SIMPLE_KEY_REGEX.test(p)) {
        extraSensitiveKeysLower.add(p.toLowerCase());
      }
    }
  }

  const pinoOpts: LoggerOptions = {
    level: options.level ?? 'info',
    timestamp: pino.stdTimeFunctions.isoTime,
    base: {
      service: options.service ?? 'sls-core',
      env: options.env ?? process.env.NODE_ENV ?? 'development',
    },
    serializers: {
      err: (err: unknown) =>
        isErrorLike(err)
          ? sanitizeLogValue(err, extraSensitiveKeysLower, new Set<object>(), 0)
          : err,
    },
    hooks: {
      logMethod(inputArgs, method) {
        let needsSanitize = false;
        for (let i = 0; i < inputArgs.length; i++) {
          const arg = inputArgs[i];
          if ((arg !== null && typeof arg === 'object') || typeof arg === 'bigint') {
            needsSanitize = true;
            break;
          }
        }
        if (!needsSanitize) {
          method.apply(this, inputArgs);
          return;
        }

        const args = [...inputArgs] as unknown[];
        if (isErrorLike(args[0])) {
          const errObj = args[0];
          const sanitizedErr = sanitizeLogValue(
            errObj,
            extraSensitiveKeysLower,
            new Set<object>(),
            0,
          );
          args[0] = { err: sanitizedErr };
          if (args.length === 1) {
            const safeMsg =
              sanitizedErr !== null &&
              typeof sanitizedErr === 'object' &&
              'message' in sanitizedErr
                ? (sanitizedErr as Record<string, unknown>).message
                : undefined;
            if (typeof safeMsg === 'string') {
              args.push(safeMsg);
            } else if (safeMsg !== undefined) {
              try {
                args.push(typeof safeMsg === 'object' ? JSON.stringify(safeMsg) : String(safeMsg));
              } catch {
                args.push('[Unserializable]');
              }
            }
          }
        } else if (args[0] !== null && typeof args[0] === 'object') {
          const sanitized0 = sanitizeLogValue(
            args[0],
            extraSensitiveKeysLower,
            new Set<object>(),
            0,
          );
          if (
            args.length > 1 &&
            (sanitized0 === null || typeof sanitized0 !== 'object' || Array.isArray(sanitized0))
          ) {
            args[0] = { value: sanitized0 };
          } else {
            args[0] = sanitized0;
          }
        } else if (typeof args[0] === 'bigint') {
          const s0 = args[0].toString();
          args[0] = args.length > 1 ? { value: s0 } : s0;
        }

        for (let i = 1; i < args.length; i++) {
          const arg = args[i];
          if ((arg !== null && typeof arg === 'object') || typeof arg === 'bigint') {
            args[i] = sanitizeLogValue(arg, extraSensitiveKeysLower, new Set<object>(), 0);
          }
        }

        method.apply(this, args as Parameters<typeof method>);
      },
    },
    redact: {
      paths: redactPaths,
      censor: '[Redacted]',
    },
  };

  const sanitizeBindings = (bindings: Bindings): Bindings => {
    if (bindings !== null && typeof bindings === 'object') {
      const sanitized = sanitizeLogValue(
        bindings,
        extraSensitiveKeysLower,
        new Set<object>(),
        0,
      );
      if (sanitized !== null && typeof sanitized === 'object' && !Array.isArray(sanitized)) {
        return sanitized as Bindings;
      }
      return { value: sanitized };
    }
    return {};
  };

  const rootLogger = options.destination ? pino(pinoOpts, options.destination) : pino(pinoOpts);

  // Capture Pino's unbound prototype methods ONCE before installing dynamic-`this` wrappers
  // on `rootLogger`. Because Pino creates children via `Object.create(this)`, every child,
  // grandchild, and deeper descendant inherits these wrappers with its own `this` preserved
  // (preventing child.setBindings() from contaminating rootLogger or dropping parent bindings/level).
  const protoChild = rootLogger.child as unknown as (
    this: Logger,
    bindings: Bindings,
    options?: ChildLoggerOptions,
  ) => Logger;
  Object.defineProperty(rootLogger, 'child', {
    value: function wrappedChild(
      this: Logger,
      bindings: Bindings,
      childOptions?: ChildLoggerOptions,
    ): Logger {
      return protoChild.call(this, sanitizeBindings(bindings), childOptions);
    },
    writable: true,
    configurable: true,
  });

  if (typeof rootLogger.setBindings === 'function') {
    const protoSetBindings = rootLogger.setBindings as (
      this: Logger,
      bindings: Bindings,
    ) => void;
    Object.defineProperty(rootLogger, 'setBindings', {
      value: function wrappedSetBindings(this: Logger, bindings: Bindings): void {
        protoSetBindings.call(this, sanitizeBindings(bindings));
      },
      writable: true,
      configurable: true,
    });
  }

  return rootLogger;
}
