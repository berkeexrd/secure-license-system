import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { ConfigValidationError } from '../errors.js';

export type NodeEnv = 'development' | 'test' | 'production';
export type LogLevel = 'fatal' | 'error' | 'warn' | 'info' | 'debug' | 'trace' | 'silent';
export type ServerMode = 'combined' | 'http' | 'socket';
export type TlsMinVersion = 'TLSv1.2' | 'TLSv1.3';
export type CookieSecureSetting = 'auto' | 'true' | 'false';

const FORBIDDEN_SECRET_SUBSTRINGS = [
  'change-in-production',
  'your-',
  'default',
  'secret',
  'password',
  '123456',
  'placeholder',
  'changeme',
  'example',
] as const;

const HEX_64_REGEX = /^[0-9a-fA-F]{64}$/;
const LOCALHOST_SAFE_EMAIL_REGEX = /^[^\s@]+@(?:localhost|[^\s@]+\.[^\s@]+)$/i;
const ADMIN_USERNAME_REGEX = /^[a-zA-Z0-9_-]{3,50}$/;

function parseStrictBool(raw: unknown, defaultVal: boolean, fieldName: string): boolean {
  if (raw === undefined || raw === null) return defaultVal;
  if (typeof raw === 'boolean') return raw;
  const normalized = String(raw).trim().toLowerCase();
  if (normalized === '') return defaultVal;
  if (normalized === 'true' || normalized === '1' || normalized === 'yes' || normalized === 'on') {
    return true;
  }
  if (normalized === 'false' || normalized === '0' || normalized === 'no' || normalized === 'off') {
    return false;
  }
  throw new ConfigValidationError(
    `Invalid boolean value for ${fieldName}: expected true/false/1/0/yes/no/on/off`,
    [`${fieldName}: invalid boolean value`],
  );
}

function parseStrictInt(
  raw: unknown,
  defaultVal: number,
  min: number,
  max: number,
  fieldName: string,
): number {
  if (raw === undefined || raw === null) return defaultVal;
  const str = String(raw).trim();
  if (str === '') return defaultVal;
  if (!/^-?\d+$/.test(str)) {
    throw new ConfigValidationError(
      `Invalid integer value for ${fieldName}`,
      [`${fieldName}: must be an integer between ${min} and ${max}`],
    );
  }
  const num = Number(str);
  if (!Number.isSafeInteger(num) || num < min || num > max) {
    throw new ConfigValidationError(
      `Out-of-range integer value for ${fieldName}`,
      [`${fieldName}: must be between ${min} and ${max}`],
    );
  }
  return num;
}

function parseOptionalStrictInt(
  raw: unknown,
  min: number,
  max: number,
  fieldName: string,
): number | undefined {
  if (raw === undefined || raw === null) return undefined;
  const str = String(raw).trim();
  if (str === '') return undefined;
  return parseStrictInt(str, 0, min, max, fieldName);
}

function containsPlaceholder(val: string): string | null {
  const lower = val.toLowerCase();
  for (const needle of FORBIDDEN_SECRET_SUBSTRINGS) {
    if (lower.includes(needle)) return needle;
  }
  return null;
}

export function validateHexSecret32(value: string, fieldName: string): Buffer {
  if (value !== value.trim()) {
    throw new ConfigValidationError(
      `Invalid ${fieldName}: leading or trailing whitespace is not allowed`,
      [`${fieldName}: leading/trailing whitespace`],
    );
  }

  const placeholder = containsPlaceholder(value);
  if (placeholder) {
    throw new ConfigValidationError(
      `Invalid ${fieldName}: contains forbidden placeholder substring`,
      [`${fieldName}: contains forbidden placeholder`],
    );
  }

  if (!HEX_64_REGEX.test(value)) {
    throw new ConfigValidationError(
      `Invalid ${fieldName}: must be 64 hex characters (32 bytes)`,
      [`${fieldName}: must be exactly 64 hex characters (32 bytes)`],
    );
  }

  const buf = Buffer.from(value, 'hex');
  if (buf.every((b) => b === 0)) {
    throw new ConfigValidationError(
      `Invalid ${fieldName}: all-zero key material is forbidden`,
      [`${fieldName}: all-zero key material`],
    );
  }

  if (new Set(buf).size < 12) {
    throw new ConfigValidationError(
      `Invalid ${fieldName}: insufficient byte entropy`,
      [`${fieldName}: insufficient byte entropy (< 12 distinct byte values)`],
    );
  }

  return buf;
}

function isValidHexSecret32(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  try {
    validateHexSecret32(value, 'dev-secret');
    return true;
  } catch {
    return false;
  }
}

function parseCorsOrigins(raw: string | undefined): string[] {
  const source =
    raw === undefined || raw.trim() === ''
      ? 'http://localhost:3000,http://127.0.0.1:3000'
      : raw;

  const items = source
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);

  if (items.length === 0) {
    throw new ConfigValidationError('CORS_ORIGINS must include at least one valid origin', [
      'CORS_ORIGINS: empty list',
    ]);
  }

  for (const origin of items) {
    if (origin === '*') {
      throw new ConfigValidationError(
        'CORS_ORIGINS must not contain wildcard "*" (incompatible with credentialed cookies)',
        ['CORS_ORIGINS: wildcard "*" is forbidden'],
      );
    }
    let parsed: URL;
    try {
      parsed = new URL(origin);
    } catch {
      throw new ConfigValidationError(`CORS_ORIGINS contains invalid URL "${origin}"`, [
        `CORS_ORIGINS: invalid URL "${origin}"`,
      ]);
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new ConfigValidationError(
        `CORS_ORIGINS entry "${origin}" must use http: or https:`,
        [`CORS_ORIGINS: invalid scheme "${parsed.protocol}"`],
      );
    }
  }

  return items;
}

const BaseEnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  LOG_LEVEL: z
    .enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'])
    .default('info'),
  SERVER_MODE: z.enum(['combined', 'http', 'socket']).default('combined'),
  HTTP_HOST: z.string().trim().min(1).default('127.0.0.1'),
  TLS_HOST: z.string().trim().min(1).default('127.0.0.1'),
  TLS_MIN_VERSION: z.enum(['TLSv1.2', 'TLSv1.3']).default('TLSv1.2'),
  TLS_CERT_PATH: z.string().trim().min(1).default('./certificates/server.crt'),
  TLS_KEY_PATH: z.string().trim().min(1).default('./certificates/server.key'),
  DB_DIALECT: z.enum(['sqlite']).default('sqlite'),
  DB_PATH: z.string().trim().min(1).default('./data/license.db'),
  VAULT_DIR: z.string().trim().min(1).default('./data/vault'),
  STATIC_DIR: z.string().trim().min(1).default('./admin-panel/dist'),
  COOKIE_SECURE: z.enum(['auto', 'true', 'false']).default('auto'),
  REDIS_URL: z.string().trim().optional(),
  ADMIN_BOOTSTRAP_USERNAME: z
    .string()
    .trim()
    .regex(ADMIN_USERNAME_REGEX, 'Must be 3-50 chars of [a-zA-Z0-9_-]')
    .default('admin'),
  ADMIN_BOOTSTRAP_EMAIL: z
    .string()
    .trim()
    .regex(LOCALHOST_SAFE_EMAIL_REGEX, 'Must be a valid email (localhost permitted)')
    .default('admin@localhost'),
});

export interface CoreConfig {
  readonly nodeEnv: NodeEnv;
  readonly logLevel: LogLevel;
  readonly serverMode: ServerMode;
  readonly httpHost: string;
  readonly httpPort: number;
  readonly tlsEnabled: boolean;
  readonly tlsHost: string;
  readonly tlsPort: number;
  readonly tlsMinVersion: TlsMinVersion;
  readonly tlsCertPath: string;
  readonly tlsKeyPath: string;
  readonly dbDialect: 'sqlite';
  readonly dbPath: string;
  readonly masterKek: string;
  readonly keyPepper: string;
  readonly tokenPepper: string;
  readonly masterKekBuf: Buffer;
  readonly keyPepperBuf: Buffer;
  readonly tokenPepperBuf: Buffer;
  readonly vaultDir: string;
  readonly staticDir: string;
  readonly corsOrigins: readonly string[];
  readonly cookieSecureSetting: CookieSecureSetting;
  readonly cookieSecure: boolean;
  readonly trustProxy: boolean;
  readonly clockSkewMs: number;
  readonly rateLimitEnabled: boolean;
  readonly rateLimitGlobalRpm: number;
  readonly rateLimitValidateRpm: number;
  readonly rateLimitAuthRpm: number;
  readonly metricsToken: string | undefined;
  readonly maxUploadBytes: number;
  readonly webhookTestAllowPort: number | undefined;
  readonly argon2MemoryKib: number;
  readonly argon2TimeCost: number;
  readonly argon2Parallelism: number;
  readonly redisUrl: string | undefined;
  readonly adminBootstrapUsername: string;
  readonly adminBootstrapEmail: string;
  readonly adminBootstrapPassword: string | undefined;
  readonly seedForce: boolean;
  readonly seedDemoData: boolean;
  readonly devSecretsPath: string | null;
}

export interface LoadConfigOptions {
  /** Override stderr writer (useful in tests). */
  stderr?: (line: string) => void;
}

function resolveOrGenerateDevSecrets(
  dbPath: string,
  provided: {
    MASTER_KEK?: string;
    KEY_PEPPER?: string;
    TOKEN_PEPPER?: string;
  },
  stderr: (line: string) => void,
): {
  MASTER_KEK: string;
  KEY_PEPPER: string;
  TOKEN_PEPPER: string;
  devSecretsPath: string | null;
} {
  // Validate any explicitly provided secrets first
  if (provided.MASTER_KEK !== undefined) validateHexSecret32(provided.MASTER_KEK, 'MASTER_KEK');
  if (provided.KEY_PEPPER !== undefined) validateHexSecret32(provided.KEY_PEPPER, 'KEY_PEPPER');
  if (provided.TOKEN_PEPPER !== undefined) {
    validateHexSecret32(provided.TOKEN_PEPPER, 'TOKEN_PEPPER');
  }

  // If all three were explicitly supplied, no dev file needed
  if (provided.MASTER_KEK && provided.KEY_PEPPER && provided.TOKEN_PEPPER) {
    return {
      MASTER_KEK: provided.MASTER_KEK.toLowerCase(),
      KEY_PEPPER: provided.KEY_PEPPER.toLowerCase(),
      TOKEN_PEPPER: provided.TOKEN_PEPPER.toLowerCase(),
      devSecretsPath: null,
    };
  }

  // :memory: DBs never touch the filesystem
  if (dbPath === ':memory:') {
    return {
      MASTER_KEK: (provided.MASTER_KEK ?? crypto.randomBytes(32).toString('hex')).toLowerCase(),
      KEY_PEPPER: (provided.KEY_PEPPER ?? crypto.randomBytes(32).toString('hex')).toLowerCase(),
      TOKEN_PEPPER: (provided.TOKEN_PEPPER ?? crypto.randomBytes(32).toString('hex')).toLowerCase(),
      devSecretsPath: null,
    };
  }

  const secretsPath = path.join(path.dirname(path.resolve(dbPath)), '.dev-secrets.json');
  fs.mkdirSync(path.dirname(secretsPath), { recursive: true, mode: 0o700 });

  let existing: Record<string, unknown> = {};
  let fileExisted = false;
  if (fs.existsSync(secretsPath)) {
    fileExisted = true;
    try {
      const parsed: unknown = JSON.parse(fs.readFileSync(secretsPath, 'utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        existing = parsed as Record<string, unknown>;
      }
      fs.chmodSync(secretsPath, 0o600);
    } catch {
      existing = {};
    }
  }

  let generatedAny = false;
  const pick = (name: 'MASTER_KEK' | 'KEY_PEPPER' | 'TOKEN_PEPPER'): string => {
    if (provided[name]) return provided[name]!.toLowerCase();
    if (isValidHexSecret32(existing[name])) return existing[name].toLowerCase();
    generatedAny = true;
    return crypto.randomBytes(32).toString('hex');
  };

  const MASTER_KEK = pick('MASTER_KEK');
  const KEY_PEPPER = pick('KEY_PEPPER');
  const TOKEN_PEPPER = pick('TOKEN_PEPPER');

  if (generatedAny || !fileExisted) {
    const tmpPath = `${secretsPath}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    const payload =
      JSON.stringify(
        {
          MASTER_KEK,
          KEY_PEPPER,
          TOKEN_PEPPER,
          createdAt: new Date().toISOString(),
        },
        null,
        2,
      ) + '\n';

    try {
      fs.writeFileSync(tmpPath, payload, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
      fs.chmodSync(tmpPath, 0o600);
      fs.renameSync(tmpPath, secretsPath);
    } catch (err) {
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {
        // ignore cleanup error
      }
      throw err;
    }

    stderr(
      [
        '========================================================================',
        '[SLS WARNING] Auto-generated development secrets persisted (mode 0600):',
        `  ${secretsPath}`,
        '  DO NOT use auto-generated secrets in production. Set MASTER_KEK,',
        '  KEY_PEPPER, and TOKEN_PEPPER explicitly (64 hex chars each).',
        '========================================================================\n',
      ].join('\n'),
    );
  }

  return { MASTER_KEK, KEY_PEPPER, TOKEN_PEPPER, devSecretsPath: secretsPath };
}

export function sanitizeConfigForLogging(config: CoreConfig): Record<string, unknown> {
  return {
    nodeEnv: config.nodeEnv,
    logLevel: config.logLevel,
    serverMode: config.serverMode,
    httpHost: config.httpHost,
    httpPort: config.httpPort,
    tlsEnabled: config.tlsEnabled,
    tlsHost: config.tlsHost,
    tlsPort: config.tlsPort,
    tlsMinVersion: config.tlsMinVersion,
    tlsCertPath: config.tlsCertPath,
    tlsKeyPath: config.tlsKeyPath,
    dbDialect: config.dbDialect,
    dbPath: config.dbPath,
    masterKek: '[Redacted]',
    keyPepper: '[Redacted]',
    tokenPepper: '[Redacted]',
    vaultDir: config.vaultDir,
    staticDir: config.staticDir,
    corsOrigins: config.corsOrigins,
    cookieSecureSetting: config.cookieSecureSetting,
    cookieSecure: config.cookieSecure,
    trustProxy: config.trustProxy,
    clockSkewMs: config.clockSkewMs,
    rateLimitEnabled: config.rateLimitEnabled,
    rateLimitGlobalRpm: config.rateLimitGlobalRpm,
    rateLimitValidateRpm: config.rateLimitValidateRpm,
    rateLimitAuthRpm: config.rateLimitAuthRpm,
    metricsToken: config.metricsToken ? '[Redacted]' : undefined,
    maxUploadBytes: config.maxUploadBytes,
    webhookTestAllowPort: config.webhookTestAllowPort,
    argon2MemoryKib: config.argon2MemoryKib,
    argon2TimeCost: config.argon2TimeCost,
    argon2Parallelism: config.argon2Parallelism,
    redisUrl: config.redisUrl ? '[Redacted]' : undefined,
    adminBootstrapUsername: config.adminBootstrapUsername,
    adminBootstrapEmail: config.adminBootstrapEmail,
    adminBootstrapPassword: config.adminBootstrapPassword ? '[Redacted]' : undefined,
    seedForce: config.seedForce,
    seedDemoData: config.seedDemoData,
  };
}

export function loadConfig(
  env: Record<string, string | undefined> = process.env,
  options: LoadConfigOptions = {},
): CoreConfig {
  const stderr = options.stderr ?? ((line: string) => process.stderr.write(line));

  const normalizeOpt = (v: string | undefined): string | undefined => {
    if (v === undefined) return undefined;
    const t = v.trim();
    return t === '' ? undefined : t;
  };

  const baseResult = BaseEnvSchema.safeParse({
    NODE_ENV: normalizeOpt(env.NODE_ENV),
    LOG_LEVEL: normalizeOpt(env.LOG_LEVEL),
    SERVER_MODE: normalizeOpt(env.SERVER_MODE),
    HTTP_HOST: normalizeOpt(env.HTTP_HOST),
    TLS_HOST: normalizeOpt(env.TLS_HOST),
    TLS_MIN_VERSION: normalizeOpt(env.TLS_MIN_VERSION),
    TLS_CERT_PATH: normalizeOpt(env.TLS_CERT_PATH),
    TLS_KEY_PATH: normalizeOpt(env.TLS_KEY_PATH),
    DB_DIALECT: normalizeOpt(env.DB_DIALECT),
    DB_PATH: normalizeOpt(env.DB_PATH),
    VAULT_DIR: normalizeOpt(env.VAULT_DIR),
    STATIC_DIR: normalizeOpt(env.STATIC_DIR),
    COOKIE_SECURE: normalizeOpt(env.COOKIE_SECURE),
    REDIS_URL: normalizeOpt(env.REDIS_URL),
    ADMIN_BOOTSTRAP_USERNAME: normalizeOpt(env.ADMIN_BOOTSTRAP_USERNAME),
    ADMIN_BOOTSTRAP_EMAIL: normalizeOpt(env.ADMIN_BOOTSTRAP_EMAIL),
  });

  if (!baseResult.success) {
    const issues = baseResult.error.issues.map(
      (iss) => `${iss.path.join('.') || 'env'}: ${iss.message}`,
    );
    throw new ConfigValidationError(`Invalid configuration: ${issues.join('; ')}`, issues);
  }

  const base = baseResult.data;
  const httpPort = parseStrictInt(env.HTTP_PORT, 3000, 0, 65535, 'HTTP_PORT');
  const tlsEnabled = parseStrictBool(env.TLS_ENABLED, true, 'TLS_ENABLED');
  const tlsPort = parseStrictInt(env.TLS_PORT, 8443, 0, 65535, 'TLS_PORT');
  const trustProxy = parseStrictBool(env.TRUST_PROXY, false, 'TRUST_PROXY');
  const clockSkewMs = parseStrictInt(env.CLOCK_SKEW_MS, 300_000, 1_000, 3_600_000, 'CLOCK_SKEW_MS');
  const rateLimitEnabled = parseStrictBool(env.RATE_LIMIT_ENABLED, true, 'RATE_LIMIT_ENABLED');
  const rateLimitGlobalRpm = parseStrictInt(
    env.RATE_LIMIT_GLOBAL_RPM,
    600,
    1,
    1_000_000,
    'RATE_LIMIT_GLOBAL_RPM',
  );
  const rateLimitValidateRpm = parseStrictInt(
    env.RATE_LIMIT_VALIDATE_RPM,
    300,
    1,
    1_000_000,
    'RATE_LIMIT_VALIDATE_RPM',
  );
  const rateLimitAuthRpm = parseStrictInt(
    env.RATE_LIMIT_AUTH_RPM,
    20,
    1,
    100_000,
    'RATE_LIMIT_AUTH_RPM',
  );
  const maxUploadBytes = parseStrictInt(
    env.MAX_UPLOAD_BYTES,
    104_857_600,
    1024,
    1_073_741_824,
    'MAX_UPLOAD_BYTES',
  );
  const argon2MemoryKib = parseStrictInt(
    env.ARGON2_MEMORY_KIB,
    19_456,
    19_456,
    1_048_576,
    'ARGON2_MEMORY_KIB',
  );
  const argon2TimeCost = parseStrictInt(env.ARGON2_TIME_COST, 2, 2, 20, 'ARGON2_TIME_COST');
  const argon2Parallelism = parseStrictInt(
    env.ARGON2_PARALLELISM,
    1,
    1,
    8,
    'ARGON2_PARALLELISM',
  );
  const seedForce = parseStrictBool(env.SEED_FORCE, false, 'SEED_FORCE');
  const seedDemoData = parseStrictBool(env.SEED_DEMO_DATA, false, 'SEED_DEMO_DATA');
  const corsOrigins = parseCorsOrigins(env.CORS_ORIGINS);

  // WEBHOOK_TEST_ALLOW_PORT strictly ignored/undefined unless NODE_ENV === 'test'
  let webhookTestAllowPort: number | undefined;
  const rawWebhookPort = normalizeOpt(env.WEBHOOK_TEST_ALLOW_PORT);
  if (base.NODE_ENV === 'test') {
    webhookTestAllowPort = parseOptionalStrictInt(
      rawWebhookPort,
      1,
      65535,
      'WEBHOOK_TEST_ALLOW_PORT',
    );
  } else if (base.NODE_ENV === 'production' && rawWebhookPort !== undefined) {
    throw new ConfigValidationError(
      'WEBHOOK_TEST_ALLOW_PORT is forbidden when NODE_ENV=production',
      ['WEBHOOK_TEST_ALLOW_PORT: forbidden in production'],
    );
  } else {
    webhookTestAllowPort = undefined;
  }

  // METRICS_TOKEN validation
  const metricsToken = normalizeOpt(env.METRICS_TOKEN);
  if (metricsToken !== undefined && base.NODE_ENV === 'production') {
    if (metricsToken.length < 32) {
      throw new ConfigValidationError(
        'METRICS_TOKEN must be at least 32 characters in production',
        ['METRICS_TOKEN: too short (< 32 chars)'],
      );
    }
    if (containsPlaceholder(metricsToken)) {
      throw new ConfigValidationError(
        'METRICS_TOKEN contains forbidden placeholder substring in production',
        ['METRICS_TOKEN: placeholder forbidden'],
      );
    }
  }

  // ADMIN_BOOTSTRAP_PASSWORD validation
  const adminBootstrapPassword =
    env.ADMIN_BOOTSTRAP_PASSWORD !== undefined && env.ADMIN_BOOTSTRAP_PASSWORD.length > 0
      ? env.ADMIN_BOOTSTRAP_PASSWORD
      : undefined;
  if (adminBootstrapPassword !== undefined && adminBootstrapPassword.length < 12) {
    throw new ConfigValidationError(
      'ADMIN_BOOTSTRAP_PASSWORD must be at least 12 characters when provided',
      ['ADMIN_BOOTSTRAP_PASSWORD: min length 12'],
    );
  }

  // Secrets resolution & production fail-closed checks
  const rawMasterKek = env.MASTER_KEK !== undefined && env.MASTER_KEK !== '' ? env.MASTER_KEK : undefined;
  const rawKeyPepper = env.KEY_PEPPER !== undefined && env.KEY_PEPPER !== '' ? env.KEY_PEPPER : undefined;
  const rawTokenPepper =
    env.TOKEN_PEPPER !== undefined && env.TOKEN_PEPPER !== '' ? env.TOKEN_PEPPER : undefined;

  let masterKek: string;
  let keyPepper: string;
  let tokenPepper: string;
  let devSecretsPath: string | null = null;

  if (base.NODE_ENV === 'production') {
    const missing: string[] = [];
    if (!rawMasterKek) missing.push('MASTER_KEK');
    if (!rawKeyPepper) missing.push('KEY_PEPPER');
    if (!rawTokenPepper) missing.push('TOKEN_PEPPER');
    if (missing.length > 0) {
      throw new ConfigValidationError(
        `Missing required production secrets: ${missing.join(', ')}`,
        missing.map((m) => `${m}: required in production`),
      );
    }

    validateHexSecret32(rawMasterKek!, 'MASTER_KEK');
    validateHexSecret32(rawKeyPepper!, 'KEY_PEPPER');
    validateHexSecret32(rawTokenPepper!, 'TOKEN_PEPPER');

    masterKek = rawMasterKek!.toLowerCase();
    keyPepper = rawKeyPepper!.toLowerCase();
    tokenPepper = rawTokenPepper!.toLowerCase();

    if (new Set([masterKek, keyPepper, tokenPepper]).size !== 3) {
      throw new ConfigValidationError(
        'MASTER_KEK, KEY_PEPPER, and TOKEN_PEPPER must all be distinct values in production',
        ['secrets: duplicate secret material across MASTER_KEK/KEY_PEPPER/TOKEN_PEPPER'],
      );
    }
  } else {
    const resolved = resolveOrGenerateDevSecrets(
      base.DB_PATH,
      {
        MASTER_KEK: rawMasterKek,
        KEY_PEPPER: rawKeyPepper,
        TOKEN_PEPPER: rawTokenPepper,
      },
      stderr,
    );
    masterKek = resolved.MASTER_KEK;
    keyPepper = resolved.KEY_PEPPER;
    tokenPepper = resolved.TOKEN_PEPPER;
    devSecretsPath = resolved.devSecretsPath;
  }

  const cookieSecure =
    base.COOKIE_SECURE === 'auto'
      ? base.NODE_ENV === 'production'
      : base.COOKIE_SECURE === 'true';

  const cfg: CoreConfig = {
    nodeEnv: base.NODE_ENV,
    logLevel: base.LOG_LEVEL,
    serverMode: base.SERVER_MODE,
    httpHost: base.HTTP_HOST,
    httpPort,
    tlsEnabled,
    tlsHost: base.TLS_HOST,
    tlsPort,
    tlsMinVersion: base.TLS_MIN_VERSION,
    tlsCertPath: base.TLS_CERT_PATH,
    tlsKeyPath: base.TLS_KEY_PATH,
    dbDialect: base.DB_DIALECT,
    dbPath: base.DB_PATH,
    masterKek,
    keyPepper,
    tokenPepper,
    masterKekBuf: Buffer.from(masterKek, 'hex'),
    keyPepperBuf: Buffer.from(keyPepper, 'hex'),
    tokenPepperBuf: Buffer.from(tokenPepper, 'hex'),
    vaultDir: base.VAULT_DIR,
    staticDir: base.STATIC_DIR,
    corsOrigins: Object.freeze(corsOrigins),
    cookieSecureSetting: base.COOKIE_SECURE,
    cookieSecure,
    trustProxy,
    clockSkewMs,
    rateLimitEnabled,
    rateLimitGlobalRpm,
    rateLimitValidateRpm,
    rateLimitAuthRpm,
    metricsToken,
    maxUploadBytes,
    webhookTestAllowPort,
    argon2MemoryKib,
    argon2TimeCost,
    argon2Parallelism,
    redisUrl: base.REDIS_URL,
    adminBootstrapUsername: base.ADMIN_BOOTSTRAP_USERNAME,
    adminBootstrapEmail: base.ADMIN_BOOTSTRAP_EMAIL,
    adminBootstrapPassword,
    seedForce,
    seedDemoData,
    devSecretsPath,
  };

  Object.defineProperty(cfg, 'toJSON', {
    enumerable: false,
    value: () => sanitizeConfigForLogging(cfg),
  });

  return Object.freeze(cfg);
}
