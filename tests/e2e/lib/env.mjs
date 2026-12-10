import { createHash, randomBytes, randomInt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/**
 * Absolute path to the repository root (`/home/antigravity/berkeexrd/secure-license-system`).
 */
export const REPO_ROOT = path.resolve(__dirname, '..', '..', '..');

/**
 * Unambiguous 30-character uppercase prefix alphabet (Crockford-safe: excludes 0, 1, I, L, O, U)
 * so product `key_prefix` values remain identical under both global and body-only key normalization.
 */
const SAFE_PREFIX_ALPHABET = '23456789ABCDEFGHJKMNPQRSTVWXYZ';
const MAX_PREFIXES = SAFE_PREFIX_ALPHABET.length ** 4;

const REQUIRED_ENV_FIELDS = [
  'baseUrl',
  'httpHost',
  'httpPort',
  'tlsHost',
  'tlsPort',
  'certPath',
  'keyPath',
  'spkiSha256',
  'dbPath',
  'vaultDir',
  'tempDir',
  'metricsToken',
  'masterKek',
  'keyPepper',
  'tokenPepper',
  'webhookAllowPort',
  'admin',
];

const HW_COMPONENT_TYPES = ['cpu_id', 'motherboard', 'disk', 'os_machine_id', 'mac'];
const HEX64_RE = /^[0-9a-f]{64}$/i;

let cachedEnvPath = null;
let cachedEnvValue = null;
let uidCounter = 0;
const usedPrefixes = new Set();

function sha256Hex(input) {
  return createHash('sha256').update(input).digest('hex');
}

/**
 * Load and cache the booted E2E test server configuration from `process.env.E2E_ENV_FILE`.
 * Automatically reloads if `force` is true or if `E2E_ENV_FILE` changes.
 *
 * @param {boolean} [force=false]
 * @returns {{
 *   baseUrl: string,
 *   httpHost: string,
 *   httpPort: number,
 *   tlsHost: string,
 *   tlsPort: number,
 *   certPath: string,
 *   keyPath: string,
 *   spkiSha256: string,
 *   dbPath: string,
 *   vaultDir: string,
 *   tempDir: string,
 *   metricsToken: string,
 *   masterKek: string,
 *   keyPepper: string,
 *   tokenPepper: string,
 *   webhookAllowPort: number,
 *   admin: { username: string, email: string, password: string }
 * }}
 */
export function getTestEnv(force = false) {
  const envFile = process.env.E2E_ENV_FILE;
  if (!envFile || typeof envFile !== 'string') {
    throw new Error(
      'E2E_ENV_FILE is not set. Run tests via `node tests/e2e/run.mjs` or point E2E_ENV_FILE to a valid e2e-env.json.',
    );
  }

  if (!force && cachedEnvValue && cachedEnvPath === envFile) {
    return cachedEnvValue;
  }

  let raw;
  try {
    raw = readFileSync(envFile, 'utf8');
  } catch (err) {
    throw new Error(`Failed to read E2E_ENV_FILE (${envFile}): ${err.message}`);
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in E2E_ENV_FILE (${envFile}): ${err.message}`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`E2E_ENV_FILE (${envFile}) must contain a JSON object.`);
  }

  const missing = REQUIRED_ENV_FIELDS.filter((field) => parsed[field] === undefined || parsed[field] === null);
  if (missing.length > 0) {
    throw new Error(`E2E_ENV_FILE (${envFile}) is missing required fields: ${missing.join(', ')}`);
  }

  if (
    typeof parsed.admin !== 'object' ||
    !parsed.admin.username ||
    !parsed.admin.email ||
    !parsed.admin.password
  ) {
    throw new Error(`E2E_ENV_FILE (${envFile}) admin object must contain username, email, and password.`);
  }

  cachedEnvPath = envFile;
  cachedEnvValue = parsed;
  return parsed;
}

/**
 * Generate a unique URL/slug-safe identifier.
 *
 * @param {string} [prefix='e2e']
 * @returns {string}
 */
export function uid(prefix = 'e2e') {
  const cleanPrefix = String(prefix)
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'e2e';
  const ts = Date.now().toString(36);
  const seq = (uidCounter++).toString(36);
  const rand = randomBytes(3).toString('hex');
  return `${cleanPrefix}-${ts}-${seq}${rand}`;
}

/**
 * Generate a unique 4-character uppercase product `key_prefix` drawn from Crockford-unambiguous
 * characters (`23456789ABCDEFGHJKMNPQRSTVWXYZ` — excludes `0, 1, I, L, O, U`).
 * Guaranteed unique within the current Node.js process.
 *
 * @returns {string}
 */
export function uniquePrefix() {
  if (usedPrefixes.size >= MAX_PREFIXES) {
    throw new Error('Exhausted all unique 4-character product key prefixes in this process.');
  }

  for (let attempt = 0; attempt < 10_000; attempt++) {
    let value = '';
    for (let i = 0; i < 4; i++) {
      value += SAFE_PREFIX_ALPHABET[randomInt(0, SAFE_PREFIX_ALPHABET.length)];
    }
    if (!usedPrefixes.has(value)) {
      usedPrefixes.add(value);
      return value;
    }
  }

  throw new Error('Failed to generate a unique 4-character product key prefix after 10,000 attempts.');
}

/**
 * Return a lowercase 64-hex SHA-256 hardware fingerprint.
 * Deterministic when `seed` is provided; CSPRNG random otherwise.
 *
 * @param {string|number|Buffer} [seed]
 * @returns {string}
 */
export function makeFingerprint(seed) {
  if (seed !== undefined && seed !== null) {
    const input = Buffer.isBuffer(seed) ? seed : Buffer.from(String(seed), 'utf8');
    return sha256Hex(input);
  }
  return sha256Hex(randomBytes(32));
}

/**
 * Generate 5 realistic hashed hardware components:
 * `cpu_id`, `motherboard`, `disk`, `os_machine_id`, `mac`.
 * Deterministic when `seed` is provided. Overrides accept either a raw 64-hex hash
 * (preserved lowercased) or any string/Buffer seed (hashed to 64-hex SHA-256).
 *
 * @param {string|number} [seed]
 * @param {Record<string, string|number|Buffer>} [overrides={}]
 * @returns {Array<{ type: 'cpu_id'|'motherboard'|'disk'|'os_machine_id'|'mac', hash: string }>}
 */
export function makeComponents(seed, overrides = {}) {
  const base = seed !== undefined && seed !== null ? String(seed) : randomBytes(16).toString('hex');
  const overrideMap = overrides && typeof overrides === 'object' ? overrides : {};

  return HW_COMPONENT_TYPES.map((type) => {
    const ov = overrideMap[type];
    let hash;
    if (ov !== undefined && ov !== null) {
      if (typeof ov === 'string' && HEX64_RE.test(ov)) {
        hash = ov.toLowerCase();
      } else {
        hash = sha256Hex(Buffer.isBuffer(ov) ? ov : Buffer.from(String(ov), 'utf8'));
      }
    } else {
      hash = sha256Hex(Buffer.from(`sls-hw:${base}:${type}`, 'utf8'));
    }
    return { type, hash };
  });
}

/**
 * Promise-based delay helper.
 *
 * @param {number} ms
 * @returns {Promise<void>}
 */
export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
