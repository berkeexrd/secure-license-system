import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Writable } from 'node:stream';
import { afterEach, describe, expect, it } from 'vitest';
import {
  ConfigValidationError,
  createLogger,
  loadConfig,
  REDACT_PATHS,
} from '../src/index.js';

function randomHex32(): string {
  return crypto.randomBytes(32).toString('hex');
}

describe('Config loader & Pino logger redaction', () => {
  const tempDirs: string[] = [];

  function makeTempDir(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-cfg-test-'));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(() => {
    for (const d of tempDirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('fails closed in production when MASTER_KEK, KEY_PEPPER, or TOKEN_PEPPER is missing', () => {
    expect(() => loadConfig({ NODE_ENV: 'production' })).toThrow(ConfigValidationError);
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        MASTER_KEK: randomHex32(),
        KEY_PEPPER: randomHex32(),
      }),
    ).toThrow(ConfigValidationError);
  });

  it('rejects placeholders, invalid lengths, all-zeros, low entropy, and duplicate secrets in production', () => {
    const k1 = randomHex32();
    const k2 = randomHex32();

    // Placeholders
    for (const bad of [
      'change-in-production-0000000000000000000000000000000000000000000',
      'your-secret-key-0123456789abcdef0123456789abcdef0123456789abcdef',
      'default000000000000000000000000000000000000000000000000000000000',
      '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
    ]) {
      expect(() =>
        loadConfig({
          NODE_ENV: 'production',
          MASTER_KEK: bad,
          KEY_PEPPER: k1,
          TOKEN_PEPPER: k2,
        }),
      ).toThrow(ConfigValidationError);
    }

    // Wrong length (31 bytes = 62 hex chars)
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        MASTER_KEK: k1.slice(0, 62),
        KEY_PEPPER: k1,
        TOKEN_PEPPER: k2,
      }),
    ).toThrow(ConfigValidationError);

    // All zeros
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        MASTER_KEK: '00'.repeat(32),
        KEY_PEPPER: k1,
        TOKEN_PEPPER: k2,
      }),
    ).toThrow(ConfigValidationError);

    // Low byte entropy (<12 distinct bytes)
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        MASTER_KEK: '0102030405060708'.repeat(4),
        KEY_PEPPER: k1,
        TOKEN_PEPPER: k2,
      }),
    ).toThrow(ConfigValidationError);

    // Duplicate secrets across MASTER_KEK and KEY_PEPPER
    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        MASTER_KEK: k1,
        KEY_PEPPER: k1,
        TOKEN_PEPPER: k2,
      }),
    ).toThrow(ConfigValidationError);

    // Valid distinct production secrets succeed
    const k3 = randomHex32();
    const prodCfg = loadConfig({
      NODE_ENV: 'production',
      MASTER_KEK: k1,
      KEY_PEPPER: k2,
      TOKEN_PEPPER: k3,
    });
    expect(prodCfg.nodeEnv).toBe('production');
    expect(prodCfg.cookieSecure).toBe(true);
    expect(prodCfg.masterKekBuf.byteLength).toBe(32);
    expect(prodCfg.adminBootstrapEmail).toBe('admin@localhost');

    // Safe JSON serialization redacts secrets
    const serialized = JSON.stringify(prodCfg);
    expect(serialized).not.toContain(k1);
    expect(serialized).not.toContain(k2);
    expect(serialized).not.toContain(k3);
    expect(serialized).toContain('[Redacted]');
  });

  it('generates ephemeral secrets in memory for :memory: DB without touching disk', () => {
    const stderrLines: string[] = [];
    const cfg = loadConfig(
      { NODE_ENV: 'test', DB_PATH: ':memory:' },
      { stderr: (s) => stderrLines.push(s) },
    );
    expect(cfg.devSecretsPath).toBeNull();
    expect(cfg.masterKekBuf.byteLength).toBe(32);
    expect(cfg.keyPepperBuf.byteLength).toBe(32);
    expect(cfg.tokenPepperBuf.byteLength).toBe(32);
    expect(stderrLines.length).toBe(0);
  });

  it('atomically persists .dev-secrets.json with 0600 perms in non-prod without logging secret values', () => {
    const dir = makeTempDir();
    const dbPath = path.join(dir, 'license.db');
    const stderrLines: string[] = [];

    const cfg1 = loadConfig(
      { NODE_ENV: 'development', DB_PATH: dbPath },
      { stderr: (s) => stderrLines.push(s) },
    );
    const secretsPath = path.join(dir, '.dev-secrets.json');
    expect(cfg1.devSecretsPath).toBe(secretsPath);
    expect(fs.existsSync(secretsPath)).toBe(true);
    const mode = fs.statSync(secretsPath).mode & 0o777;
    expect(mode).toBe(0o600);

    // Banner printed to stderr must NOT leak secret material
    const banner = stderrLines.join('');
    expect(banner).toContain('.dev-secrets.json');
    expect(banner).not.toContain(cfg1.masterKek);
    expect(banner).not.toContain(cfg1.keyPepper);
    expect(banner).not.toContain(cfg1.tokenPepper);

    // Second load reuses persisted secrets cleanly
    const cfg2 = loadConfig({ NODE_ENV: 'development', DB_PATH: dbPath }, { stderr: () => {} });
    expect(cfg2.masterKek).toBe(cfg1.masterKek);
    expect(cfg2.keyPepper).toBe(cfg1.keyPepper);
    expect(cfg2.tokenPepper).toBe(cfg1.tokenPepper);
  });

  it('enforces strict boolean parsing, localhost email, CORS disallowing *, and WEBHOOK_TEST_ALLOW_PORT gate', () => {
    const cfg = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: ':memory:',
      TLS_ENABLED: 'false',
      RATE_LIMIT_ENABLED: '0',
      TRUST_PROXY: 'yes',
      ADMIN_BOOTSTRAP_EMAIL: 'admin@localhost',
      WEBHOOK_TEST_ALLOW_PORT: '9876',
    });
    expect(cfg.tlsEnabled).toBe(false);
    expect(cfg.rateLimitEnabled).toBe(false);
    expect(cfg.trustProxy).toBe(true);
    expect(cfg.adminBootstrapEmail).toBe('admin@localhost');
    expect(cfg.webhookTestAllowPort).toBe(9876);

    // Invalid boolean rejected
    expect(() =>
      loadConfig({ NODE_ENV: 'test', DB_PATH: ':memory:', TLS_ENABLED: 'maybe' }),
    ).toThrow(ConfigValidationError);

    // Wildcard CORS rejected
    expect(() =>
      loadConfig({ NODE_ENV: 'test', DB_PATH: ':memory:', CORS_ORIGINS: '*' }),
    ).toThrow(ConfigValidationError);

    // WEBHOOK_TEST_ALLOW_PORT stripped in development and rejected in production
    const devCfg = loadConfig({
      NODE_ENV: 'development',
      DB_PATH: ':memory:',
      WEBHOOK_TEST_ALLOW_PORT: '9876',
    });
    expect(devCfg.webhookTestAllowPort).toBeUndefined();

    expect(() =>
      loadConfig({
        NODE_ENV: 'production',
        MASTER_KEK: randomHex32(),
        KEY_PEPPER: randomHex32(),
        TOKEN_PEPPER: randomHex32(),
        WEBHOOK_TEST_ALLOW_PORT: '9876',
      }),
    ).toThrow(ConfigValidationError);
  });

  it('redacts sensitive fields at depth 0, 1, 2 and hyphenated HTTP headers in Pino output', () => {
    const chunks: string[] = [];
    const dest = new Writable({
      write(chunk, _enc, cb) {
        chunks.push(chunk.toString('utf8'));
        cb();
      },
    });

    const logger = createLogger({ level: 'info', destination: dest, service: 'test-svc' });
    expect(REDACT_PATHS.length).toBeGreaterThan(50);

    logger.info(
      {
        password: 'super-secret-password-1',
        licenseKey: 'SLS-AAAA-BBBB',
        nested: {
          leaseToken: 'tok_secret_nested',
          private_key_enc: 'v1:enc_priv',
          deep: {
            dek_wrapped: 'v1:enc_dek',
            masterKek: 'deadbeef',
            totp_secret_enc: 'v1:totp',
          },
        },
        req: {
          headers: {
            authorization: 'Bearer slsk_live_secret',
            cookie: 'sls_session=secret_cookie',
            'x-csrf-token': 'csrf_secret_val',
          },
        },
        res: {
          headers: {
            'set-cookie': 'sls_session=new_secret; HttpOnly',
          },
        },
        safeField: 'visible-value',
      },
      'redaction check',
    );

    const rawOutput = chunks.join('');
    expect(rawOutput).toContain('visible-value');
    for (const secretVal of [
      'super-secret-password-1',
      'SLS-AAAA-BBBB',
      'tok_secret_nested',
      'v1:enc_priv',
      'v1:enc_dek',
      'deadbeef',
      'v1:totp',
      'Bearer slsk_live_secret',
      'sls_session=secret_cookie',
      'csrf_secret_val',
      'sls_session=new_secret',
    ]) {
      expect(rawOutput).not.toContain(secretVal);
    }

    const parsed = JSON.parse(rawOutput) as Record<string, unknown>;
    expect(parsed.password).toBe('[Redacted]');
    expect(parsed.licenseKey).toBe('[Redacted]');
    expect((parsed.nested as Record<string, unknown>).leaseToken).toBe('[Redacted]');
    expect(
      ((parsed.nested as Record<string, unknown>).deep as Record<string, unknown>).dek_wrapped,
    ).toBe('[Redacted]');
    expect(
      ((parsed.req as Record<string, unknown>).headers as Record<string, unknown>)['x-csrf-token'],
    ).toBe('[Redacted]');
    expect(
      ((parsed.res as Record<string, unknown>).headers as Record<string, unknown>)['set-cookie'],
    ).toBe('[Redacted]');
  });
});
