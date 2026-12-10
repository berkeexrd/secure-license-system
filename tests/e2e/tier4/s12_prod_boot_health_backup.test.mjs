import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import {
  generateSelfSignedCert,
  getFreePort,
  runSeed,
  runServerBootAttempt,
  spawnIsolatedServer,
} from '../lib/server.mjs';
import { AdminClient, rawRequest } from '../lib/http.mjs';

const SQLITE_MAGIC = Buffer.from('SQLite format 3\x00', 'utf8');

function pick(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

function makePlaceholderPadded64(substring) {
  // Pad to exact 64 characters with CSPRNG hex so "123456" yields a syntactically valid 64-hex (32-byte) key
  // and rejection strictly proves placeholder substring detection rather than length validation
  const padLen = Math.max(0, 64 - substring.length);
  const pad = crypto.randomBytes(Math.ceil(padLen / 2)).toString('hex').slice(0, padLen);
  const value = `${substring}${pad}`;
  assert.strictEqual(value.length, 64, `padded placeholder "${substring}" must have exact length 64`);
  return value;
}

test('T4-12: Production fail-closed boot, /health, /ready (200 vs 503 degraded), /metrics auth matrix & encrypted backup', async (t) => {
  const bootTmpDir = await mkdtemp(path.join(os.tmpdir(), 'sls-t4-s12-boot-'));
  let prodSrv = null;

  try {
    const bootVaultDir = path.join(bootTmpDir, 'vault');
    const bootCertsDir = path.join(bootTmpDir, 'certs');
    await mkdir(bootVaultDir, { recursive: true, mode: 0o700 });
    const { certPath: bootCertPath, keyPath: bootKeyPath } = generateSelfSignedCert(bootCertsDir, 'localhost');
    const bootDbPath = path.join(bootTmpDir, 'failclosed.db');
    const dummyHttpPort = await getFreePort('127.0.0.1');
    const dummyTlsPort = await getFreePort('127.0.0.1');

    const validMasterKek = crypto.randomBytes(32).toString('hex');
    const validKeyPepper = crypto.randomBytes(32).toString('hex');
    const validTokenPepper = crypto.randomBytes(32).toString('hex');

    // Seed bootDbPath once with valid secrets so ONLY the single overridden bad secret causes failure
    const seedRes = await runSeed({
      NODE_ENV: 'production',
      DB_DIALECT: 'sqlite',
      DB_PATH: bootDbPath,
      MASTER_KEK: validMasterKek,
      KEY_PEPPER: validKeyPepper,
      TOKEN_PEPPER: validTokenPepper,
      ADMIN_BOOTSTRAP_USERNAME: 'admin',
      ADMIN_BOOTSTRAP_EMAIL: 'admin@localhost',
      ADMIN_BOOTSTRAP_PASSWORD: `Boot!Adm#${crypto.randomBytes(12).toString('base64url')}8zP`,
      SEED_DEMO_DATA: 'false',
    });
    assert.strictEqual(
      seedRes.code,
      0,
      `seeding bootDbPath failed (code=${seedRes.code}): stdout=${seedRes.stdout}\nstderr=${seedRes.stderr}`,
    );

    const baseProdFailEnv = () => ({
      NODE_ENV: 'production',
      SERVER_MODE: 'combined',
      HTTP_HOST: '127.0.0.1',
      HTTP_PORT: String(dummyHttpPort),
      TLS_ENABLED: 'true',
      TLS_HOST: '127.0.0.1',
      TLS_PORT: String(dummyTlsPort),
      TLS_CERT_PATH: bootCertPath,
      TLS_KEY_PATH: bootKeyPath,
      DB_DIALECT: 'sqlite',
      DB_PATH: bootDbPath,
      VAULT_DIR: bootVaultDir,
      COOKIE_SECURE: 'false',
      MASTER_KEK: validMasterKek,
      KEY_PEPPER: validKeyPepper,
      TOKEN_PEPPER: validTokenPepper,
    });

    await t.test('1. NODE_ENV=production fails closed on missing, weak, and all 6 placeholder secrets', async () => {
      const failureCases = [
        { label: 'missing MASTER_KEK', overrides: { MASTER_KEK: undefined } },
        { label: 'missing KEY_PEPPER', overrides: { KEY_PEPPER: undefined } },
        { label: 'missing TOKEN_PEPPER', overrides: { TOKEN_PEPPER: undefined } },
        { label: 'weak short MASTER_KEK (<32 bytes)', overrides: { MASTER_KEK: 'deadbeef1234' } },
        { label: 'placeholder "change-in-production"', overrides: { MASTER_KEK: makePlaceholderPadded64('change-in-production') } },
        { label: 'placeholder "your-"', overrides: { MASTER_KEK: makePlaceholderPadded64('your-') } },
        { label: 'placeholder "default"', overrides: { KEY_PEPPER: makePlaceholderPadded64('default') } },
        { label: 'placeholder "secret"', overrides: { KEY_PEPPER: makePlaceholderPadded64('secret') } },
        { label: 'placeholder "password"', overrides: { TOKEN_PEPPER: makePlaceholderPadded64('password') } },
        { label: 'placeholder "123456"', overrides: { TOKEN_PEPPER: makePlaceholderPadded64('123456') } },
      ];

      for (const tc of failureCases) {
        const res = await runServerBootAttempt(
          { ...baseProdFailEnv(), ...tc.overrides },
          8_000,
        );
        assert.strictEqual(
          res.timedOut,
          false,
          `production fail-closed case "${tc.label}" timed out instead of exiting immediately\nstdout=${res.stdout}\nstderr=${res.stderr}`,
        );
        assert.strictEqual(
          res.signal,
          null,
          `production fail-closed case "${tc.label}" crashed with signal=${res.signal} instead of clean non-zero exit\nstderr=${res.stderr}`,
        );
        assert.ok(
          Number.isInteger(res.code) && res.code > 0,
          `production fail-closed case "${tc.label}" MUST exit with positive integer code, got code=${res.code}\nstdout=${res.stdout}\nstderr=${res.stderr}`,
        );
        const combinedOutput = `${res.stderr}\n${res.stdout}`;
        assert.match(
          combinedOutput,
          /MASTER_KEK|KEY_PEPPER|TOKEN_PEPPER|secret|pepper|kek|placeholder|production|entropy|32\s*bytes|64\s*hex|config|env|missing|invalid|weak/i,
          `production fail-closed case "${tc.label}" must log a secret/config validation error, got:\n${combinedOutput}`,
        );
      }
    });

    await t.test('2. Strong CSPRNG secrets boot cleanly in NODE_ENV=production with /health (200) & /ready (200)', async () => {
      prodSrv = await spawnIsolatedServer({
        prefix: 'sls-t4-s12-prod-',
        disableWebhookAllowPort: true,
        env: {
          NODE_ENV: 'production',
          COOKIE_SECURE: 'false',
        },
      });

      const healthRes = await rawRequest(prodSrv.env.baseUrl, 'GET', '/health');
      assert.strictEqual(healthRes.status, 200, `/health failed: ${healthRes.status} ${healthRes.text}`);
      assert.strictEqual(healthRes.json?.success, true);
      assert.strictEqual(healthRes.json?.data?.status, 'ok');
      assert.ok(typeof healthRes.json?.data?.uptimeSec === 'number', '/health must include numeric uptimeSec');

      const readyRes = await rawRequest(prodSrv.env.baseUrl, 'GET', '/ready');
      assert.strictEqual(readyRes.status, 200, `/ready healthy check failed: ${readyRes.status} ${readyRes.text}`);
      assert.strictEqual(readyRes.json?.success, true);
      assert.ok(
        pick(readyRes.json?.data, 'activeKid', 'active_kid'),
        `/ready must report active signing key kid: ${readyRes.text}`,
      );
    });

    assert.ok(prodSrv?.env?.baseUrl, 'Subtest 2 must boot prodSrv cleanly before proceeding');
    const prodAdmin = new AdminClient(prodSrv.env.baseUrl);
    const loginRes = await prodAdmin.login(prodSrv.env.admin.username, prodSrv.env.admin.password);
    assert.strictEqual(loginRes.status, 200, `prod admin login failed: ${loginRes.text}`);

    await t.test('3. /metrics auth matrix (unauth 401/403, wrong Bearer 401/403, METRICS_TOKEN 200, admin cookie 200)', async () => {
      const unauth = await rawRequest(prodSrv.env.baseUrl, 'GET', '/metrics');
      assert.ok(
        unauth.status === 401 || unauth.status === 403,
        `unauthenticated /metrics MUST return 401/403, got ${unauth.status}`,
      );

      const wrongBearer = await rawRequest(prodSrv.env.baseUrl, 'GET', '/metrics', {
        headers: { authorization: 'Bearer invalid-metrics-token-000' },
      });
      assert.ok(
        wrongBearer.status === 401 || wrongBearer.status === 403,
        `wrong Bearer /metrics MUST return 401/403, got ${wrongBearer.status}`,
      );

      const validBearer = await rawRequest(prodSrv.env.baseUrl, 'GET', '/metrics', {
        headers: { authorization: `Bearer ${prodSrv.env.metricsToken}` },
      });
      assert.strictEqual(validBearer.status, 200, `valid METRICS_TOKEN /metrics failed: ${validBearer.status}`);
      assert.ok(
        validBearer.text.includes('# TYPE') || validBearer.text.includes('# HELP'),
        `valid METRICS_TOKEN /metrics must return Prometheus exposition text, got: ${validBearer.text.slice(0, 200)}`,
      );

      const adminCookieMetrics = await prodAdmin.get('/metrics');
      assert.strictEqual(adminCookieMetrics.status, 200, `admin cookie /metrics failed: ${adminCookieMetrics.status}`);
      assert.ok(
        adminCookieMetrics.text.includes('# TYPE') || adminCookieMetrics.text.includes('# HELP'),
        'admin cookie /metrics must return Prometheus exposition text',
      );
    });

    await t.test('4. Encrypted backup export (POST /api/v1/admin/backup) contains no plaintext SQLite magic & is audited', async () => {
      const backupRes = await prodAdmin.post('/api/v1/admin/backup', {});
      assert.ok(
        backupRes.status === 200 || backupRes.status === 201,
        `POST /api/v1/admin/backup failed: ${backupRes.status} ${backupRes.text.slice(0, 300)}`,
      );
      assert.strictEqual(
        backupRes.rawBody.indexOf(SQLITE_MAGIC),
        -1,
        'encrypted backup raw response MUST NOT contain plaintext "SQLite format 3\\0" header',
      );

      if (backupRes.json && typeof backupRes.json === 'object') {
        const bData = backupRes.json.data ?? backupRes.json;
        assert.ok(bData && typeof bData === 'object', `backup JSON must include structured data: ${backupRes.text}`);
        const b64Field = pick(
          bData,
          'backup',
          'payload',
          'ciphertext',
          'data_b64',
          'content',
          'encryptedData',
          'encrypted_data',
        );
        const sizeField = pick(bData, 'size', 'sizeBytes', 'size_bytes', 'bytes', 'fileSize', 'file_size');
        const artifactRef = pick(bData, 'filename', 'fileName', 'file', 'path', 'backupPath', 'backup_path', 'id');

        if (typeof b64Field === 'string' && b64Field.length > 0) {
          const decoded = Buffer.from(b64Field, 'base64');
          assert.ok(
            decoded.byteLength >= 64,
            `decoded JSON backup ciphertext must be >= 64 bytes, got ${decoded.byteLength}`,
          );
          assert.strictEqual(
            decoded.indexOf(SQLITE_MAGIC),
            -1,
            'decoded JSON backup payload MUST NOT contain plaintext SQLite header',
          );
        } else {
          assert.ok(
            Number(sizeField) > 0 && typeof artifactRef === 'string' && artifactRef.length > 0,
            `JSON backup response MUST NOT be an empty stub; expected encrypted payload (>=64B) or metadata with size > 0 and filename/path, got: ${backupRes.text}`,
          );
        }
      } else {
        assert.ok(
          backupRes.rawBody.byteLength >= 64,
          `binary encrypted backup stream must be >= 64 bytes, got ${backupRes.rawBody.byteLength}`,
        );
      }

      const auditRes = await prodAdmin.get('/api/v1/admin/audit-logs', { query: { limit: 25 } });
      assert.strictEqual(auditRes.status, 200);
      assert.ok(/backup/i.test(auditRes.text), 'backup export must be recorded in audit_logs');
    });

    await t.test('5. Degraded /ready returns 503 when all signing keys are revoked while /health stays 200', async () => {
      const db = new DatabaseSync(prodSrv.env.dbPath);
      try {
        db.exec('PRAGMA busy_timeout = 5000;');
        db.prepare("UPDATE signing_keys SET status = 'revoked', revoke_reason = 'e2e readiness check' WHERE status != 'revoked'").run();
      } finally {
        db.close();
      }

      const degradedReady = await rawRequest(prodSrv.env.baseUrl, 'GET', '/ready');
      assert.strictEqual(
        degradedReady.status,
        503,
        `GET /ready MUST return 503 when no active signing key exists, got ${degradedReady.status} ${degradedReady.text}`,
      );
      assert.strictEqual(degradedReady.json?.success, false, 'degraded /ready must set success: false');

      const healthStillOk = await rawRequest(prodSrv.env.baseUrl, 'GET', '/health');
      assert.strictEqual(healthStillOk.status, 200, 'GET /health must remain 200 even when /ready is degraded 503');
      assert.strictEqual(healthStillOk.json?.data?.status, 'ok');
    });
  } finally {
    try {
      await Promise.allSettled([() => prodSrv?.stop?.()].map((fn) => Promise.resolve().then(fn)));
    } finally {
      await rm(bootTmpDir, { recursive: true, force: true });
    }
  }
});
