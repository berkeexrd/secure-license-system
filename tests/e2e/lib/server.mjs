import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, unlinkSync } from 'node:fs';
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { REPO_ROOT, sleep } from './env.mjs';

const MAX_LOG_BUFFER_CHARS = 2 * 1024 * 1024;
const SAFE_CN_RE = /^[A-Za-z0-9.:_-]+$/;
const SEED_SCRIPT_PATH = path.join(REPO_ROOT, 'packages', 'core', 'dist', 'db', 'seed.js');
const SERVER_ENTRY_PATH = path.join(REPO_ROOT, 'server', 'dist', 'index.js');
const CERT_GEN_SCRIPT_PATH = path.join(REPO_ROOT, 'scripts', 'generate-certs.mjs');

function appendBounded(current, chunk) {
  const next = current + chunk;
  if (next.length <= MAX_LOG_BUFFER_CHARS) return next;
  return next.slice(next.length - MAX_LOG_BUFFER_CHARS);
}

function mergeEnv(baseEnv, overrides = {}) {
  const out = { ...baseEnv };
  for (const [k, v] of Object.entries(overrides)) {
    if (v === undefined || v === null) {
      delete out[k];
    } else {
      out[k] = String(v);
    }
  }
  return out;
}

function generateStrongAdminPassword() {
  return `E2e!Adm#${randomBytes(12).toString('base64url')}9aZ`;
}

function hasRequiredSans(certPath, cn) {
  const pem = readFileSync(certPath);
  const x509 = new X509Certificate(pem);
  if (!x509.checkHost('localhost')) return false;
  if (!x509.checkIP('127.0.0.1')) return false;
  if (cn && cn !== 'localhost') {
    const ipVersion = net.isIP(cn);
    if (ipVersion !== 0) {
      if (!x509.checkIP(cn)) return false;
    } else if (!x509.checkHost(cn)) {
      return false;
    }
  }
  return true;
}

function safeUnlink(filePath) {
  try {
    if (existsSync(filePath)) unlinkSync(filePath);
  } catch {
    // ignore cleanup failure prior to fallback regeneration
  }
}

/**
 * Allocate an available ephemeral TCP port on `host`.
 *
 * @param {string} [host='127.0.0.1']
 * @returns {Promise<number>}
 */
export function getFreePort(host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.once('error', reject);
    srv.listen(0, host, () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Failed to obtain numeric ephemeral TCP port.')));
        return;
      }
      const { port } = addr;
      srv.close((closeErr) => {
        if (closeErr) reject(closeErr);
        else resolve(port);
      });
    });
  });
}

/**
 * Compute lowercase 64-hex SHA-256 of an X.509 certificate's SPKI DER public key.
 * Accepts either a PEM string, a PEM/DER Buffer, or a filesystem path to a cert file.
 *
 * @param {string|Buffer} certPemOrPath
 * @returns {string}
 */
export function computeSpkiSha256(certPemOrPath) {
  let certInput;
  if (Buffer.isBuffer(certPemOrPath)) {
    certInput = certPemOrPath;
  } else if (typeof certPemOrPath === 'string') {
    if (certPemOrPath.includes('-----BEGIN CERTIFICATE-----')) {
      certInput = certPemOrPath;
    } else {
      certInput = readFileSync(certPemOrPath);
    }
  } else {
    throw new TypeError('certPemOrPath must be a PEM string, file path, or Buffer.');
  }

  const x509 = new X509Certificate(certInput);
  const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(spkiDer).digest('hex').toLowerCase();
}

/**
 * Generate a self-signed TLS certificate with SANs (`DNS:localhost,IP:127.0.0.1,IP:::1`)
 * inside `outDir` (mode `0o700`, key mode `0o600`).
 * Invokes `scripts/generate-certs.mjs` if present and verifies SANs; falls back cleanly
 * to OpenSSL ECDSA P-256 (`prime256v1`).
 *
 * @param {string} outDir
 * @param {string} [cn='localhost']
 * @returns {{ certPath: string, keyPath: string, spkiSha256: string }}
 */
export function generateSelfSignedCert(outDir, cn = 'localhost') {
  if (typeof outDir !== 'string' || outDir.length === 0) {
    throw new TypeError('outDir must be a non-empty directory path.');
  }
  if (typeof cn !== 'string' || !SAFE_CN_RE.test(cn)) {
    throw new Error(`Unsafe or invalid certificate CN: ${JSON.stringify(cn)}`);
  }

  mkdirSync(outDir, { recursive: true, mode: 0o700 });
  chmodSync(outDir, 0o700);

  const defaultCertPath = path.join(outDir, 'server.crt');
  const defaultKeyPath = path.join(outDir, 'server.key');

  if (existsSync(CERT_GEN_SCRIPT_PATH)) {
    try {
      const stdout = execFileSync(
        process.execPath,
        [CERT_GEN_SCRIPT_PATH, '--out', outDir, '--cn', cn],
        {
          cwd: REPO_ROOT,
          timeout: 15_000,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        },
      );

      let certPath = defaultCertPath;
      let keyPath = defaultKeyPath;
      const trimmed = stdout.trim();
      if (trimmed) {
        try {
          const parsed = JSON.parse(trimmed);
          if (typeof parsed.certPath === 'string' && parsed.certPath.length > 0) {
            certPath = path.resolve(REPO_ROOT, parsed.certPath);
          }
          if (typeof parsed.keyPath === 'string' && parsed.keyPath.length > 0) {
            keyPath = path.resolve(REPO_ROOT, parsed.keyPath);
          }
        } catch {
          // Script may output key=value text; default paths verified below
        }
      }

      if (
        existsSync(certPath) &&
        existsSync(keyPath) &&
        statSync(certPath).size > 0 &&
        statSync(keyPath).size > 0 &&
        hasRequiredSans(certPath, cn)
      ) {
        chmodSync(keyPath, 0o600);
        return {
          certPath,
          keyPath,
          spkiSha256: computeSpkiSha256(certPath),
        };
      }
    } catch {
      // Fall through cleanly to OpenSSL ECDSA P-256 generator
    }
    safeUnlink(defaultCertPath);
    safeUnlink(defaultKeyPath);
  }

  const sanParts = [];
  if (cn !== 'localhost') {
    sanParts.push(net.isIP(cn) !== 0 ? `IP:${cn}` : `DNS:${cn}`);
  }
  for (const baseSan of ['DNS:localhost', 'IP:127.0.0.1', 'IP:::1']) {
    if (!sanParts.includes(baseSan)) sanParts.push(baseSan);
  }
  const sanExt = `subjectAltName=${sanParts.join(',')}`;

  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-keyout',
      defaultKeyPath,
      '-out',
      defaultCertPath,
      '-days',
      '2',
      '-nodes',
      '-subj',
      `/CN=${cn}`,
      '-addext',
      sanExt,
      '-addext',
      'basicConstraints=critical,CA:FALSE',
      '-addext',
      'keyUsage=critical,digitalSignature',
      '-addext',
      'extendedKeyUsage=serverAuth',
    ],
    {
      timeout: 15_000,
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );

  chmodSync(defaultKeyPath, 0o600);
  if (!hasRequiredSans(defaultCertPath, cn)) {
    throw new Error(`Generated self-signed certificate at ${defaultCertPath} failed SAN check.`);
  }

  return {
    certPath: defaultCertPath,
    keyPath: defaultKeyPath,
    spkiSha256: computeSpkiSha256(defaultCertPath),
  };
}

/**
 * Run `node packages/core/dist/db/seed.js` with supplied env overrides.
 *
 * @param {Record<string, string|number|boolean|undefined|null>} [envOverrides={}]
 * @param {{ timeoutMs?: number }} [opts={}]
 * @returns {Promise<{ code: number|null, stdout: string, stderr: string }>}
 */
export function runSeed(envOverrides = {}, opts = {}) {
  const timeoutMs = opts.timeoutMs ?? 30_000;
  const signal = opts.signal;
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error('Seed aborted before start.'));
      return;
    }

    const child = spawn(process.execPath, [SEED_SCRIPT_PATH], {
      cwd: REPO_ROOT,
      env: mergeEnv(process.env, envOverrides),
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    if (typeof opts.onChild === 'function') {
      opts.onChild(child);
    }

    let stdout = '';
    let stderr = '';
    let killEscalation = null;
    let aborted = false;

    const terminateChild = () => {
      try {
        child.kill('SIGTERM');
      } catch {
        // ignore
      }
      if (!killEscalation) {
        killEscalation = setTimeout(() => {
          if (child.exitCode === null && child.signalCode === null) {
            try {
              child.kill('SIGKILL');
            } catch {
              // ignore
            }
          }
        }, 1000);
        killEscalation.unref();
      }
    };

    const onAbort = () => {
      aborted = true;
      terminateChild();
    };
    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout = appendBounded(stdout, chunk);
    });
    child.stderr.on('data', (chunk) => {
      stderr = appendBounded(stderr, chunk);
    });

    const timer = setTimeout(terminateChild, timeoutMs);
    timer.unref();

    const cleanup = () => {
      clearTimeout(timer);
      if (killEscalation) clearTimeout(killEscalation);
      if (signal) signal.removeEventListener('abort', onAbort);
      if (typeof opts.onChild === 'function') opts.onChild(null);
    };

    child.once('error', (err) => {
      cleanup();
      reject(err);
    });

    child.once('close', (code) => {
      cleanup();
      if (aborted) {
        reject(new Error('Seed aborted during execution.'));
      } else {
        resolve({ code, stdout, stderr });
      }
    });
  });
}

/**
 * Poll `GET /ready` (or `opts.path`) until HTTP `200`, returning parsed JSON body.
 * Fails immediately if `opts.proc` exits before becoming ready.
 *
 * @param {string} baseUrl
 * @param {number} [timeoutMs=15000]
 * @param {{ path?: string, intervalMs?: number, proc?: import('node:child_process').ChildProcess, getLogs?: () => string }} [opts={}]
 * @returns {Promise<any>}
 */
export async function waitForReady(baseUrl, timeoutMs = 15_000, opts = {}) {
  const endpoint = `${baseUrl.replace(/\/+$/, '')}${opts.path || '/ready'}`;
  const intervalMs = opts.intervalMs ?? 100;
  const signal = opts.signal;
  const deadline = Date.now() + timeoutMs;
  let lastError = 'no response yet';

  while (Date.now() < deadline) {
    if (signal?.aborted) {
      throw new Error(`Aborted while waiting for ${endpoint}.`);
    }
    if (opts.proc && (opts.proc.exitCode !== null || opts.proc.signalCode !== null)) {
      const logs = opts.getLogs ? `\n${opts.getLogs()}` : '';
      throw new Error(
        `Server exited early while waiting for ${endpoint} (code=${opts.proc.exitCode}, signal=${opts.proc.signalCode}).${logs}`,
      );
    }

    const remaining = Math.max(100, deadline - Date.now());
    const timeoutSig = AbortSignal.timeout(Math.min(2000, remaining));
    const fetchSig = signal ? AbortSignal.any([signal, timeoutSig]) : timeoutSig;
    try {
      const res = await fetch(endpoint, {
        method: 'GET',
        headers: { 'accept-encoding': 'identity' },
        signal: fetchSig,
      });
      const text = await res.text();
      if (res.status === 200) {
        try {
          return JSON.parse(text);
        } catch {
          return text;
        }
      }
      lastError = `HTTP ${res.status}: ${text.slice(0, 300)}`;
    } catch (err) {
      if (signal?.aborted) {
        throw new Error(`Aborted while waiting for ${endpoint}.`);
      }
      lastError = err?.message || String(err);
    }

    const waitLeft = deadline - Date.now();
    if (waitLeft > 0) {
      if (signal) {
        await new Promise((resolve) => {
          if (signal.aborted) {
            resolve();
            return;
          }
          const onAbort = () => {
            clearTimeout(timer);
            resolve();
          };
          const timer = setTimeout(() => {
            signal.removeEventListener('abort', onAbort);
            resolve();
          }, Math.min(intervalMs, waitLeft));
          signal.addEventListener('abort', onAbort, { once: true });
        });
      } else {
        await sleep(Math.min(intervalMs, waitLeft));
      }
    }
  }

  const logs = opts.getLogs ? `\n${opts.getLogs()}` : '';
  throw new Error(`Timed out after ${timeoutMs}ms waiting for ${endpoint} (last: ${lastError}).${logs}`);
}

async function terminateProcess(proc, graceMs = 5000) {
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) {
    return;
  }

  await new Promise((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(sigkillTimer);
      clearTimeout(hardTimer);
      resolve();
    };

    proc.once('close', finish);
    proc.once('exit', finish);

    try {
      proc.kill('SIGTERM');
    } catch {
      finish();
      return;
    }

    const sigkillTimer = setTimeout(() => {
      if (proc.exitCode === null && proc.signalCode === null) {
        try {
          proc.kill('SIGKILL');
        } catch {
          finish();
        }
      }
    }, graceMs);
    sigkillTimer.unref();

    const hardTimer = setTimeout(finish, graceMs + 3000);
    hardTimer.unref();
  });
}

/**
 * Spawn a fully isolated ephemeral server instance with its own `0o700` temp directory,
 * SQLite WAL database, vault directory, ECDSA P-256 SAN TLS certificate, CSPRNG secrets,
 * `e2e-env.json` (`0o600`), seed execution, and idempotent `stop()` teardown.
 *
 * @param {object} [options={}]
 * @returns {Promise<{
 *   env: object,
 *   envFile: string,
 *   proc: import('node:child_process').ChildProcess,
 *   stdout: string,
 *   stderr: string,
 *   stop: () => Promise<void>
 * }>}
 */
export async function spawnIsolatedServer(options = {}) {
  const tempDir = await mkdtemp(path.join(os.tmpdir(), options.prefix || 'sls-e2e-'));
  await chmod(tempDir, 0o700);

  let proc = null;
  let seedProc = null;
  let stopRequested = false;
  let stopPromise = null;

  const internalAc = new AbortController();
  const onExternalAbort = () => {
    if (!internalAc.signal.aborted) {
      internalAc.abort(options.signal?.reason || new Error('Server boot aborted.'));
    }
  };
  if (options.signal) {
    if (options.signal.aborted) {
      onExternalAbort();
    } else {
      options.signal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  const assertNotAborted = () => {
    if (stopRequested || internalAc.signal.aborted) {
      throw new Error('Isolated server boot aborted.');
    }
  };

  const stop = () => {
    stopRequested = true;
    if (!internalAc.signal.aborted) {
      internalAc.abort(new Error('Isolated server stop requested.'));
    }
    if (stopPromise) return stopPromise;
    stopPromise = (async () => {
      try {
        if (seedProc) {
          await terminateProcess(seedProc, Math.min(options.shutdownGraceMs ?? 5000, 2000));
        }
        if (proc) {
          await terminateProcess(proc, options.shutdownGraceMs ?? 5000);
        }
      } finally {
        if (options.signal) {
          options.signal.removeEventListener('abort', onExternalAbort);
        }
        if (!options.keepTempDir) {
          await rm(tempDir, { recursive: true, force: true });
        }
      }
    })();
    return stopPromise;
  };

  // Expose stop handle immediately after tempDir creation so signal handlers can tear down mid-boot
  if (typeof options.onStopHandle === 'function') {
    options.onStopHandle(stop);
  }

  try {
    assertNotAborted();

    const httpHost = options.httpHost || '127.0.0.1';
    const tlsHost = options.tlsHost || '127.0.0.1';
    const httpPort = options.httpPort ?? (await getFreePort(httpHost));
    const tlsPort = options.tlsPort ?? (await getFreePort(tlsHost));
    const webhookAllowPort = options.webhookAllowPort ?? (await getFreePort('127.0.0.1'));
    assertNotAborted();

    const dbPath = path.join(tempDir, 'license.db');
    const vaultDir = path.join(tempDir, 'vault');
    const certsDir = path.join(tempDir, 'certs');
    await mkdir(vaultDir, { recursive: true, mode: 0o700 });
    await chmod(vaultDir, 0o700);
    assertNotAborted();

    const { certPath, keyPath, spkiSha256 } = generateSelfSignedCert(
      certsDir,
      options.cn || 'localhost',
    );
    assertNotAborted();

    const customEnv = options.env || {};
    const masterKek =
      typeof customEnv.MASTER_KEK === 'string'
        ? customEnv.MASTER_KEK
        : randomBytes(32).toString('hex');
    const keyPepper =
      typeof customEnv.KEY_PEPPER === 'string'
        ? customEnv.KEY_PEPPER
        : randomBytes(32).toString('hex');
    const tokenPepper =
      typeof customEnv.TOKEN_PEPPER === 'string'
        ? customEnv.TOKEN_PEPPER
        : randomBytes(32).toString('hex');
    const metricsToken =
      typeof customEnv.METRICS_TOKEN === 'string'
        ? customEnv.METRICS_TOKEN
        : randomBytes(32).toString('hex');

    const admin = {
      username: options.adminUsername || 'admin',
      email: options.adminEmail || 'admin@localhost',
      password: options.adminPassword || generateStrongAdminPassword(),
    };

    const envInfo = {
      baseUrl: `http://${httpHost}:${httpPort}`,
      httpHost,
      httpPort,
      tlsHost,
      tlsPort,
      certPath,
      keyPath,
      spkiSha256,
      dbPath,
      vaultDir,
      tempDir,
      metricsToken,
      masterKek,
      keyPepper,
      tokenPepper,
      webhookAllowPort,
      admin,
    };

    const envFile = path.join(tempDir, 'e2e-env.json');
    await writeFile(envFile, `${JSON.stringify(envInfo, null, 2)}\n`, { mode: 0o600 });
    await chmod(envFile, 0o600);
    assertNotAborted();

    if (!options.skipSeed) {
      const seedEnv = {
        NODE_ENV: customEnv.NODE_ENV ?? 'test',
        DB_DIALECT: 'sqlite',
        DB_PATH: dbPath,
        MASTER_KEK: masterKek,
        KEY_PEPPER: keyPepper,
        TOKEN_PEPPER: tokenPepper,
        ADMIN_BOOTSTRAP_USERNAME: admin.username,
        ADMIN_BOOTSTRAP_EMAIL: admin.email,
        ADMIN_BOOTSTRAP_PASSWORD: admin.password,
        SEED_DEMO_DATA: options.seedDemoData ? 'true' : 'false',
        ...(options.seedEnv || {}),
      };
      const seedRes = await runSeed(seedEnv, {
        signal: internalAc.signal,
        onChild: (child) => {
          seedProc = child;
        },
      });
      assertNotAborted();
      if (seedRes.code !== 0) {
        throw new Error(
          `Seed script failed (exit ${seedRes.code}).\nSTDOUT:\n${seedRes.stdout}\nSTDERR:\n${seedRes.stderr}`,
        );
      }
    }

    const baseServerEnv = {
      NODE_ENV: 'test',
      SERVER_MODE: 'combined',
      HTTP_HOST: httpHost,
      HTTP_PORT: String(httpPort),
      TLS_ENABLED: 'true',
      TLS_HOST: tlsHost,
      TLS_PORT: String(tlsPort),
      TLS_CERT_PATH: certPath,
      TLS_KEY_PATH: keyPath,
      DB_DIALECT: 'sqlite',
      DB_PATH: dbPath,
      VAULT_DIR: vaultDir,
      STATIC_DIR: path.join(REPO_ROOT, 'admin-panel', 'dist'),
      CORS_ORIGINS: `http://127.0.0.1:${httpPort},http://localhost:${httpPort}`,
      COOKIE_SECURE: 'false',
      TRUST_PROXY: 'false',
      CLOCK_SKEW_MS: '300000',
      RATE_LIMIT_ENABLED: 'true',
      RATE_LIMIT_GLOBAL_RPM: '100000',
      RATE_LIMIT_VALIDATE_RPM: '100000',
      RATE_LIMIT_AUTH_RPM: '10000',
      METRICS_TOKEN: metricsToken,
      MASTER_KEK: masterKek,
      KEY_PEPPER: keyPepper,
      TOKEN_PEPPER: tokenPepper,
    };

    if (options.disableWebhookAllowPort) {
      baseServerEnv.WEBHOOK_TEST_ALLOW_PORT = undefined;
    } else {
      baseServerEnv.WEBHOOK_TEST_ALLOW_PORT = String(webhookAllowPort);
    }

    const finalServerEnv = mergeEnv(process.env, { ...baseServerEnv, ...customEnv });
    if (
      options.disableWebhookAllowPort ||
      (Object.prototype.hasOwnProperty.call(customEnv, 'WEBHOOK_TEST_ALLOW_PORT') &&
        (customEnv.WEBHOOK_TEST_ALLOW_PORT === undefined ||
          customEnv.WEBHOOK_TEST_ALLOW_PORT === null ||
          customEnv.WEBHOOK_TEST_ALLOW_PORT === ''))
    ) {
      delete finalServerEnv.WEBHOOK_TEST_ALLOW_PORT;
    }

    assertNotAborted();
    proc = spawn(process.execPath, [SERVER_ENTRY_PATH], {
      cwd: REPO_ROOT,
      env: finalServerEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stdoutBuf = '';
    let stderrBuf = '';
    proc.stdout.setEncoding('utf8');
    proc.stderr.setEncoding('utf8');
    proc.stdout.on('data', (chunk) => {
      stdoutBuf = appendBounded(stdoutBuf, chunk);
    });
    proc.stderr.on('data', (chunk) => {
      stderrBuf = appendBounded(stderrBuf, chunk);
    });

    const getLogs = () =>
      `--- server stdout ---\n${stdoutBuf.slice(-4000)}\n--- server stderr ---\n${stderrBuf.slice(-4000)}`;

    if (options.expectExitNonZero) {
      const waitMs = options.readyTimeoutMs ?? 8000;
      const result = await new Promise((resolve) => {
        const onAbort = () => {
          clearTimeout(timer);
          resolve({ aborted: true });
        };
        const timer = setTimeout(() => {
          internalAc.signal.removeEventListener('abort', onAbort);
          resolve({ timedOut: true });
        }, waitMs);
        timer.unref();
        internalAc.signal.addEventListener('abort', onAbort, { once: true });
        proc.once('close', (code, signal) => {
          clearTimeout(timer);
          internalAc.signal.removeEventListener('abort', onAbort);
          resolve({ timedOut: false, code, signal });
        });
      });
      if (result.aborted) {
        assertNotAborted();
      }
      if (result.timedOut) {
        throw new Error(`Expected server to exit non-zero within ${waitMs}ms, but it stayed running.\n${getLogs()}`);
      }
      if (result.code === 0) {
        throw new Error(`Expected server to exit non-zero, but it exited with code 0.\n${getLogs()}`);
      }
    } else if (options.waitForHealthOnly) {
      await waitForReady(envInfo.baseUrl, options.readyTimeoutMs ?? 15_000, {
        path: '/health',
        proc,
        getLogs,
        signal: internalAc.signal,
      });
    } else if (!options.noWait) {
      await waitForReady(envInfo.baseUrl, options.readyTimeoutMs ?? 15_000, {
        path: '/ready',
        proc,
        getLogs,
        signal: internalAc.signal,
      });
    }

    assertNotAborted();
    if (options.signal) {
      options.signal.removeEventListener('abort', onExternalAbort);
    }

    return {
      env: envInfo,
      envFile,
      proc,
      get stdout() {
        return stdoutBuf;
      },
      get stderr() {
        return stderrBuf;
      },
      stop,
    };
  } catch (err) {
    await stop();
    throw err;
  }
}

/**
 * Execute `node server/dist/index.js` expecting a quick non-zero exit (e.g. production
 * fail-closed secret checks). Strips ambient `MASTER_KEK`, `KEY_PEPPER`, `TOKEN_PEPPER`,
 * and `WEBHOOK_TEST_ALLOW_PORT` unless explicitly provided in `envOverrides`, and
 * guarantees process termination before returning.
 *
 * @param {Record<string, string|number|boolean|undefined|null>} [envOverrides={}]
 * @param {number} [timeoutMs=8000]
 * @returns {Promise<{ code: number|null, signal: NodeJS.Signals|null, stdout: string, stderr: string, timedOut: boolean }>}
 */
export function runServerBootAttempt(envOverrides = {}, timeoutMs = 8000) {
  const sanitizedBase = { ...process.env };
  delete sanitizedBase.MASTER_KEK;
  delete sanitizedBase.KEY_PEPPER;
  delete sanitizedBase.TOKEN_PEPPER;
  delete sanitizedBase.WEBHOOK_TEST_ALLOW_PORT;

  const childEnv = mergeEnv(sanitizedBase, envOverrides);

  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SERVER_ENTRY_PATH], {
      cwd: REPO_ROOT,
      env: childEnv,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let killEscalation = null;

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout = appendBounded(stdout, chunk);
    });
    child.stderr.on('data', (chunk) => {
      stderr = appendBounded(stderr, chunk);
    });

    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill('SIGTERM');
      } catch {
        // ignore
      }
      killEscalation = setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) {
          try {
            child.kill('SIGKILL');
          } catch {
            // ignore
          }
        }
      }, 500);
      killEscalation.unref();
    }, timeoutMs);
    timer.unref();

    child.once('error', (err) => {
      clearTimeout(timer);
      if (killEscalation) clearTimeout(killEscalation);
      reject(err);
    });

    child.once('close', (code, signal) => {
      clearTimeout(timer);
      if (killEscalation) clearTimeout(killEscalation);
      resolve({ code, signal, stdout, stderr, timedOut });
    });
  });
}
