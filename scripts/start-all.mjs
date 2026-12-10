#!/usr/bin/env node
/**
 * Starts the unified Secure License System v2.0 server (Fastify 5 HTTP + TLS 1.3 Protocol v2 socket).
 * Loads .env / server/.env without overwriting existing process.env, auto-generates dev TLS certs
 * if missing in non-production, polls GET /ready, prints accurate endpoints, and forwards signals.
 */
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const NPM_CMD = process.platform === 'win32' ? 'npm.cmd' : 'npm';

function printHelp() {
  process.stdout.write(
    [
      'Usage: node scripts/start-all.mjs [options]',
      '',
      'Options:',
      '  --env-file <path>  Optional .env file to load (default: ./.env then ./server/.env)',
      '  --dev              Also start Vite dev server if admin-panel uses Vite',
      '  --help             Show this help message',
      '',
    ].join('\n'),
  );
}

function loadEnvFileNonOverriding(filePath, targetEnv) {
  if (!fs.existsSync(filePath)) return;
  const content = fs.readFileSync(filePath, 'utf8');
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    if (targetEnv[key] !== undefined && targetEnv[key] !== '') continue;
    let val = line.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    }
    targetEnv[key] = val;
  }
}

function computeCertSpkiSha256(certPath) {
  try {
    const x509 = new crypto.X509Certificate(fs.readFileSync(certPath));
    const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
    return crypto.createHash('sha256').update(spkiDer).digest('hex');
  } catch {
    return null;
  }
}

function adminPanelUsesVite() {
  const pkgPath = path.join(REPO_ROOT, 'admin-panel', 'package.json');
  if (!fs.existsSync(pkgPath)) return false;
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
    return Boolean(deps.vite && pkg?.scripts?.dev);
  } catch {
    return false;
  }
}

async function pollReady(httpHost, httpPort, timeoutMs) {
  const probeHost = httpHost === '0.0.0.0' || httpHost === '::' ? '127.0.0.1' : httpHost;
  const url = `http://${probeHost}:${httpPort}/ready`;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(url);
      if (resp.ok) {
        return await resp.json();
      }
    } catch {
      // wait and retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  return null;
}

async function main() {
  const { values } = parseArgs({
    options: {
      'env-file': { type: 'string' },
      dev: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
  });

  if (values.help) {
    printHelp();
    return;
  }

  const serverEntry = path.join(REPO_ROOT, 'server', 'dist', 'index.js');
  if (!fs.existsSync(serverEntry)) {
    throw new Error(
      `Compiled server not found at ${serverEntry}. Run \`npm run build\` (or \`node scripts/setup.mjs\`) first.`,
    );
  }

  const childEnv = { ...process.env };
  if (values['env-file']) {
    loadEnvFileNonOverriding(path.resolve(values['env-file']), childEnv);
  } else {
    loadEnvFileNonOverriding(path.join(REPO_ROOT, '.env'), childEnv);
    loadEnvFileNonOverriding(path.join(REPO_ROOT, 'server', '.env'), childEnv);
  }

  const nodeEnv = childEnv.NODE_ENV || 'development';
  const httpHost = childEnv.HTTP_HOST || '127.0.0.1';
  const httpPort = childEnv.HTTP_PORT || '3000';
  const tlsEnabled = (childEnv.TLS_ENABLED ?? 'true').toLowerCase() !== 'false';
  const tlsHost = childEnv.TLS_HOST || '127.0.0.1';
  const tlsPort = childEnv.TLS_PORT || '8443';
  const certPath = path.resolve(REPO_ROOT, childEnv.TLS_CERT_PATH || './certificates/server.crt');
  const keyPath = path.resolve(REPO_ROOT, childEnv.TLS_KEY_PATH || './certificates/server.key');

  if (tlsEnabled && nodeEnv !== 'production' && (!fs.existsSync(certPath) || !fs.existsSync(keyPath))) {
    process.stdout.write('[start-all] Dev TLS certificates missing — generating via scripts/generate-certs.mjs...\n');
    execFileSync(
      process.execPath,
      [path.join(SCRIPT_DIR, 'generate-certs.mjs'), '--out', path.dirname(certPath), '--cn', 'localhost'],
      { cwd: REPO_ROOT, stdio: 'inherit' },
    );
  }

  const children = [];
  const serverProc = spawn(process.execPath, [serverEntry], {
    cwd: REPO_ROOT,
    env: childEnv,
    stdio: 'inherit',
  });
  children.push(serverProc);

  let viteProc = null;
  if (values.dev) {
    if (adminPanelUsesVite()) {
      viteProc = spawn(NPM_CMD, ['run', 'dev'], {
        cwd: path.join(REPO_ROOT, 'admin-panel'),
        env: childEnv,
        stdio: 'inherit',
      });
      children.push(viteProc);
    } else {
      process.stdout.write('[start-all] --dev requested, but admin-panel does not have a Vite dev script yet.\n');
    }
  }

  const shutdown = (signal) => {
    for (const child of children) {
      if (child && !child.killed) {
        child.kill(signal);
      }
    }
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));

  const serverExitPromise = new Promise((resolve) => {
    serverProc.once('exit', (code, signal) => resolve({ code, signal }));
  });

  if ((childEnv.SERVER_MODE || 'combined') !== 'socket') {
    const ready = await Promise.race([
      pollReady(httpHost, httpPort, 15_000),
      serverExitPromise.then(() => null),
    ]);
    if (ready) {
      const spki = tlsEnabled && fs.existsSync(certPath) ? computeCertSpkiSha256(certPath) : null;
      const lines = [
        '',
        '==============================================================',
        '  Secure License System v2.0 — Unified Server Ready',
        '==============================================================',
        `  HTTP API:      http://${httpHost}:${httpPort}/api/v1`,
        `  Admin Console: http://${httpHost}:${httpPort}/`,
        `  JWKS:          http://${httpHost}:${httpPort}/.well-known/jwks.json`,
        `  Readiness:     http://${httpHost}:${httpPort}/ready`,
        ...(tlsEnabled ? [`  TLS Socket v2: tls://${tlsHost}:${tlsPort}`] : []),
        ...(spki ? [`  SPKI Pin:      ${spki}`] : []),
        '==============================================================',
        '',
      ];
      process.stdout.write(`${lines.join('\n')}\n`);
    }
  }

  const { code } = await serverExitPromise;
  if (viteProc && !viteProc.killed) viteProc.kill('SIGTERM');
  process.exit(code ?? 0);
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[start-all] ERROR: ${message}\n`);
  process.exit(1);
});
