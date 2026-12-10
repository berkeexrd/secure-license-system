#!/usr/bin/env node
/**
 * Cross-platform setup bootstrap for Secure License System v2.0.
 * Verifies Node >= 22, creates runtime directories, copies server/env.example -> .env (0600),
 * generates dev TLS certs via scripts/generate-certs.mjs, builds workspaces & SDKs, and seeds DB.
 */
import { execFileSync } from 'node:child_process';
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
      'Usage: node scripts/setup.mjs [options]',
      '',
      'Options:',
      '  --install          Run `npm install` at workspace root',
      '  --skip-build       Skip TypeScript/SDK build steps',
      '  --skip-seed        Skip database seed bootstrap',
      '  --skip-certs       Skip TLS certificate generation',
      '  --build-client     Also build the C++17 SDK & CLI via scripts/build-client.mjs',
      '  --demo-data        Seed future-dated demo product/policy/variables (SEED_DEMO_DATA=true)',
      '  --help             Show this help message',
      '',
    ].join('\n'),
  );
}

function checkNodeVersion() {
  const major = Number(process.versions.node.split('.')[0]);
  if (!Number.isFinite(major) || major < 22) {
    throw new Error(`Node.js >= 22.0.0 is required (found v${process.versions.node})`);
  }
}

function runCmd(cmd, args, opts = {}) {
  execFileSync(cmd, args, {
    cwd: opts.cwd ?? REPO_ROOT,
    stdio: 'inherit',
    env: opts.env ?? process.env,
  });
}

function adminPanelHasBuildScript() {
  const pkgPath = path.join(REPO_ROOT, 'admin-panel', 'package.json');
  if (!fs.existsSync(pkgPath)) return false;
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    return Boolean(pkg?.scripts?.build);
  } catch {
    return false;
  }
}

function ensureDirectories() {
  for (const rel of ['data', 'data/vault', 'logs', 'certificates', 'backups']) {
    const full = path.join(REPO_ROOT, rel);
    fs.mkdirSync(full, { recursive: true, mode: 0o750 });
  }
}

function ensureEnvFile() {
  const envTarget = path.join(REPO_ROOT, '.env');
  const envExample = path.join(REPO_ROOT, 'server', 'env.example');
  if (!fs.existsSync(envTarget) && fs.existsSync(envExample)) {
    fs.copyFileSync(envExample, envTarget);
    try {
      fs.chmodSync(envTarget, 0o600);
    } catch {
      // ignore chmod on Windows
    }
    process.stdout.write('[setup] Created .env from server/env.example (mode 0600)\n');
  } else if (fs.existsSync(envTarget)) {
    process.stdout.write('[setup] Preserving existing .env\n');
  }
}

function main() {
  const { values } = parseArgs({
    options: {
      install: { type: 'boolean', default: false },
      'skip-build': { type: 'boolean', default: false },
      'skip-seed': { type: 'boolean', default: false },
      'skip-certs': { type: 'boolean', default: false },
      'build-client': { type: 'boolean', default: false },
      'demo-data': { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
  });

  if (values.help) {
    printHelp();
    return;
  }

  checkNodeVersion();
  process.stdout.write(`[setup] Secure License System v2.0 setup (Node v${process.versions.node})\n`);

  ensureDirectories();
  ensureEnvFile();

  if (values.install) {
    process.stdout.write('[setup] Installing workspace dependencies...\n');
    runCmd(NPM_CMD, ['install']);
  }

  if (!values['skip-certs']) {
    process.stdout.write('[setup] Ensuring TLS certificates via scripts/generate-certs.mjs...\n');
    runCmd(process.execPath, [
      path.join(SCRIPT_DIR, 'generate-certs.mjs'),
      '--out',
      path.join(REPO_ROOT, 'certificates'),
      '--cn',
      'localhost',
    ]);
  }

  if (!values['skip-build']) {
    process.stdout.write('[setup] Building core & server workspaces...\n');
    runCmd(NPM_CMD, ['run', 'build']);

    const sdkTsconfig = path.join(REPO_ROOT, 'sdk', 'node', 'tsconfig.json');
    if (fs.existsSync(sdkTsconfig)) {
      process.stdout.write('[setup] Building zero-dependency Node/TS SDK (sdk/node)...\n');
      runCmd(NPM_CMD, ['exec', '--', 'tsc', '-p', sdkTsconfig]);
    }

    if (adminPanelHasBuildScript()) {
      process.stdout.write('[setup] Building Admin Console frontend (admin-panel)...\n');
      runCmd(NPM_CMD, ['run', 'build'], { cwd: path.join(REPO_ROOT, 'admin-panel') });
    } else {
      process.stdout.write('[setup] Skipping admin-panel build (no Vite build script detected yet)\n');
    }
  }

  if (!values['skip-seed']) {
    const seedEntry = path.join(REPO_ROOT, 'packages', 'core', 'dist', 'db', 'seed.js');
    if (!fs.existsSync(seedEntry)) {
      throw new Error(`Seed entry not found at ${seedEntry}. Run without --skip-build first.`);
    }
    process.stdout.write('[setup] Bootstrapping SQLite database & admin account...\n');
    runCmd(process.execPath, [seedEntry], {
      env: {
        ...process.env,
        ...(values['demo-data'] ? { SEED_DEMO_DATA: 'true' } : {}),
      },
    });
  }

  if (values['build-client']) {
    process.stdout.write('[setup] Building C++17 SDK & CLI...\n');
    runCmd(process.execPath, [path.join(SCRIPT_DIR, 'build-client.mjs'), '--test']);
  }

  process.stdout.write('[setup] Setup complete. Run `node scripts/start-all.mjs` to start the unified server.\n');
}

try {
  main();
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[setup] ERROR: ${message}\n`);
  process.exit(1);
}
