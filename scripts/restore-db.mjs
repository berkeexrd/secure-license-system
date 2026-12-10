#!/usr/bin/env node
/**
 * Decrypts, authenticates, verifies integrity (`PRAGMA integrity_check` + core schema tables),
 * and atomically restores an encrypted `.slsbk` SQLite backup (unlinking stale `-wal`/`-shm`).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const REQUIRED_TABLES = ['products', 'policies', 'licenses', 'signing_keys', 'audit_logs'];

function printHelp() {
  process.stdout.write(
    [
      'Usage: node scripts/restore-db.mjs --in <backup.slsbk> [options]',
      '',
      'Options:',
      '  --in <path>        Encrypted .slsbk backup file path (required)',
      '  --db <path>        Destination SQLite DB path (default: DB_PATH or ./data/license.db)',
      '  --verify-only      Decrypt to temp file and verify SQLite integrity without overwriting target',
      '  --force            Allow overwriting an existing destination database file',
      '  --env-file <path>  Optional .env file to load (default: ./.env then ./server/.env)',
      '  --json             Emit JSON summary to stdout',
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

async function main() {
  const { values } = parseArgs({
    options: {
      in: { type: 'string' },
      db: { type: 'string' },
      'verify-only': { type: 'boolean', default: false },
      force: { type: 'boolean', default: false },
      'env-file': { type: 'string' },
      json: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
  });

  if (values.help) {
    printHelp();
    return;
  }

  if (!values.in) {
    throw new Error('--in <backup.slsbk> is required');
  }

  const backupPath = path.resolve(values.in);
  if (!fs.existsSync(backupPath)) {
    throw new Error(`Backup file not found: ${backupPath}`);
  }

  const env = { ...process.env };
  if (values['env-file']) {
    loadEnvFileNonOverriding(path.resolve(values['env-file']), env);
  } else {
    loadEnvFileNonOverriding(path.join(REPO_ROOT, '.env'), env);
    loadEnvFileNonOverriding(path.join(REPO_ROOT, 'server', '.env'), env);
  }

  const explicitDb = values.db ?? env.DB_PATH;
  const dbPath = values.db
    ? path.resolve(values.db)
    : path.resolve(REPO_ROOT, env.DB_PATH ?? './data/license.db');
  const verifyOnly = Boolean(values['verify-only']);
  if (!verifyOnly && fs.existsSync(dbPath) && !values.force) {
    throw new Error(
      `Destination DB already exists at ${dbPath}. Pass --force to overwrite or --verify-only to validate.`,
    );
  }

  let verifyTmpDir = null;
  if (verifyOnly) {
    verifyTmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-verify-'));
    try {
      fs.chmodSync(verifyTmpDir, 0o700);
    } catch {
      // ignore on non-POSIX
    }
  }

  let core;
  let config;
  try {
    // If MASTER_KEK is unset, resolve co-located .dev-secrets.json from --db dir or --in dir
    // rather than creating a useless brand-new random KEK in ./data/
    if (!env.MASTER_KEK) {
      const candidateDirs = [
        ...(explicitDb ? [path.dirname(dbPath)] : []),
        path.dirname(backupPath),
        path.dirname(dbPath),
      ];
      const foundDir = candidateDirs.find((dir) =>
        fs.existsSync(path.join(dir, '.dev-secrets.json')),
      );
      if (foundDir) {
        env.DB_PATH = path.join(foundDir, path.basename(dbPath));
      } else {
        throw new Error(
          'MASTER_KEK is not set and no .dev-secrets.json was found alongside --db or --in. Set MASTER_KEK or pass --db / --env-file.',
        );
      }
    } else {
      env.DB_PATH = verifyTmpDir ? path.join(verifyTmpDir, 'verify.db') : dbPath;
    }

    const coreEntry = path.join(REPO_ROOT, 'packages', 'core', 'dist', 'index.js');
    if (!fs.existsSync(coreEntry)) {
      throw new Error(
        `Compiled @sls/core not found at ${coreEntry}. Run \`npm run build\` first.`,
      );
    }
    core = await import(pathToFileURL(coreEntry).href);
    config = core.loadConfig(env);
  } catch (err) {
    if (verifyTmpDir) {
      fs.rmSync(verifyTmpDir, { recursive: true, force: true });
    }
    throw err;
  }

  const destDir = verifyTmpDir ?? path.dirname(dbPath);
  if (!verifyTmpDir) {
    fs.mkdirSync(destDir, { recursive: true, mode: 0o700 });
  }
  const tmpPlainPath = path.join(
    destDir,
    `.sls-restore-${process.pid}-${crypto.randomBytes(6).toString('hex')}.db.tmp`,
  );

  const cleanupTmpSidecars = () => {
    for (const sidecar of [`${tmpPlainPath}-wal`, `${tmpPlainPath}-shm`]) {
      fs.rmSync(sidecar, { force: true });
    }
  };

  // Use a temporary in-memory handle solely to instantiate BackupService.decryptBackup()
  const memDb = core.openDatabase(':memory:', { autoMigrate: false });
  try {
    const backupService = new core.BackupService({
      db: memDb,
      masterKek: config.masterKekBuf,
    });
    const decrypted = await backupService.decryptBackup(
      backupPath,
      tmpPlainPath,
      config.masterKekBuf,
    );

    try {
      fs.chmodSync(tmpPlainPath, 0o600);
    } catch {
      // ignore on non-POSIX
    }

    // Verify PRAGMA integrity_check === 'ok' and presence of 5 core schema tables
    const checkDb = core.openDatabase(tmpPlainPath, { readonly: true, autoMigrate: false });
    let integrity = 'unknown';
    let missingTables = [];
    try {
      const row = checkDb.prepare('PRAGMA integrity_check').get();
      integrity = row?.integrity_check ?? 'failed';
      const tables = checkDb
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .all()
        .map((r) => r.name);
      const tableSet = new Set(tables);
      missingTables = REQUIRED_TABLES.filter((t) => !tableSet.has(t));
    } finally {
      core.closeDatabase(checkDb);
      cleanupTmpSidecars();
    }

    if (integrity !== 'ok') {
      throw new Error(`Restored SQLite integrity_check failed: ${integrity}`);
    }
    if (missingTables.length > 0) {
      throw new Error(`Restored SQLite database missing core tables: ${missingTables.join(', ')}`);
    }

    if (verifyOnly) {
      fs.rmSync(tmpPlainPath, { force: true });
    } else {
      // CRITICAL: unlink stale WAL/SHM sidecars strictly BEFORE atomic rename into dbPath!
      for (const sidecar of [`${dbPath}-wal`, `${dbPath}-shm`]) {
        if (fs.existsSync(sidecar)) {
          fs.unlinkSync(sidecar);
        }
      }
      fs.renameSync(tmpPlainPath, dbPath);
      try {
        fs.chmodSync(dbPath, 0o600);
      } catch {
        // ignore on non-POSIX
      }
    }

    const summary = {
      ok: true,
      mode: verifyOnly ? 'verify-only' : 'restored',
      backupPath,
      dbPath: verifyOnly ? null : dbPath,
      decryptedBytes: decrypted.sizeBytes,
      integrityCheck: integrity,
      verifiedTables: REQUIRED_TABLES,
    };

    if (values.json) {
      process.stdout.write(`${JSON.stringify(summary)}\n`);
    } else if (verifyOnly) {
      process.stdout.write(
        `[restore-db] Verified backup OK (${decrypted.sizeBytes} bytes, integrity=${integrity})\n`,
      );
    } else {
      process.stdout.write(
        `[restore-db] Restored encrypted backup -> ${dbPath} (${decrypted.sizeBytes} bytes, integrity=${integrity})\n`,
      );
    }
  } catch (err) {
    fs.rmSync(tmpPlainPath, { force: true });
    cleanupTmpSidecars();
    throw err;
  } finally {
    cleanupTmpSidecars();
    if (verifyTmpDir) {
      fs.rmSync(verifyTmpDir, { recursive: true, force: true });
    }
    core.closeDatabase(memDb);
  }
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[restore-db] ERROR: ${message}\n`);
  process.exit(1);
});
