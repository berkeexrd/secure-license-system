#!/usr/bin/env node
/**
 * Online encrypted SQLite WAL backup utility (`SLSBK1` + HKDF-SHA256 + AES-256-GCM).
 * Streams backup in O(1) RAM using @sls/core BackupService and sets mode 0600 on output.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');

function printHelp() {
  process.stdout.write(
    [
      'Usage: node scripts/backup-db.mjs [options]',
      '',
      'Options:',
      '  --db <path>        Source SQLite DB path (default: DB_PATH or ./data/license.db)',
      '  --out <path>       Output .slsbk file path or directory (default: ./backups)',
      '  --env-file <path>  Optional .env file to load (default: ./.env then ./server/.env)',
      '  --json             Emit JSON metadata summary to stdout',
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
      db: { type: 'string' },
      out: { type: 'string' },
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

  const env = { ...process.env };
  if (values['env-file']) {
    loadEnvFileNonOverriding(path.resolve(values['env-file']), env);
  } else {
    loadEnvFileNonOverriding(path.join(REPO_ROOT, '.env'), env);
    loadEnvFileNonOverriding(path.join(REPO_ROOT, 'server', '.env'), env);
  }

  const dbPath = values.db
    ? path.resolve(values.db)
    : path.resolve(REPO_ROOT, env.DB_PATH ?? './data/license.db');
  if (!fs.existsSync(dbPath)) {
    throw new Error(`Source SQLite database does not exist: ${dbPath}`);
  }
  env.DB_PATH = dbPath;

  const coreEntry = path.join(REPO_ROOT, 'packages', 'core', 'dist', 'index.js');
  if (!fs.existsSync(coreEntry)) {
    throw new Error(`Compiled @sls/core not found at ${coreEntry}. Run \`npm run build\` first.`);
  }
  const core = await import(pathToFileURL(coreEntry).href);
  const config = core.loadConfig(env);

  const outArg = values.out
    ? path.resolve(values.out)
    : path.join(REPO_ROOT, 'backups');
  const isExplicitFile = outArg.endsWith('.slsbk');
  const outputDir = isExplicitFile ? path.dirname(outArg) : outArg;
  fs.mkdirSync(outputDir, { recursive: true, mode: 0o700 });

  const db = core.openDatabase(dbPath, { readonly: true, autoMigrate: false });
  try {
    const backupService = new core.BackupService({
      db,
      masterKek: config.masterKekBuf,
    });

    const result = await backupService.createEncryptedBackup({ outputDir });
    let finalPath = result.encryptedPath;
    if (isExplicitFile && path.resolve(finalPath) !== path.resolve(outArg)) {
      fs.renameSync(finalPath, outArg);
      finalPath = outArg;
    }
    try {
      fs.chmodSync(finalPath, 0o600);
    } catch {
      // ignore on non-POSIX
    }

    const summary = {
      ok: true,
      dbPath,
      backupPath: finalPath,
      sizeBytes: result.sizeBytes,
      sha256: result.sha256,
      createdAt: result.createdAt,
    };

    if (values.json) {
      process.stdout.write(`${JSON.stringify(summary)}\n`);
    } else {
      process.stdout.write(
        `[backup-db] Created encrypted backup: ${finalPath} (${result.sizeBytes} bytes, sha256=${result.sha256})\n`,
      );
    }
  } finally {
    core.closeDatabase(db);
  }
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[backup-db] ERROR: ${message}\n`);
  process.exit(1);
});
