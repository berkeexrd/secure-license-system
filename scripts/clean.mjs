#!/usr/bin/env node
/**
 * Safe build/artifact cleaner for Secure License System v2.0.
 * Strictly enforces repository-root containment and NEVER touches .git, .agents,
 * node_modules, source directories, or .env files.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');

const PROTECTED_ROOTS = new Set([
  '.git',
  '.agents',
  'node_modules',
  'packages',
  'server',
  'admin-panel',
  'sdk',
  'client',
  'database',
  'scripts',
  'docs',
  'tests',
]);

function printHelp() {
  process.stdout.write(
    [
      'Usage: node scripts/clean.mjs [options]',
      '',
      'Options:',
      '  --dry-run   Print paths that would be deleted without removing anything',
      '  --logs      Also remove ./logs',
      '  --data      Also remove ./data and ./backups (requires --yes)',
      '  --all       Remove build artifacts, logs, and data/backups (requires --yes)',
      '  --yes       Confirm destructive removal of --data / --all',
      '  --help      Show this help message',
      '',
    ].join('\n'),
  );
}

function assertSafeTarget(relPath) {
  const resolved = path.resolve(REPO_ROOT, relPath);
  if (!resolved.startsWith(REPO_ROOT + path.sep)) {
    throw new Error(`Refusing to remove path outside repo root: ${relPath}`);
  }
  const relNormalized = path.relative(REPO_ROOT, resolved);
  if (
    !relNormalized ||
    relNormalized === '.' ||
    relNormalized.startsWith('..') ||
    PROTECTED_ROOTS.has(relNormalized) ||
    relNormalized.startsWith('.env') ||
    relNormalized.startsWith('.agents') ||
    relNormalized.startsWith('.git')
  ) {
    throw new Error(`Refusing to remove protected path: ${relNormalized}`);
  }
  return resolved;
}

function main() {
  const { values } = parseArgs({
    options: {
      'dry-run': { type: 'boolean', default: false },
      logs: { type: 'boolean', default: false },
      data: { type: 'boolean', default: false },
      all: { type: 'boolean', default: false },
      yes: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
  });

  if (values.help) {
    printHelp();
    return;
  }

  const removeData = Boolean(values.data || values.all);
  const removeLogs = Boolean(values.logs || values.all);
  const dryRun = Boolean(values['dry-run']);

  if (removeData && !values.yes && !dryRun) {
    throw new Error('Destructive flags --data / --all require --yes (or use --dry-run).');
  }

  const targets = [
    'packages/core/dist',
    'packages/core/tsconfig.tsbuildinfo',
    'server/dist',
    'server/tsconfig.tsbuildinfo',
    'sdk/node/dist',
    'sdk/node/tsconfig.tsbuildinfo',
    'admin-panel/dist',
    'client/build',
    'coverage',
  ];

  if (removeLogs) {
    targets.push('logs');
  }
  if (removeData) {
    targets.push('data', 'backups');
  }

  let removedCount = 0;
  for (const rel of targets) {
    const abs = assertSafeTarget(rel);
    if (!fs.existsSync(abs)) continue;
    if (dryRun) {
      process.stdout.write(`[clean] (dry-run) would remove ${rel}\n`);
    } else {
      fs.rmSync(abs, { recursive: true, force: true });
      process.stdout.write(`[clean] removed ${rel}\n`);
    }
    removedCount++;
  }

  process.stdout.write(
    `[clean] ${dryRun ? 'Dry-run complete' : 'Clean complete'} (${removedCount} target(s)).\n`,
  );
}

try {
  main();
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[clean] ERROR: ${message}\n`);
  process.exit(1);
}
