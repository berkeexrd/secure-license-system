#!/usr/bin/env node
/**
 * Cross-platform CMake build & CTest runner for the C++17 SDK & CLI (`client/`).
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');
const ALLOWED_BUILD_TYPES = new Set(['Release', 'Debug', 'RelWithDebInfo', 'MinSizeRel']);

function printHelp() {
  process.stdout.write(
    [
      'Usage: node scripts/build-client.mjs [options]',
      '',
      'Options:',
      '  --build-type <type>   CMake build type: Release, Debug, RelWithDebInfo, MinSizeRel (default: Release)',
      '  --clean               Remove build directory before configuring',
      '  --test                Run CTest suite after building',
      '  --jobs <n>            Parallel compile jobs (default: CPU count)',
      '  --build-dir <path>    Custom build directory (default: client/build)',
      '  --generator <name>    Optional CMake generator (-G)',
      '  --help                Show this help message',
      '',
    ].join('\n'),
  );
}

function main() {
  const { values } = parseArgs({
    options: {
      'build-type': { type: 'string', default: 'Release' },
      clean: { type: 'boolean', default: false },
      test: { type: 'boolean', default: false },
      jobs: { type: 'string' },
      'build-dir': { type: 'string' },
      generator: { type: 'string' },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
  });

  if (values.help) {
    printHelp();
    return;
  }

  const clientDir = path.join(REPO_ROOT, 'client');
  const buildDir = values['build-dir']
    ? path.resolve(values['build-dir'])
    : path.join(clientDir, 'build');
  const buildType = values['build-type'];
  const jobs = values.jobs ? String(Number(values.jobs)) : String(Math.max(1, os.cpus().length));

  if (!ALLOWED_BUILD_TYPES.has(buildType)) {
    throw new Error(
      `Invalid --build-type "${buildType}". Allowed values: ${Array.from(ALLOWED_BUILD_TYPES).join(', ')}`,
    );
  }
  if (!/^\d+$/.test(jobs) || Number(jobs) < 1) {
    throw new Error(`Invalid --jobs "${values.jobs}"`);
  }

  if (values.clean && fs.existsSync(buildDir)) {
    process.stdout.write(`[build-client] Cleaning ${buildDir}...\n`);
    fs.rmSync(buildDir, { recursive: true, force: true });
  }

  const configureArgs = [
    '-S',
    clientDir,
    '-B',
    buildDir,
    `-DCMAKE_BUILD_TYPE=${buildType}`,
  ];
  if (values.generator) {
    configureArgs.push('-G', values.generator);
  }

  process.stdout.write(`[build-client] Configuring CMake (${buildType})...\n`);
  execFileSync('cmake', configureArgs, { cwd: REPO_ROOT, stdio: 'inherit' });

  const buildArgs = ['--build', buildDir, '--parallel', jobs];
  if (process.platform === 'win32') {
    buildArgs.push('--config', buildType);
  }

  process.stdout.write(`[build-client] Building C++17 liblicense_sdk + license_cli (${jobs} jobs)...\n`);
  execFileSync('cmake', buildArgs, { cwd: REPO_ROOT, stdio: 'inherit' });

  if (values.test) {
    const ctestArgs = ['--test-dir', buildDir, '--output-on-failure'];
    if (process.platform === 'win32') {
      ctestArgs.push('-C', buildType);
    }
    process.stdout.write('[build-client] Running CTest suite...\n');
    execFileSync('ctest', ctestArgs, { cwd: REPO_ROOT, stdio: 'inherit' });
  }

  const binName = process.platform === 'win32' ? 'license_cli.exe' : 'license_cli';
  const binPath = path.join(buildDir, binName);
  process.stdout.write(`[build-client] Built binary: ${binPath}\n`);
}

try {
  main();
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[build-client] ERROR: ${message}\n`);
  process.exit(1);
}
