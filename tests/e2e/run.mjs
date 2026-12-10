#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { rm } from 'node:fs/promises';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';
import { REPO_ROOT } from './lib/env.mjs';
import { spawnIsolatedServer } from './lib/server.mjs';
import { discoverTierFiles, extractTestsFromSource, runSelfCheck } from './self-check.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const REQUIRED_BUILD_ARTIFACTS = [
  path.join(REPO_ROOT, 'packages', 'core', 'dist', 'db', 'seed.js'),
  path.join(REPO_ROOT, 'server', 'dist', 'index.js'),
];

function printHelp() {
  process.stdout.write(
    [
      'Usage: node tests/e2e/run.mjs [options]',
      '',
      'Options:',
      '  --tier <harness|1|2|3|4|all>   Tier selection (default: all)',
      '  --filter <regex>               Filter tests by name/ID pattern',
      '  --self-check                   Run syntax, import, anti-cheat, threshold & unit self-checks (no built server needed)',
      '  --list                         List discovered tier files and parsed test IDs/counts (no built server needed)',
      '  --json                         Emit machine-readable JSON output',
      '  --timeout-ms <ms>              Per-test timeout in milliseconds (default: 120000)',
      '  --concurrency <n>              Optional node --test concurrency',
      '  -h, --help                     Show this help message',
      '',
    ].join('\n'),
  );
}

function parseArgs(argv) {
  const opts = {
    tier: 'all',
    filter: null,
    selfCheck: false,
    list: false,
    json: false,
    timeoutMs: 120_000,
    concurrency: null,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--self-check') {
      opts.selfCheck = true;
    } else if (arg === '--list') {
      opts.list = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--tier') {
      if (i + 1 >= argv.length) throw new Error('--tier requires a value.');
      opts.tier = argv[++i];
    } else if (arg.startsWith('--tier=')) {
      opts.tier = arg.slice('--tier='.length);
    } else if (arg === '--filter') {
      if (i + 1 >= argv.length) throw new Error('--filter requires a non-empty regex pattern.');
      opts.filter = argv[++i];
    } else if (arg.startsWith('--filter=')) {
      opts.filter = arg.slice('--filter='.length);
    } else if (arg === '--timeout-ms') {
      if (i + 1 >= argv.length) throw new Error('--timeout-ms requires an integer value.');
      opts.timeoutMs = Number(argv[++i]);
    } else if (arg.startsWith('--timeout-ms=')) {
      opts.timeoutMs = Number(arg.slice('--timeout-ms='.length));
    } else if (arg === '--concurrency') {
      if (i + 1 >= argv.length) throw new Error('--concurrency requires a positive integer.');
      opts.concurrency = Number(argv[++i]);
    } else if (arg.startsWith('--concurrency=')) {
      opts.concurrency = Number(arg.slice('--concurrency='.length));
    } else {
      throw new Error(`Unknown CLI option: ${arg}`);
    }
  }

  const validTiers = new Set(['harness', '1', '2', '3', '4', 'all']);
  opts.tier = String(opts.tier).toLowerCase();
  if (!validTiers.has(opts.tier)) {
    throw new Error(`Invalid --tier "${opts.tier}". Expected one of: harness, 1, 2, 3, 4, all.`);
  }
  if (!Number.isInteger(opts.timeoutMs) || opts.timeoutMs <= 0) {
    throw new Error(`Invalid --timeout-ms "${opts.timeoutMs}". Must be a positive integer.`);
  }
  if (opts.concurrency !== null && (!Number.isInteger(opts.concurrency) || opts.concurrency <= 0)) {
    throw new Error(`Invalid --concurrency "${opts.concurrency}". Must be a positive integer.`);
  }
  if (opts.filter !== null) {
    if (opts.filter.length === 0) {
      throw new Error('--filter requires a non-empty regex pattern.');
    }
    try {
      new RegExp(opts.filter);
    } catch (err) {
      throw new Error(`Invalid --filter regex "${opts.filter}": ${err.message}`);
    }
  }

  return opts;
}

function getTargetTiers(tierOpt) {
  if (tierOpt === 'harness') return [];
  if (tierOpt === 'all') return [1, 2, 3, 4];
  return [Number(tierOpt)];
}

function runListMode(opts) {
  const tierFilesMap = discoverTierFiles(__dirname);
  const selectedTiers = opts.tier === 'harness' ? [1, 2, 3, 4] : getTargetTiers(opts.tier);
  const filterRe = opts.filter ? new RegExp(opts.filter) : null;

  const tiersReport = [];
  let totalFiles = 0;
  let totalTests = 0;

  for (const t of selectedTiers) {
    const files = [];
    let tierTestCount = 0;
    for (const absFile of tierFilesMap[t]) {
      const rel = path.relative(REPO_ROOT, absFile);
      const src = readFileSync(absFile, 'utf8');
      const extracted = extractTestsFromSource(src);
      const filtered = filterRe ? extracted.filter((x) => filterRe.test(x.name)) : extracted;
      const testIds = filtered.map((x) => x.parsedId?.id || x.name);
      tierTestCount += filtered.length;
      files.push({
        file: rel,
        count: filtered.length,
        testIds,
      });
    }
    totalFiles += files.length;
    totalTests += tierTestCount;
    tiersReport.push({
      tier: t,
      fileCount: files.length,
      testCount: tierTestCount,
      files,
    });
  }

  const summary = {
    mode: 'list',
    tier: opts.tier,
    filter: opts.filter,
    totalFiles,
    totalTests,
    tiers: tiersReport,
  };

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  } else {
    process.stdout.write(`E2E Suite Discovery (tier=${opts.tier}${opts.filter ? `, filter=${opts.filter}` : ''}):\n`);
    for (const tr of tiersReport) {
      process.stdout.write(`  Tier ${tr.tier}: ${tr.fileCount} file(s), ${tr.testCount} test(s)\n`);
      for (const f of tr.files) {
        const preview = f.testIds.length > 0 ? ` [${f.testIds[0]} .. ${f.testIds[f.testIds.length - 1]}]` : '';
        process.stdout.write(`    - ${f.file}: ${f.count} test(s)${preview}\n`);
      }
    }
    process.stdout.write(`Total: ${totalFiles} file(s), ${totalTests} test(s)\n`);
  }
}

function parseTapSummary(tapText) {
  const extractNum = (key) => {
    const m = new RegExp(`^#\\s+${key}\\s+([0-9.]+)\\s*$`, 'm').exec(tapText);
    return m ? Number(m[1]) : 0;
  };
  return {
    tests: extractNum('tests'),
    suites: extractNum('suites'),
    pass: extractNum('pass'),
    fail: extractNum('fail'),
    cancelled: extractNum('cancelled'),
    skipped: extractNum('skipped'),
    todo: extractNum('todo'),
    durationMs: extractNum('duration_ms'),
  };
}

function runNodeTestTier({ tier, files, envFile, tempDir, opts, onChild }) {
  return new Promise((resolve, reject) => {
    const tapPath = path.join(tempDir, `tier${tier}-report.tap`);
    const args = ['--test', `--test-timeout=${opts.timeoutMs}`];
    if (opts.filter) {
      args.push(`--test-name-pattern=${opts.filter}`);
    }
    if (opts.concurrency !== null) {
      args.push(`--test-concurrency=${opts.concurrency}`);
    }
    if (!opts.json) {
      args.push('--test-reporter=spec', '--test-reporter-destination=stdout');
    }
    args.push('--test-reporter=tap', `--test-reporter-destination=${tapPath}`);
    args.push(...files);

    const start = performance.now();
    const child = spawn(process.execPath, args, {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        E2E_ENV_FILE: envFile,
        PYTHONDONTWRITEBYTECODE: '1',
        PLAYWRIGHT_BROWSERS_PATH: process.env.PLAYWRIGHT_BROWSERS_PATH || '/opt/ms-playwright',
      },
      stdio: opts.json ? ['ignore', 'pipe', 'pipe'] : ['ignore', 'inherit', 'inherit'],
    });
    onChild(child);

    let capturedStderr = '';
    if (opts.json && child.stderr) {
      child.stderr.setEncoding('utf8');
      child.stderr.on('data', (c) => {
        capturedStderr += c;
      });
    }

    child.once('error', (err) => {
      onChild(null);
      reject(err);
    });

    child.once('close', async (code, signal) => {
      onChild(null);
      const wallMs = performance.now() - start;
      let stats = {
        tests: 0,
        suites: 0,
        pass: 0,
        fail: 0,
        cancelled: 0,
        skipped: 0,
        todo: 0,
        durationMs: wallMs,
      };
      if (existsSync(tapPath)) {
        try {
          stats = parseTapSummary(readFileSync(tapPath, 'utf8'));
        } finally {
          await rm(tapPath, { force: true });
        }
      }
      const ok =
        code === 0 &&
        signal === null &&
        stats.tests > 0 &&
        stats.pass > 0 &&
        stats.fail === 0 &&
        stats.cancelled === 0 &&
        stats.skipped === 0 &&
        stats.todo === 0;
      resolve({
        tier,
        ok,
        exitCode: code,
        signal,
        fileCount: files.length,
        ...stats,
        wallMs: Math.round(wallMs),
        ...(capturedStderr ? { stderr: capturedStderr.slice(-4000) } : {}),
      });
    });
  });
}

async function runLiveMode(opts) {
  if (opts.tier === 'harness') {
    const res = await runSelfCheck({ rootDir: __dirname, tier: 'harness', json: opts.json });
    process.exit(res.ok ? 0 : 1);
  }

  const tierFilesMap = discoverTierFiles(__dirname);
  const selectedTiers = getTargetTiers(opts.tier);
  const filterRe = opts.filter ? new RegExp(opts.filter) : null;
  const activePlan = selectedTiers
    .map((t) => {
      const files = filterRe
        ? tierFilesMap[t].filter((absFile) => {
            const src = readFileSync(absFile, 'utf8');
            return extractTestsFromSource(src).some((x) => filterRe.test(x.name));
          })
        : tierFilesMap[t];
      return { tier: t, files };
    })
    .filter((entry) => entry.files.length > 0);

  if (activePlan.length === 0) {
    const msg = opts.filter
      ? `No tests matched --filter "${opts.filter}" for --tier ${opts.tier}.`
      : `No .test.mjs files found for --tier ${opts.tier} under tests/e2e/tier*.`;
    if (opts.json) {
      process.stdout.write(
        `${JSON.stringify({ ok: false, mode: 'live', tier: opts.tier, filter: opts.filter, error: msg }, null, 2)}\n`,
      );
    } else {
      process.stderr.write(`ERROR: ${msg}\n`);
    }
    process.exit(1);
  }

  const missingArtifacts = REQUIRED_BUILD_ARTIFACTS.filter((p) => !existsSync(p));
  if (missingArtifacts.length > 0) {
    const relMissing = missingArtifacts.map((p) => path.relative(REPO_ROOT, p));
    const msg =
      `Cannot run live E2E tests — required built server artifacts are missing: ${relMissing.join(', ')}. ` +
      'Run `npm run build` first (or use `--self-check` / `--list` without a built server).';
    if (opts.json) {
      process.stdout.write(`${JSON.stringify({ ok: false, error: msg, missingArtifacts: relMissing }, null, 2)}\n`);
    } else {
      process.stderr.write(`ERROR: ${msg}\n`);
    }
    process.exit(1);
  }

  let serverHandle = null;
  let activeStop = null;
  let activeChild = null;
  let shuttingDown = false;
  let shutdownPromise = null;
  const bootAbortController = new AbortController();

  const terminateChild = (child, graceMs = 2000) => {
    if (!child || child.exitCode !== null || child.signalCode !== null) {
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(sigkillTimer);
        clearTimeout(hardTimer);
        resolve();
      };
      child.once('close', finish);
      child.once('exit', finish);
      try {
        child.kill('SIGTERM');
      } catch {
        finish();
        return;
      }
      const sigkillTimer = setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) {
          try {
            child.kill('SIGKILL');
          } catch {
            finish();
          }
        }
      }, graceMs);
      sigkillTimer.unref();
      const hardTimer = setTimeout(finish, graceMs + 1000);
      hardTimer.unref();
    });
  };

  const cleanupAndExit = (signalName) => {
    if (shutdownPromise) return shutdownPromise;
    shuttingDown = true;
    shutdownPromise = (async () => {
      bootAbortController.abort(new Error(`Received ${signalName}`));
      if (activeChild) {
        try {
          await terminateChild(activeChild, 2000);
        } catch {
          // ignore child termination errors on signal
        }
      }
      const stopFn = serverHandle?.stop || activeStop;
      if (stopFn) {
        try {
          await stopFn();
        } catch {
          // ignore teardown errors on signal
        }
      }
      process.exit(signalName === 'SIGINT' ? 130 : 143);
    })();
    return shutdownPromise;
  };

  const onSigInt = () => {
    void cleanupAndExit('SIGINT');
  };
  const onSigTerm = () => {
    void cleanupAndExit('SIGTERM');
  };
  process.on('SIGINT', onSigInt);
  process.on('SIGTERM', onSigTerm);

  const runStart = performance.now();
  const tierResults = [];

  try {
    if (!opts.json) {
      process.stdout.write('Booting isolated E2E test server...\n');
    }
    serverHandle = await spawnIsolatedServer({
      signal: bootAbortController.signal,
      onStopHandle: (stop) => {
        activeStop = stop;
      },
    });
    if (shuttingDown) return;
    if (!opts.json) {
      process.stdout.write(
        `Isolated server ready at ${serverHandle.env.baseUrl} (TLS :${serverHandle.env.tlsPort}, DB ${serverHandle.env.dbPath})\n`,
      );
    }

    for (const { tier, files } of activePlan) {
      if (shuttingDown) break;
      if (!opts.json) {
        process.stdout.write(`\n=== Running Tier ${tier} (${files.length} file(s)) ===\n`);
      }
      const result = await runNodeTestTier({
        tier,
        files,
        envFile: serverHandle.envFile,
        tempDir: serverHandle.env.tempDir,
        opts,
        onChild: (child) => {
          activeChild = child;
        },
      });
      tierResults.push(result);
      if (shuttingDown) break;
    }
  } catch (err) {
    if (!shuttingDown) throw err;
  } finally {
    try {
      const stopFn = serverHandle?.stop || activeStop;
      if (stopFn) {
        try {
          await stopFn();
        } catch (err) {
          if (!shuttingDown) throw err;
        }
      }
      if (shutdownPromise) {
        await shutdownPromise;
      }
    } finally {
      if (!shuttingDown) {
        process.removeListener('SIGINT', onSigInt);
        process.removeListener('SIGTERM', onSigTerm);
      }
    }
  }

  if (shuttingDown) return;

  const totals = tierResults.reduce(
    (acc, r) => {
      acc.tests += r.tests;
      acc.pass += r.pass;
      acc.fail += r.fail;
      acc.cancelled += r.cancelled;
      acc.skipped += r.skipped;
      acc.todo += r.todo;
      return acc;
    },
    { tests: 0, pass: 0, fail: 0, cancelled: 0, skipped: 0, todo: 0 },
  );

  const allOk = tierResults.length > 0 && tierResults.every((r) => r.ok);
  const summary = {
    ok: allOk,
    mode: 'live',
    tier: opts.tier,
    filter: opts.filter,
    durationMs: Math.round(performance.now() - runStart),
    totals,
    tiers: tierResults,
  };

  if (opts.json) {
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  } else {
    process.stdout.write('\n=== E2E Run Summary ===\n');
    for (const r of tierResults) {
      process.stdout.write(
        `  Tier ${r.tier}: ${r.ok ? 'PASS' : 'FAIL'} ` +
          `(tests=${r.tests}, pass=${r.pass}, fail=${r.fail}, skipped=${r.skipped}, todo=${r.todo}, ${r.wallMs}ms)\n`,
      );
    }
    process.stdout.write(
      `Overall: ${allOk ? 'PASS' : 'FAIL'} ` +
        `(tests=${totals.tests}, pass=${totals.pass}, fail=${totals.fail}, skipped=${totals.skipped}, todo=${totals.todo}, ${summary.durationMs}ms)\n`,
    );
  }

  process.exit(allOk ? 0 : 1);
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Argument error: ${err.message}\n`);
    printHelp();
    process.exit(1);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }

  if (opts.selfCheck) {
    const res = await runSelfCheck({ rootDir: __dirname, tier: opts.tier, json: opts.json });
    process.exit(res.ok ? 0 : 1);
  }

  if (opts.list) {
    runListMode(opts);
    process.exit(0);
  }

  await runLiveMode(opts);
}

await main();
