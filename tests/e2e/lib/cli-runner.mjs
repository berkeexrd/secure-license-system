import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { REPO_ROOT } from './env.mjs';

/**
 * Default path to the compiled native C++17 `license_cli` binary.
 */
export const LICENSE_CLI_PATH = path.join(REPO_ROOT, 'client', 'build', 'license_cli');

/**
 * Pre-installed Python 3.12 interpreter with Playwright 1.65.2.
 */
export const PYTHON_BIN = '/opt/pyenv/shims/python3';

function buildChildEnv(overrides = {}) {
  const out = { ...process.env };
  for (const [k, v] of Object.entries(overrides || {})) {
    if (v === undefined || v === null) {
      delete out[k];
    } else {
      out[k] = String(v);
    }
  }
  return out;
}

function parseTrailingJson(stdout) {
  const trimmed = stdout.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    // Fall back to scanning lines from the bottom for structured JSON payload
    const lines = trimmed.split(/\r?\n/);
    for (let i = lines.length - 1; i >= 0; i--) {
      const candidate = lines[i].trim();
      if (candidate.startsWith('{') || candidate.startsWith('[')) {
        try {
          return JSON.parse(candidate);
        } catch {
          // continue searching
        }
      }
    }
    return null;
  }
}

/**
 * Execute a subprocess cleanly with timeout escalation (`SIGTERM` -> `SIGKILL`)
 * and capture `{ code, signal, stdout, stderr, durationMs }`.
 *
 * @param {string} cmd
 * @param {string[]} [args=[]]
 * @param {{ env?: Record<string, any>, cwd?: string, timeoutMs?: number, stdin?: string|Buffer }} [opts={}]
 * @returns {Promise<{ code: number|null, signal: NodeJS.Signals|null, stdout: string, stderr: string, durationMs: number, timedOut: boolean }>}
 */
export function runProcess(cmd, args = [], { env, cwd = REPO_ROOT, timeoutMs = 30_000, stdin } = {}) {
  const start = performance.now();
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      cwd,
      env: buildChildEnv(env),
      stdio: [stdin !== undefined ? 'pipe' : 'ignore', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let killEscalation = null;

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });

    if (stdin !== undefined && child.stdin) {
      child.stdin.on('error', () => {
        // Ignore EPIPE if child exits before consuming stdin
      });
      child.stdin.end(stdin);
    }

    const timer =
      timeoutMs > 0
        ? setTimeout(() => {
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
            }, 1000);
            killEscalation.unref();
          }, timeoutMs)
        : null;
    if (timer) timer.unref();

    child.once('error', (err) => {
      if (timer) clearTimeout(timer);
      if (killEscalation) clearTimeout(killEscalation);
      reject(err);
    });

    child.once('close', (code, signal) => {
      if (timer) clearTimeout(timer);
      if (killEscalation) clearTimeout(killEscalation);
      resolve({
        code,
        signal,
        stdout,
        stderr,
        durationMs: performance.now() - start,
        timedOut,
      });
    });
  });
}

/**
 * Spawn a long-running managed child process (e.g. `license_cli auth --heartbeat-wait`)
 * returning `{ proc, waitExit(timeoutMs), kill(), stdoutBuf(), stderrBuf() }`.
 *
 * @param {string} cmd
 * @param {string[]} [args=[]]
 * @param {{ env?: Record<string, any>, cwd?: string }} [opts={}]
 */
export function spawnProcess(cmd, args = [], { env, cwd = REPO_ROOT } = {}) {
  const start = performance.now();
  const proc = spawn(cmd, args, {
    cwd,
    env: buildChildEnv(env),
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let stdout = '';
  let stderr = '';
  proc.stdout.setEncoding('utf8');
  proc.stderr.setEncoding('utf8');
  proc.stdout.on('data', (chunk) => {
    stdout += chunk;
  });
  proc.stderr.on('data', (chunk) => {
    stderr += chunk;
  });

  const exitPromise = new Promise((resolve, reject) => {
    proc.once('error', reject);
    proc.once('close', (code, signal) => {
      resolve({
        code,
        signal,
        stdout,
        stderr,
        durationMs: performance.now() - start,
      });
    });
  });
  // Prevent unhandled rejection if caller kills without awaiting exitPromise
  exitPromise.catch(() => {});

  function waitExit(timeoutMs = 30_000) {
    if (timeoutMs <= 0) return exitPromise;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(
          new Error(
            `Timed out after ${timeoutMs}ms waiting for process ${cmd} (pid=${proc.pid}) to exit.\nSTDOUT:\n${stdout.slice(-2000)}\nSTDERR:\n${stderr.slice(-2000)}`,
          ),
        );
      }, timeoutMs);
      timer.unref();
      exitPromise.then(
        (result) => {
          clearTimeout(timer);
          resolve(result);
        },
        (err) => {
          clearTimeout(timer);
          reject(err);
        },
      );
    });
  }

  function kill(signal = 'SIGTERM') {
    if (proc.exitCode !== null || proc.signalCode !== null) {
      return exitPromise;
    }
    try {
      proc.kill(signal);
    } catch {
      return exitPromise;
    }
    if (signal !== 'SIGKILL') {
      const escalation = setTimeout(() => {
        if (proc.exitCode === null && proc.signalCode === null) {
          try {
            proc.kill('SIGKILL');
          } catch {
            // ignore
          }
        }
      }, 1500);
      escalation.unref();
      exitPromise.finally(() => clearTimeout(escalation));
    }
    return exitPromise;
  }

  return {
    proc,
    waitExit,
    kill,
    stdoutBuf: () => stdout,
    stderrBuf: () => stderr,
  };
}

/**
 * Run the native C++17 `license_cli` binary.
 *
 * @param {string[]} [args=[]]
 * @param {{ env?: Record<string, any>, cwd?: string, timeoutMs?: number, stdin?: string|Buffer }} [opts={}]
 */
export function runLicenseCli(args = [], opts = {}) {
  return runProcess(LICENSE_CLI_PATH, args, opts);
}

/**
 * Execute a Python Playwright E2E script with `-B` and `PYTHONDONTWRITEBYTECODE=1`
 * (guaranteeing zero `__pycache__` artifacts), `PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright`,
 * `E2E_ENV_FILE`, and structured JSON stdout parsing.
 *
 * @param {string} scriptRelPath
 * @param {string[]} [args=[]]
 * @param {{ env?: Record<string, any>, envFile?: string, cwd?: string, timeoutMs?: number }} [opts={}]
 */
export async function runPlaywrightScript(scriptRelPath, args = [], opts = {}) {
  let scriptPath;
  if (path.isAbsolute(scriptRelPath)) {
    scriptPath = scriptRelPath;
  } else {
    const underE2e = path.resolve(REPO_ROOT, 'tests', 'e2e', scriptRelPath);
    scriptPath = existsSync(underE2e) ? underE2e : path.resolve(REPO_ROOT, scriptRelPath);
  }

  const libDir = path.join(REPO_ROOT, 'tests', 'e2e', 'lib');
  const existingPyPath = process.env.PYTHONPATH || '';
  const pythonPath = existingPyPath ? `${libDir}${path.delimiter}${existingPyPath}` : libDir;

  const childEnv = {
    PYTHONDONTWRITEBYTECODE: '1',
    PLAYWRIGHT_BROWSERS_PATH: process.env.PLAYWRIGHT_BROWSERS_PATH || '/opt/ms-playwright',
    PYTHONPATH: pythonPath,
    ...(opts.envFile || process.env.E2E_ENV_FILE
      ? { E2E_ENV_FILE: opts.envFile || process.env.E2E_ENV_FILE }
      : {}),
    ...(opts.env || {}),
  };

  const result = await runProcess(PYTHON_BIN, ['-B', scriptPath, ...args], {
    env: childEnv,
    cwd: opts.cwd || REPO_ROOT,
    timeoutMs: opts.timeoutMs ?? 90_000,
  });

  const json = parseTrailingJson(result.stdout);
  return {
    ...result,
    json,
  };
}
