import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';

import { getTestEnv, uid, makeFingerprint, sleep } from '../lib/env.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import { LICENSE_CLI_PATH, runLicenseCli, spawnProcess } from '../lib/cli-runner.mjs';

function pick(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

function parseJsonFromOutput(stdout) {
  const trimmed = String(stdout || '').trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    const lines = trimmed.split(/\r?\n/);
    for (let i = lines.length - 1; i >= 0; i -= 1) {
      const line = lines[i].trim();
      if (line.startsWith('{') || line.startsWith('[')) {
        try {
          return JSON.parse(line);
        } catch {
          // continue scanning upward
        }
      }
    }
    return null;
  }
}

function buildValidZipBuffer(sizeBytes, marker) {
  const buf = Buffer.alloc(sizeBytes);
  // ZIP local file header magic bytes PK\x03\x04
  buf[0] = 0x50;
  buf[1] = 0x4b;
  buf[2] = 0x03;
  buf[3] = 0x04;
  const markerBuf = Buffer.from(marker, 'utf8');
  markerBuf.copy(buf, 4);
  for (let i = 4 + markerBuf.byteLength; i < sizeBytes; i += 1) {
    buf[i] = (i * 31 + 17) & 0xff;
  }
  return buf;
}

const SESSION_BUCKET_KEYS = [
  'tls',
  'tlsSessions',
  'tls_sessions',
  'liveSockets',
  'live_sockets',
  'sockets',
  'socketSessions',
  'socket_sessions',
  'tlsClients',
  'tls_clients',
  'leases',
  'httpLeases',
  'http_leases',
  'adminSessions',
  'admin_sessions',
  'sessions',
  'items',
  'rows',
];

function extractSessions(json) {
  const d = json?.data ?? json;
  if (Array.isArray(d)) return d;
  if (!d || typeof d !== 'object') return [];
  const out = [];
  for (const key of SESSION_BUCKET_KEYS) {
    if (Array.isArray(d[key])) {
      out.push(...d[key]);
    }
  }
  return out;
}

async function findAdminSession(admin, predicate) {
  const MAX_PAGES = 50;
  const seenKeys = new Set();
  let page = 1;
  let totalPages = 1;

  do {
    const sessRes = await admin.get('/api/v1/admin/sessions', { query: { page, limit: 100 } });
    assert.strictEqual(sessRes.status, 200, `GET /api/v1/admin/sessions?page=${page}&limit=100 failed: ${sessRes.text}`);
    const sessions = extractSessions(sessRes.json);
    const match = sessions.find(predicate);
    if (match) return match;

    let addedNew = false;
    for (const s of sessions) {
      const sid = s?.id ?? s?.session_id ?? s?.sessionId ?? s?.lease_id ?? s?.leaseId ?? JSON.stringify(s);
      if (sid && !seenKeys.has(sid)) {
        seenKeys.add(sid);
        addedNew = true;
      }
    }

    const meta = sessRes.json?.meta ?? sessRes.json?.data?.meta;
    if (typeof meta?.totalPages === 'number' && meta.totalPages >= 1) {
      totalPages = Math.min(meta.totalPages, MAX_PAGES);
    } else if (typeof meta?.total === 'number' && typeof meta?.limit === 'number' && meta.limit > 0) {
      totalPages = Math.min(Math.ceil(meta.total / meta.limit), MAX_PAGES);
    } else if (sessions.length === 0 || !addedNew) {
      break;
    } else {
      totalPages = Math.min(page + 1, MAX_PAGES);
    }
    if (!addedNew && page > 1) break;
    page += 1;
  } while (page <= totalPages);

  return null;
}

function assertDeterministicNonZeroExit(res, label) {
  assert.strictEqual(
    res.signal,
    null,
    `${label} crashed with signal ${res.signal} instead of deterministic non-zero exit\nstdout=${res.stdout}\nstderr=${res.stderr}`,
  );
  assert.ok(
    Number.isInteger(res.code) && res.code > 0,
    `${label} must exit with deterministic integer code > 0, got code=${res.code}\nstdout=${res.stdout}\nstderr=${res.stderr}`,
  );
}

test('T4-03: Native C++17 license_cli over TLS 1.3 with SPKI pinning, Ed25519, variable fetch, encrypted download & live SESSION_REVOKED kick (<200ms)', async (t) => {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);
  const client = new ClientApi(env.baseUrl);

  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'sls-t4-s03-'));
  let liveChild = null;

  try {
    const loginRes = await admin.login(env.admin.username, env.admin.password);
    assert.strictEqual(loginRes.status, 200, `admin login failed: ${loginRes.text}`);

    const challengeRes = await client.challenge();
    assert.strictEqual(challengeRes.status, 200, `client challenge failed: ${challengeRes.status} ${challengeRes.text}`);
    const activeKid = challengeRes.verified?.kid;
    assert.ok(typeof activeKid === 'string' && activeKid.length > 0, 'challenge must return verified active kid');
    const jwks = await client.fetchJwks(true);
    const activeJwk =
      jwks.keys.find((k) => k?.kid === activeKid && k?.kty === 'OKP' && k?.crv === 'Ed25519') ??
      jwks.keys.find((k) => k?.kty === 'OKP' && k?.crv === 'Ed25519' && k?.status === 'active');
    assert.ok(activeJwk?.x, `JWKS must contain active Ed25519 public key (x) for kid ${activeKid}`);
    const activePubKeyB64Url = activeJwk.x;

    await t.test('1. C++ CLI --version and deterministic hwid --json', async () => {
      const verRes = await runLicenseCli(['--version'], { timeoutMs: 10_000 });
      assert.strictEqual(verRes.timedOut, false, 'license_cli --version timed out');
      assert.strictEqual(verRes.code, 0, `license_cli --version failed (${verRes.code}): ${verRes.stderr}`);
      assert.ok((verRes.stdout + verRes.stderr).trim().length > 0, '--version must print version string');

      const hwid1 = await runLicenseCli(['hwid', '--json'], { timeoutMs: 10_000 });
      const hwid2 = await runLicenseCli(['hwid', '--json'], { timeoutMs: 10_000 });
      assert.strictEqual(hwid1.code, 0, `license_cli hwid failed: ${hwid1.stderr}`);
      assert.strictEqual(hwid2.code, 0, `license_cli hwid second run failed: ${hwid2.stderr}`);
      const json1 = parseJsonFromOutput(hwid1.stdout);
      const json2 = parseJsonFromOutput(hwid2.stdout);
      assert.ok(json1 && typeof json1 === 'object', `hwid --json must emit JSON, got: ${hwid1.stdout}`);
      const fp1 = pick(json1, 'fingerprint', 'hwid', 'fingerprint_hash');
      const fp2 = pick(json2, 'fingerprint', 'hwid', 'fingerprint_hash');
      assert.ok(typeof fp1 === 'string' && /^[0-9a-f]{64}$/i.test(fp1), `hwid must be 64-hex SHA-256, got ${fp1}`);
      assert.strictEqual(fp1, fp2, 'license_cli hwid must be deterministic across invocations');
    });

    // Provision product, policy, license, secret variable, and encrypted .zip artifact
    const product = await admin.createProduct({
      description: 'Tier 4 C++17 TLS 1.3 CLI Integration Product',
      enumeration_protection: 'STANDARD',
    });
    const policy = await admin.createPolicy(product.id, {
      name: `CppCli-${uid('pol')}`,
      model: 'FLOATING',
      duration_seconds: 86_400 * 30,
      expiration_basis: 'FROM_CREATION',
      max_machines: 3,
      lease_ttl_seconds: 120,
      heartbeat_interval_seconds: 30,
    });
    const authLic = await admin.createLicense({ product_id: product.id, policy_id: policy.id });
    const authKey = pick(authLic, 'key', 'licenseKey', 'license_key');
    assert.ok(authKey, 'auth license must return one-time key');

    const secretVarValue = `cli-secret-${uid('val')}`;
    const varRes = await admin.post('/api/v1/admin/variables', {
      product_id: product.id,
      scope: 'product',
      scope_id: product.id,
      var_key: 'cli_secret_cfg',
      value: secretVarValue,
      is_secret: true,
    });
    assert.ok(varRes.status === 200 || varRes.status === 201, `create variable failed: ${varRes.text}`);

    const artifactId = `cli-pkg-${uid('file')}`;
    const zipBytes = buildValidZipBuffer(64 * 1024, `CPP-TLS-PAYLOAD-${artifactId}`);
    const expectedSha256 = crypto.createHash('sha256').update(zipBytes).digest('hex');

    const uploadRes = await admin.uploadFile('/api/v1/admin/files/upload', {
      fields: {
        product_id: product.id,
        fileid: artifactId,
        version: '1.0.0',
        description: 'C++ CLI TLS encrypted artifact',
      },
      filename: 'cli-artifact.zip',
      content: zipBytes,
      contentType: 'application/zip',
    });
    assert.ok(uploadRes.status === 200 || uploadRes.status === 201, `upload failed: ${uploadRes.status} ${uploadRes.text}`);

    await t.test('2. Full C++ CLI auth over TLS 1.3 + SPKI pin + Ed25519 + --get-var + --download (SHA-256 exact)', async () => {
      const outPath = path.join(tmpDir, 'downloaded-artifact.zip');
      const cliHwid = makeFingerprint(`cpp-cli-auth-${uid('h')}`);

      const res = await runLicenseCli(
        [
          'auth',
          '--host', env.tlsHost,
          '--port', String(env.tlsPort),
          '--app', product.slug,
          '--key', authKey,
          '--pubkey', activePubKeyB64Url,
          '--pin-spki', env.spkiSha256,
          '--ca', env.certPath,
          '--hwid', cliHwid,
          '--get-var', 'cli_secret_cfg',
          '--download', artifactId,
          '--out', outPath,
          '--json',
        ],
        { timeoutMs: 25_000 },
      );

      assert.strictEqual(res.timedOut, false, 'license_cli auth timed out');
      assert.strictEqual(res.code, 0, `license_cli auth exited ${res.code}\nstdout: ${res.stdout}\nstderr: ${res.stderr}`);

      const parsed = parseJsonFromOutput(res.stdout);
      assert.ok(parsed && typeof parsed === 'object', `license_cli auth --json must emit JSON, got: ${res.stdout}`);

      const varOut =
        parsed?.variables?.cli_secret_cfg ??
        parsed?.variable?.value ??
        (typeof parsed?.variable === 'string' ? parsed.variable : undefined) ??
        parsed?.var_value;
      assert.ok(
        varOut === secretVarValue || res.stdout.includes(secretVarValue),
        `CLI stdout must include fetched secret variable value "${secretVarValue}", got: ${res.stdout}`,
      );

      const downloaded = await readFile(outPath);
      assert.strictEqual(downloaded.byteLength, zipBytes.byteLength, 'downloaded artifact byte length mismatch');
      const actualSha256 = crypto.createHash('sha256').update(downloaded).digest('hex');
      assert.strictEqual(actualSha256, expectedSha256, 'downloaded artifact SHA-256 mismatch');
      assert.strictEqual(Buffer.compare(downloaded, zipBytes), 0, 'downloaded artifact bytes differ from original');
    });

    await t.test('3. Negative SPKI pin mismatch & wrong Ed25519 pubkey exit non-zero', async () => {
      const cliHwidNeg = makeFingerprint(`cpp-cli-neg-${uid('h')}`);

      const badPinRes = await runLicenseCli(
        [
          'auth',
          '--host', env.tlsHost,
          '--port', String(env.tlsPort),
          '--app', product.slug,
          '--key', authKey,
          '--pubkey', activePubKeyB64Url,
          '--pin-spki', '0'.repeat(64),
          '--ca', env.certPath,
          '--hwid', cliHwidNeg,
          '--json',
        ],
        { timeoutMs: 15_000 },
      );
      assert.strictEqual(badPinRes.timedOut, false, 'wrong --pin-spki must fail fast without timing out');
      assertDeterministicNonZeroExit(badPinRes, 'wrong --pin-spki');

      const { publicKey: roguePub } = crypto.generateKeyPairSync('ed25519');
      const rogueX = roguePub.export({ format: 'jwk' }).x;

      const badPubRes = await runLicenseCli(
        [
          'auth',
          '--host', env.tlsHost,
          '--port', String(env.tlsPort),
          '--app', product.slug,
          '--key', authKey,
          '--pubkey', rogueX,
          '--pin-spki', env.spkiSha256,
          '--ca', env.certPath,
          '--hwid', cliHwidNeg,
          '--json',
        ],
        { timeoutMs: 15_000 },
      );
      assert.strictEqual(badPubRes.timedOut, false, 'wrong --pubkey must fail fast without timing out');
      assertDeterministicNonZeroExit(badPubRes, 'wrong --pubkey');
    });

    await t.test('4. Live Admin Ban / Kick pushes SESSION_REVOKED and drops C++ CLI in < 200 ms', async () => {
      const kickLic = await admin.createLicense({ product_id: product.id, policy_id: policy.id });
      const kickKey = pick(kickLic, 'key', 'licenseKey', 'license_key');
      const kickLicId = pick(kickLic, 'id', 'license_id', 'licenseId');
      assert.ok(kickKey && kickLicId);

      const kickHwid = makeFingerprint(`cpp-cli-kick-${uid('h')}`);
      liveChild = spawnProcess(LICENSE_CLI_PATH, [
        'auth',
        '--host', env.tlsHost,
        '--port', String(env.tlsPort),
        '--app', product.slug,
        '--key', kickKey,
        '--pubkey', activePubKeyB64Url,
        '--pin-spki', env.spkiSha256,
        '--ca', env.certPath,
        '--hwid', kickHwid,
        '--heartbeat-wait', '30',
        '--json',
      ]);

      let revokedSeenAt = null;
      let exitedAt = null;
      let rollingOut = '';
      const onChunk = (chunk) => {
        rollingOut += chunk.toString('utf8');
        if (revokedSeenAt === null && rollingOut.includes('SESSION_REVOKED')) {
          revokedSeenAt = performance.now();
        }
      };
      liveChild.proc.stdout.on('data', onChunk);
      liveChild.proc.stderr.on('data', onChunk);
      liveChild.proc.once('exit', () => {
        exitedAt = performance.now();
      });

      // Wait until the live TLS socket session appears in GET /api/v1/admin/sessions
      const pollDeadline = Date.now() + 12_000;
      let activeSession = null;
      while (Date.now() < pollDeadline) {
        if (liveChild.proc.exitCode !== null || liveChild.proc.signalCode !== null) {
          assert.fail(
            `license_cli exited prematurely before kick (code=${liveChild.proc.exitCode}, signal=${liveChild.proc.signalCode}):\nstdout=${liveChild.stdoutBuf()}\nstderr=${liveChild.stderrBuf()}`,
          );
        }
        activeSession = await findAdminSession(admin, (s) => {
          const sLicId = pick(s, 'license_id', 'licenseId');
          const sType = String(pick(s, 'session_type', 'sessionType', 'type') ?? '').toLowerCase();
          return String(sLicId) === String(kickLicId) && (!sType || sType.includes('tls') || sType.includes('socket'));
        });
        if (activeSession) break;
        await sleep(100);
      }

      assert.ok(activeSession, 'live TLS client session for kickLicenseId never appeared in GET /api/v1/admin/sessions');
      assert.strictEqual(exitedAt, null, 'license_cli must still be connected immediately before /ban');
      assert.strictEqual(revokedSeenAt, null, 'SESSION_REVOKED must not appear prior to /ban');

      // Record t0 and trigger instant live ban/kick
      const t0 = performance.now();
      const banRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(kickLicId)}/ban`, {
        reason: 'E2E live TLS kick verification',
      });
      assert.strictEqual(banRes.status, 200, `admin ban failed: ${banRes.status} ${banRes.text}`);

      const exitRes = await liveChild.waitExit(5_000);
      const fallbackExitAt = performance.now();
      liveChild = null;

      assertDeterministicNonZeroExit(exitRes, 'kicked C++ CLI');
      const combinedOutput = `${exitRes.stdout}\n${exitRes.stderr}`;
      assert.ok(
        combinedOutput.includes('SESSION_REVOKED'),
        `kicked C++ CLI output must contain SESSION_REVOKED, got:\nstdout=${exitRes.stdout}\nstderr=${exitRes.stderr}`,
      );

      const measuredExitAt = exitedAt ?? fallbackExitAt;
      const signalLatencyMs = revokedSeenAt !== null ? revokedSeenAt - t0 : measuredExitAt - t0;
      assert.ok(
        signalLatencyMs >= 0 && signalLatencyMs < 200,
        `live SESSION_REVOKED signal/exit latency ${signalLatencyMs.toFixed(2)}ms must be in [0, 200) ms`,
      );
    });
  } finally {
    try {
      if (liveChild) {
        await liveChild.kill('SIGKILL');
      }
    } catch {
      // ignore spawn/exit error during teardown so tmpDir cleanup always runs
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  }
});
