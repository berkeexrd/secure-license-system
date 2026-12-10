import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign as cryptoSign } from 'node:crypto';
import http from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { getTestEnv, uid, makeFingerprint, sleep } from '../lib/env.mjs';
import { getFreePort, generateSelfSignedCert, runServerBootAttempt } from '../lib/server.mjs';
import { AdminClient, ClientApi, rawRequest } from '../lib/http.mjs';
import {
  buildCanonicalSigningString,
  computeJwkThumbprint,
  parseOfflineCertPem,
  randomNonce,
} from '../lib/crypto.mjs';
import {
  LICENSE_CLI_PATH,
  runLicenseCli,
  spawnProcess,
  runPlaywrightScript,
} from '../lib/cli-runner.mjs';

function extractKey(lic) {
  const key = lic?.licenseKey ?? lic?.license_key ?? lic?.key;
  assert.ok(typeof key === 'string' && key.length > 8, `Expected license key string, got: ${JSON.stringify(lic)}`);
  return key;
}

function extractCertPem(res) {
  if (typeof res.text === 'string' && res.text.includes('-----BEGIN ')) {
    if (res.json && typeof res.json === 'object') {
      const pem = res.json?.data?.certificate ?? res.json?.data?.cert ?? res.json?.data?.pem ?? res.json?.certificate ?? res.json?.pem;
      if (typeof pem === 'string' && pem.includes('-----BEGIN ')) return pem;
    }
    return res.text;
  }
  const pem = res.json?.data?.certificate ?? res.json?.data?.cert ?? res.json?.data?.pem ?? res.json?.certificate ?? res.json?.pem;
  assert.ok(typeof pem === 'string' && pem.includes('-----BEGIN '), `Expected PEM offline cert, got: ${res.text}`);
  return pem;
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

function extractAllSessions(res) {
  const d = res?.json?.data ?? res?.json;
  if (Array.isArray(d)) return d;
  if (!d || typeof d !== 'object') return [];
  const combined = [];
  for (const key of SESSION_BUCKET_KEYS) {
    if (Array.isArray(d[key])) {
      combined.push(...d[key]);
    }
  }
  return combined;
}

async function findAdminSession(admin, predicate) {
  const MAX_PAGES = 50;
  const seenKeys = new Set();
  let page = 1;
  let totalPages = 1;

  do {
    const sessRes = await admin.get('/api/v1/admin/sessions', { query: { page, limit: 100 } });
    if (sessRes.status !== 200) return null;
    const sessions = extractAllSessions(sessRes);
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

async function createAuthedClients() {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);
  const loginRes = await admin.login(env.admin.username, env.admin.password);
  assert.strictEqual(loginRes.status, 200, `Admin login failed: ${loginRes.text}`);
  const client = new ClientApi(env.baseUrl);
  return { env, admin, client };
}

async function getActiveEd25519Jwk(client) {
  const jwks = await client.fetchJwks(true);
  assert.ok(Array.isArray(jwks.keys) && jwks.keys.length >= 1, 'Expected at least 1 key in JWKS');
  const active = jwks.keys.find((k) => k.status === 'active' || !k.status) ?? jwks.keys[0];
  assert.ok(active && typeof active.x === 'string' && active.x.length > 0, `Invalid Ed25519 JWK: ${JSON.stringify(active)}`);
  return active;
}

test('T2-F19-01: Admin Console UI stores zero auth/session/CSRF tokens in localStorage or sessionStorage after login', async () => {
  const res = await runPlaywrightScript('tier2/f19_ui_tier2.py', ['--case', 'storage_audit']);
  assert.strictEqual(
    res.code,
    0,
    `Playwright storage_audit failed (code=${res.code}): stdout=${res.stdout} stderr=${res.stderr}`,
  );
  assert.strictEqual(res.json?.ok, true, `Expected ok:true JSON result, got: ${res.stdout}`);
  assert.ok(
    Number(res.json?.details?.httpOnlyCookieCount ?? 0) >= 1,
    `Expected at least one HttpOnly session cookie after UI login: ${JSON.stringify(res.json)}`,
  );
});

test('T2-F19-02: Admin Console UI renders all console views with zero console errors, pageerrors, or 5xx responses', async () => {
  const res = await runPlaywrightScript('tier2/f19_ui_tier2.py', ['--case', 'clean_audit']);
  assert.strictEqual(
    res.code,
    0,
    `Playwright clean_audit failed (code=${res.code}): stdout=${res.stdout} stderr=${res.stderr}`,
  );
  assert.strictEqual(res.json?.ok, true);
  assert.strictEqual(res.json?.audit?.consoleErrors?.length ?? -1, 0);
  assert.strictEqual(res.json?.audit?.pageErrors?.length ?? -1, 0);
  assert.strictEqual(res.json?.audit?.serverErrors?.length ?? -1, 0);
  assert.ok(
    Number(res.json?.details?.visitedCount ?? 0) >= 5,
    `Expected Playwright to visit >= 5 Admin Console views, got: ${JSON.stringify(res.json?.details)}`,
  );
});

test('T2-F19-03: Admin Console UI invalid login displays uniform "Invalid credentials" without enumerating users', async () => {
  const { admin } = await createAuthedClients();
  // Create a dedicated throwaway admin user so we NEVER probe shared env.admin.username!
  const probeAdmin = await admin.createUser({ role: 'admin' });

  const res = await runPlaywrightScript('tier2/f19_ui_tier2.py', [
    '--case',
    'invalid_login',
    '--probe-user',
    probeAdmin.username,
  ]);
  assert.strictEqual(
    res.code,
    0,
    `Playwright invalid_login failed (code=${res.code}): stdout=${res.stdout} stderr=${res.stderr}`,
  );
  assert.strictEqual(res.json?.ok, true);
  assert.ok(res.json?.details?.unknownError, 'Expected visible error text for unknown user');
  assert.strictEqual(
    res.json.details.unknownError,
    res.json.details.existingError,
    'UI login error message must be strictly identical for unknown user vs existing user wrong password',
  );
});

test('T2-F19-04: SPA catch-all NEVER swallows unknown /api/v1/does-not-exist routes (returns JSON 404)', async () => {
  const env = getTestEnv();

  // 1. Direct HTTP check
  const httpRes = await rawRequest(env.baseUrl, 'GET', '/api/v1/does-not-exist');
  assert.strictEqual(httpRes.status, 404, `Expected HTTP 404 for unknown API route, got ${httpRes.status}`);
  const ct = (httpRes.headers.get('content-type') || '').toLowerCase();
  assert.ok(ct.includes('application/json'), `Expected application/json on unknown API 404, got: ${ct}`);
  assert.strictEqual(httpRes.json?.success, false);
  assert.ok(!httpRes.text.toLowerCase().includes('<!doctype html'), 'API 404 must never return SPA index.html');

  // 2. Headless Chromium browser navigation + fetch check via Playwright
  const pwRes = await runPlaywrightScript('tier2/f19_ui_tier2.py', ['--case', 'spa_api_404']);
  assert.strictEqual(
    pwRes.code,
    0,
    `Playwright spa_api_404 failed (code=${pwRes.code}): stdout=${pwRes.stdout} stderr=${pwRes.stderr}`,
  );
  assert.strictEqual(pwRes.json?.ok, true);
  assert.strictEqual(pwRes.json?.details?.navStatus, 404);
  assert.strictEqual(pwRes.json?.details?.fetchStatus, 404);
});

test('T2-F19-05: Desktop sidebar does not trap keyboard Tab focus and mobile 390x844 opens Sheet drawer with zero horizontal overflow', async () => {
  const res = await runPlaywrightScript('tier2/f19_ui_tier2.py', ['--case', 'focus_and_mobile_drawer']);
  assert.strictEqual(
    res.code,
    0,
    `Playwright focus_and_mobile_drawer failed (code=${res.code}): stdout=${res.stdout} stderr=${res.stderr}`,
  );
  assert.strictEqual(res.json?.ok, true);
  assert.strictEqual(res.json?.details?.reachedMain, true, 'Keyboard Tab navigation must escape desktop sidebar into <main>');
  assert.strictEqual(res.json?.details?.mobileDrawerOpened, true, 'Mobile 390x844 Sheet drawer must open cleanly');
  assert.ok(
    Number(res.json?.details?.drawerNavLinkCount ?? 0) >= 2,
    `Mobile 390x844 drawer must contain >= 2 navigation links: ${JSON.stringify(res.json?.details)}`,
  );
});

test('T2-F19-06: Live Web Crypto Ed25519 Signature Playground verifies VALID and detects TAMPERED after tamper toggle', async () => {
  const { admin } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const res = await runPlaywrightScript('tier2/f19_ui_tier2.py', [
    '--case',
    'playground_tamper',
    '--product-slug',
    prod.slug,
    '--license-key',
    key,
  ]);
  assert.strictEqual(
    res.code,
    0,
    `Playwright playground_tamper failed (code=${res.code}): stdout=${res.stdout} stderr=${res.stderr}`,
  );
  assert.strictEqual(res.json?.ok, true);
  assert.strictEqual(res.json?.details?.validDetected, true, 'Playground must display VALID for authentic signed response');
  assert.strictEqual(res.json?.details?.tamperedDetected, true, 'Playground tamper toggle must detect TAMPERED signature');
  assert.ok(
    typeof res.json?.details?.validText === 'string' && res.json.details.validText.length > 0,
    `Expected non-empty validText from Playground signature status badge: ${JSON.stringify(res.json?.details)}`,
  );
  assert.ok(
    typeof res.json?.details?.tamperedText === 'string' && res.json.details.tamperedText.length > 0,
    `Expected non-empty tamperedText from Playground signature status badge: ${JSON.stringify(res.json?.details)}`,
  );
});

test('T2-F20-01: Native C++17 license_cli auth rejects wrong --pin-spki with non-zero exit code', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 2, lease_ttl_seconds: 60 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);
  const activeJwk = await getActiveEd25519Jwk(client);

  const wrongSpki = '0'.repeat(64);
  assert.notStrictEqual(wrongSpki, env.spkiSha256.toLowerCase());

  const cliRes = await runLicenseCli(
    [
      'auth',
      '--host', env.tlsHost,
      '--port', String(env.tlsPort),
      '--app', prod.slug,
      '--key', key,
      '--pubkey', activeJwk.x,
      '--ca', env.certPath,
      '--pin-spki', wrongSpki,
      '--hwid', makeFingerprint(`cli-pin-${uid('f')}`),
      '--json',
    ],
    { timeoutMs: 15_000 },
  );

  assert.strictEqual(cliRes.timedOut, false, 'license_cli must not hang on SPKI pin mismatch');
  assert.ok(cliRes.code !== 0 && cliRes.code !== null, `Expected non-zero exit on --pin-spki mismatch, got code=${cliRes.code}`);
  const pinDiag = `${cliRes.stdout}\n${cliRes.stderr}`;
  assert.ok(
    /pin|spki|fingerprint|sha256|sha-256|cert|tls|ssl|handshake|x509/i.test(pinDiag),
    `Expected SPKI/TLS pin mismatch diagnostic (not a generic error): stdout=${cliRes.stdout} stderr=${cliRes.stderr}`,
  );
  assert.doesNotMatch(
    pinDiag,
    /unknown\s+(?:option|flag|argument|command)|unrecognized\s+(?:option|flag|argument)|usage:/i,
    `license_cli failed with CLI usage/argument error instead of SPKI pin check: ${pinDiag}`,
  );
});

test('T2-F20-02: Native C++17 license_cli auth rejects wrong --pubkey (Ed25519 signature mismatch)', async () => {
  const { env, admin } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 2, lease_ttl_seconds: 60 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  // Generate an unrelated Ed25519 public key (base64url raw 32 bytes).
  const unrelated = generateKeyPairSync('ed25519');
  const wrongPubB64Url = unrelated.publicKey.export({ format: 'jwk' }).x;
  assert.ok(typeof wrongPubB64Url === 'string' && wrongPubB64Url.length > 0);

  const cliRes = await runLicenseCli(
    [
      'auth',
      '--host', env.tlsHost,
      '--port', String(env.tlsPort),
      '--app', prod.slug,
      '--key', key,
      '--pubkey', wrongPubB64Url,
      '--ca', env.certPath,
      '--pin-spki', env.spkiSha256,
      '--hwid', makeFingerprint(`cli-pub-${uid('f')}`),
      '--json',
    ],
    { timeoutMs: 15_000 },
  );

  assert.strictEqual(cliRes.timedOut, false, 'license_cli must not hang on Ed25519 pubkey mismatch');
  assert.ok(cliRes.code !== 0 && cliRes.code !== null, `Expected non-zero exit on wrong --pubkey, got code=${cliRes.code}`);
  const pubDiag = `${cliRes.stdout}\n${cliRes.stderr}`;
  assert.ok(
    /sig|ed25519|pubkey|public.?key|verif|untrusted|authenticat/i.test(pubDiag),
    `Expected Ed25519 signature/pubkey mismatch diagnostic (not a generic error): stdout=${cliRes.stdout} stderr=${cliRes.stderr}`,
  );
  assert.doesNotMatch(
    pubDiag,
    /unknown\s+(?:option|flag|argument|command)|unrecognized\s+(?:option|flag|argument)|usage:/i,
    `license_cli failed with CLI usage/argument error instead of Ed25519 verification: ${pubDiag}`,
  );
});

test('T2-F20-03: Native C++17 license_cli verify-cert rejects tampered .lic certificate and wrong --hwid', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: 86400,
    allow_offline: true,
    offline_cert_ttl_seconds: 86400,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);
  const fpGood = makeFingerprint(`cli-cert-good-${uid('f')}`);
  const fpWrong = makeFingerprint(`cli-cert-wrong-${uid('f')}`);
  const activeJwk = await getActiveEd25519Jwk(client);

  const certRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/offline-cert`, {
    type: 'machine',
    domain: 'machine',
    algorithm: 'aes-256-gcm+ed25519',
    licenseKey: key,
    fingerprint: fpGood,
  });
  assert.strictEqual(certRes.status, 200, `Export machine cert failed: ${certRes.text}`);
  const validPem = extractCertPem(certRes);

  // Preserve the server's exact PEM armor header/footer (e.g. MACHINE CERTIFICATE vs MACHINE FILE).
  const pemLines = validPem.trim().split(/\r?\n/);
  const beginLine = pemLines[0];
  const endLine = pemLines[pemLines.length - 1];
  assert.match(beginLine, /^-----BEGIN [A-Z0-9 ]+-----$/, `Unexpected PEM BEGIN header: ${beginLine}`);
  assert.match(endLine, /^-----END [A-Z0-9 ]+-----$/, `Unexpected PEM END footer: ${endLine}`);

  const envObj = parseOfflineCertPem(validPem);
  const flipped = envObj.enc[0] === 'A' ? 'B' : 'A';
  const tamperedB64 = Buffer.from(JSON.stringify({ ...envObj, enc: flipped + envObj.enc.slice(1) }), 'utf8').toString('base64');
  const tamperedPem = `${beginLine}\n${tamperedB64}\n${endLine}\n`;

  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'sls-t2-f20-cert-'));
  try {
    const validPath = path.join(tmpDir, 'valid.lic');
    const tamperedPath = path.join(tmpDir, 'tampered.lic');
    writeFileSync(validPath, validPem, 'utf8');
    writeFileSync(tamperedPath, tamperedPem, 'utf8');

    // 0. Positive control: valid machine .lic with matching --hwid MUST succeed (exit 0)
    const resValid = await runLicenseCli(
      ['verify-cert', '--cert', validPath, '--pubkey', activeJwk.x, '--key', key, '--hwid', fpGood, '--json'],
      { timeoutMs: 15_000 },
    );
    assert.strictEqual(resValid.timedOut, false, 'license_cli verify-cert timed out on positive control');
    assert.strictEqual(
      resValid.code,
      0,
      `Positive control verify-cert failed (code=${resValid.code}): stdout=${resValid.stdout} stderr=${resValid.stderr}`,
    );

    // 1. Tampered .lic rejected with non-zero exit + descriptive signature/integrity diagnostic
    const resTampered = await runLicenseCli(
      ['verify-cert', '--cert', tamperedPath, '--pubkey', activeJwk.x, '--key', key, '--hwid', fpGood, '--json'],
      { timeoutMs: 15_000 },
    );
    assert.strictEqual(resTampered.timedOut, false);
    assert.ok(resTampered.code !== 0 && resTampered.code !== null, `Expected non-zero exit for tampered .lic, got ${resTampered.code}`);
    const tamperedDiag = `${resTampered.stdout}\n${resTampered.stderr}`;
    assert.ok(
      /sig|ed25519|tamper|verif|integrity|decrypt|auth.?tag|gcm|invalid/i.test(tamperedDiag),
      `Expected descriptive signature/integrity diagnostic for tampered .lic: stdout=${resTampered.stdout} stderr=${resTampered.stderr}`,
    );
    assert.doesNotMatch(
      tamperedDiag,
      /unknown\s+(?:option|flag|argument|command)|unrecognized\s+(?:option|flag|argument)|usage:/i,
      `Unexpected CLI usage error on tampered .lic: ${tamperedDiag}`,
    );

    // 2. Valid machine .lic with wrong --hwid rejected with non-zero exit + descriptive decryption/HWID diagnostic
    const resWrongHwid = await runLicenseCli(
      ['verify-cert', '--cert', validPath, '--pubkey', activeJwk.x, '--key', key, '--hwid', fpWrong, '--json'],
      { timeoutMs: 15_000 },
    );
    assert.strictEqual(resWrongHwid.timedOut, false);
    assert.ok(resWrongHwid.code !== 0 && resWrongHwid.code !== null, `Expected non-zero exit for wrong --hwid, got ${resWrongHwid.code}`);
    const wrongHwidDiag = `${resWrongHwid.stdout}\n${resWrongHwid.stderr}`;
    assert.ok(
      /decrypt|auth.?tag|gcm|cipher|hwid|fingerprint|machine|mismatch|key|invalid|verif/i.test(wrongHwidDiag),
      `Expected descriptive decryption/HWID diagnostic for wrong --hwid: stdout=${resWrongHwid.stdout} stderr=${resWrongHwid.stderr}`,
    );
    assert.doesNotMatch(
      wrongHwidDiag,
      /unknown\s+(?:option|flag|argument|command)|unrecognized\s+(?:option|flag|argument)|usage:/i,
      `Unexpected CLI usage error on wrong --hwid: ${wrongHwidDiag}`,
    );
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('T2-F20-04: Native C++17 license_cli auth exits cleanly with non-zero revocation status on live SESSION_REVOKED', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 2,
    lease_ttl_seconds: 60,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);
  const activeJwk = await getActiveEd25519Jwk(client);

  const child = spawnProcess(LICENSE_CLI_PATH, [
    'auth',
    '--host', env.tlsHost,
    '--port', String(env.tlsPort),
    '--app', prod.slug,
    '--key', key,
    '--pubkey', activeJwk.x,
    '--ca', env.certPath,
    '--pin-spki', env.spkiSha256,
    '--hwid', makeFingerprint(`cli-kick-${uid('f')}`),
    '--heartbeat-wait', '15',
    '--json',
  ]);

  try {
    // Poll until the C++ CLI's live TLS session appears in /api/v1/admin/sessions.
    let sessionLive = false;
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline && !sessionLive) {
      if (child.proc.exitCode !== null) {
        throw new Error(`license_cli exited prematurely before revoke (code=${child.proc.exitCode}): stdout=${child.stdoutBuf()} stderr=${child.stderrBuf()}`);
      }
      const found = await findAdminSession(admin, (s) => (s.license_id ?? s.licenseId) === lic.id);
      if (found) {
        sessionLive = true;
        break;
      }
      await sleep(150);
    }
    assert.strictEqual(sessionLive, true, `C++ CLI session did not register in time: stdout=${child.stdoutBuf()} stderr=${child.stderrBuf()}`);

    // Admin revokes license -> server pushes SESSION_REVOKED -> C++ CLI must exit cleanly with non-zero code!
    const revRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/revoke`, { reason: 'T2-F20-04 cli live kick' });
    assert.strictEqual(revRes.status, 200);

    const exitRes = await child.waitExit(5000);
    assert.strictEqual(exitRes.signal, null, `license_cli should exit cleanly on SESSION_REVOKED, not crash with signal ${exitRes.signal}`);
    assert.ok(exitRes.code !== 0 && exitRes.code !== null, `Expected non-zero revocation exit code, got ${exitRes.code}`);
    assert.ok(
      /SESSION_REVOKED|revoked/i.test(`${exitRes.stdout}\n${exitRes.stderr}`),
      `Expected SESSION_REVOKED in license_cli output: stdout=${exitRes.stdout} stderr=${exitRes.stderr}`,
    );
  } finally {
    await child.kill('SIGKILL');
  }
});

test('T2-F20-05: Node/TS SDK rejects tampered Ed25519 signature, tampered Digest body, and backward X-Server-Time clock rollback', async () => {
  // Dynamic import of allowlisted public dist surface (sdk/node/dist/index.js).
  const sdk = await import('../../../sdk/node/dist/index.js');
  const SdkCtor = sdk.LicenseClient ?? sdk.SecureLicenseClient ?? sdk.SlsClient ?? sdk.Client ?? sdk.default;
  assert.strictEqual(typeof SdkCtor, 'function', `Expected public SDK client constructor export from sdk/node/dist/index.js, got keys: ${Object.keys(sdk).join(', ')}`);

  // Spin up an ephemeral local HTTP MITM server with a real Ed25519 keypair + RFC 7638 JWKS.
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pubJwk = publicKey.export({ format: 'jwk' });
  const kid = computeJwkThumbprint(pubJwk);
  const jwksDoc = { keys: [{ kty: 'OKP', crv: 'Ed25519', x: pubJwk.x, kid, use: 'sig', alg: 'EdDSA', status: 'active' }] };

  let mode = 'tamper_sig';
  const baseServerTime = Date.now();

  const server = http.createServer((req, res) => {
    const reqUrl = req.url || '/';
    if (req.method === 'GET' && reqUrl.startsWith('/.well-known/jwks.json')) {
      const body = Buffer.from(JSON.stringify(jwksDoc), 'utf8');
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': body.length });
      res.end(body);
      return;
    }

    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawReq = Buffer.concat(chunks).toString('utf8');
      let parsedReq = {};
      try {
        parsedReq = rawReq ? JSON.parse(rawReq) : {};
      } catch {
        parsedReq = {};
      }
      const reqNonce = String(req.headers['x-request-nonce'] || parsedReq.nonce || randomNonce(24));
      const serverTime = mode === 'clock_rollback' ? baseServerTime - 120_000 : baseServerTime;
      const dateStr = new Date(serverTime).toUTCString();
      const hostHdr = String(req.headers.host || '127.0.0.1');

      const respObj = {
        success: true,
        valid: true,
        code: 'VALID',
        message: 'ok',
        serverTime,
        nonce: reqNonce,
        data: { licenseId: 'lic-mitm-test', status: 'active' },
      };
      const signedBodyBuf = Buffer.from(JSON.stringify(respObj), 'utf8');
      const digest = `sha-256=${createHash('sha256').update(signedBodyBuf).digest('base64')}`;
      const canonical = buildCanonicalSigningString({
        method: req.method || 'POST',
        pathAndQuery: reqUrl,
        host: hostHdr,
        date: dateStr,
        serverTime: String(serverTime),
        responseNonce: reqNonce,
        digest,
      });

      const sigBuf = Buffer.from(cryptoSign(null, Buffer.from(canonical, 'utf8'), privateKey));
      if (mode === 'tamper_sig') {
        sigBuf[0] ^= 0x01;
      }

      const wireBody =
        mode === 'tamper_body'
          ? Buffer.from(JSON.stringify({ ...respObj, message: 'TAMPERED_BY_MITM' }), 'utf8')
          : signedBodyBuf;

      const sigHeader = `keyid="${kid}", algorithm="ed25519", headers="(request-target) host date x-server-time x-response-nonce digest", signature="${sigBuf.toString('base64')}"`;
      res.writeHead(200, {
        'content-type': 'application/json',
        date: dateStr,
        'x-server-time': String(serverTime),
        'x-response-nonce': reqNonce,
        digest,
        'x-license-signature': sigHeader,
        'content-length': wireBody.length,
      });
      res.end(wireBody);
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const mockBaseUrl = `http://127.0.0.1:${port}`;

  try {
    const sdkClient = new SdkCtor({
      baseUrl: mockBaseUrl,
      product: 'sdk-test-prod',
      publicKey: pubJwk.x,
    });

    // 1. Tampered Ed25519 signature MUST throw/reject!
    mode = 'tamper_sig';
    await assert.rejects(
      () => sdkClient.validate({ product: 'sdk-test-prod', licenseKey: 'TEST-22222-22222-22222-22222-22' }),
      /sig|ed25519|verify|invalid|tamper|digest/i,
      'Node SDK must reject tampered Ed25519 signature',
    );

    // 2. Tampered body (Digest mismatch) MUST throw/reject!
    mode = 'tamper_body';
    await assert.rejects(
      () => sdkClient.validate({ product: 'sdk-test-prod', licenseKey: 'TEST-22222-22222-22222-22222-22' }),
      /digest|hash|sig|tamper|mismatch|invalid/i,
      'Node SDK must reject tampered response body failing Digest verification',
    );

    // 3. Monotonic clock rollback: valid response at T1 succeeds, then rollback to T1 - 120s MUST throw/reject!
    mode = 'clock_valid';
    const okRes = await sdkClient.validate({ product: 'sdk-test-prod', licenseKey: 'TEST-22222-22222-22222-22222-22' });
    assert.ok(okRes && (okRes.valid === true || okRes.code === 'VALID'), `Baseline valid SDK call failed: ${JSON.stringify(okRes)}`);

    mode = 'clock_rollback';
    await assert.rejects(
      () => sdkClient.validate({ product: 'sdk-test-prod', licenseKey: 'TEST-22222-22222-22222-22222-22' }),
      /clock|rollback|monotonic|time|skew|backward/i,
      'Node SDK must reject backward X-Server-Time monotonic clock rollback',
    );
  } finally {
    await new Promise((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections?.();
    });
  }
});

test('T2-F20-06: NODE_ENV=production refuses boot immediately on missing, weak (< 32 byte), or placeholder secrets', async () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'sls-t2-f20-prod-'));
  try {
    const httpPort = await getFreePort('127.0.0.1');
    const tlsPort = await getFreePort('127.0.0.1');
    const certDir = path.join(tmpDir, 'certs');
    const { certPath, keyPath } = generateSelfSignedCert(certDir, 'localhost');

    const strongKek = randomBytes(32).toString('hex');
    const strongKeyPepper = randomBytes(32).toString('hex');
    const strongTokenPepper = randomBytes(32).toString('hex');

    const isolatedBaseEnv = {
      NODE_ENV: 'production',
      SERVER_MODE: 'combined',
      HTTP_HOST: '127.0.0.1',
      HTTP_PORT: String(httpPort),
      TLS_ENABLED: 'true',
      TLS_HOST: '127.0.0.1',
      TLS_PORT: String(tlsPort),
      TLS_CERT_PATH: certPath,
      TLS_KEY_PATH: keyPath,
      DB_DIALECT: 'sqlite',
      DB_PATH: path.join(tmpDir, 'prod-boot.db'),
      VAULT_DIR: path.join(tmpDir, 'vault'),
    };

    const bootCases = [
      {
        label: 'missing all secrets',
        env: { ...isolatedBaseEnv },
      },
      {
        label: 'short MASTER_KEK (< 32 bytes)',
        env: {
          ...isolatedBaseEnv,
          MASTER_KEK: 'deadbeef12345678',
          KEY_PEPPER: strongKeyPepper,
          TOKEN_PEPPER: strongTokenPepper,
        },
      },
      {
        label: 'placeholder "change-in-production"',
        env: {
          ...isolatedBaseEnv,
          MASTER_KEK: `change-in-production-${'a'.repeat(44)}`,
          KEY_PEPPER: strongKeyPepper,
          TOKEN_PEPPER: strongTokenPepper,
        },
      },
      {
        label: 'placeholder "your-"',
        env: {
          ...isolatedBaseEnv,
          MASTER_KEK: strongKek,
          KEY_PEPPER: `your-key-pepper-placeholder-${'b'.repeat(36)}`,
          TOKEN_PEPPER: strongTokenPepper,
        },
      },
      {
        label: 'placeholder "default"',
        env: {
          ...isolatedBaseEnv,
          MASTER_KEK: strongKek,
          KEY_PEPPER: strongKeyPepper,
          TOKEN_PEPPER: `default-token-pepper-value-${'c'.repeat(38)}`,
        },
      },
      {
        label: 'placeholder "secret"',
        env: {
          ...isolatedBaseEnv,
          MASTER_KEK: `super-secret-master-key-value-${'d'.repeat(35)}`,
          KEY_PEPPER: strongKeyPepper,
          TOKEN_PEPPER: strongTokenPepper,
        },
      },
      {
        label: 'placeholder "password"',
        env: {
          ...isolatedBaseEnv,
          MASTER_KEK: strongKek,
          KEY_PEPPER: `my-password-pepper-value-here-${'e'.repeat(35)}`,
          TOKEN_PEPPER: strongTokenPepper,
        },
      },
      {
        label: 'placeholder "123456" inside valid 64-char hex',
        env: {
          ...isolatedBaseEnv,
          MASTER_KEK: strongKek,
          KEY_PEPPER: strongKeyPepper,
          TOKEN_PEPPER: `ab123456cd${'e9'.repeat(27)}`,
        },
      },
    ];

    for (const c of bootCases) {
      const res = await runServerBootAttempt(c.env, 8000);
      assert.strictEqual(
        res.timedOut,
        false,
        `Production boot (${c.label}) must fail closed immediately instead of timing out`,
      );
      assert.ok(
        res.code !== 0 && res.code !== null,
        `Production boot (${c.label}) must exit non-zero, got code=${res.code}, stderr=${res.stderr}`,
      );
    }
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
