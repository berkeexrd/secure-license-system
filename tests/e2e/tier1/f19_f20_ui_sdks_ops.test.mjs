import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, X509Certificate } from 'node:crypto';
import { access, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { REPO_ROOT, getTestEnv, uid, makeFingerprint } from '../lib/env.mjs';
import { computeSpkiSha256, spawnIsolatedServer } from '../lib/server.mjs';
import { parseOfflineCertPem } from '../lib/crypto.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import { runProcess, runLicenseCli, runPlaywrightScript } from '../lib/cli-runner.mjs';

async function loginAdmin(env) {
  const admin = new AdminClient(env.baseUrl);
  const res = await admin.login(env.admin.username, env.admin.password);
  assert.equal(res.status, 200, `Admin login failed: ${res.status} ${res.text}`);
  assert.ok(admin.csrfToken);
  return admin;
}

function getLicenseKey(lic) {
  const key = lic?.key ?? lic?.licenseKey ?? lic?.license_key;
  assert.equal(typeof key, 'string');
  assert.ok(key.length >= 16);
  return key;
}

function extractPem(res) {
  const d = res.json?.data ?? res.json;
  const pem =
    (typeof res.text === 'string' && res.text.trim().startsWith('-----BEGIN ') ? res.text.trim() : null) ??
    d?.certificate ??
    d?.cert ??
    d?.pem ??
    d?.lic;
  assert.equal(typeof pem, 'string', `Expected PEM .lic in response: ${res.text}`);
  assert.ok(pem.includes('-----BEGIN '));
  return pem;
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j += 1) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildValidZip(entryName, payloadBuf) {
  const nameBuf = Buffer.from(entryName, 'utf8');
  const checksum = crc32(payloadBuf);
  const size = payloadBuf.length;

  const localHeader = Buffer.alloc(30 + nameBuf.length);
  localHeader.writeUInt32LE(0x04034b50, 0);
  localHeader.writeUInt16LE(20, 4);
  localHeader.writeUInt16LE(0, 6);
  localHeader.writeUInt16LE(0, 8);
  localHeader.writeUInt16LE(0, 10);
  localHeader.writeUInt16LE(0, 12);
  localHeader.writeUInt32LE(checksum, 14);
  localHeader.writeUInt32LE(size, 18);
  localHeader.writeUInt32LE(size, 22);
  localHeader.writeUInt16LE(nameBuf.length, 26);
  localHeader.writeUInt16LE(0, 28);
  nameBuf.copy(localHeader, 30);

  const centralOffset = localHeader.length + payloadBuf.length;
  const centralHeader = Buffer.alloc(46 + nameBuf.length);
  centralHeader.writeUInt32LE(0x02014b50, 0);
  centralHeader.writeUInt16LE(20, 4);
  centralHeader.writeUInt16LE(20, 6);
  centralHeader.writeUInt16LE(0, 8);
  centralHeader.writeUInt16LE(0, 10);
  centralHeader.writeUInt16LE(0, 12);
  centralHeader.writeUInt16LE(0, 14);
  centralHeader.writeUInt32LE(checksum, 16);
  centralHeader.writeUInt32LE(size, 20);
  centralHeader.writeUInt32LE(size, 24);
  centralHeader.writeUInt16LE(nameBuf.length, 28);
  centralHeader.writeUInt16LE(0, 30);
  centralHeader.writeUInt16LE(0, 32);
  centralHeader.writeUInt16LE(0, 34);
  centralHeader.writeUInt16LE(0, 36);
  centralHeader.writeUInt32LE(0, 38);
  centralHeader.writeUInt32LE(0, 42);
  nameBuf.copy(centralHeader, 46);

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(centralHeader.length, 12);
  eocd.writeUInt32LE(centralOffset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([localHeader, payloadBuf, centralHeader, eocd]);
}

function assertPlaywrightClean(res, caseId) {
  assert.equal(
    res.code,
    0,
    `Playwright ${caseId} exited with code ${res.code}\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`,
  );
  assert.ok(res.json && res.json.ok === true, `Expected structured ok:true JSON from ${caseId}, got:\n${res.stdout}`);
  assert.equal(res.json.case, caseId);
  assert.deepEqual(res.json.audit?.consoleErrors ?? [], [], `${caseId} had browser console errors`);
  assert.deepEqual(res.json.audit?.pageErrors ?? [], [], `${caseId} had uncaught page errors`);
  assert.deepEqual(res.json.audit?.serverErrors ?? [], [], `${caseId} had 5xx server responses`);
}

// ============================================================================
// F19: 21st.dev Obsidian Monochrome Admin Console UI (6 tests)
// ============================================================================

test('T1-F19-01: Playwright renders /login in dark obsidian theme and logs in via HttpOnly cookie with clean audit', async () => {
  const res = await runPlaywrightScript('tier1/f19_ui_tier1.py', ['--case', 'T1-F19-01']);
  assertPlaywrightClean(res, 'T1-F19-01');
  assert.equal(res.json.httpOnlySessionCookie, true, 'Expected HttpOnly session cookie in browser context');
  assert.equal(res.json.darkThemeDetected, true, 'Expected dark obsidian login background');
  assert.ok(
    typeof res.json.loginLuminance === 'number' && res.json.loginLuminance < 60,
    `Expected dark obsidian /login luminance < 60, got ${res.json.loginLuminance}`,
  );
});

test('T1-F19-02: Playwright verifies App Shell Collapsible Sidebar (Cmd/Ctrl+B) and Command Palette (Cmd/Ctrl+K) navigation', async () => {
  const res = await runPlaywrightScript('tier1/f19_ui_tier1.py', ['--case', 'T1-F19-02']);
  assertPlaywrightClean(res, 'T1-F19-02');
  assert.equal(res.json.sidebarToggled, true, 'Expected sidebar width/state change on collapse toggle');
  assert.equal(res.json.commandPaletteNavigated, true, 'Expected Command Palette navigation to succeed');
  assert.equal(res.json.commandPaletteClosed, true, 'Expected Command Palette dialog to close after navigation');
  assert.notEqual(res.json.finalUrl, res.json.urlBefore, 'Expected Command Palette navigation to change page URL');
  assert.match(String(res.json.finalUrl || ''), /\/licenses\b/i, 'Expected Command Palette to navigate to /licenses');
});

test('T1-F19-03: Playwright verifies Overview Bento Grid KPI cards, View as Table chart toggle, and live SSE feed', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const res = await runPlaywrightScript('tier1/f19_ui_tier1.py', [
    '--case',
    'T1-F19-03',
    '--product-slug',
    prod.slug,
    '--license-key',
    licenseKey,
  ]);
  assertPlaywrightClean(res, 'T1-F19-03');
  assert.ok(res.json.kpiCardCount >= 1, 'Expected numeric KPI cards on Overview Bento grid');
  assert.equal(res.json.tableToggleVisible, true, 'Expected accessible table after clicking View as Table');
  assert.equal(res.json.sseStreamConnected, true, 'Expected live HTTP 200 text/event-stream /api/v1/admin/realtime/stream connection');
  assert.equal(res.json.liveFeedObserved, true, 'Expected live SSE activity feed container');
  assert.equal(res.json.liveFeedUpdated, true, 'Expected live SSE feed DOM to update after triggered client validate');
});

test('T1-F19-04: Playwright verifies Licenses Vault generate/copy/revoke, Slide-Over Drawer, and icon+text status pills', async () => {
  const srv = await spawnIsolatedServer({ prefix: 'sls-e2e-t1-f19-04-', seedDemoData: false });
  try {
    const admin = await loginAdmin(srv.env);

    const prod = await admin.createProduct();
    const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
    const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
    const licenseKey = getLicenseKey(lic);
    const keyPrefix = String(lic.key_prefix ?? lic.keyPrefix ?? prod.key_prefix ?? licenseKey.split('-')[0] ?? '');
    const keyLast4 = String(lic.key_last4 ?? lic.keyLast4 ?? licenseKey.replace(/-/g, '').slice(-4));

    const res = await runPlaywrightScript(
      'tier1/f19_ui_tier1.py',
      [
        '--case',
        'T1-F19-04',
        '--product-name',
        prod.name,
        '--policy-name',
        policy.name,
        '--license-id',
        lic.id,
        '--key-prefix',
        keyPrefix,
        '--key-last4',
        keyLast4,
      ],
      { envFile: srv.envFile },
    );
    assertPlaywrightClean(res, 'T1-F19-04');
    assert.equal(res.json.generatedAndCopyVisible, true, 'Expected generated one-time key + copy control');
    assert.equal(res.json.generatedKeyMatched, true, 'Expected Crockford Base32 key displayed inside generator dialog');
    assert.equal(res.json.targetLicenseId, lic.id, 'Expected UI revoke to target this test license ID');
    assert.equal(res.json.revokedLicenseId, lic.id, 'Expected revokedLicenseId to match this test license ID');
    assert.equal(res.json.drawerOpened, true, 'Expected license slide-over drawer to open');
    assert.equal(res.json.statusPillHasIconAndText, true, 'Expected WCAG-AA status pill with both SVG icon and text');
    assert.equal(res.json.revokeHttpStatus, 200, 'Expected POST /api/v1/admin/licenses/:id/revoke HTTP 200');
    assert.equal(res.json.revokedInUi, true, 'Expected license revocation to reflect in drawer/row UI');

    // Authoritative backend cross-check: confirm our exact target license was revoked in DB and belongs to this test product
    const revokedId = res.json.revokedLicenseId;
    const verifyRes = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(revokedId)}`);
    assert.equal(verifyRes.status, 200, `Expected 200 fetching revoked license ${revokedId}: ${verifyRes.text}`);
    const updatedLic = verifyRes.json?.data ?? verifyRes.json;
    assert.equal(
      updatedLic?.product_id ?? updatedLic?.productId,
      prod.id,
      `UI-revoked license ${revokedId} must belong to test product ${prod.id} (prevent cross-test sabotage)`,
    );
    assert.equal(
      String(updatedLic?.status || '').toLowerCase(),
      'revoked',
      `Expected license ${revokedId} status to be 'revoked' in backend after UI revoke`,
    );
  } finally {
    await srv.stop();
  }
});

test('T1-F19-05: Playwright verifies Live API and In-Browser Web Crypto Ed25519 Signature Playground reports VALID', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const res = await runPlaywrightScript('tier1/f19_ui_tier1.py', [
    '--case',
    'T1-F19-05',
    '--product-slug',
    prod.slug,
    '--license-key',
    licenseKey,
  ]);
  assertPlaywrightClean(res, 'T1-F19-05');
  assert.equal(res.json.validateHttpStatus, 200, 'Expected Playground live validate request HTTP 200');
  assert.equal(res.json.signatureArtifactsObserved, true, 'Expected x-license-signature / Digest response artifacts rendered');
  assert.equal(res.json.signatureValidBadge, true, 'Expected in-browser Web Crypto verification badge VALID');
});

test('T1-F19-06: Playwright verifies Dark/Light and TR/EN toggles plus zero horizontal overflow across all 4 viewports', async () => {
  const res = await runPlaywrightScript('tier1/f19_ui_tier1.py', ['--case', 'T1-F19-06']);
  assertPlaywrightClean(res, 'T1-F19-06');
  assert.equal(res.json.themeToggled, true, 'Expected Light/Dark theme switch to update root visual state');
  assert.ok(typeof res.json.luminanceBefore === 'number' && typeof res.json.luminanceAfter === 'number');
  assert.notEqual(res.json.luminanceBefore, res.json.luminanceAfter, 'Expected sRGB canvas luminance to change on Dark/Light toggle');
  assert.equal(res.json.localeToggled, true, 'Expected TR/EN locale toggle to update visible copy');
  assert.deepEqual(
    res.json.checkedViewports,
    ['1440x900', '1280x720', '768x1024', '390x844'],
    'Expected all 4 responsive viewports verified without horizontal overflow',
  );
});

// ============================================================================
// F20: C++17 SDK/CLI, Node/TS SDK, Hygiene, Docker, CI & Docs (6 tests)
// ============================================================================

test('T1-F20-01: Native C++17 license_cli --version and hwid --json execute deterministically with zero placeholders', async () => {
  const ver = await runLicenseCli(['--version']);
  assert.equal(ver.code, 0, `license_cli --version failed (code=${ver.code}): ${ver.stderr}`);
  assert.ok(ver.stdout.trim().length > 0, 'Expected non-empty version output');

  const hwid1 = await runLicenseCli(['hwid', '--json']);
  assert.equal(hwid1.code, 0, `license_cli hwid --json #1 failed: ${hwid1.stderr}`);
  const parsed1 = JSON.parse(hwid1.stdout.trim());

  const hwid2 = await runLicenseCli(['hwid', '--json']);
  assert.equal(hwid2.code, 0, `license_cli hwid --json #2 failed: ${hwid2.stderr}`);
  const parsed2 = JSON.parse(hwid2.stdout.trim());

  assert.match(String(parsed1.fingerprint || ''), /^[a-f0-9]{64}$/i, 'Expected 64-hex HWID fingerprint');
  assert.equal(parsed1.fingerprint, parsed2.fingerprint, 'HWID fingerprint must be deterministic across invocations');
  assert.ok(Array.isArray(parsed1.components) && parsed1.components.length >= 1, 'Expected non-empty components[]');

  const serialized = JSON.stringify(parsed1).toLowerCase();
  for (const forbidden of ['placeholder', 'unknown-stub', '0000000000000000']) {
    assert.equal(serialized.includes(forbidden), false, `HWID output must never contain placeholder "${forbidden}"`);
  }
});

test('T1-F20-02: Native C++17 license_cli verify-cert verifies a real server-issued offline .lic certificate', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);
  const jwks = await client.fetchJwks(true);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 86400,
    allow_offline: true,
    offline_cert_ttl_seconds: 86400,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const certRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/offline-cert`, {
    type: 'license',
    algorithm: 'aes-256-gcm+ed25519',
    licenseKey,
  });
  assert.equal(certRes.status, 200, `Offline cert export failed: ${certRes.status} ${certRes.text}`);
  const pemText = extractPem(certRes);
  const envelope = parseOfflineCertPem(pemText);

  const signingJwk = jwks.keys.find((k) => k.kid === envelope.kid);
  assert.ok(signingJwk?.x, `Offline cert signing kid "${envelope.kid}" not found in JWKS`);

  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'sls-e2e-cli-cert-'));
  try {
    const certPath = path.join(tmpDir, 'license.lic');
    await writeFile(certPath, pemText, 'utf8');

    const res = await runLicenseCli([
      'verify-cert',
      '--cert',
      certPath,
      '--pubkey',
      signingJwk.x,
      '--key',
      licenseKey,
      '--json',
    ]);
    assert.equal(res.code, 0, `license_cli verify-cert failed (code=${res.code}): ${res.stdout}\n${res.stderr}`);
    const parsed = JSON.parse(res.stdout.trim());
    assert.equal(
      parsed.valid ?? parsed.success ?? parsed.ok,
      true,
      `Expected explicit positive verify-cert verdict in JSON output, got: ${res.stdout}`,
    );
    assert.equal(parsed.error, undefined, `Unexpected error in verify-cert output: ${res.stdout}`);
    const verifiedLicId =
      parsed.license_id ??
      parsed.licenseId ??
      parsed.payload?.license_id ??
      parsed.payload?.licenseId ??
      parsed.data?.license_id ??
      parsed.data?.licenseId ??
      parsed.claims?.license_id ??
      parsed.claims?.licenseId ??
      parsed.payload?.id ??
      parsed.data?.id ??
      parsed.id;
    assert.equal(
      verifiedLicId,
      lic.id,
      `Expected verify-cert JSON claims to match license_id=${lic.id}, got: ${res.stdout}`,
    );
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test('T1-F20-03: Native C++17 license_cli auth completes TLS 1.3 pin, Ed25519 verify, --get-var, and --download', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);
  const jwks = await client.fetchJwks(true);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL', max_machines: 2 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const varVal = `cli-secret-${uid('v')}`;
  const varRes = await admin.post('/api/v1/admin/variables', {
    product_id: prod.id,
    scope: 'license',
    scope_id: lic.id,
    var_key: 'cli_var',
    var_value: varVal,
    is_secret: true,
  });
  assert.ok(varRes.status === 201 || varRes.status === 200, `POST /variables failed: ${varRes.status} ${varRes.text}`);

  const fileid = uid('cli-bin');
  const fileBytes = buildValidZip('cli-asset.txt', Buffer.from(`cpp-cli-download-${fileid}-`.repeat(128), 'utf8'));
  const expectedSha = createHash('sha256').update(fileBytes).digest('hex');

  const upRes = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: { product_id: prod.id, fileid, version: '1.0.0' },
    filename: 'cli-asset.zip',
    content: fileBytes,
    contentType: 'application/zip',
  });
  assert.ok(upRes.status === 201 || upRes.status === 200);

  const activeKeyProbe = await client.validate({ product: prod.slug, licenseKey });
  assert.equal(activeKeyProbe.status, 200);
  const activeJwk =
    jwks.keys.find((k) => k.kid === activeKeyProbe.verified?.kid) ??
    jwks.keys.find((k) => k.status === 'active') ??
    jwks.keys[0];
  assert.ok(activeJwk?.x, 'Expected active Ed25519 JWK with x coordinate in JWKS');
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'sls-e2e-cli-auth-'));
  try {
    const outPath = path.join(tmpDir, 'downloaded.zip');
    const res = await runLicenseCli([
      'auth',
      '--host',
      env.tlsHost,
      '--port',
      String(env.tlsPort),
      '--app',
      prod.slug,
      '--key',
      licenseKey,
      '--pubkey',
      activeJwk.x,
      '--pin-spki',
      env.spkiSha256,
      '--ca',
      env.certPath,
      '--client-version',
      '1.0.0',
      '--get-var',
      'cli_var',
      '--download',
      fileid,
      '--out',
      outPath,
      '--json',
    ]);
    assert.equal(res.code, 0, `license_cli auth failed (code=${res.code}): ${res.stdout}\n${res.stderr}`);
    const parsed = JSON.parse(res.stdout.trim());
    assert.equal(
      parsed.valid ?? parsed.authenticated ?? parsed.success ?? parsed.ok,
      true,
      `Expected explicit positive auth verdict in license_cli auth JSON output, got: ${res.stdout}`,
    );
    assert.equal(parsed.error, undefined, `Unexpected error in license_cli auth output: ${res.stdout}`);
    assert.ok(res.stdout.includes(varVal), `Expected CLI --get-var output to include "${varVal}"`);

    const diskBuf = await readFile(outPath);
    assert.equal(createHash('sha256').update(diskBuf).digest('hex'), expectedSha);
    assert.ok(diskBuf.equals(fileBytes), 'CLI downloaded file must equal uploaded vault artifact byte-for-byte');
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test('T1-F20-04: Zero-dep Node/TS SDK (sdk/node/dist/index.js) executes validate, activate, heartbeat, and verifyOfflineCert', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);
  const jwks = await client.fetchJwks(true);

  // Confirm sdk/node has zero runtime dependencies
  const sdkPkg = JSON.parse(await readFile(path.join(REPO_ROOT, 'sdk', 'node', 'package.json'), 'utf8'));
  const runtimeDeps = Object.keys(sdkPkg.dependencies || {});
  assert.deepEqual(runtimeDeps, [], `sdk/node must have zero runtime dependencies, found: ${runtimeDeps.join(', ')}`);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    max_machines: 2,
    lease_ttl_seconds: 300,
    allow_offline: true,
    offline_cert_ttl_seconds: 86400,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const certRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/offline-cert`, {
    type: 'license',
    algorithm: 'aes-256-gcm+ed25519',
    licenseKey,
  });
  assert.equal(certRes.status, 200, `Offline cert export failed: ${certRes.status} ${certRes.text}`);
  const pemText = extractPem(certRes);

  // Dynamic import of public built SDK surface (exact allowlisted relative specifier)
  const sdk = await import('../../../sdk/node/dist/index.js');
  const ClientCtor = sdk.LicenseClient ?? sdk.SecureLicenseClient ?? sdk.default;
  assert.equal(typeof ClientCtor, 'function', 'Expected exported LicenseClient class in sdk/node/dist/index.js');

  const sdkClient = new ClientCtor({
    baseUrl: env.baseUrl,
    product: prod.slug,
    jwks,
  });

  try {
    const valRes = await sdkClient.validate({ licenseKey });
    assert.equal(valRes.valid, true);
    assert.equal(valRes.code, 'VALID');

    const fp = makeFingerprint();
    const actRes = await sdkClient.activate({ licenseKey, fingerprint: fp });
    assert.equal(actRes.valid, true);
    assert.equal(actRes.code, 'VALID');
    const leaseToken = actRes.leaseToken ?? actRes.data?.leaseToken ?? actRes.data?.lease_token;
    assert.ok(leaseToken);

    const hbRes = await sdkClient.heartbeat({ leaseToken });
    assert.equal(hbRes.valid, true);
    assert.equal(hbRes.code, 'VALID');

    const verifyFn =
      typeof sdkClient.verifyOfflineCert === 'function'
        ? sdkClient.verifyOfflineCert.bind(sdkClient)
        : sdk.verifyOfflineCert;
    assert.equal(typeof verifyFn, 'function', 'Expected verifyOfflineCert on Node SDK');
    const certPayload = await verifyFn({ pem: pemText, cert: pemText, pemText, licenseKey, jwks });
    assert.ok(certPayload && typeof certPayload === 'object', `Expected object from verifyOfflineCert, got ${typeof certPayload}`);
    assert.notEqual(
      certPayload.valid,
      false,
      `Node SDK verifyOfflineCert returned valid=false: ${JSON.stringify(certPayload)}`,
    );
    assert.equal(
      certPayload.error,
      undefined,
      `Node SDK verifyOfflineCert returned error: ${JSON.stringify(certPayload)}`,
    );
    const sdkCertLicId =
      certPayload.license_id ??
      certPayload.licenseId ??
      certPayload.payload?.license_id ??
      certPayload.payload?.licenseId ??
      certPayload.data?.license_id ??
      certPayload.data?.licenseId ??
      certPayload.payload?.id ??
      certPayload.id;
    assert.ok(
      certPayload.valid === true || sdkCertLicId === lic.id,
      `Expected verifyOfflineCert positive proof (valid===true or license_id===${lic.id}), got: ${JSON.stringify(certPayload)}`,
    );
    if (sdkCertLicId !== undefined) {
      assert.equal(sdkCertLicId, lic.id, `verifyOfflineCert license_id mismatch: expected ${lic.id}, got ${sdkCertLicId}`);
    }
  } finally {
    if (typeof sdkClient.stopHeartbeat === 'function') sdkClient.stopHeartbeat();
    if (typeof sdkClient.close === 'function') await sdkClient.close();
  }
});

test('T1-F20-05: scripts/generate-certs.mjs generates valid SAN TLS certificate and matching spkiSha256', async () => {
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'sls-e2e-gen-cert-'));
  try {
    const scriptPath = path.join(REPO_ROOT, 'scripts', 'generate-certs.mjs');
    const res = await runProcess(process.execPath, [scriptPath, '--out', tmpDir, '--cn', 'localhost'], {
      cwd: REPO_ROOT,
      timeoutMs: 15_000,
    });
    assert.equal(res.code, 0, `generate-certs.mjs failed (code=${res.code}): ${res.stdout}\n${res.stderr}`);

    const certPath = path.join(tmpDir, 'server.crt');
    const keyPath = path.join(tmpDir, 'server.key');
    await access(certPath);
    await access(keyPath);

    const certPem = await readFile(certPath, 'utf8');
    const x509 = new X509Certificate(certPem);
    assert.equal(x509.checkHost('localhost'), 'localhost', 'Generated cert must cover DNS:localhost SAN');
    assert.equal(x509.checkIP('127.0.0.1'), '127.0.0.1', 'Generated cert must cover IP:127.0.0.1 SAN');
    assert.equal(x509.checkIP('::1'), '::1', 'Generated cert must cover IP:::1 SAN');

    const actualSpki = computeSpkiSha256(certPem);
    assert.match(actualSpki, /^[a-f0-9]{64}$/);
    assert.ok(
      res.stdout.toLowerCase().includes(actualSpki),
      `Expected generate-certs.mjs stdout to print matching spkiSha256 (${actualSpki}), got:\n${res.stdout}`,
    );
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test('T1-F20-06: Repository hygiene, npm scripts, +x shell scripts, Docker, CI, docs, and zero vulnerable legacy deps', async () => {
  // 1. .gitignore rules
  const gitignore = await readFile(path.join(REPO_ROOT, '.gitignore'), 'utf8');
  for (const pattern of ['.agents', 'node_modules', '.env', '*.key', 'data/', 'logs/', 'dist/', 'client/build']) {
    assert.ok(gitignore.includes(pattern), `.gitignore must ignore "${pattern}"`);
  }

  // 2. Root package.json scripts and zero banned legacy deps across manifests
  const rootPkg = JSON.parse(await readFile(path.join(REPO_ROOT, 'package.json'), 'utf8'));
  const requiredScripts = ['build', 'seed', 'start', 'setup', 'start-all', 'build-client', 'clean', 'backup-db', 'restore-db', 'bench'];
  for (const scriptName of requiredScripts) {
    assert.equal(typeof rootPkg.scripts?.[scriptName], 'string', `Root package.json missing script "${scriptName}"`);
  }

  const manifestPaths = [
    path.join(REPO_ROOT, 'package.json'),
    path.join(REPO_ROOT, 'packages', 'core', 'package.json'),
    path.join(REPO_ROOT, 'server', 'package.json'),
    path.join(REPO_ROOT, 'admin-panel', 'package.json'),
    path.join(REPO_ROOT, 'sdk', 'node', 'package.json'),
  ];
  const BANNED_DEPS = ['node-forge', 'aes-js', 'tls', 'net', 'crypto'];
  for (const mPath of manifestPaths) {
    const manifest = JSON.parse(await readFile(mPath, 'utf8'));
    const allDeps = {
      ...(manifest.dependencies || {}),
      ...(manifest.devDependencies || {}),
    };
    for (const dep of BANNED_DEPS) {
      assert.equal(allDeps[dep], undefined, `Forbidden legacy/stub package "${dep}" found in ${mPath}`);
    }
  }

  // 3. Shell scripts under scripts/ exist and have executable bit (+x)
  const scriptEntries = await readdir(path.join(REPO_ROOT, 'scripts'));
  const shFiles = scriptEntries.filter((f) => f.endsWith('.sh'));
  assert.ok(shFiles.length >= 1, 'Expected at least one .sh script in scripts/');
  for (const sh of shFiles) {
    const st = await stat(path.join(REPO_ROOT, 'scripts', sh));
    assert.ok((st.mode & 0o111) !== 0, `scripts/${sh} must have executable (+x) permissions`);
  }

  // 4. Ops & documentation deliverables exist and are non-empty
  const requiredFiles = [
    'Dockerfile',
    'docker-compose.yml',
    path.join('.github', 'workflows', 'ci.yml'),
    'README.md',
    path.join('docs', 'protocol.md'),
    path.join('docs', 'security-guide.md'),
    path.join('docs', 'api-reference.md'),
    path.join('docs', 'architecture.md'),
  ];
  for (const rel of requiredFiles) {
    const full = path.join(REPO_ROOT, rel);
    const st = await stat(full);
    assert.ok(st.isFile() && st.size > 0, `Expected non-empty file ${rel}`);
  }
});
