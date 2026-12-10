import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  collectHwid,
  createOfflineActivationRequest,
  LicenseHttpClient,
  LicenseTlsClient,
  verifyOfflineLicenseCert,
} from '../dist/index.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

describe('Live Integration: Zero-dep Node SDK <-> Compiled M2 Server (HTTP + TLS 1.3 + Revocation + Rotation)', () => {
  let tmpDir;
  let builtServer;
  let httpBaseUrl;
  let tlsPort;
  let certPem;
  let spkiSha256;
  let product;
  let policy;
  let lic1;
  let lic2;
  let licReg;
  let licUpg;
  let proxyWebhook;
  let webhookEchoServer;
  let webhookPort;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-sdk-live-'));
    const certDir = path.join(tmpDir, 'certs');
    const certMeta = JSON.parse(
      execFileSync(
        process.execPath,
        [path.join(REPO_ROOT, 'scripts/generate-certs.mjs'), '--out', certDir, '--cn', 'localhost'],
        { encoding: 'utf8' },
      ),
    );
    certPem = fs.readFileSync(certMeta.certPath);
    spkiSha256 = certMeta.spkiSha256;

    // Spin up loopback webhook echo receiver for client_proxy test
    webhookEchoServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ echoed: JSON.parse(body || '{}') }));
      });
    });
    await new Promise((r) => webhookEchoServer.listen(0, '127.0.0.1', r));
    webhookPort = webhookEchoServer.address().port;

    const { buildServer } = await import(path.join(REPO_ROOT, 'server/dist/app.js'));
    builtServer = await buildServer({
      env: {
        NODE_ENV: 'test',
        LOG_LEVEL: 'silent',
        SERVER_MODE: 'combined',
        HTTP_HOST: '127.0.0.1',
        HTTP_PORT: '0',
        TLS_ENABLED: 'true',
        TLS_HOST: '127.0.0.1',
        TLS_PORT: '0',
        TLS_CERT_PATH: certMeta.certPath,
        TLS_KEY_PATH: certMeta.keyPath,
        DB_PATH: path.join(tmpDir, 'license.db'),
        VAULT_DIR: path.join(tmpDir, 'vault'),
        MASTER_KEK: crypto.randomBytes(32).toString('hex'),
        KEY_PEPPER: crypto.randomBytes(32).toString('hex'),
        TOKEN_PEPPER: crypto.randomBytes(32).toString('hex'),
        RATE_LIMIT_ENABLED: 'false',
        WEBHOOK_TEST_ALLOW_PORT: String(webhookPort),
      },
    });
    const addrs = await builtServer.start();
    httpBaseUrl = addrs.httpUrl;
    tlsPort = addrs.tlsPort;

    const core = builtServer.ctx.core;
    product = core.products.create({
      slug: 'sdk-live-app',
      name: 'SDK Live App',
      keyPrefix: 'SDK',
    });
    const entPro = core.entitlements.create(product.id, {
      slug: 'pro_features',
      name: 'Pro Features',
    });
    policy = core.policies.create({
      productId: product.id,
      name: 'Floating Pro',
      model: 'FLOATING',
      maxMachines: 5,
      allowOffline: true,
      allowBorrow: true,
      maxBorrowSeconds: 7200,
      offlineCertTtlSeconds: 86400,
      heartbeatIntervalSeconds: 60,
      leaseTtlSeconds: 600,
    });
    core.policies.attachEntitlement(policy.id, entPro.id);

    lic1 = core.licenses.create({ productId: product.id, policyId: policy.id });
    lic2 = core.licenses.create({ productId: product.id, policyId: policy.id });
    licReg = core.licenses.create({ productId: product.id, policyId: policy.id });
    licUpg = core.licenses.create({ productId: product.id, policyId: policy.id });

    core.variables.upsert({
      productId: product.id,
      scope: 'product',
      scopeId: product.id,
      varKey: 'api_endpoint',
      value: 'https://api.example.com/v2',
      isSecret: false,
    });
    core.variables.upsert({
      productId: product.id,
      scope: 'product',
      scopeId: product.id,
      varKey: 'secret_token',
      value: 's3cr3t-runtime-token',
      isSecret: true,
    });

    // Upload a regular binary artifact AND a 0-byte artifact to encrypted vault
    const sampleBuf = crypto.randomBytes(96 * 1024); // > 1 chunk (64 KiB)
    await core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'payload-bin',
      filename: 'payload.bin',
      mimeType: 'application/octet-stream',
      stream: Readable.from([sampleBuf]),
    });
    await core.fileVault.uploadStream({
      productId: product.id,
      fileid: 'empty-bin',
      filename: 'empty.bin',
      mimeType: 'application/octet-stream',
      stream: Readable.from([]),
    });

    proxyWebhook = core.webhooks.create({
      productId: product.id,
      name: 'Loopback Proxy',
      mode: 'client_proxy',
      url: `http://127.0.0.1:${webhookPort}/hook`,
      events: ['client.proxy'],
    }).webhook;
  });

  after(async () => {
    if (builtServer) await builtServer.stop();
    if (webhookEchoServer) webhookEchoServer.close();
    if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('exercises all 16 HTTP client routes + JWKS + CRL + RFC 9421 + X25519 + streaming download + live JWKS rotation', async () => {
    const client = new LicenseHttpClient({
      baseUrl: httpBaseUrl,
      autoFetchJwks: true,
      requestRfc9421: true,
      jwksRefreshCooldownMs: 0,
    });

    // Discovery: JWKS & CRL
    const jwks = await client.fetchJwks();
    assert.ok(jwks.keys.length >= 1);
    const crl = await client.fetchCrl('sdk-live-app');
    assert.equal(crl.productId, product.id);

    // 1. Challenge
    const ch = await client.requestChallenge();
    assert.equal(ch.status, 200);
    assert.equal(ch.rfc9421Verified, true);
    assert.ok(ch.body.data.challenge.length >= 16);

    const hw = collectHwid('sdk-live-app');

    // 2. Validate (key-only pre-activation using 2-step challenge)
    const val = await client.validate({
      product: 'sdk-live-app',
      licenseKey: lic1.plaintextKey,
      challengeNonce: ch.body.data.challenge,
    });
    assert.equal(val.status, 200);
    assert.equal(val.body.valid, true);
    assert.equal(val.rfc9421Verified, true);

    // 3. Activate (with X25519 encryptedVariables)
    const act = await client.activate({
      product: 'sdk-live-app',
      licenseKey: lic1.plaintextKey,
      fingerprint: hw.fingerprint,
      components: hw.components.map((c) => ({ type: c.type, value: c.value })),
      encryptVariables: true,
    });
    assert.equal(act.status, 200);
    assert.equal(act.body.valid, true);
    assert.ok(act.body.data.encryptedVariables);
    assert.equal(act.body.data.variables.secret_token, 's3cr3t-runtime-token');
    let leaseToken = act.body.data.leaseToken;

    // 3b. Machine-scoped FLOATING validate now succeeds with an active lease
    const valBound = await client.validate({
      product: 'sdk-live-app',
      licenseKey: lic1.plaintextKey,
      fingerprint: hw.fingerprint,
    });
    assert.equal(valBound.status, 200);
    assert.equal(valBound.body.valid, true);

    // 5. Heartbeat with token rotation
    const hb = await client.heartbeat({ leaseToken, rotateToken: true });
    assert.equal(hb.status, 200);
    assert.equal(hb.body.valid, true);
    assert.ok(hb.body.data.leaseToken);
    leaseToken = hb.body.data.leaseToken;

    // 12. Variables with X25519 encryption
    const vars = await client.getVariables({
      leaseToken,
      keys: ['api_endpoint', 'secret_token'],
      encrypt: true,
    });
    assert.equal(vars.status, 200);
    assert.equal(vars.body.data.encrypted, true);
    assert.equal(vars.body.data.variables.secret_token, 's3cr3t-runtime-token');

    // 13-15. Files list, ticket, streaming download (full + Range)
    const files = await client.listFiles(leaseToken);
    assert.ok(files.body.data.files.length >= 2);
    const ticketRes = await client.createDownloadTicket('payload-bin', leaseToken);
    const outFile = path.join(tmpDir, 'http-payload.bin');
    const dl = await client.downloadFile('payload-bin', ticketRes.body.data.ticket, outFile, {
      expectedSha256: ticketRes.body.data.sha256Hash,
    });
    assert.equal(dl.status, 200);
    assert.equal(dl.bytesWritten, 96 * 1024);
    assert.equal(dl.sha256, ticketRes.body.data.sha256Hash);

    const rangeTicket = await client.createDownloadTicket('payload-bin', leaseToken);
    const rangeOut = path.join(tmpDir, 'http-payload-range.bin');
    const dlRange = await client.downloadFile('payload-bin', rangeTicket.body.data.ticket, rangeOut, {
      range: 'bytes=0-1023',
    });
    assert.equal(dlRange.status, 206);
    assert.equal(dlRange.bytesWritten, 1024);

    // 16. Client proxy webhook
    const proxyRes = await client.proxyWebhook(proxyWebhook.id, leaseToken, { ping: 'pong' });
    assert.equal(proxyRes.status, 200);
    assert.equal(proxyRes.body.data.statusCode, 200);

    // 6. Borrow offline floating cert & verify locally
    const bor = await client.borrow({
      leaseToken,
      durationSeconds: 3600,
      alg: 'aes-256-gcm+ed25519',
      licenseKey: lic1.plaintextKey,
      fingerprint: hw.fingerprint,
    });
    assert.equal(bor.status, 200);
    const borCheck = verifyOfflineLicenseCert(bor.body.data.borrowCertPem, {
      jwks,
      expectedDomain: 'borrow',
      licenseKey: lic1.plaintextKey,
      fingerprint: hw.fingerprint,
    });
    assert.equal(borCheck.valid, true);

    // 7. Release lease
    const rel = await client.releaseLease(leaseToken);
    assert.equal(rel.status, 200);
    assert.equal(rel.body.data.released, true);

    // 4. Deactivate machine
    const deact = await client.deactivate({
      product: 'sdk-live-app',
      licenseKey: lic1.plaintextKey,
      fingerprint: hw.fingerprint,
    });
    assert.equal(deact.status, 200);

    // 8. Air-gapped offline activation + verify returned .lic
    const reqObj = createOfflineActivationRequest({
      product: 'sdk-live-app',
      licenseKey: lic1.plaintextKey,
      fingerprint: hw.fingerprint,
      alg: 'aes-256-gcm+ed25519',
    });
    const offAct = await client.offlineActivate({ req: reqObj.reqBase64 });
    assert.equal(offAct.status, 200);
    const offCheck = verifyOfflineLicenseCert(offAct.body.data.certPem, {
      jwks,
      expectedDomain: 'machine',
      licenseKey: lic1.plaintextKey,
      fingerprint: hw.fingerprint,
    });
    assert.equal(offCheck.valid, true);

    // 9-11. Register (HTTP 201), Login (X25519 variables), Upgrade
    const reg = await client.register({
      product: 'sdk-live-app',
      licenseKey: licReg.plaintextKey,
      username: 'sdkuser1',
      email: 'sdkuser1@example.com',
      password: 'Str0ng!Password#2026',
    });
    assert.equal(reg.status, 201);

    const login = await client.login({
      product: 'sdk-live-app',
      username: 'sdkuser1',
      password: 'Str0ng!Password#2026',
      fingerprint: hw.fingerprint,
      encryptVariables: true,
    });
    assert.equal(login.status, 200);
    assert.equal(login.body.data.variables.secret_token, 's3cr3t-runtime-token');

    const upg = await client.upgrade({
      product: 'sdk-live-app',
      licenseKey: licUpg.plaintextKey,
      leaseToken: login.body.data.leaseToken,
    });
    assert.equal(upg.status, 200);

    // Live zero-downtime JWKS rotation: rotate server signing key & verify auto-refresh!
    const oldKid = val.kid;
    const rotated = builtServer.ctx.core.signingKeys.rotate();
    assert.notEqual(rotated.kid, oldKid);
    const postRot = await client.validate({
      product: 'sdk-live-app',
      licenseKey: lic1.plaintextKey,
      fingerprint: hw.fingerprint,
    });
    assert.equal(postRot.body.valid, true);
    assert.equal(postRot.kid, rotated.kid);
  });

  it('exercises LicenseTlsClient over TLS 1.3 (auth, encrypted var, multi-chunk & 0-byte download, and <200ms SESSION_REVOKED)', async () => {
    const jwks = builtServer.ctx.core.signingKeys.getJwks();
    const fp = crypto.createHash('sha256').update('tls-sdk-machine-1').digest('hex');

    const tlsCli = new LicenseTlsClient({
      host: '127.0.0.1',
      port: tlsPort,
      jwks,
      ca: certPem,
      pinSpkiSha256: spkiSha256,
      tls13Only: true,
    });

    await tlsCli.connect();
    assert.equal(tlsCli.getNegotiatedTlsProtocol(), 'TLSv1.3');
    assert.equal(tlsCli.getPeerSpkiSha256(), spkiSha256);

    const auth = await tlsCli.authenticate({
      product: 'sdk-live-app',
      licenseKey: lic2.plaintextKey,
      fingerprint: fp,
    });
    assert.equal(auth.valid, true);
    assert.equal(auth.session_encrypted, true);

    const hb = await tlsCli.heartbeat();
    assert.equal(hb.valid, true);

    const v = await tlsCli.getVariable('secret_token', { encrypt: true });
    assert.equal(v.encrypted, true);
    assert.equal(v.found, true);
    assert.equal(v.value, 's3cr3t-runtime-token');

    // Multi-chunk streaming AES-256-GCM download
    const tlsOut = path.join(tmpDir, 'tls-payload.bin');
    const dl = await tlsCli.downloadFile('payload-bin', tlsOut, { chunkSize: 32768 });
    assert.equal(dl.totalBytes, 96 * 1024);
    assert.equal(dl.totalChunks, 3);
    assert.equal(fs.statSync(tlsOut).size, 96 * 1024);

    // 0-byte file download
    const zeroOut = path.join(tmpDir, 'tls-empty.bin');
    const dl0 = await tlsCli.downloadFile('empty-bin', zeroOut);
    assert.equal(dl0.totalBytes, 0);
    assert.equal(dl0.totalChunks, 0);
    assert.equal(fs.statSync(zeroOut).size, 0);

    // Live <200ms SESSION_REVOKED when license is revoked server-side
    const revokedPromise = new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('Timed out waiting for SESSION_REVOKED')), 1000);
      tlsCli.once('revoked', (ev) => {
        clearTimeout(t);
        resolve(ev);
      });
    });

    const revokeStart = performance.now();
    builtServer.ctx.core.licenses.revoke(lic2.license.id, 'live-sdk-revoke-test');
    const revEvent = await revokedPromise;
    const revokeLatencyMs = performance.now() - revokeStart;

    assert.ok(revEvent.code);
    assert.equal(tlsCli.isRevoked(), true);
    assert.ok(revokeLatencyMs < 200, `Expected SESSION_REVOKED < 200ms, got ${revokeLatencyMs.toFixed(2)}ms`);
  });

  it('T4-07-D2: stopHeartbeatLoop() suppresses callbacks for already in-flight heartbeat resolves and rejections', async () => {
    const jwks = builtServer.ctx.core.signingKeys.getJwks();

    // Case 1: in-flight heartbeat resolves AFTER stop() is called -> 0 onHeartbeat callbacks
    let releaseResolve;
    let inFlightStartedResolve;
    const inFlightStarted = new Promise((r) => {
      inFlightStartedResolve = r;
    });
    const slowResolveClient = new LicenseHttpClient({
      baseUrl: httpBaseUrl,
      jwks,
      fetchImpl: async (url, init) => {
        inFlightStartedResolve();
        await new Promise((r) => {
          releaseResolve = r;
        });
        return globalThis.fetch(url, init);
      },
    });

    let postStopHeartbeats = 0;
    let postStopErrors = 0;
    const stop1 = slowResolveClient.startHeartbeatLoop({
      leaseToken: 'stale-lease-token-for-stop-guard',
      intervalMs: 250,
      onHeartbeat: () => {
        postStopHeartbeats++;
      },
      onError: () => {
        postStopErrors++;
      },
    });

    await inFlightStarted;
    stop1();
    releaseResolve();
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(postStopHeartbeats, 0, 'in-flight heartbeat resolved after stop() must NOT invoke onHeartbeat');
    assert.equal(postStopErrors, 0, 'in-flight heartbeat resolved after stop() must NOT invoke onError');

    // Case 2: in-flight heartbeat rejects AFTER stop() is called -> 0 onError callbacks
    let releaseReject;
    let rejectStartedResolve;
    const rejectStarted = new Promise((r) => {
      rejectStartedResolve = r;
    });
    const slowRejectClient = new LicenseHttpClient({
      baseUrl: httpBaseUrl,
      jwks,
      fetchImpl: async () => {
        rejectStartedResolve();
        await new Promise((r) => {
          releaseReject = r;
        });
        throw new Error('simulated network drop after stop');
      },
    });

    let rejectPostStopErrors = 0;
    const stop2 = slowRejectClient.startHeartbeatLoop({
      leaseToken: 'stale-lease-token-for-reject-guard',
      intervalMs: 250,
      onError: () => {
        rejectPostStopErrors++;
      },
    });

    await rejectStarted;
    stop2();
    releaseReject();
    await new Promise((r) => setTimeout(r, 120));
    assert.equal(rejectPostStopErrors, 0, 'in-flight heartbeat rejected after stop() must NOT invoke onError');
  });
});
