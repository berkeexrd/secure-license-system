import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { getTestEnv, uid, makeFingerprint, makeComponents, sleep } from '../lib/env.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import { buildCanonicalSigningString, computeJwkThumbprint } from '../lib/crypto.mjs';

function pick(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

function extractPem(res) {
  const d = res.json?.data ?? res.json;
  const fromJson = pick(
    d,
    'certificate',
    'cert',
    'lic',
    'pem',
    'offlineCert',
    'offline_cert',
    'certificatePem',
    'certificate_pem',
    'certPem',
    'cert_pem',
    'licenseFile',
    'license_file',
    'content',
  );
  if (typeof fromJson === 'string' && fromJson.trimStart().startsWith('-----BEGIN ')) {
    return fromJson.trim();
  }
  if (typeof res.text === 'string' && res.text.trimStart().startsWith('-----BEGIN ')) {
    return res.text.trim();
  }
  return undefined;
}

function tamperPemBody(pemText) {
  const lines = pemText.trim().split(/\r?\n/);
  const mid = Math.floor(lines.length / 2);
  const line = lines[mid];
  const idx = Math.min(5, line.length - 1);
  lines[mid] = `${line.slice(0, idx)}${line[idx] === 'A' ? 'B' : 'A'}${line.slice(idx + 1)}`;
  return `${lines.join('\n')}\n`;
}

function tamperOfflineCertEnvelope(pemText) {
  const trimmed = pemText.trim();
  const match = /^(-----BEGIN [^-]+-----)\r?\n([\s\S]+?)\r?\n(-----END [^-]+-----)$/.exec(trimmed);
  if (match) {
    try {
      const envelope = JSON.parse(Buffer.from(match[2].replace(/\s+/g, ''), 'base64').toString('utf8'));
      if (envelope && typeof envelope === 'object' && typeof envelope.sig === 'string' && envelope.sig.length > 4) {
        const sigBuf = Buffer.from(envelope.sig, 'base64');
        if (sigBuf.byteLength > 0) {
          sigBuf[0] ^= 0xff;
          envelope.sig = sigBuf.toString('base64');
          const b64 = Buffer.from(JSON.stringify(envelope), 'utf8').toString('base64');
          return `${match[1]}\n${b64}\n${match[3]}\n`;
        }
      }
    } catch {
      // fall back to raw PEM body byte flip if envelope format differs
    }
  }
  return tamperPemBody(pemText);
}

function assertNotJsProgrammingError(err, context) {
  assert.ok(err instanceof Error, `${context}: expected Error instance, got ${typeof err}: ${String(err)}`);
  assert.ok(
    !(err instanceof assert.AssertionError) &&
      !(err instanceof TypeError) &&
      !(err instanceof ReferenceError) &&
      !(err instanceof SyntaxError),
    `${context}: caught unexpected JS/assertion error (${err.name}: ${err.message})`,
  );
}

async function startTamperingMitmProxy(targetBaseUrl) {
  const targetUrl = new URL(targetBaseUrl);
  let tamperEnabled = false;
  let passthroughCount = 0;
  let tamperedCount = 0;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyBuf = Buffer.concat(chunks);
      const fwdHeaders = { ...req.headers, 'accept-encoding': 'identity' };
      if (req.headers.host) {
        fwdHeaders.host = req.headers.host;
      }
      delete fwdHeaders['transfer-encoding'];
      delete fwdHeaders['content-length'];
      if (bodyBuf.byteLength > 0 || (req.method !== 'GET' && req.method !== 'HEAD')) {
        fwdHeaders['content-length'] = String(bodyBuf.byteLength);
      }

      const up = http.request(
        {
          host: targetUrl.hostname,
          port: Number(targetUrl.port),
          method: req.method,
          path: req.url,
          headers: fwdHeaders,
        },
        (upRes) => {
          const upChunks = [];
          upRes.on('data', (c) => upChunks.push(c));
          upRes.on('end', () => {
            const raw = Buffer.concat(upChunks);
            const outHeaders = { ...upRes.headers };
            delete outHeaders['transfer-encoding'];
            outHeaders['content-length'] = String(raw.byteLength);

            const hasLicenseSig = typeof outHeaders['x-license-signature'] === 'string';
            const hasRfc9421Sig = typeof outHeaders.signature === 'string';
            const statusCode = upRes.statusCode ?? 502;

            if (hasLicenseSig || hasRfc9421Sig) {
              if (tamperEnabled) {
                let mutated = false;
                if (hasLicenseSig) {
                  const before = outHeaders['x-license-signature'];
                  outHeaders['x-license-signature'] = before.replace(
                    /signature="([^"]+)"/,
                    (_, sigB64) => {
                      const sigBuf = Buffer.from(sigB64, 'base64');
                      if (sigBuf.byteLength > 0) sigBuf[0] ^= 0xff;
                      return `signature="${sigBuf.toString('base64')}"`;
                    },
                  );
                  if (outHeaders['x-license-signature'] !== before) mutated = true;
                }
                if (hasRfc9421Sig) {
                  const before = outHeaders.signature;
                  outHeaders.signature = before.replace(/:([A-Za-z0-9+/=]+):/, (_, sigB64) => {
                    const sigBuf = Buffer.from(sigB64, 'base64');
                    if (sigBuf.byteLength > 0) sigBuf[0] ^= 0xff;
                    return `:${sigBuf.toString('base64')}:`;
                  });
                  if (outHeaders.signature !== before) mutated = true;
                }
                if (mutated && statusCode === 200) {
                  tamperedCount += 1;
                }
              } else if (statusCode === 200) {
                passthroughCount += 1;
              }
            }

            res.writeHead(statusCode, outHeaders);
            res.end(raw);
          });
        },
      );
      up.on('error', (err) => {
        res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' });
        res.end(String(err));
      });
      if (bodyBuf.byteLength > 0) up.write(bodyBuf);
      up.end();
    });
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const addr = server.address();
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    setTamper(enabled) {
      tamperEnabled = Boolean(enabled);
    },
    get passthroughCount() {
      return passthroughCount;
    },
    get tamperedCount() {
      return tamperedCount;
    },
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

async function startSignedRollbackServer() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubJwk = publicKey.export({ format: 'jwk' });
  const kid = computeJwkThumbprint({ kty: 'OKP', crv: 'Ed25519', x: pubJwk.x });
  const jwks = {
    keys: [{ kty: 'OKP', crv: 'Ed25519', use: 'sig', alg: 'EdDSA', kid, x: pubJwk.x, status: 'active' }],
  };

  let nextServerTimeMs = Date.now() + 60_000;
  let validateCount = 0;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (req.method === 'GET' && (req.url || '').startsWith('/.well-known/jwks.json')) {
        const body = Buffer.from(JSON.stringify(jwks), 'utf8');
        res.writeHead(200, { 'content-type': 'application/json', 'content-length': String(body.byteLength) });
        res.end(body);
        return;
      }

      const rawReq = Buffer.concat(chunks).toString('utf8');
      let reqJson = {};
      try {
        reqJson = rawReq ? JSON.parse(rawReq) : {};
      } catch {
        reqJson = {};
      }
      const nonce = String(req.headers['x-request-nonce'] || reqJson.nonce || 'none');
      const serverTime = nextServerTimeMs;
      const payload = {
        success: true,
        valid: true,
        code: 'VALID',
        message: 'License is valid',
        serverTime,
        nonce,
        data: { status: 'active' },
      };
      const rawBody = Buffer.from(JSON.stringify(payload), 'utf8');
      const digest = `sha-256=${crypto.createHash('sha256').update(rawBody).digest('base64')}`;
      const dateStr = new Date(serverTime).toUTCString();
      const host = String(req.headers.host || '127.0.0.1');
      const canonical = buildCanonicalSigningString({
        method: req.method || 'POST',
        pathAndQuery: req.url || '/api/v1/client/validate',
        host,
        date: dateStr,
        serverTime: String(serverTime),
        responseNonce: nonce,
        digest,
      });
      const sigB64 = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKey).toString('base64');
      const sigHeader = `keyid="${kid}", algorithm="ed25519", headers="(request-target) host date x-server-time x-response-nonce digest", signature="${sigB64}"`;

      validateCount += 1;
      res.writeHead(200, {
        'content-type': 'application/json',
        'content-length': String(rawBody.byteLength),
        date: dateStr,
        'x-server-time': String(serverTime),
        'x-response-nonce': nonce,
        digest,
        'x-license-signature': sigHeader,
      });
      res.end(rawBody);
    });
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const addr = server.address();
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    publicKeyB64Url: pubJwk.x,
    jwks,
    setServerTimeMs(ts) {
      nextServerTimeMs = ts;
    },
    get validateCount() {
      return validateCount;
    },
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      }),
  };
}

test('T4-07: Node/TS SDK (sdk/node/dist) full integration lifecycle, auto-heartbeat, offline .lic, MITM tamper & clock rollback guard', async (t) => {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);
  const client = new ClientApi(env.baseUrl);
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'sls-t4-s07-'));

  let mitmProxy = null;
  let rollbackServer = null;
  let sdkClient = null;
  let mitmClient = null;
  let rollbackClient = null;
  let stopHeartbeatHandle = null;

  try {
    const sdk = await import('../../../sdk/node/dist/index.js');
    const SdkClient =
      sdk.LicenseClient ??
      sdk.SecureLicenseClient ??
      sdk.SlsClient ??
      sdk.Client ??
      (typeof sdk.default === 'function' ? sdk.default : sdk.default?.LicenseClient);

    assert.strictEqual(
      typeof SdkClient,
      'function',
      `sdk/node/dist/index.js must export a client constructor (found exports: ${Object.keys(sdk).join(', ')})`,
    );

    const loginRes = await admin.login(env.admin.username, env.admin.password);
    assert.strictEqual(loginRes.status, 200, `admin login failed: ${loginRes.text}`);

    const challengeRes = await client.challenge();
    assert.strictEqual(challengeRes.status, 200, `challenge failed: ${challengeRes.status} ${challengeRes.text}`);
    const activeKid = challengeRes.verified?.kid;
    assert.ok(typeof activeKid === 'string' && activeKid.length > 0, 'challenge must return verified active kid');

    const jwks = await client.fetchJwks(true);
    const activeJwk =
      jwks.keys.find((k) => k?.kid === activeKid && k?.kty === 'OKP' && k?.crv === 'Ed25519') ??
      jwks.keys.find((k) => k?.kty === 'OKP' && k?.crv === 'Ed25519' && k?.status === 'active');
    assert.ok(activeJwk?.x, `active Ed25519 JWK for kid="${activeKid}" required`);

    const product = await admin.createProduct({
      description: 'Tier 4 Node/TS SDK Integration Product',
      enumeration_protection: 'STANDARD',
    });
    const policy = await admin.createPolicy(product.id, {
      name: `NodeSdk-${uid('pol')}`,
      model: 'FLOATING',
      duration_seconds: 86_400 * 30,
      expiration_basis: 'FROM_CREATION',
      max_machines: 3,
      allow_offline: true,
      offline_cert_ttl_seconds: 259_200,
      lease_ttl_seconds: 120,
      heartbeat_interval_seconds: 1,
    });
    const license = await admin.createLicense({ product_id: product.id, policy_id: policy.id });
    const licenseKey = pick(license, 'key', 'licenseKey', 'license_key');
    const licenseId = pick(license, 'id', 'license_id', 'licenseId');
    assert.ok(licenseKey && licenseId);

    const varVal = `sdk-var-val-${uid('v')}`;
    const varCreateRes = await admin.post('/api/v1/admin/variables', {
      product_id: product.id,
      scope: 'product',
      scope_id: product.id,
      var_key: 'sdk_greeting',
      value: varVal,
      is_secret: false,
    });
    assert.ok(varCreateRes.status === 200 || varCreateRes.status === 201);

    const fp = makeFingerprint(`node-sdk-${uid('fp')}`);
    const components = makeComponents(`node-sdk-${uid('c')}`);
    const clockStatePath = path.join(tmpDir, 'clock-state.json');

    sdkClient = new SdkClient({
      baseUrl: env.baseUrl,
      serverUrl: env.baseUrl,
      product: product.slug,
      productSlug: product.slug,
      publicKey: activeJwk.x,
      jwksUrl: `${env.baseUrl}/.well-known/jwks.json`,
      jwks,
      clockStatePath,
    });

    let leaseToken;

    await t.test('1. SDK validate() succeeds with live Ed25519 signature verification', async () => {
      assert.strictEqual(typeof sdkClient.validate, 'function', 'SDK client must expose validate()');
      const res = await sdkClient.validate({
        product: product.slug,
        licenseKey,
      });
      assert.strictEqual(res?.status, 200, `SDK key-only validate expected 200: ${JSON.stringify(res)}`);
      assert.strictEqual(res?.valid, true, `SDK validate failed: ${JSON.stringify(res)}`);
      assert.strictEqual(res?.code, 'VALID');
      assert.strictEqual(res?.kid, activeKid, 'SDK validate must verify Ed25519 active kid');
      assert.ok(typeof res?.serverTime === 'number' && res.serverTime > 0, 'SDK validate must return serverTime');
      assert.ok(typeof res?.nonce === 'string' && res.nonce.length >= 16, 'SDK validate must echo response nonce');

      // PROJECT.md §5 Step 24 & T2-F08-03: FLOATING validate with fingerprint before activate() returns signed 403 HEARTBEAT_NOT_STARTED
      const preActFloating = await sdkClient.validate({
        product: product.slug,
        licenseKey,
        fingerprint: fp,
        components,
      });
      assert.strictEqual(
        preActFloating?.status,
        403,
        `pre-activation FLOATING validate with fingerprint must return 403, got: ${JSON.stringify(preActFloating)}`,
      );
      assert.strictEqual(preActFloating?.valid, false);
      assert.strictEqual(preActFloating?.code, 'HEARTBEAT_NOT_STARTED');
      assert.strictEqual(preActFloating?.kid, activeKid, 'signed 403 HEARTBEAT_NOT_STARTED must verify Ed25519 active kid');
    });

    await t.test('2. SDK activate() checks out active floating lease & registers machine', async () => {
      assert.strictEqual(typeof sdkClient.activate, 'function', 'SDK client must expose activate()');
      const res = await sdkClient.activate({
        product: product.slug,
        licenseKey,
        fingerprint: fp,
        components,
        machineName: 'node-sdk-machine',
        platform: 'linux',
      });
      assert.strictEqual(res?.valid, true, `SDK activate failed: ${JSON.stringify(res)}`);
      assert.strictEqual(res?.code, 'VALID');
      leaseToken = pick(res?.data ?? res, 'leaseToken', 'lease_token');
      assert.ok(typeof leaseToken === 'string' && leaseToken.length >= 16, 'SDK activate must yield opaque leaseToken');

      const machinesRes = await admin.get('/api/v1/admin/machines', { query: { license_id: licenseId } });
      assert.strictEqual(machinesRes.status, 200);
      const machines = Array.isArray(machinesRes.json?.data)
        ? machinesRes.json.data
        : machinesRes.json?.data?.items ?? machinesRes.json?.data?.machines ?? [];
      assert.ok(machines.some((m) => m.status === 'active'), 'activated machine must appear active in admin API');
    });

    await t.test('3. SDK heartbeat() & Auto-Heartbeat loop executes >= 2 ticks and stops cleanly', async () => {
      assert.strictEqual(typeof sdkClient.heartbeat, 'function', 'SDK client must expose heartbeat()');
      const hb = await sdkClient.heartbeat({ leaseToken });
      assert.strictEqual(hb?.valid, true, `SDK heartbeat failed: ${JSON.stringify(hb)}`);
      const rotated = pick(hb?.data ?? hb, 'leaseToken', 'lease_token');
      if (rotated) leaseToken = rotated;

      const startAutoFn =
        sdkClient.startAutoHeartbeat?.bind(sdkClient) ??
        sdkClient.startHeartbeat?.bind(sdkClient);
      assert.strictEqual(
        typeof startAutoFn,
        'function',
        'SDK client must expose startAutoHeartbeat() or startHeartbeat() for auto-heartbeat loop',
      );

      let tickCount = 0;
      const hbErrors = [];
      const beforeMachineRes = await admin.get('/api/v1/admin/machines', { query: { license_id: licenseId } });
      const beforeMachines = Array.isArray(beforeMachineRes.json?.data)
        ? beforeMachineRes.json.data
        : beforeMachineRes.json?.data?.items ?? beforeMachineRes.json?.data?.machines ?? [];
      let lastSeenHb = pick(beforeMachines[0], 'last_heartbeat_at', 'lastHeartbeatAt') ?? '';
      let observedDbAdvances = 0;

      stopHeartbeatHandle = startAutoFn({
        leaseToken,
        intervalMs: 400,
        interval: 400,
        onHeartbeat: (hbRes) => {
          tickCount += 1;
          const nextTok = pick(hbRes?.data ?? hbRes, 'leaseToken', 'lease_token');
          if (nextTok) leaseToken = nextTok;
        },
        onError: (err) => {
          hbErrors.push(err instanceof Error ? err.message : String(err));
        },
      });

      const deadline = Date.now() + 5_000;
      while (Date.now() < deadline && tickCount < 2 && observedDbAdvances < 2) {
        await sleep(350);
        const mRes = await admin.get('/api/v1/admin/machines', { query: { license_id: licenseId } });
        const list = Array.isArray(mRes.json?.data)
          ? mRes.json.data
          : mRes.json?.data?.items ?? mRes.json?.data?.machines ?? [];
        const curHb = pick(list[0], 'last_heartbeat_at', 'lastHeartbeatAt') ?? '';
        if (curHb && curHb !== lastSeenHb) {
          lastSeenHb = curHb;
          observedDbAdvances += 1;
        }
      }

      // Stop auto-heartbeat loop cleanly
      if (typeof stopHeartbeatHandle === 'function') {
        await stopHeartbeatHandle();
      } else if (typeof stopHeartbeatHandle?.stop === 'function') {
        await stopHeartbeatHandle.stop();
      } else if (typeof sdkClient.stopAutoHeartbeat === 'function') {
        await sdkClient.stopAutoHeartbeat();
      } else if (typeof sdkClient.stopHeartbeat === 'function') {
        await sdkClient.stopHeartbeat();
      }
      stopHeartbeatHandle = null;

      assert.ok(
        tickCount >= 2 || observedDbAdvances >= 2,
        `auto-heartbeat loop must complete >= 2 beats (ticks=${tickCount}, dbAdvances=${observedDbAdvances}, errors=${JSON.stringify(hbErrors)})`,
      );
      assert.strictEqual(hbErrors.length, 0, `auto-heartbeat loop reported unexpected errors: ${JSON.stringify(hbErrors)}`);

      const ticksAtStop = tickCount;
      if (ticksAtStop === 0) {
        const atStopRes = await admin.get('/api/v1/admin/machines', { query: { license_id: licenseId } });
        assert.strictEqual(atStopRes.status, 200);
        const atStopList = Array.isArray(atStopRes.json?.data)
          ? atStopRes.json.data
          : atStopRes.json?.data?.items ?? atStopRes.json?.data?.machines ?? [];
        const hbAtStop = pick(atStopList[0], 'last_heartbeat_at', 'lastHeartbeatAt') ?? '';
        assert.ok(hbAtStop, 'expected non-empty last_heartbeat_at snapshot immediately after stop');

        await sleep(1_250);

        const afterStopRes = await admin.get('/api/v1/admin/machines', { query: { license_id: licenseId } });
        assert.strictEqual(afterStopRes.status, 200);
        const afterStopList = Array.isArray(afterStopRes.json?.data)
          ? afterStopRes.json.data
          : afterStopRes.json?.data?.items ?? afterStopRes.json?.data?.machines ?? [];
        const hbAfterStop = pick(afterStopList[0], 'last_heartbeat_at', 'lastHeartbeatAt') ?? '';
        assert.strictEqual(
          hbAfterStop,
          hbAtStop,
          `auto-heartbeat loop must not leak timers after stop (DB last_heartbeat_at advanced from "${hbAtStop}" to "${hbAfterStop}")`,
        );
      } else {
        await sleep(1_250);
        assert.strictEqual(tickCount, ticksAtStop, 'auto-heartbeat loop must not leak timers after stop');
      }
    });

    await t.test('4. SDK fetches server-side runtime variables', async () => {
      const varsFn =
        sdkClient.getVariables?.bind(sdkClient) ??
        sdkClient.variables?.bind(sdkClient) ??
        sdkClient.fetchVariables?.bind(sdkClient);
      assert.strictEqual(
        typeof varsFn,
        'function',
        'SDK client must expose getVariables() / variables() / fetchVariables()',
      );

      const varsRes = await varsFn({ leaseToken });
      const varsMap =
        varsRes?.data?.variables ??
        varsRes?.variables ??
        (varsRes?.data && typeof varsRes.data === 'object' ? varsRes.data : varsRes);
      assert.strictEqual(
        String(varsMap?.sdk_greeting),
        varVal,
        `SDK variables fetch must return sdk_greeting="${varVal}", got ${JSON.stringify(varsRes)}`,
      );
    });

    await t.test('5. SDK verifies genuine server-issued offline .lic & rejects tampered .lic', async () => {
      const certRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(licenseId)}/offline-cert`, {
        type: 'license',
        licenseKey,
      });
      assert.ok(certRes.status === 200 || certRes.status === 201, `offline-cert failed: ${certRes.text}`);
      const pemText = extractPem(certRes);
      assert.ok(
        typeof pemText === 'string' && pemText.startsWith('-----BEGIN '),
        `offline-cert must return PEM .lic, got: ${certRes.text.slice(0, 200)}`,
      );

      const verifyOfflineFn =
        sdkClient.verifyOfflineCert?.bind(sdkClient) ??
        SdkClient.verifyOfflineCert ??
        sdk.verifyOfflineCert;
      assert.strictEqual(typeof verifyOfflineFn, 'function', 'SDK must expose verifyOfflineCert()');

      const validPayload = await verifyOfflineFn({
        certificate: pemText,
        pem: pemText,
        pemText,
        licenseKey,
        publicKey: activeJwk.x,
        jwks,
        domain: 'license',
      });
      assert.ok(
        validPayload && validPayload.valid !== false,
        `SDK verifyOfflineCert must accept valid server-issued .lic, got ${JSON.stringify(validPayload)}`,
      );

      const tamperedPem = tamperOfflineCertEnvelope(pemText);
      let tamperedRes;
      let tamperedErr;
      let tamperedThrew = false;
      try {
        tamperedRes = await verifyOfflineFn({
          certificate: tamperedPem,
          pem: tamperedPem,
          pemText: tamperedPem,
          licenseKey,
          publicKey: activeJwk.x,
          jwks,
          domain: 'license',
        });
      } catch (err) {
        tamperedThrew = true;
        tamperedErr = err;
      }

      if (tamperedThrew) {
        assertNotJsProgrammingError(tamperedErr, 'offline .lic tamper');
        const errMsg = `${tamperedErr?.name ?? ''} ${tamperedErr?.code ?? ''} ${tamperedErr?.message ?? ''}`;
        assert.match(
          errMsg,
          /sig|ed25519|cert|pem|lic|invalid|tamper|verify|verif|decrypt|auth|corrupt|tag|mac/i,
          `tampered .lic threw non-verification error: ${errMsg}`,
        );
      } else if (tamperedRes?.valid === false) {
        const reason = `${tamperedRes?.code ?? ''} ${tamperedRes?.message ?? ''} ${tamperedRes?.error?.code ?? ''} ${tamperedRes?.error?.message ?? ''}`;
        assert.match(
          reason,
          /sig|ed25519|cert|pem|lic|invalid|tamper|verify|verif|decrypt|auth|corrupt|tag|mac/i,
          `tampered .lic returned valid:false without crypto/cert reason: ${JSON.stringify(tamperedRes)}`,
        );
      } else {
        assert.fail(
          `SDK verifyOfflineCert MUST reject tampered .lic (returned: ${JSON.stringify(tamperedRes)})`,
        );
      }
    });

    await t.test('6. SDK passes MITM proxy passthrough control & rejects MITM tampered Ed25519 X-License-Signature', async () => {
      mitmProxy = await startTamperingMitmProxy(env.baseUrl);
      mitmClient = new SdkClient({
        baseUrl: mitmProxy.baseUrl,
        serverUrl: mitmProxy.baseUrl,
        product: product.slug,
        productSlug: product.slug,
        publicKey: activeJwk.x,
        jwksUrl: `${mitmProxy.baseUrl}/.well-known/jwks.json`,
        jwks,
      });

      // Step A: Positive passthrough control (tamper=false) proves Host header & Ed25519 verify cleanly across proxy
      mitmProxy.setTamper(false);
      const passthroughRes = await mitmClient.validate({
        product: product.slug,
        licenseKey,
        fingerprint: fp,
      });
      assert.strictEqual(
        passthroughRes?.valid,
        true,
        `MITM proxy passthrough control (tamper=false) MUST succeed, got ${JSON.stringify(passthroughRes)}`,
      );
      assert.strictEqual(passthroughRes?.code, 'VALID');
      assert.ok(
        mitmProxy.passthroughCount >= 1,
        `expected MITM proxy passthroughCount >= 1, got ${mitmProxy.passthroughCount}`,
      );

      // Step B: Enable signature tampering & verify SDK rejects specifically due to signature verification failure
      mitmProxy.setTamper(true);
      let mitmRes;
      let mitmErr;
      let mitmThrew = false;
      try {
        mitmRes = await mitmClient.validate({
          product: product.slug,
          licenseKey,
          fingerprint: fp,
        });
      } catch (err) {
        mitmThrew = true;
        mitmErr = err;
      }

      if (mitmThrew) {
        assertNotJsProgrammingError(mitmErr, 'MITM tampered signature');
        const errMsg = `${mitmErr?.name ?? ''} ${mitmErr?.code ?? ''} ${mitmErr?.message ?? ''}`;
        assert.doesNotMatch(
          errMsg,
          /ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND|HTTP\s*502|\b502\b|fetch failed/i,
          `MITM test failed on transport/502 error rather than signature rejection: ${errMsg}`,
        );
        assert.match(
          errMsg,
          /sig|ed25519|verify|verif|invalid|tamper|digest|auth|crypto|header/i,
          `MITM rejection error must report signature/verification failure, got: ${errMsg}`,
        );
      } else if (mitmRes?.valid === false) {
        const reason = `${mitmRes?.code ?? ''} ${mitmRes?.message ?? ''} ${mitmRes?.error?.code ?? ''} ${mitmRes?.error?.message ?? ''}`;
        assert.match(
          reason,
          /sig|ed25519|verify|verif|invalid|tamper|digest/i,
          `MITM tampered response returned valid:false without signature failure reason: ${JSON.stringify(mitmRes)}`,
        );
      } else {
        assert.fail(
          `SDK MUST reject response with tampered Ed25519 signature (returned: ${JSON.stringify(mitmRes)})`,
        );
      }
      assert.ok(
        mitmProxy.tamperedCount >= 1,
        `MITM proxy must have intercepted and mutated >= 1 HTTP 200 signed response (tamperedCount=${mitmProxy.tamperedCount})`,
      );
    });

    await t.test('7. SDK monotonic clock rollback guard rejects backward X-Server-Time / serverTime', async () => {
      rollbackServer = await startSignedRollbackServer();
      const rollbackStatePath = path.join(tmpDir, 'rollback-clock.json');
      rollbackClient = new SdkClient({
        baseUrl: rollbackServer.baseUrl,
        serverUrl: rollbackServer.baseUrl,
        product: product.slug,
        productSlug: product.slug,
        publicKey: rollbackServer.publicKeyB64Url,
        jwksUrl: `${rollbackServer.baseUrl}/.well-known/jwks.json`,
        jwks: rollbackServer.jwks,
        clockStatePath: rollbackStatePath,
      });

      // T1 = now + 60s (inside +/-300s skew, validly signed)
      const now = Date.now();
      rollbackServer.setServerTimeMs(now + 60_000);
      const first = await rollbackClient.validate({
        product: product.slug,
        licenseKey,
        fingerprint: fp,
      });
      assert.strictEqual(first?.valid, true, 'first signed response at T1 must succeed');
      assert.strictEqual(
        rollbackServer.validateCount,
        1,
        `rollbackServer must have served 1 signed validate response at T1, got ${rollbackServer.validateCount}`,
      );

      // T2 = now - 60s (120s rollback relative to T1, still validly signed & inside +/-300s wall skew!)
      rollbackServer.setServerTimeMs(now - 60_000);
      let second;
      let rollbackErr;
      let rollbackThrew = false;
      try {
        second = await rollbackClient.validate({
          product: product.slug,
          licenseKey,
          fingerprint: fp,
        });
      } catch (err) {
        rollbackThrew = true;
        rollbackErr = err;
      }

      if (rollbackThrew) {
        assertNotJsProgrammingError(rollbackErr, 'monotonic clock rollback');
        const errMsg = `${rollbackErr?.name ?? ''} ${rollbackErr?.code ?? ''} ${rollbackErr?.message ?? ''}`;
        assert.doesNotMatch(
          errMsg,
          /ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND|HTTP\s*502|\b502\b|fetch failed/i,
          `clock rollback test failed on transport error rather than rollback guard: ${errMsg}`,
        );
        assert.match(
          errMsg,
          /clock|rollback|monotonic|time|skew|backward/i,
          `clock rollback error must indicate clock/monotonic rollback rejection, got: ${errMsg}`,
        );
      } else if (second?.valid === false) {
        const reason = `${second?.code ?? ''} ${second?.message ?? ''} ${second?.error?.code ?? ''} ${second?.error?.message ?? ''}`;
        assert.match(
          reason,
          /clock|rollback|monotonic|time|skew|backward/i,
          `rollback returned valid:false without clock-rollback reason: ${JSON.stringify(second)}`,
        );
      } else {
        assert.fail(
          `SDK monotonic clock guard MUST reject validly-signed server response whose serverTime rolled backward by 120s (returned: ${JSON.stringify(second)})`,
        );
      }
      assert.strictEqual(
        rollbackServer.validateCount,
        2,
        `rollbackServer must have served the 2nd validly-signed response (validateCount=${rollbackServer.validateCount})`,
      );
    });
  } finally {
    try {
      if (typeof stopHeartbeatHandle === 'function') {
        await stopHeartbeatHandle();
      } else if (typeof stopHeartbeatHandle?.stop === 'function') {
        await stopHeartbeatHandle.stop();
      } else if (typeof sdkClient?.stopAutoHeartbeat === 'function') {
        await sdkClient.stopAutoHeartbeat();
      } else if (typeof sdkClient?.stopHeartbeat === 'function') {
        await sdkClient.stopHeartbeat();
      }
    } catch {
      // ensure remaining clients, proxies, and tmpDir still clean up
    }
    try {
      await Promise.allSettled(
        [
          () => sdkClient?.close?.(),
          () => mitmClient?.close?.(),
          () => rollbackClient?.close?.(),
          () => mitmProxy?.close?.(),
          () => rollbackServer?.close?.(),
        ].map((fn) => Promise.resolve().then(fn)),
      );
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  }
});
