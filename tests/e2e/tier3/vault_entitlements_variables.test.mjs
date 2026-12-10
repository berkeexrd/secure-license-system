import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

import {
  getTestEnv,
  makeFingerprint,
  uid,
} from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import {
  computeJwkThumbprint,
  parseOfflineCertPem,
  verifyAndDecryptOfflineCert,
  verifyStandardWebhook,
} from '../lib/crypto.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import { TlsLicenseClient } from '../lib/tls-client.mjs';
import { startWebhookReceiver } from '../lib/webhook-receiver.mjs';
import { runLicenseCli, runPlaywrightScript } from '../lib/cli-runner.mjs';

async function createLoggedInAdmin(baseUrl, credentials) {
  const admin = new AdminClient(baseUrl);
  const res = await admin.login(credentials.username, credentials.password);
  assert.strictEqual(res.status, 200, `Admin login failed (${res.status}): ${res.text}`);
  assert.strictEqual(res.json?.success, true);
  return admin;
}

function extractLicense(created) {
  const license = created?.license ?? created;
  const id = license?.id ?? created?.id;
  const key = created?.key ?? created?.licenseKey ?? created?.license_key ?? license?.key;
  assert.ok(typeof id === 'string' && id.length > 0, `Missing license id in ${JSON.stringify(created)}`);
  assert.ok(typeof key === 'string' && key.length >= 12, `Missing license key in ${JSON.stringify(created)}`);
  return { id, key, license };
}

function extractLeaseToken(res) {
  const tok =
    res?.json?.data?.leaseToken ??
    res?.json?.data?.lease_token ??
    res?.json?.leaseToken ??
    res?.json?.lease_token;
  assert.ok(typeof tok === 'string' && tok.length >= 16, `Missing leaseToken in ${res?.text}`);
  return tok;
}

function extractPem(res) {
  if (res?.json !== null && res?.json !== undefined) {
    if (typeof res.json === 'string' && res.json.includes('-----BEGIN ')) {
      return res.json.trim();
    }
    const d = res.json.data ?? res.json;
    const pem =
      typeof d === 'string'
        ? d
        : (d?.certificate ??
          d?.cert ??
          d?.pem ??
          d?.lic ??
          d?.offlineCert ??
          d?.offline_cert ??
          res.json.certificate ??
          res.json.cert ??
          res.json.pem ??
          res.json.lic);
    assert.ok(
      typeof pem === 'string' && pem.includes('-----BEGIN ') && pem.includes('-----END '),
      `Missing PEM certificate field in JSON response: ${res?.text}`,
    );
    return pem.trim();
  }

  const raw = typeof res?.text === 'string' ? res.text.trim() : '';
  assert.ok(
    raw.startsWith('-----BEGIN ') && raw.includes('-----END '),
    `Missing raw PEM certificate in non-JSON response: ${res?.text}`,
  );
  return raw;
}

async function postOfflineCert(sendFn, baseBody, algValue) {
  let res = await sendFn({ ...baseBody, algorithm: algValue, alg: algValue });
  if (res.status === 400) {
    res = await sendFn({ ...baseBody, algorithm: algValue });
  }
  if (res.status === 400) {
    res = await sendFn({ ...baseBody, alg: algValue });
  }
  return res;
}

function extractAuditRows(res) {
  const d = res?.json?.data;
  if (Array.isArray(d)) return d;
  if (Array.isArray(d?.items)) return d.items;
  if (Array.isArray(d?.logs)) return d.logs;
  if (Array.isArray(d?.entries)) return d.entries;
  if (Array.isArray(d?.rows)) return d.rows;
  return [];
}

function extractTotalPages(res, limit) {
  const meta =
    res?.json?.meta ??
    res?.json?.data?.meta ??
    res?.json?.pagination ??
    res?.json?.data?.pagination ??
    {};
  const tp = Number(meta.totalPages ?? meta.total_pages);
  if (Number.isInteger(tp) && tp >= 1) return tp;
  const total = Number(meta.total ?? meta.totalCount ?? meta.total_count);
  if (Number.isInteger(total) && total >= 0 && limit > 0) {
    return Math.max(1, Math.ceil(total / limit));
  }
  return 1;
}

async function fetchRecentAuditRows(admin, filters = {}, { limit = 100, maxPages = 3 } = {}) {
  const queryBase = { limit };
  for (const [k, v] of Object.entries(filters)) {
    if (v !== undefined && v !== null && v !== '') {
      queryBase[k] = v;
    }
  }

  let page1 = await admin.get('/api/v1/admin/audit-logs', { query: { ...queryBase, page: 1 } });
  if (page1.status === 400 && Object.keys(filters).length > 0) {
    for (const k of Object.keys(filters)) delete queryBase[k];
    page1 = await admin.get('/api/v1/admin/audit-logs', { query: { ...queryBase, page: 1 } });
  }
  assert.strictEqual(page1.status, 200, `GET /api/v1/admin/audit-logs failed: ${page1.text}`);

  const rows1 = extractAuditRows(page1);
  const totalPages = extractTotalPages(page1, limit);
  if (totalPages <= 1) return rows1;

  const firstSeq = Number(rows1[0]?.sequence);
  const lastSeq = Number(rows1[rows1.length - 1]?.sequence);
  const isAscending =
    rows1.length >= 2 &&
    Number.isFinite(firstSeq) &&
    Number.isFinite(lastSeq) &&
    firstSeq < lastSeq;

  const byKey = new Map();
  const addRows = (arr) => {
    for (const r of arr) {
      const k = r.id ?? r.sequence ?? JSON.stringify(r);
      if (!byKey.has(k)) byKey.set(k, r);
    }
  };

  if (isAscending) {
    const startPage = Math.max(1, totalPages - maxPages + 1);
    for (let p = totalPages; p >= startPage; p -= 1) {
      if (p === 1) {
        addRows(rows1);
      } else {
        const res = await admin.get('/api/v1/admin/audit-logs', { query: { ...queryBase, page: p } });
        assert.strictEqual(res.status, 200, `GET /api/v1/admin/audit-logs?page=${p} failed: ${res.text}`);
        addRows(extractAuditRows(res));
      }
    }
  } else {
    addRows(rows1);
    const endPage = Math.min(totalPages, maxPages);
    for (let p = 2; p <= endPage; p += 1) {
      const res = await admin.get('/api/v1/admin/audit-logs', { query: { ...queryBase, page: p } });
      assert.strictEqual(res.status, 200, `GET /api/v1/admin/audit-logs?page=${p} failed: ${res.text}`);
      addRows(extractAuditRows(res));
    }
  }

  return [...byKey.values()];
}

function assertTlsAuthSucceeded(authFrame, tlsClient, label = 'TLS auth') {
  assert.strictEqual(authFrame?.type, 'AUTH_RESPONSE', `${label} failed: ${JSON.stringify(authFrame)}`);
  assert.notStrictEqual(authFrame.payload?.valid, false, `${label} payload valid=false: ${JSON.stringify(authFrame)}`);
  assert.notStrictEqual(authFrame.payload?.success, false, `${label} payload success=false: ${JSON.stringify(authFrame)}`);
  assert.strictEqual(
    authFrame.payload?.valid === true ||
      authFrame.payload?.success === true ||
      authFrame.payload?.code === 'VALID' ||
      typeof tlsClient?.leaseToken === 'string',
    true,
    `${label} AUTH_RESPONSE missing positive valid/success/leaseToken signal: ${JSON.stringify(authFrame)}`,
  );
}

function extractWebhook(created) {
  const rec = created?.webhook ?? created;
  const id = rec?.id ?? created?.id;
  const secret = created?.secret ?? created?.signing_secret ?? created?.signingSecret;
  assert.ok(typeof id === 'string' && id.length > 0, `Missing webhook id in ${JSON.stringify(created)}`);
  assert.ok(
    typeof secret === 'string' && secret.startsWith('whsec_'),
    `Missing whsec_ webhook secret in ${JSON.stringify(created)}`,
  );
  return { id, secret };
}

function extractWebhookEventName(entry) {
  return (
    entry?.json?.event ??
    entry?.json?.type ??
    entry?.json?.event_type ??
    entry?.json?.eventType ??
    null
  );
}

function extractList(res, ...keys) {
  const d = res?.json?.data;
  if (Array.isArray(d)) return d;
  if (d && typeof d === 'object') {
    for (const k of keys) {
      if (Array.isArray(d[k])) return d[k];
    }
    if (Array.isArray(d.items)) return d.items;
  }
  return [];
}

function tamperPemPayload(pemText) {
  const lines = pemText.trim().split(/\r?\n/);
  assert.ok(lines.length >= 3, 'Expected multi-line PEM certificate');
  const header = lines[0];
  const footer = lines[lines.length - 1];
  const rawEnvelope = Buffer.from(lines.slice(1, -1).join(''), 'base64').toString('utf8');
  const envelope = JSON.parse(rawEnvelope);
  const sigBuf = Buffer.from(envelope.sig, 'base64');
  sigBuf[0] ^= 0x01;
  envelope.sig = sigBuf.toString('base64');
  const mutatedB64 = Buffer.from(JSON.stringify(envelope), 'utf8').toString('base64');
  return `${header}\n${mutatedB64}\n${footer}\n`;
}

function rawHttpGetHeaders(urlStr, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(urlStr, { method: 'GET', headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        resolve({
          status: res.statusCode,
          headers: res.headers,
          rawBody: Buffer.concat(chunks),
        });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

test('T3-13: Admin password change revoking other sessions + license key rotate (old key dead, new key inherits metadata) + license_history & audit_logs chain', async () => {
  const env = getTestEnv();
  const superAdmin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  await clientApi.fetchJwks(true);

  const opsAdmin = await superAdmin.createUser({
    username: uid('t313-ops'),
    role: 'admin',
  });

  const sess1 = await createLoggedInAdmin(env.baseUrl, {
    username: opsAdmin.username,
    password: opsAdmin.plainPassword,
  });
  const sess2 = await createLoggedInAdmin(env.baseUrl, {
    username: opsAdmin.username,
    password: opsAdmin.plainPassword,
  });

  assert.strictEqual((await sess1.session()).status, 200);
  assert.strictEqual((await sess2.session()).status, 200);

  const prod = await sess1.createProduct({ slug: uid('t313-prod') });
  const pol = await sess1.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
  const lic = extractLicense(
    await sess1.createLicense({
      product_id: prod.id,
      policy_id: pol.id,
      metadata: { customer: 'acme-corp', plan: 'annual' },
      note: 'original note',
    }),
  );

  const preVal = await clientApi.validate({ product: prod.slug, licenseKey: lic.key });
  assert.strictEqual(preVal.status, 200, `Initial key validation failed: ${preVal.text}`);
  assert.strictEqual(preVal.json?.valid, true);

  const newPassword = `Rot!Adm#${randomBytes(10).toString('base64url')}9zQ`;
  let chgRes = await sess1.post('/api/v1/admin/auth/change-password', {
    currentPassword: opsAdmin.plainPassword,
    newPassword,
  });
  if (chgRes.status === 400) {
    chgRes = await sess1.post('/api/v1/admin/auth/change-password', {
      current_password: opsAdmin.plainPassword,
      new_password: newPassword,
    });
  }
  assert.strictEqual(chgRes.status, 200, `change-password failed: ${chgRes.text}`);

  const sess2After = await sess2.session();
  assert.strictEqual(
    sess2After.status,
    401,
    `Other admin session MUST be revoked after change-password (got ${sess2After.status}): ${sess2After.text}`,
  );

  let activeOps = sess1;
  const sess1Check = await sess1.session();
  if (sess1Check.status !== 200) {
    activeOps = await createLoggedInAdmin(env.baseUrl, {
      username: opsAdmin.username,
      password: newPassword,
    });
  }

  const rotateRes = await activeOps.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/rotate`, {
    reason: 'T3-13 scheduled key rotation',
  });
  assert.strictEqual(rotateRes.status, 200, `License key rotate failed: ${rotateRes.text}`);
  const rotData = rotateRes.json?.data ?? rotateRes.json;
  const newKey = rotData?.key ?? rotData?.newKey ?? rotData?.new_key ?? rotData?.licenseKey ?? rotData?.license?.key;
  assert.ok(typeof newKey === 'string' && newKey.length >= 12 && newKey !== lic.key, `Expected distinct rotated key: ${rotateRes.text}`);

  const oldVal = await clientApi.validate({ product: prod.slug, licenseKey: lic.key });
  assert.strictEqual(
    oldVal.status,
    404,
    `Old rotated key must fail with 404 NOT_FOUND (got ${oldVal.status}): ${oldVal.text}`,
  );
  assert.strictEqual(oldVal.json?.code, 'NOT_FOUND', `Old rotated key expected code NOT_FOUND: ${oldVal.text}`);
  assert.strictEqual(oldVal.json?.valid, false);

  const newVal = await clientApi.validate({ product: prod.slug, licenseKey: newKey });
  assert.strictEqual(newVal.status, 200, `New rotated key must validate 200 VALID: ${newVal.text}`);
  assert.strictEqual(newVal.json?.valid, true);
  assert.strictEqual(newVal.json?.code, 'VALID');

  const licGet = await activeOps.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.strictEqual(licGet.status, 200);
  const licData = licGet.json?.data ?? licGet.json;
  assert.strictEqual(licData.note, 'original note', `Rotated license lost note: ${licGet.text}`);
  const parsedMeta =
    typeof licData.metadata === 'object' && licData.metadata !== null
      ? licData.metadata
      : typeof licData.metadata_json === 'string'
        ? JSON.parse(licData.metadata_json)
        : null;
  assert.deepStrictEqual(parsedMeta, { customer: 'acme-corp', plan: 'annual' }, `Rotated license lost metadata: ${licGet.text}`);

  const histRes = await activeOps.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/history`);
  assert.strictEqual(histRes.status, 200, `License history failed: ${histRes.text}`);
  const histRows = extractList(histRes, 'history', 'entries');
  assert.strictEqual(
    histRows.some((h) => String(h.action ?? '').toLowerCase().includes('rotate')),
    true,
    `Expected rotate entry in license_history: ${histRes.text}`,
  );

  const pwAuditRows = await fetchRecentAuditRows(superAdmin, { actor_id: opsAdmin.id });
  assert.strictEqual(
    pwAuditRows.some((r) => {
      const aid = r.actor_id ?? r.actorId;
      const rid = r.resource_id ?? r.resourceId;
      const act = String(r.action ?? '').toLowerCase();
      const meta = typeof r.metadata_json === 'string' ? r.metadata_json : JSON.stringify(r.metadata ?? '');
      const userBound =
        aid === opsAdmin.id ||
        rid === opsAdmin.id ||
        meta.includes(opsAdmin.id) ||
        meta.includes(opsAdmin.username);
      return userBound && act.includes('password');
    }),
    true,
    `Audit log missing password change entry bound to opsAdmin (${opsAdmin.id} / ${opsAdmin.username})`,
  );

  const rotAuditRows = await fetchRecentAuditRows(superAdmin, { resource_id: lic.id });
  assert.strictEqual(
    rotAuditRows.some((r) => {
      const rid = r.resource_id ?? r.resourceId;
      const act = String(r.action ?? '').toLowerCase();
      const meta = typeof r.metadata_json === 'string' ? r.metadata_json : JSON.stringify(r.metadata ?? '');
      return (rid === lic.id || meta.includes(lic.id)) && act.includes('rotate');
    }),
    true,
    `Audit log missing license rotate entry bound to lic=${lic.id}`,
  );

  const verifyRes = await superAdmin.get('/api/v1/admin/audit-logs/verify');
  assert.strictEqual(verifyRes.status, 200);
  const vData = verifyRes.json?.data ?? verifyRes.json;
  assert.strictEqual(vData.valid, true, `Audit chain verification failed: ${verifyRes.text}`);
  assert.strictEqual(vData.first_broken_sequence ?? vData.firstBrokenSequence ?? null, null);
});

test('T3-14: Ed25519 zero-downtime key rotation (active + retiring) + offline .lic verification under old & new kid + webhook signing_key.rotated delivery', async () => {
  const rx = await startWebhookReceiver({ port: 0 });
  let srv;
  try {
    srv = await spawnIsolatedServer({ prefix: 'sls-t314-', webhookAllowPort: rx.port });
    const admin = await createLoggedInAdmin(srv.env.baseUrl, srv.env.admin);
    const clientApi = new ClientApi(srv.env.baseUrl);

    const jwks1 = await clientApi.fetchJwks(true);
    const active1 = jwks1.keys.find((k) => k.status === 'active') ?? jwks1.keys[0];
    assert.ok(active1?.kid);
    const kid1 = active1.kid;
    assert.strictEqual(computeJwkThumbprint(active1), kid1);

    const prod = await admin.createProduct({ slug: uid('t314-prod') });
    const pol = await admin.createPolicy(prod.id, {
      model: 'SUBSCRIPTION',
      duration_seconds: 86400,
      allow_offline: true,
    });
    const lic = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

    const whCreate = await admin.post('/api/v1/admin/webhooks', {
      name: uid('t314-wh'),
      product_id: null,
      mode: 'outbound_event',
      url: `${rx.url}/hook`,
      events: ['signing_key.rotated'],
      is_active: true,
    });
    assert.ok(whCreate.status === 200 || whCreate.status === 201, `Webhook create failed: ${whCreate.text}`);
    const wh = extractWebhook(whCreate.json?.data ?? whCreate.json);

    const certRes1 = await postOfflineCert(
      (body) => admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/offline-cert`, body),
      { type: 'license', licenseKey: lic.key },
      'aes-256-gcm+ed25519',
    );
    assert.strictEqual(certRes1.status, 200, `Export pem1 failed: ${certRes1.text}`);
    const pem1 = extractPem(certRes1);
    assert.strictEqual(parseOfflineCertPem(pem1).kid, kid1, 'Pre-rotation .lic must use kid1');

    const rotateRes = await admin.post('/api/v1/admin/signing-keys/rotate', {});
    assert.ok(rotateRes.status === 200 || rotateRes.status === 201, `Signing key rotate failed: ${rotateRes.text}`);
    const rotData = rotateRes.json?.data ?? rotateRes.json;
    const kid2 = rotData?.kid ?? rotData?.newKey?.kid ?? rotData?.key?.kid;
    assert.ok(typeof kid2 === 'string' && kid2.length > 0 && kid2 !== kid1, `Expected new kid2: ${rotateRes.text}`);

    const delivered = await rx.waitForDelivery(
      (entry) => entry.url.startsWith('/hook') && extractWebhookEventName(entry) === 'signing_key.rotated',
      10_000,
    );
    const sigVerdict = verifyStandardWebhook({
      secret: wh.secret,
      id: delivered.headers['webhook-id'],
      timestamp: delivered.headers['webhook-timestamp'],
      signatureHeader: delivered.headers['webhook-signature'],
      rawBody: delivered.rawBody,
    });
    assert.strictEqual(sigVerdict.valid, true, 'signing_key.rotated webhook signature invalid');
    assert.strictEqual(sigVerdict.matchedCount, 1);

    const jwks2 = await clientApi.fetchJwks(true);
    const jwk2 = jwks2.keys.find((k) => k.kid === kid2);
    const jwk1 = jwks2.keys.find((k) => k.kid === kid1);
    assert.ok(jwk2, `Active kid2 missing from rotated JWKS: ${JSON.stringify(jwks2)}`);
    assert.ok(jwk1, `Retiring kid1 missing from rotated JWKS: ${JSON.stringify(jwks2)}`);
    for (const [label, jwk, expectedKid] of [
      ['kid2', jwk2, kid2],
      ['kid1', jwk1, kid1],
    ]) {
      assert.strictEqual(jwk.kty, 'OKP', `${label} must be kty=OKP`);
      assert.strictEqual(jwk.crv, 'Ed25519', `${label} must be crv=Ed25519`);
      assert.strictEqual(jwk.d, undefined, `${label} must never expose private key d`);
      assert.notStrictEqual(jwk.status, 'revoked', `${label} must not be revoked in JWKS`);
      assert.strictEqual(computeJwkThumbprint(jwk), expectedKid, `${label} RFC 7638 thumbprint mismatch`);
    }

    // Verify active/retiring lifecycle statuses via Admin API (RFC 7517 JWKS may omit status)
    const skRes = await admin.get('/api/v1/admin/signing-keys');
    assert.strictEqual(skRes.status, 200, `GET /api/v1/admin/signing-keys failed: ${skRes.text}`);
    assert.strictEqual(skRes.text.includes('private_key_enc'), false, 'signing-keys must never leak private_key_enc');
    const signingKeys = extractList(skRes, 'keys', 'signing_keys', 'signingKeys');
    const sk2 = signingKeys.find((k) => k.kid === kid2);
    const sk1 = signingKeys.find((k) => k.kid === kid1);
    assert.ok(sk2, `Active kid2 missing from /admin/signing-keys: ${skRes.text}`);
    assert.ok(sk1, `Retiring kid1 missing from /admin/signing-keys: ${skRes.text}`);
    assert.strictEqual(sk2.status, 'active', `Expected kid2 status === 'active' in /admin/signing-keys, got ${sk2.status}`);
    assert.strictEqual(sk1.status, 'retiring', `Expected kid1 status === 'retiring' in /admin/signing-keys, got ${sk1.status}`);

    const certRes2 = await postOfflineCert(
      (body) => admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/offline-cert`, body),
      { type: 'license', licenseKey: lic.key },
      'aes-256-gcm+ed25519',
    );
    assert.strictEqual(certRes2.status, 200, `Export pem2 failed: ${certRes2.text}`);
    const pem2 = extractPem(certRes2);
    assert.strictEqual(parseOfflineCertPem(pem2).kid, kid2, 'Post-rotation .lic must use kid2');

    const payload1 = verifyAndDecryptOfflineCert({
      pemText: pem1,
      domain: 'license',
      jwks: jwks2,
      licenseKey: lic.key,
    });
    const payload2 = verifyAndDecryptOfflineCert({
      pemText: pem2,
      domain: 'license',
      jwks: jwks2,
      licenseKey: lic.key,
    });
    assert.strictEqual(payload1.license_id ?? payload1.licenseId ?? payload1.sub ?? payload1.id, lic.id);
    assert.strictEqual(payload2.license_id ?? payload2.licenseId ?? payload2.sub ?? payload2.id, lic.id);

    const valAfter = await clientApi.validate({ product: prod.slug, licenseKey: lic.key });
    assert.strictEqual(valAfter.status, 200);
    assert.strictEqual(valAfter.json?.valid, true);
    assert.strictEqual(valAfter.verified?.kid, kid2, 'Post-rotation HTTP validate must sign with kid2');
  } finally {
    if (srv) await srv.stop();
    await rx.close();
  }
});

test('T3-15: 2-step /client/challenge nonce + TLS 1.3 socket AUTH_REQUEST + license_cli verify-cert against freshly issued .lic', async () => {
  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  let jwks = await clientApi.fetchJwks(true);

  const prod = await admin.createProduct({ slug: uid('t315-prod') });
  const pol = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: 86400,
    allow_offline: true,
    max_machines: 2,
  });
  const lic = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));
  const fp1 = makeFingerprint(uid('t315-fp1'));

  const chRes = await clientApi.challenge();
  assert.strictEqual(chRes.status, 200, `Challenge failed: ${chRes.text}`);
  assert.ok(chRes.verified, 'Challenge response must be Ed25519 verified');
  const chData = chRes.json?.data ?? chRes.json ?? {};
  const challengeNonce =
    chData.challenge ??
    chData.challengeNonce ??
    chData.challenge_nonce ??
    chData.nonce;
  assert.ok(
    typeof challengeNonce === 'string' && challengeNonce.length >= 16,
    `Missing server challenge nonce: ${chRes.text}`,
  );
  assert.notStrictEqual(
    challengeNonce,
    chRes.headers.get('x-response-nonce'),
    'POST /api/v1/client/challenge must emit a fresh server challenge, not merely echo X-Request-Nonce',
  );

  const actRes = await clientApi.activate(
    { product: prod.slug, licenseKey: lic.key, fingerprint: fp1 },
    { nonce: challengeNonce },
  );
  assert.strictEqual(actRes.status, 200, `Activate with challenge nonce failed: ${actRes.text}`);
  assert.strictEqual(actRes.json?.valid, true);
  assert.strictEqual(actRes.json?.code, 'VALID');

  const replayRes = await clientApi.activate(
    { product: prod.slug, licenseKey: lic.key, fingerprint: fp1 },
    { nonce: challengeNonce },
  );
  assert.strictEqual(replayRes.status, 409, `Reused challenge nonce must return 409 REPLAY_DETECTED: ${replayRes.text}`);
  assert.strictEqual(replayRes.json?.valid, false);
  assert.strictEqual(replayRes.json?.code, 'REPLAY_DETECTED');

  const tlsClient = new TlsLicenseClient({ jwks });
  try {
    await tlsClient.connect({
      host: env.tlsHost,
      port: env.tlsPort,
      caCertPath: env.certPath,
      pinSpki: env.spkiSha256,
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
    });
    const authRes = await tlsClient.auth({
      product: prod.slug,
      licenseKey: lic.key,
      fingerprint: fp1,
    });
    assertTlsAuthSucceeded(authRes, tlsClient, 'T3-15 TLS auth');

    const hbRes = await tlsClient.heartbeat();
    assert.strictEqual(hbRes.type, 'HEARTBEAT_RESPONSE', `TLS heartbeat failed: ${JSON.stringify(hbRes)}`);
  } finally {
    await tlsClient.close();
  }

  const certRes = await postOfflineCert(
    (body) => admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/offline-cert`, body),
    { type: 'machine', licenseKey: lic.key, fingerprint: fp1 },
    'aes-256-gcm+ed25519',
  );
  assert.strictEqual(certRes.status, 200, `Machine offline-cert export failed: ${certRes.text}`);
  const pemText = extractPem(certRes);
  const certKid = parseOfflineCertPem(pemText).kid;
  let certJwk = jwks.keys.find((k) => k.kid === certKid);
  if (!certJwk) {
    jwks = await clientApi.fetchJwks(true);
    certJwk = jwks.keys.find((k) => k.kid === certKid);
  }
  assert.ok(
    certJwk?.x,
    `Missing JWK x coordinate for cert kid "${certKid}" in JWKS: ${JSON.stringify(jwks)}`,
  );
  const decoded = verifyAndDecryptOfflineCert({
    pemText,
    domain: 'machine',
    jwks,
    licenseKey: lic.key,
    fingerprint: fp1,
  });
  assert.strictEqual(decoded.license_id ?? decoded.licenseId ?? decoded.sub ?? decoded.id, lic.id);

  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'sls-t315-'));
  try {
    await chmod(tmpDir, 0o700);
    const validCertPath = path.join(tmpDir, 'valid.lic');
    const tamperedCertPath = path.join(tmpDir, 'tampered.lic');
    await writeFile(validCertPath, pemText, 'utf8');
    await writeFile(tamperedCertPath, tamperPemPayload(pemText), 'utf8');

    const cliOk = await runLicenseCli(
      [
        'verify-cert',
        '--cert',
        validCertPath,
        '--pubkey',
        certJwk.x,
        '--key',
        lic.key,
        '--hwid',
        fp1,
        '--json',
      ],
      { timeoutMs: 15_000 },
    );
    assert.strictEqual(cliOk.timedOut, false, 'license_cli verify-cert timed out');
    assert.strictEqual(
      cliOk.code,
      0,
      `license_cli verify-cert failed (code=${cliOk.code}): ${cliOk.stdout}\n${cliOk.stderr}`,
    );
    const parsedCli = JSON.parse(cliOk.stdout.trim());
    assert.ok(
      parsedCli && typeof parsedCli === 'object' && !Array.isArray(parsedCli),
      `Expected JSON object from license_cli verify-cert --json: ${cliOk.stdout}`,
    );
    assert.strictEqual(
      parsedCli.valid === true ||
        parsedCli.ok === true ||
        parsedCli.success === true ||
        parsedCli.verified === true,
      true,
      `Expected positive boolean valid/ok/success/verified === true from license_cli verify-cert --json: ${cliOk.stdout}`,
    );
    assert.notStrictEqual(parsedCli.valid, false, `CLI output had valid=false: ${cliOk.stdout}`);
    assert.notStrictEqual(parsedCli.ok, false, `CLI output had ok=false: ${cliOk.stdout}`);
    const cliPayload = parsedCli.payload ?? parsedCli.data ?? parsedCli.certificate ?? parsedCli.cert ?? parsedCli;
    const cliLicId =
      cliPayload?.license_id ??
      cliPayload?.licenseId ??
      cliPayload?.sub ??
      cliPayload?.id ??
      parsedCli.license_id ??
      parsedCli.licenseId;
    assert.strictEqual(
      cliLicId ?? (cliOk.stdout.includes(lic.id) ? lic.id : undefined),
      lic.id,
      `license_cli verify-cert --json must surface verified license ID "${lic.id}": ${cliOk.stdout}`,
    );

    const cliBad = await runLicenseCli(
      [
        'verify-cert',
        '--cert',
        tamperedCertPath,
        '--pubkey',
        certJwk.x,
        '--key',
        lic.key,
        '--hwid',
        fp1,
        '--json',
      ],
      { timeoutMs: 15_000 },
    );
    assert.strictEqual(cliBad.timedOut, false, 'Tampered license_cli verify-cert timed out');
    assert.notStrictEqual(
      cliBad.code,
      0,
      `Tampered .lic MUST fail license_cli verify-cert (got exit 0): ${cliBad.stdout}`,
    );

    const cliWrongHwid = await runLicenseCli(
      [
        'verify-cert',
        '--cert',
        validCertPath,
        '--pubkey',
        certJwk.x,
        '--key',
        lic.key,
        '--hwid',
        makeFingerprint(uid('t315-wrong-fp')),
        '--json',
      ],
      { timeoutMs: 15_000 },
    );
    assert.strictEqual(cliWrongHwid.timedOut, false, 'Wrong-HWID license_cli verify-cert timed out');
    assert.notStrictEqual(
      cliWrongHwid.code,
      0,
      `Wrong --hwid MUST fail machine .lic in license_cli verify-cert (got exit 0): ${cliWrongHwid.stdout}`,
    );
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});

test('T3-16: Hardware resource quotas (max_cores, max_memory_bytes, max_disk_bytes) combined with block_vms and ALLOW_1_5X_OVERAGE', async () => {
  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  await clientApi.fetchJwks(true);

  const GiB = 1024 * 1024 * 1024;
  const prod = await admin.createProduct({ slug: uid('t316-prod') });
  const pol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 2,
    overage_strategy: 'ALLOW_1_5X_OVERAGE',
    max_cores: 16,
    max_memory_bytes: 32 * GiB,
    max_disk_bytes: 500 * GiB,
    block_vms: true,
    lease_ttl_seconds: 120,
  });
  const lic = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

  const vmRes = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: makeFingerprint(uid('t316-vm')),
    cores: 4,
    memoryBytes: 8 * GiB,
    diskBytes: 100 * GiB,
    isVm: true,
  });
  assert.strictEqual(vmRes.status, 403, `VM activation must return 403 VM_NOT_ALLOWED: ${vmRes.text}`);
  assert.strictEqual(vmRes.json?.valid, false);
  assert.strictEqual(vmRes.json?.code, 'VM_NOT_ALLOWED');

  const m1Res = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: makeFingerprint(uid('t316-m1')),
    cores: 8,
    memoryBytes: 16 * GiB,
    diskBytes: 200 * GiB,
    isVm: false,
  });
  assert.strictEqual(m1Res.status, 200, `Machine 1 activate failed: ${m1Res.text}`);
  assert.strictEqual(m1Res.json?.valid, true);

  const m2Cores = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: makeFingerprint(uid('t316-m2-cores')),
    cores: 12,
    memoryBytes: 8 * GiB,
    diskBytes: 100 * GiB,
    isVm: false,
  });
  assert.strictEqual(m2Cores.status, 409, `Exceeding max_cores must return 409 TOO_MANY_CORES: ${m2Cores.text}`);
  assert.strictEqual(m2Cores.json?.valid, false);
  assert.strictEqual(m2Cores.json?.code, 'TOO_MANY_CORES');

  const m2Mem = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: makeFingerprint(uid('t316-m2-mem')),
    cores: 4,
    memoryBytes: 24 * GiB,
    diskBytes: 100 * GiB,
    isVm: false,
  });
  assert.strictEqual(m2Mem.status, 409, `Exceeding max_memory_bytes must return 409 TOO_MUCH_MEMORY: ${m2Mem.text}`);
  assert.strictEqual(m2Mem.json?.valid, false);
  assert.strictEqual(m2Mem.json?.code, 'TOO_MUCH_MEMORY');

  const m2Disk = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: makeFingerprint(uid('t316-m2-disk')),
    cores: 4,
    memoryBytes: 8 * GiB,
    diskBytes: 400 * GiB,
    isVm: false,
  });
  assert.strictEqual(m2Disk.status, 409, `Exceeding max_disk_bytes must return 409 TOO_MUCH_DISK: ${m2Disk.text}`);
  assert.strictEqual(m2Disk.json?.valid, false);
  assert.strictEqual(m2Disk.json?.code, 'TOO_MUCH_DISK');

  const m2Ok = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: makeFingerprint(uid('t316-m2-ok')),
    cores: 4,
    memoryBytes: 8 * GiB,
    diskBytes: 100 * GiB,
    isVm: false,
  });
  assert.strictEqual(m2Ok.status, 200, `Machine 2 within caps failed: ${m2Ok.text}`);
  assert.strictEqual(m2Ok.json?.valid, true);

  const m3Overage = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: makeFingerprint(uid('t316-m3-overage')),
    cores: 3,
    memoryBytes: 4 * GiB,
    diskBytes: 50 * GiB,
    isVm: false,
  });
  assert.strictEqual(m3Overage.status, 200, `Seat 3 under ALLOW_1_5X_OVERAGE (floor(2*1.5)=3) must succeed: ${m3Overage.text}`);
  assert.strictEqual(m3Overage.json?.valid, true);
  assert.strictEqual(m3Overage.json?.code, 'VALID');

  const m4Blocked = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: makeFingerprint(uid('t316-m4-blocked')),
    cores: 1,
    memoryBytes: 1 * GiB,
    diskBytes: 10 * GiB,
    isVm: false,
  });
  assert.strictEqual(m4Blocked.status, 409, `Seat 4 exceeding 1.5x overage must return 409 TOO_MANY_MACHINES: ${m4Blocked.text}`);
  assert.strictEqual(m4Blocked.json?.valid, false);
  assert.strictEqual(m4Blocked.json?.code, 'TOO_MANY_MACHINES');
});

test('T3-17: File vault soft-delete + re-upload same fileid + HTTP Range download + MAX_UPLOAD_BYTES/compression check + clean download_logs', async () => {
  const srv = await spawnIsolatedServer({
    prefix: 'sls-t317-',
    env: { MAX_UPLOAD_BYTES: '65536' },
  });
  try {
    const admin = await createLoggedInAdmin(srv.env.baseUrl, srv.env.admin);
    const clientApi = new ClientApi(srv.env.baseUrl);
    await clientApi.fetchJwks(true);

    const prod = await admin.createProduct({ slug: uid('t317-prod') });
    const pol = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
    const lic = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

    const actRes = await clientApi.activate({
      product: prod.slug,
      licenseKey: lic.key,
      fingerprint: makeFingerprint(uid('t317-fp')),
    });
    assert.strictEqual(actRes.status, 200);
    const leaseToken = extractLeaseToken(actRes);

    const vaultBeforeOversize = readdirSync(srv.env.vaultDir);
    const oversizedBuf = Buffer.alloc(128 * 1024, 0x41);
    const oversizeRes = await admin.uploadFile('/api/v1/admin/files/upload', {
      fields: {
        product_id: prod.id,
        fileid: 'too-large-doc',
        version: '1.0.0',
      },
      filename: 'too-large.txt',
      content: oversizedBuf,
      contentType: 'text/plain',
    });
    assert.ok(
      oversizeRes.status === 413 || oversizeRes.status === 400,
      `Oversized upload (>64 KiB) must be rejected with 413 or 400 (got ${oversizeRes.status}): ${oversizeRes.text}`,
    );
    assert.notStrictEqual(oversizeRes.json?.success, true);
    const vaultAfterOversize = readdirSync(srv.env.vaultDir);
    assert.strictEqual(
      vaultAfterOversize.length,
      vaultBeforeOversize.length,
      `Rejected upload left orphan file(s) in vaultDir: ${JSON.stringify(vaultAfterOversize)}`,
    );

    const sentinel = 'SLS-PLAIN-V1-T317';
    const v1Buf = Buffer.from(`${sentinel}-line-${uid('v1')}\n`.repeat(600), 'utf8').subarray(0, 24 * 1024);
    const upV1 = await admin.uploadFile('/api/v1/admin/files/upload', {
      fields: {
        product_id: prod.id,
        fileid: 'range-doc',
        version: '1.0.0',
        description: 'V1 range doc',
      },
      filename: 'v1.txt',
      content: v1Buf,
      contentType: 'text/plain',
    });
    assert.ok(upV1.status === 200 || upV1.status === 201, `v1 upload failed: ${upV1.text}`);
    const v1Id = (upV1.json?.data ?? upV1.json).id;
    assert.ok(typeof v1Id === 'string' && v1Id.length > 0);

    const vaultAfterV1 = readdirSync(srv.env.vaultDir);
    const newFiles = vaultAfterV1.filter((f) => !vaultBeforeOversize.includes(f));
    assert.strictEqual(newFiles.length, 1, `Expected 1 encrypted file in vaultDir, got ${JSON.stringify(newFiles)}`);
    const diskBytes = readFileSync(path.join(srv.env.vaultDir, newFiles[0]));
    assert.strictEqual(
      diskBytes.includes(Buffer.from(sentinel, 'utf8')),
      false,
      'On-disk vault file must be AES-256-GCM ciphertext (plaintext sentinel leaked!)',
    );

    const tickV1 = await clientApi.downloadTicket('range-doc', { leaseToken });
    assert.strictEqual(tickV1.status, 200, `Ticket for v1 failed: ${tickV1.text}`);
    const ticket1 = tickV1.json?.data?.ticket ?? tickV1.json?.ticket;
    assert.ok(typeof ticket1 === 'string' && ticket1.length >= 12);

    const rangeRes = await clientApi.downloadFile('range-doc', ticket1, {
      headers: { Range: 'bytes=200-1199' },
    });
    assert.strictEqual(rangeRes.status, 206, `Range download must return 206 Partial Content (got ${rangeRes.status})`);
    const contentRange = rangeRes.headers.get('content-range');
    assert.ok(
      typeof contentRange === 'string' && contentRange.startsWith('bytes 200-1199/'),
      `Invalid Content-Range header: ${contentRange}`,
    );
    assert.strictEqual(rangeRes.rawBody.byteLength, 1000, 'Range slice must be exactly 1000 bytes');
    assert.strictEqual(
      Buffer.compare(rangeRes.rawBody, v1Buf.subarray(200, 1200)),
      0,
      'Range response bytes do not match v1Buf[200..1199]',
    );

    const metaRes = await admin.get(`/api/v1/admin/files/${encodeURIComponent(v1Id)}`);
    assert.strictEqual(metaRes.status, 200, `GET admin file failed: ${metaRes.text}`);
    for (const forbidden of ['dek_wrapped', 'storage_name', 'iv_hex', 'auth_tag_hex']) {
      assert.strictEqual(metaRes.text.includes(forbidden), false, `Admin file response leaked "${forbidden}"`);
    }

    const dlLogsRes = await admin.get(`/api/v1/admin/files/${encodeURIComponent(v1Id)}/downloads`);
    assert.strictEqual(dlLogsRes.status, 200, `GET file downloads failed: ${dlLogsRes.text}`);
    const dlLogs = extractList(dlLogsRes, 'downloads', 'logs');
    assert.ok(dlLogs.length >= 1, `Expected at least 1 download_log entry: ${dlLogsRes.text}`);
    assert.strictEqual(dlLogsRes.text.includes(ticket1), false, 'download_logs MUST NOT leak raw download ticket token');
    assert.strictEqual(dlLogsRes.text.includes('dek_wrapped'), false, 'download_logs MUST NOT leak dek_wrapped');

    const delV1 = await admin.delete(`/api/v1/admin/files/${encodeURIComponent(v1Id)}`);
    assert.strictEqual(delV1.status, 200, `Soft-delete v1 failed: ${delV1.text}`);

    const v2Buf = Buffer.from(`V2-REUPLOAD-${uid('v2')}-content\n`.repeat(400), 'utf8');
    const v2Sha = createHash('sha256').update(v2Buf).digest('hex');
    const upV2 = await admin.uploadFile('/api/v1/admin/files/upload', {
      fields: {
        product_id: prod.id,
        fileid: 'range-doc',
        version: '2.0.0',
        description: 'V2 replacement',
      },
      filename: 'v2.txt',
      content: v2Buf,
      contentType: 'text/plain',
    });
    assert.ok(upV2.status === 200 || upV2.status === 201, `Re-upload same fileid v2 failed: ${upV2.text}`);

    const tickV2 = await clientApi.downloadTicket('range-doc', { leaseToken });
    assert.strictEqual(tickV2.status, 200, `Ticket for v2 failed: ${tickV2.text}`);
    const ticket2 = tickV2.json?.data?.ticket ?? tickV2.json?.ticket;
    const dlV2 = await clientApi.downloadFile('range-doc', ticket2);
    assert.strictEqual(dlV2.status, 200, `Download v2 failed: ${dlV2.status}`);
    assert.strictEqual(Buffer.compare(dlV2.rawBody, v2Buf), 0, 'Downloaded v2 bytes mismatch');
    assert.strictEqual(dlV2.headers.get('x-content-sha256')?.toLowerCase(), v2Sha);

    const bulkRes = await admin.post('/api/v1/admin/licenses/bulk', {
      product_id: prod.id,
      policy_id: pol.id,
      count: 25,
    });
    assert.ok(bulkRes.status === 200 || bulkRes.status === 201, `Bulk generate 25 licenses failed: ${bulkRes.text}`);

    const compressedRes = await rawHttpGetHeaders(`${srv.env.baseUrl}/api/v1/admin/licenses?limit=50`, {
      Cookie: admin.getCookieHeader(),
      'Accept-Encoding': 'gzip, br',
    });
    assert.strictEqual(compressedRes.status, 200, `Compressed license list failed: ${compressedRes.status}`);
    const ce = String(compressedRes.headers['content-encoding'] ?? '').toLowerCase();
    assert.ok(ce === 'gzip' || ce === 'br', `Expected gzip or br Content-Encoding on >1024B list, got "${ce}"`);
  } finally {
    await srv.stop();
  }
});

test('T3-18: Admin RBAC (auditor/support/admin) + secret variable masked list vs audited /reveal + Playwright UI RBAC/zero-localStorage verification', async () => {
  const srv = await spawnIsolatedServer({ prefix: 'sls-t318-' });
  try {
    const env = srv.env;
    const superAdmin = await createLoggedInAdmin(env.baseUrl, env.admin);

    const auditorUser = await superAdmin.createUser({ username: uid('t318-aud'), role: 'auditor' });
    const supportUser = await superAdmin.createUser({ username: uid('t318-sup'), role: 'support' });
    const adminUser = await superAdmin.createUser({ username: uid('t318-adm'), role: 'admin' });

    const prod = await superAdmin.createProduct({ slug: uid('t318-prod') });
    const varKey = `SECRET_CFG_${uid('t318').replace(/[^a-zA-Z0-9_]/g, '_').toUpperCase()}`;
    const varSecret = `top-secret-value-${uid('sec')}`;

    const createVarRes = await superAdmin.post('/api/v1/admin/variables', {
      product_id: prod.id,
      scope: 'product',
      scope_id: prod.id,
      var_key: varKey,
      var_value: varSecret,
      is_secret: true,
    });
    assert.ok(createVarRes.status === 200 || createVarRes.status === 201, `Create secret variable failed: ${createVarRes.text}`);
    const varId = (createVarRes.json?.data ?? createVarRes.json).id;
    assert.ok(typeof varId === 'string' && varId.length > 0);

    const auditorClient = await createLoggedInAdmin(env.baseUrl, {
      username: auditorUser.username,
      password: auditorUser.plainPassword,
    });
    const supportClient = await createLoggedInAdmin(env.baseUrl, {
      username: supportUser.username,
      password: supportUser.plainPassword,
    });
    const adminClient = await createLoggedInAdmin(env.baseUrl, {
      username: adminUser.username,
      password: adminUser.plainPassword,
    });

    for (const [label, client] of [
      ['auditor', auditorClient],
      ['support', supportClient],
      ['admin', adminClient],
    ]) {
      const listRes = await client.get('/api/v1/admin/variables', { query: { product_id: prod.id } });
      assert.strictEqual(listRes.status, 200, `${label} variables list failed: ${listRes.text}`);
      assert.strictEqual(listRes.text.includes(varKey), true, `${label} list missing ${varKey}`);
      assert.strictEqual(
        listRes.text.includes(varSecret),
        false,
        `${label} variables list MUST mask secret value!`,
      );
    }

    const audReveal = await auditorClient.post(`/api/v1/admin/variables/${encodeURIComponent(varId)}/reveal`, {});
    assert.strictEqual(audReveal.status, 403, `Auditor reveal MUST return 403: ${audReveal.text}`);

    const supReveal = await supportClient.post(`/api/v1/admin/variables/${encodeURIComponent(varId)}/reveal`, {});
    assert.strictEqual(supReveal.status, 403, `Support reveal MUST return 403: ${supReveal.text}`);

    const audPatch = await auditorClient.patch(`/api/v1/admin/variables/${encodeURIComponent(varId)}`, {
      var_value: 'forged-value',
    });
    assert.strictEqual(audPatch.status, 403, `Auditor PATCH variable MUST return 403: ${audPatch.text}`);

    const audDel = await auditorClient.delete(`/api/v1/admin/variables/${encodeURIComponent(varId)}`);
    assert.strictEqual(audDel.status, 403, `Auditor DELETE variable MUST return 403: ${audDel.text}`);

    const admReveal = await adminClient.post(`/api/v1/admin/variables/${encodeURIComponent(varId)}/reveal`, {});
    assert.strictEqual(admReveal.status, 200, `Admin reveal failed: ${admReveal.text}`);
    const revData = admReveal.json?.data ?? admReveal.json;
    const revealedVal = revData?.var_value ?? revData?.value ?? revData?.secret;
    assert.strictEqual(revealedVal, varSecret, `Admin revealed value mismatch: ${admReveal.text}`);

    const revealAuditRows = await fetchRecentAuditRows(superAdmin, { resource_id: varId });
    assert.strictEqual(
      revealAuditRows.some((row) => {
        const rid = row.resource_id ?? row.resourceId;
        const aid = row.actor_id ?? row.actorId;
        const act = String(row.action ?? '').toLowerCase();
        const meta = typeof row.metadata_json === 'string' ? row.metadata_json : JSON.stringify(row.metadata ?? '');
        const varBound = rid === varId || meta.includes(varId) || meta.includes(varKey);
        const actorBound = aid === adminUser.id || meta.includes(adminUser.username);
        return varBound && actorBound && act.includes('reveal');
      }),
      true,
      `Expected audited reveal entry bound to varId=${varId} (key=${varKey}) and actor=${adminUser.id}`,
    );

    const pw = await runPlaywrightScript(
      'tier3/f19_ui_tier3.py',
      [
        't3_18',
        auditorUser.username,
        auditorUser.plainPassword,
        adminUser.username,
        adminUser.plainPassword,
        varKey,
        varSecret,
      ],
      { envFile: srv.envFile },
    );
    assert.strictEqual(pw.code, 0, `Playwright t3_18 failed (code=${pw.code}):\nSTDOUT: ${pw.stdout}\nSTDERR: ${pw.stderr}`);
    assert.ok(pw.json && typeof pw.json === 'object', `Playwright t3_18 missing JSON output: ${pw.stdout}`);
    assert.strictEqual(pw.json.ok, true);
    assert.strictEqual(pw.json.auditorMasked, true);
    assert.ok(
      ['absent', 'disabled', 'denied_403'].includes(pw.json.auditorRevealState),
      `Unexpected auditorRevealState: ${JSON.stringify(pw.json)}`,
    );
    assert.strictEqual(pw.json.adminRevealed, true);
    assert.strictEqual(pw.json.audit?.consoleErrors?.length ?? -1, 0);
    assert.strictEqual(pw.json.audit?.pageErrors?.length ?? -1, 0);
    assert.strictEqual(pw.json.audit?.serverErrors?.length ?? -1, 0);
  } finally {
    await srv.stop();
  }
});
