import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, verify } from 'node:crypto';
import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';

import {
  getTestEnv,
  makeComponents,
  makeFingerprint,
  sleep,
  uid,
} from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import {
  canonicalJson,
  computeJwkThumbprint,
  jwkToEd25519PublicKey,
  makeNonCanonicalEd25519Signature,
  mutateKeyTypo,
  parseOfflineCertPem,
  randomNonce,
  verifyAndDecryptOfflineCert,
  verifySignedResponse,
  verifyStandardWebhook,
} from '../lib/crypto.mjs';
import { AdminClient, ClientApi, rawRequest } from '../lib/http.mjs';
import { TlsLicenseClient } from '../lib/tls-client.mjs';
import { startWebhookReceiver } from '../lib/webhook-receiver.mjs';
import { runLicenseCli } from '../lib/cli-runner.mjs';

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

function extractApiKey(created) {
  const rec = created?.apiKeyRecord ?? created?.api_key ?? created?.record ?? created;
  const id = rec?.id ?? created?.id;
  const secret = created?.key ?? created?.apiKey ?? created?.token ?? created?.secret;
  assert.ok(typeof id === 'string' && id.length > 0, `Missing API key id in ${JSON.stringify(created)}`);
  assert.ok(
    typeof secret === 'string' && secret.startsWith('slsk_'),
    `Missing slsk_ API key secret in ${JSON.stringify(created)}`,
  );
  return { id, secret };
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
  let lastRes = null;

  do {
    const sessRes = await admin.get('/api/v1/admin/sessions', { query: { page, limit: 100 } });
    lastRes = sessRes;
    assert.strictEqual(sessRes.status, 200, `GET /admin/sessions?page=${page}&limit=100 failed: ${sessRes.text}`);
    const sessions = extractAllSessions(sessRes);
    const match = sessions.find(predicate);
    if (match) return { session: match, lastRes };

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

  return { session: null, lastRes };
}

function verifySignedCrl(crlRes, jwks) {
  assert.strictEqual(crlRes.status, 200, `CRL fetch failed (${crlRes.status}): ${crlRes.text}`);
  assert.ok(crlRes.json && typeof crlRes.json === 'object', 'CRL body must be JSON');
  const crl =
    crlRes.json?.data &&
    typeof crlRes.json.data === 'object' &&
    ('revokedLicenseIds' in crlRes.json.data || 'revoked_license_ids' in crlRes.json.data)
      ? crlRes.json.data
      : crlRes.json;

  const revokedIds = crl.revokedLicenseIds ?? crl.revoked_license_ids;
  assert.ok(Array.isArray(revokedIds), `CRL missing revokedLicenseIds: ${crlRes.text}`);
  assert.ok(typeof crl.epoch === 'number' && Number.isFinite(crl.epoch), `CRL missing epoch: ${crlRes.text}`);
  assert.ok(typeof crl.kid === 'string' && crl.kid.length > 0, `CRL missing kid: ${crlRes.text}`);
  assert.ok(typeof crl.signature === 'string' && crl.signature.length > 0, `CRL missing signature: ${crlRes.text}`);

  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const jwk = keys.find((k) => k.kid === crl.kid);
  assert.ok(jwk, `CRL kid "${crl.kid}" not found in JWKS`);
  assert.notStrictEqual(jwk.status, 'revoked', `CRL signed by revoked kid "${crl.kid}"`);
  assert.strictEqual(computeJwkThumbprint(jwk), jwk.kid, 'CRL JWK RFC 7638 thumbprint mismatch');

  const sigBuf = Buffer.from(crl.signature, 'base64');
  assert.strictEqual(sigBuf.length, 64, `CRL Ed25519 signature must be 64 bytes (got ${sigBuf.length})`);

  const unsigned = { ...crl };
  delete unsigned.signature;
  const pubKey = jwkToEd25519PublicKey(jwk);
  assert.strictEqual(
    verify(null, Buffer.from(canonicalJson(unsigned), 'utf8'), pubKey, sigBuf),
    true,
    'CRL Ed25519 signature verification failed',
  );

  return { crl, epoch: crl.epoch, revokedIds, kid: crl.kid };
}

function buildMalleatedPem(pemText) {
  const lines = pemText.trim().split(/\r?\n/);
  const header = lines[0];
  const footer = lines[lines.length - 1];
  const envObj = parseOfflineCertPem(pemText);
  const sigBytes = Buffer.from(envObj.sig, 'base64');
  const malleated = makeNonCanonicalEd25519Signature(sigBytes);
  const updated = { ...envObj, sig: malleated.toString('base64') };
  const b64 = Buffer.from(JSON.stringify(updated), 'utf8').toString('base64');
  return `${header}\n${b64}\n${footer}\n`;
}

function extractBulkLicenses(bulkRes) {
  const d = bulkRes?.json?.data ?? bulkRes?.json;
  const arr = Array.isArray(d) ? d : (d?.licenses ?? d?.items ?? d?.keys ?? []);
  assert.ok(Array.isArray(arr), `Expected array in bulk license response: ${bulkRes?.text}`);
  return arr.map((item) => extractLicense(item));
}

test('T3-19: Product STRICT anti-enumeration mode + Server RPC /api/v1/licenses/validate returning granular codes while public /api/v1/client/validate collapses to 404 INVALID_LICENSE', async () => {
  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  await clientApi.fetchJwks(true);

  const prodStrict = await admin.createProduct({
    slug: uid('t319-strict'),
    enumeration_protection: 'STRICT',
    min_client_version: '2.0.0',
  });
  const prodOther = await admin.createProduct({
    slug: uid('t319-other'),
    enumeration_protection: 'STANDARD',
  });

  const apiKey = extractApiKey(
    await admin.createApiKey({
      name: uid('t319-ak'),
      scopes: ['licenses:verify'],
      product_ids: [prodStrict.id, prodOther.id],
    }),
  );

  const polMain = await admin.createPolicy(prodStrict.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 86400,
    max_machines: 2,
  });
  const polShort = await admin.createPolicy(prodStrict.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 1,
    grace_period_seconds: 0,
  });
  const polOther = await admin.createPolicy(prodOther.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 86400,
  });

  const licValid = extractLicense(await admin.createLicense({ product_id: prodStrict.id, policy_id: polMain.id }));
  const licRevoked = extractLicense(await admin.createLicense({ product_id: prodStrict.id, policy_id: polMain.id }));
  const licSuspended = extractLicense(await admin.createLicense({ product_id: prodStrict.id, policy_id: polMain.id }));
  const licFrozen = extractLicense(await admin.createLicense({ product_id: prodStrict.id, policy_id: polMain.id }));
  const licExpired = extractLicense(await admin.createLicense({ product_id: prodStrict.id, policy_id: polShort.id }));
  const licCond = extractLicense(await admin.createLicense({ product_id: prodStrict.id, policy_id: polMain.id }));
  const licRotateTemp = extractLicense(await admin.createLicense({ product_id: prodStrict.id, policy_id: polMain.id }));
  const licOther = extractLicense(await admin.createLicense({ product_id: prodOther.id, policy_id: polOther.id }));

  const fpCond = makeFingerprint(uid('t319-cond'));
  const actCond = await clientApi.activate({
    product: prodStrict.slug,
    licenseKey: licCond.key,
    fingerprint: fpCond,
    clientVersion: '2.0.0',
    conditions: { env: 'prod' },
  });
  assert.strictEqual(actCond.status, 200, `Condition license activate failed: ${actCond.text}`);

  assert.strictEqual(
    (await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(licRevoked.id)}/revoke`, { reason: 't319' })).status,
    200,
  );
  assert.strictEqual(
    (await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(licSuspended.id)}/suspend`, { reason: 't319' })).status,
    200,
  );
  assert.strictEqual(
    (await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(licFrozen.id)}/freeze`, { reason: 't319' })).status,
    200,
  );
  // Per opaque-box check-digit contract & PROJECT.md §2 table 8 (in-place key_hash rotation),
  // rotating a throwaway license yields a server-checksummed key absent from `licenses` -> NOT_FOUND.
  assert.strictEqual(
    (await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(licRotateTemp.id)}/rotate`, { reason: 'create valid-format nonexistent key' })).status,
    200,
  );
  const nonExistentKey = licRotateTemp.key;
  const typoKey = mutateKeyTypo(licValid.key);

  await sleep(1600);

  const strictCases = [
    { label: 'typo', body: { product: prodStrict.slug, licenseKey: typoKey, clientVersion: '2.0.0' }, rpcCode: 'KEY_FORMAT_INVALID' },
    { label: 'nonexistent', body: { product: prodStrict.slug, licenseKey: nonExistentKey, clientVersion: '2.0.0' }, rpcCode: 'NOT_FOUND' },
    { label: 'other-product', body: { product: prodStrict.slug, licenseKey: licOther.key, clientVersion: '2.0.0' }, rpcCode: null },
    { label: 'revoked', body: { product: prodStrict.slug, licenseKey: licRevoked.key, clientVersion: '2.0.0' }, rpcCode: 'REVOKED' },
    { label: 'suspended', body: { product: prodStrict.slug, licenseKey: licSuspended.key, clientVersion: '2.0.0' }, rpcCode: 'SUSPENDED' },
    { label: 'frozen', body: { product: prodStrict.slug, licenseKey: licFrozen.key, clientVersion: '2.0.0' }, rpcCode: 'FROZEN' },
    { label: 'expired', body: { product: prodStrict.slug, licenseKey: licExpired.key, clientVersion: '2.0.0' }, rpcCode: 'EXPIRED' },
    {
      label: 'condition-mismatch',
      body: {
        product: prodStrict.slug,
        licenseKey: licCond.key,
        fingerprint: fpCond,
        clientVersion: '2.0.0',
        conditions: { env: 'staging' },
      },
      rpcCode: 'CONDITION_MISMATCH',
    },
  ];

  for (const tc of strictCases) {
    const pubRes = await clientApi.validate(tc.body);
    assert.strictEqual(
      pubRes.status,
      404,
      `STRICT public validate [${tc.label}] MUST collapse to HTTP 404 (got ${pubRes.status}): ${pubRes.text}`,
    );
    assert.strictEqual(pubRes.json?.valid, false);
    assert.strictEqual(
      pubRes.json?.code,
      'INVALID_LICENSE',
      `STRICT public validate [${tc.label}] MUST return code INVALID_LICENSE: ${pubRes.text}`,
    );
    assert.ok(pubRes.verified, `STRICT 404 [${tc.label}] must be Ed25519 verified`);

    const rpcRes = await clientApi.rpcPost('validate', apiKey.secret, tc.body);
    assert.strictEqual(
      rpcRes.status,
      200,
      `Server RPC validate [${tc.label}] MUST return HTTP 200 (got ${rpcRes.status}): ${rpcRes.text}`,
    );
    assert.strictEqual(rpcRes.json?.valid, false);
    assert.ok(rpcRes.verified, `Server RPC [${tc.label}] must be Ed25519 verified`);
    if (tc.rpcCode) {
      assert.strictEqual(
        rpcRes.json?.code,
        tc.rpcCode,
        `Server RPC [${tc.label}] expected granular code ${tc.rpcCode}, got ${rpcRes.json?.code}`,
      );
    } else {
      assert.ok(
        rpcRes.json?.code === 'PRODUCT_SCOPE_MISMATCH' || rpcRes.json?.code === 'NOT_FOUND',
        `Server RPC [other-product] expected PRODUCT_SCOPE_MISMATCH or NOT_FOUND, got ${rpcRes.json?.code}`,
      );
    }
  }

  const outdatedRes = await clientApi.validate({
    product: prodStrict.slug,
    licenseKey: licValid.key,
    clientVersion: '1.0.0',
  });
  assert.strictEqual(outdatedRes.status, 426, `STRICT mode must still return 426 VERSION_OUTDATED: ${outdatedRes.text}`);
  assert.strictEqual(outdatedRes.json?.valid, false);
  assert.strictEqual(outdatedRes.json?.code, 'VERSION_OUTDATED');

  const okPub = await clientApi.validate({
    product: prodStrict.slug,
    licenseKey: licValid.key,
    clientVersion: '2.0.0',
  });
  assert.strictEqual(okPub.status, 200);
  assert.strictEqual(okPub.json?.valid, true);
  assert.strictEqual(okPub.json?.code, 'VALID');
});

test('T3-20: Air-gapped .req activation -> consumable .lic + offline license_refresh.lic monotonic refresh_seq + signed CRL revocation check', async () => {
  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  let jwks = await clientApi.fetchJwks(true);

  const prod = await admin.createProduct({ slug: uid('t320-prod') });
  const entSync = await admin.createEntitlement(prod.id, { slug: 'offline.sync', name: 'Offline Sync' });
  const pol = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: 86400,
    allow_offline: true,
    offline_response_ttl_seconds: 259200,
    max_machines: 1,
  });
  const lic = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

  const seed = uid('t320-hw');
  const fp1 = makeFingerprint(seed);
  const comp1 = makeComponents(seed);

  const offActRes = await clientApi.offlineActivate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: fp1,
    components: comp1,
    machineName: 'airgap-t320-host',
    requestNonce: randomNonce(24),
    createdAt: Date.now(),
  });
  assert.strictEqual(offActRes.status, 200, `Air-gapped offlineActivate failed: ${offActRes.text}`);
  assert.strictEqual(offActRes.json?.valid, true, `offlineActivate expected valid=true: ${offActRes.text}`);
  assert.strictEqual(offActRes.json?.code, 'VALID', `offlineActivate expected code=VALID: ${offActRes.text}`);
  assert.ok(offActRes.verified, 'offlineActivate HTTP response must be Ed25519 verified');

  const consumablePem = extractPem(offActRes);
  assert.match(
    consumablePem,
    /^-----BEGIN MACHINE (?:CERTIFICATE|FILE)-----/,
    `Air-gapped NODE_LOCKED .req activation MUST emit a MACHINE-bound .lic certificate, got:\n${consumablePem.slice(0, 120)}`,
  );
  const consumableEnv = parseOfflineCertPem(consumablePem);
  assert.strictEqual(
    consumableEnv.alg,
    'aes-256-gcm+ed25519',
    `Air-gapped consumable .lic MUST be encrypted with aes-256-gcm+ed25519 (got ${consumableEnv.alg})`,
  );
  let certJwk = jwks.keys.find((k) => k.kid === consumableEnv.kid);
  if (!certJwk) {
    jwks = await clientApi.fetchJwks(true);
    certJwk = jwks.keys.find((k) => k.kid === consumableEnv.kid);
  }
  assert.ok(
    certJwk?.x,
    `Missing Ed25519 JWK x coordinate for consumable cert kid "${consumableEnv.kid}": ${JSON.stringify(jwks)}`,
  );

  const decodedConsumable = verifyAndDecryptOfflineCert({
    pemText: consumablePem,
    domain: 'machine',
    jwks,
    licenseKey: lic.key,
    fingerprint: fp1,
  });
  assert.strictEqual(
    decodedConsumable.license_id ?? decodedConsumable.licenseId ?? decodedConsumable.sub ?? decodedConsumable.id,
    lic.id,
    `Consumable .lic license ID mismatch: ${JSON.stringify(decodedConsumable)}`,
  );
  const fp1Sha256 = createHash('sha256').update(fp1, 'utf8').digest('hex');
  const consumableSerialized = JSON.stringify(decodedConsumable);
  assert.strictEqual(
    consumableSerialized.includes(fp1) || consumableSerialized.includes(fp1Sha256),
    true,
    `Decrypted machine .lic payload must bind fingerprint fp1: ${consumableSerialized}`,
  );

  // UNCONDITIONAL wrong-fingerprint AES-256-GCM auth-tag rejection
  const wrongFp = makeFingerprint(uid('t320-wrong-fp'));
  assert.throws(
    () =>
      verifyAndDecryptOfflineCert({
        pemText: consumablePem,
        domain: 'machine',
        jwks,
        licenseKey: lic.key,
        fingerprint: wrongFp,
      }),
    /authenticate data|auth tag|decrypt/i,
    'Machine-bound consumable .lic MUST fail AES-GCM auth tag with wrong fingerprint',
  );

  // UNCONDITIONAL cross-domain substitution rejection (machine cert cannot verify as license/borrow/refresh)
  for (const wrongDomain of ['license', 'borrow', 'refresh']) {
    assert.throws(
      () =>
        verifyAndDecryptOfflineCert({
          pemText: consumablePem,
          domain: wrongDomain,
          jwks,
          licenseKey: lic.key,
          fingerprint: fp1,
        }),
      /signature invalid|Ed25519/i,
      `Machine-domain .lic MUST fail Ed25519 verification when substituted into domain="${wrongDomain}"`,
    );
  }

  // UNCONDITIONAL non-canonical Ed25519 scalar S+L rejection (CVE-2026-33895) in BOTH Node verifier AND SUT C++ CLI
  const malleatedPem = buildMalleatedPem(consumablePem);
  assert.throws(
    () =>
      verifyAndDecryptOfflineCert({
        pemText: malleatedPem,
        domain: 'machine',
        jwks,
        licenseKey: lic.key,
        fingerprint: fp1,
      }),
    /signature invalid|Ed25519/i,
    'Non-canonical Ed25519 scalar S+L MUST be rejected locally (CVE-2026-33895)',
  );

  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'sls-t320-'));
  try {
    await chmod(tmpDir, 0o700);
    const validPath = path.join(tmpDir, 'consumable.lic');
    const malleatedPath = path.join(tmpDir, 'malleated.lic');
    await writeFile(validPath, consumablePem, 'utf8');
    await writeFile(malleatedPath, malleatedPem, 'utf8');

    const cliValid = await runLicenseCli(
      ['verify-cert', '--cert', validPath, '--pubkey', certJwk.x, '--key', lic.key, '--hwid', fp1, '--json'],
      { timeoutMs: 15_000 },
    );
    assert.strictEqual(cliValid.timedOut, false);
    assert.strictEqual(cliValid.code, 0, `SUT license_cli verify-cert failed on valid .lic: ${cliValid.stdout}\n${cliValid.stderr}`);
    const cliValidJson = JSON.parse(cliValid.stdout.trim());
    assert.strictEqual(
      cliValidJson.valid === true || cliValidJson.ok === true || cliValidJson.success === true || cliValidJson.verified === true,
      true,
      `SUT license_cli verify-cert --json must positively confirm valid=true: ${cliValid.stdout}`,
    );

    const cliWrongFp = await runLicenseCli(
      ['verify-cert', '--cert', validPath, '--pubkey', certJwk.x, '--key', lic.key, '--hwid', wrongFp, '--json'],
      { timeoutMs: 15_000 },
    );
    assert.strictEqual(cliWrongFp.timedOut, false);
    assert.notStrictEqual(cliWrongFp.code, 0, `SUT license_cli MUST reject wrong --hwid on machine .lic: ${cliWrongFp.stdout}`);

    const cliMalleated = await runLicenseCli(
      ['verify-cert', '--cert', malleatedPath, '--pubkey', certJwk.x, '--key', lic.key, '--hwid', fp1, '--json'],
      { timeoutMs: 15_000 },
    );
    assert.strictEqual(cliMalleated.timedOut, false);
    assert.notStrictEqual(
      cliMalleated.code,
      0,
      `SUT license_cli MUST reject non-canonical Ed25519 S+L malleated .lic (CVE-2026-33895): ${cliMalleated.stdout}`,
    );
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }

  // Refresh cert #1 + cross-domain rejection (refresh cert cannot verify as license/machine/borrow)
  const ref1Res = await postOfflineCert(
    (body) => admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/offline-cert`, body),
    { type: 'refresh' },
    'base64+ed25519',
  );
  assert.strictEqual(ref1Res.status, 200, `1st refresh cert export failed: ${ref1Res.text}`);
  const refPem1 = extractPem(ref1Res);
  const refPayload1 = verifyAndDecryptOfflineCert({
    pemText: refPem1,
    domain: 'refresh',
    jwks,
    licenseKey: lic.key,
  });
  for (const wrongDomain of ['license', 'machine', 'borrow']) {
    assert.throws(
      () =>
        verifyAndDecryptOfflineCert({
          pemText: refPem1,
          domain: wrongDomain,
          jwks,
          licenseKey: lic.key,
          fingerprint: fp1,
        }),
      /signature invalid|Ed25519/i,
      `Refresh-domain .lic MUST fail Ed25519 verification when substituted into domain="${wrongDomain}"`,
    );
  }
  const seq1 = refPayload1.refresh_seq ?? refPayload1.refreshSeq;
  assert.ok(Number.isInteger(seq1) && seq1 >= 1, `Expected integer refresh_seq >= 1 in 1st refresh cert: ${JSON.stringify(refPayload1)}`);
  const exp1 = Date.parse(refPayload1.expires_at ?? refPayload1.expiresAt);
  assert.ok(Number.isFinite(exp1), `1st refresh cert missing parseable expires_at: ${JSON.stringify(refPayload1)}`);

  const attachEnt = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/entitlements`, {
    entitlement_id: entSync.id,
  });
  assert.ok(attachEnt.status === 200 || attachEnt.status === 201, `Attach entitlement failed: ${attachEnt.text}`);

  let extRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/extend`, {
    duration_seconds: 7200,
  });
  if (extRes.status === 400) {
    extRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/extend`, {
      extend_seconds: 7200,
    });
  }
  assert.strictEqual(extRes.status, 200, `License extend failed: ${extRes.text}`);

  const ref2Res = await postOfflineCert(
    (body) => admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/offline-cert`, body),
    { type: 'refresh' },
    'base64+ed25519',
  );
  assert.strictEqual(ref2Res.status, 200, `2nd refresh cert export failed: ${ref2Res.text}`);
  const refPem2 = extractPem(ref2Res);
  const refPayload2 = verifyAndDecryptOfflineCert({
    pemText: refPem2,
    domain: 'refresh',
    jwks,
    licenseKey: lic.key,
  });
  const seq2 = refPayload2.refresh_seq ?? refPayload2.refreshSeq;
  assert.strictEqual(seq2, seq1 + 1, `refresh_seq must increment monotonically (${seq1} -> ${seq1 + 1}, got ${seq2})`);
  const exp2 = Date.parse(refPayload2.expires_at ?? refPayload2.expiresAt);
  assert.ok(exp2 > exp1, `2nd refresh cert expires_at must exceed 1st (${exp2} > ${exp1})`);
  const ents2 = JSON.stringify(refPayload2.entitlements ?? []);
  assert.strictEqual(ents2.includes('offline.sync'), true, `2nd refresh cert missing attached entitlement offline.sync: ${ents2}`);

  const revRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/revoke`, {
    reason: 'T3-20 offline CRL check',
  });
  assert.strictEqual(revRes.status, 200);

  const crlRes = await rawRequest(env.baseUrl, 'GET', `/api/v1/products/${encodeURIComponent(prod.slug)}/crl`);
  const verifiedCrl = verifySignedCrl(crlRes, jwks);
  assert.strictEqual(verifiedCrl.revokedIds.includes(lic.id), true, 'Revoked license missing from signed CRL');
});

test('T3-21: TLS 1.3 socket encrypted file download + concurrent admin session kick (DELETE /admin/sessions/:id) + webhook machine.deactivated / revocation audit', async () => {
  const rx = await startWebhookReceiver({ port: 0 });
  let srv;
  try {
    srv = await spawnIsolatedServer({ prefix: 'sls-t321-', webhookAllowPort: rx.port });
    const admin = await createLoggedInAdmin(srv.env.baseUrl, srv.env.admin);
    const clientApi = new ClientApi(srv.env.baseUrl);
    const jwks = await clientApi.fetchJwks(true);

    const prod = await admin.createProduct({ slug: uid('t321-prod') });
    const pol = await admin.createPolicy(prod.id, {
      model: 'FLOATING',
      duration_seconds: 86400,
      max_machines: 2,
      lease_ttl_seconds: 120,
    });
    const lic = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

    const assetBuf = Buffer.from(`TLS-1.3-ENCRYPTED-STREAM-${uid('asset')}-CHUNK-DATA\n`.repeat(1100), 'utf8').subarray(
      0,
      48 * 1024,
    );
    const expectedSha = createHash('sha256').update(assetBuf).digest('hex');

    const upRes = await admin.uploadFile('/api/v1/admin/files/upload', {
      fields: {
        product_id: prod.id,
        fileid: 'tls-asset',
        version: '1.0.0',
        description: '48 KiB TLS test asset',
      },
      filename: 'tls-asset.txt',
      content: assetBuf,
      contentType: 'text/plain',
    });
    assert.ok(upRes.status === 200 || upRes.status === 201, `Upload tls-asset failed: ${upRes.text}`);

    const whCreate = await admin.post('/api/v1/admin/webhooks', {
      name: uid('t321-wh'),
      product_id: prod.id,
      mode: 'outbound_event',
      url: `${rx.url}/events`,
      events: ['machine.activated', 'machine.deactivated', 'license.revoked'],
      is_active: true,
    });
    assert.ok(whCreate.status === 200 || whCreate.status === 201, `Create webhook failed: ${whCreate.text}`);
    const wh = extractWebhook(whCreate.json?.data ?? whCreate.json);

    const fp = makeFingerprint(uid('t321-fp'));
    const tlsClient = new TlsLicenseClient({ jwks });
    let kickedSessionId = null;
    try {
      await tlsClient.connect({
        host: srv.env.tlsHost,
        port: srv.env.tlsPort,
        caCertPath: srv.env.certPath,
        pinSpki: srv.env.spkiSha256,
        minVersion: 'TLSv1.3',
        maxVersion: 'TLSv1.3',
      });

      const authRes = await tlsClient.auth({
        product: prod.slug,
        licenseKey: lic.key,
        fingerprint: fp,
      });
      assertTlsAuthSucceeded(authRes, tlsClient, 'T3-21 TLS auth');

      const dl = await tlsClient.downloadFile('tls-asset', { chunkSize: 16384 });
      assert.strictEqual(Buffer.compare(dl.buffer, assetBuf), 0, 'TLS decrypted file bytes differ from uploaded artifact');
      assert.strictEqual(dl.sha256.toLowerCase(), expectedSha, 'TLS DOWNLOAD_COMPLETE sha256 mismatch');

      const { session: liveTlsSession, lastRes: sessListRes } = await findAdminSession(admin, (s) => {
        const lid = s.license_id ?? s.licenseId;
        const stype = String(s.session_type ?? s.sessionType ?? s.type ?? '').toLowerCase();
        return lid === lic.id && (stype.includes('tls') || stype.includes('socket') || stype === '' || stype.includes('client'));
      });
      const liveTlsSessionId = liveTlsSession?.id ?? liveTlsSession?.session_id ?? liveTlsSession?.sessionId;
      assert.ok(liveTlsSessionId, `Could not locate active TLS session for license ${lic.id}: ${sessListRes?.text}`);
      kickedSessionId = liveTlsSessionId;

      const revokedPromise = tlsClient.waitForRevoked(2000);
      // Guard against ERR_UNHANDLED_REJECTION if admin kick fails before `await revokedPromise`
      // (does NOT suppress rejection on `await revokedPromise` below).
      revokedPromise.catch(() => {});
      const tBefore = performance.now();
      const kickRes = await admin.delete(`/api/v1/admin/sessions/${encodeURIComponent(kickedSessionId)}`);
      const tAfterAdmin = performance.now();
      assert.strictEqual(kickRes.status, 200, `DELETE /admin/sessions/:id failed: ${kickRes.text}`);

      const revokedFrame = await revokedPromise;
      const tRevoked = performance.now();
      const postCommitMs = Math.max(0, tRevoked - tAfterAdmin);
      const totalMs = tRevoked - tBefore;
      assert.strictEqual(revokedFrame.type, 'SESSION_REVOKED');
      assert.ok(
        postCommitMs < 200,
        `Session kick TLS SESSION_REVOKED exceeded 200ms post-commit budget (postCommit=${postCommitMs.toFixed(1)}ms, total=${totalMs.toFixed(1)}ms)`,
      );
      await assert.rejects(
        () => tlsClient.nextFrame(1500),
        (err) => err instanceof Error && !/timed?\s*out/i.test(err.message),
        'Server MUST close TLS socket promptly after SESSION_REVOKED',
      );
    } finally {
      await tlsClient.close();
    }

    // Assert session-kick audit entry IMMEDIATELY after DELETE /admin/sessions/:id
    // BEFORE any optional machine-delete fallback below so machine-delete can never mask a missing kick audit row.
    const kickAuditFiltered = await fetchRecentAuditRows(admin, { resource_id: kickedSessionId });
    const kickAuditRows = kickAuditFiltered.some((r) => (r.resource_id ?? r.resourceId) === kickedSessionId)
      ? kickAuditFiltered
      : await fetchRecentAuditRows(admin);
    assert.strictEqual(
      kickAuditRows.some((r) => {
        const rid = r.resource_id ?? r.resourceId;
        const act = String(r.action ?? '').toLowerCase();
        const meta = typeof r.metadata_json === 'string' ? r.metadata_json : JSON.stringify(r.metadata ?? '');
        const isKickAction = /(kick|revoke|delete|kill|terminate|disconnect)/.test(act);
        const boundToKickedSession = rid === kickedSessionId || meta.includes(kickedSessionId);
        const boundToLicSession =
          (rid === lic.id || meta.includes(lic.id)) &&
          (act.includes('session') || act.includes('lease') || act.includes('kick'));
        return isKickAction && (boundToKickedSession || boundToLicSession);
      }),
      true,
      `Audit logs missing session kick/revocation entry bound to kickedSessionId=${kickedSessionId} (or lic=${lic.id})`,
    );

    let deactDelivery = rx.received.find((e) => extractWebhookEventName(e) === 'machine.deactivated') ?? null;
    if (!deactDelivery) {
      await sleep(1000);
      deactDelivery = rx.received.find((e) => extractWebhookEventName(e) === 'machine.deactivated') ?? null;
    }

    if (!deactDelivery) {
      const machRes = await admin.get('/api/v1/admin/machines', { query: { license_id: lic.id } });
      assert.strictEqual(machRes.status, 200, `GET /admin/machines failed: ${machRes.text}`);
      const machines = extractList(machRes, 'machines');
      const activeMach = machines.find((m) => (m.license_id ?? m.licenseId) === lic.id && m.status !== 'deactivated');
      if (activeMach?.id) {
        const delMach = await admin.delete(`/api/v1/admin/machines/${encodeURIComponent(activeMach.id)}`);
        assert.strictEqual(delMach.status, 200, `DELETE /admin/machines/:id failed: ${delMach.text}`);
      }
      deactDelivery = await rx.waitForDelivery((e) => extractWebhookEventName(e) === 'machine.deactivated', 10_000);
    }

    const whVerdict = verifyStandardWebhook({
      secret: wh.secret,
      id: deactDelivery.headers['webhook-id'],
      timestamp: deactDelivery.headers['webhook-timestamp'],
      signatureHeader: deactDelivery.headers['webhook-signature'],
      rawBody: deactDelivery.rawBody,
    });
    assert.strictEqual(whVerdict.valid, true, 'machine.deactivated Standard Webhook HMAC signature invalid');
    assert.strictEqual(whVerdict.matchedCount, 1);

    const verifyRes = await admin.get('/api/v1/admin/audit-logs/verify');
    assert.strictEqual(verifyRes.status, 200);
    const verifyData = verifyRes.json?.data ?? verifyRes.json;
    assert.strictEqual(verifyData.valid, true, `Audit chain verify failed: ${verifyRes.text}`);
    assert.strictEqual(verifyData.first_broken_sequence ?? verifyData.firstBrokenSequence ?? null, null);
  } finally {
    if (srv) await srv.stop();
    await rx.close();
  }
});

test('T3-22: Floating DEACTIVATE_DEAD reaper + PER_MACHINE idempotent re-activation + per-license max_machines_override', async () => {
  const srv = await spawnIsolatedServer({ prefix: 'sls-t322-' });
  try {
    const admin = await createLoggedInAdmin(srv.env.baseUrl, srv.env.admin);
    const clientApi = new ClientApi(srv.env.baseUrl);
    await clientApi.fetchJwks(true);

    const prod = await admin.createProduct({ slug: uid('t322-prod') });
    const pol = await admin.createPolicy(prod.id, {
      model: 'FLOATING',
      duration_seconds: 86400,
      max_machines: 1,
      lease_ttl_seconds: 2,
      heartbeat_interval_seconds: 1,
      cull_strategy: 'DEACTIVATE_DEAD',
      resurrection_strategy: 'NO_REVIVE',
      leasing_strategy: 'PER_MACHINE',
      overage_strategy: 'NO_OVERAGE',
    });
    const lic = extractLicense(
      await admin.createLicense({
        product_id: prod.id,
        policy_id: pol.id,
        max_machines_override: 2,
      }),
    );

    const fpA = makeFingerprint(uid('t322-fpA'));
    const fpB = makeFingerprint(uid('t322-fpB'));
    const fpC = makeFingerprint(uid('t322-fpC'));

    const actA1 = await clientApi.activate({ product: prod.slug, licenseKey: lic.key, fingerprint: fpA });
    assert.strictEqual(actA1.status, 200, `Machine A initial activate failed: ${actA1.text}`);
    assert.strictEqual(actA1.json?.valid, true);

    const parallelA = await Promise.all([
      clientApi.activate({ product: prod.slug, licenseKey: lic.key, fingerprint: fpA }),
      clientApi.activate({ product: prod.slug, licenseKey: lic.key, fingerprint: fpA }),
      clientApi.activate({ product: prod.slug, licenseKey: lic.key, fingerprint: fpA }),
    ]);
    for (const res of parallelA) {
      assert.strictEqual(res.status, 200, `PER_MACHINE idempotent re-activation failed: ${res.text}`);
      assert.strictEqual(res.json?.valid, true);
    }
    const seqA = await clientApi.activate({ product: prod.slug, licenseKey: lic.key, fingerprint: fpA });
    assert.strictEqual(seqA.status, 200, `Machine A sequential idempotent re-activation failed: ${seqA.text}`);
    assert.strictEqual(seqA.json?.valid, true);
    const leaseA = extractLeaseToken(seqA);

    const actB = await clientApi.activate({ product: prod.slug, licenseKey: lic.key, fingerprint: fpB });
    assert.strictEqual(actB.status, 200, `Machine B must succeed via max_machines_override=2: ${actB.text}`);
    assert.strictEqual(actB.json?.valid, true);
    let leaseB = extractLeaseToken(actB);

    const actCBlocked = await clientApi.activate({ product: prod.slug, licenseKey: lic.key, fingerprint: fpC });
    assert.strictEqual(actCBlocked.status, 409, `Machine C must be blocked while A & B alive: ${actCBlocked.text}`);
    assert.strictEqual(actCBlocked.json?.valid, false);
    assert.strictEqual(actCBlocked.json?.code, 'TOO_MANY_MACHINES');

    // Phase 1: Keep Machine B continuously alive (<600ms heartbeat interval << 2000ms TTL)
    // under NO_REVIVE while Machine A ages strictly past lease_ttl_seconds: 2.
    const keepaliveUntil = Date.now() + 2500;
    while (Date.now() < keepaliveUntil) {
      await sleep(500);
      const hbB = await clientApi.heartbeat({ leaseToken: leaseB });
      assert.strictEqual(hbB.status, 200, `Machine B keepalive heartbeat failed during TTL wait: ${hbB.text}`);
      assert.strictEqual(hbB.json?.valid, true);
      const rotatedB = hbB.json?.data?.leaseToken ?? hbB.json?.data?.lease_token;
      if (typeof rotatedB === 'string' && rotatedB.length >= 16) leaseB = rotatedB;
    }

    // Phase 2: Poll until DEACTIVATE_DEAD reaper frees Machine A's seat so Machine C activates,
    // while continuously keeping Machine B alive every ~500ms.
    let machineCActivated = false;
    const deadline = Date.now() + 25_000;
    while (Date.now() < deadline) {
      const hbB = await clientApi.heartbeat({ leaseToken: leaseB });
      assert.strictEqual(hbB.status, 200, `Machine B keepalive heartbeat failed during reaper poll: ${hbB.text}`);
      assert.strictEqual(hbB.json?.valid, true);
      const rotatedB = hbB.json?.data?.leaseToken ?? hbB.json?.data?.lease_token;
      if (typeof rotatedB === 'string' && rotatedB.length >= 16) leaseB = rotatedB;

      const tryC = await clientApi.activate({ product: prod.slug, licenseKey: lic.key, fingerprint: fpC });
      if (tryC.status === 200 && tryC.json?.valid === true && tryC.json?.code === 'VALID') {
        machineCActivated = true;
        break;
      }
      assert.strictEqual(tryC.status, 409, `Unexpected status while waiting for DEACTIVATE_DEAD reap: ${tryC.text}`);
      assert.strictEqual(tryC.json?.code, 'TOO_MANY_MACHINES');
      await sleep(500);
    }
    assert.strictEqual(machineCActivated, true, 'DEACTIVATE_DEAD reaper failed to free dead Machine A seat within 25s');

    // Confirm Machine B is STILL alive (Machine C claimed Machine A's reaped seat, not Machine B's)
    const hbBAfter = await clientApi.heartbeat({ leaseToken: leaseB });
    assert.strictEqual(hbBAfter.status, 200, `Machine B must remain alive after Machine C took reaped seat: ${hbBAfter.text}`);
    assert.strictEqual(hbBAfter.json?.valid, true);

    // Confirm NO_REVIVE refuses to revive Machine A's dead/reaped lease
    const hbADead = await clientApi.heartbeat({ leaseToken: leaseA });
    assert.ok(
      hbADead.status === 401 || hbADead.status === 403,
      `NO_REVIVE policy MUST reject heartbeat on dead Machine A lease (got ${hbADead.status}): ${hbADead.text}`,
    );
    assert.strictEqual(hbADead.json?.valid, false);
  } finally {
    await srv.stop();
  }
});

test('T3-23: Bulk license generation (POST /admin/licenses/bulk) + bulk-action (suspend -> extend -> revoke) + license_history & audit_logs/verify', async () => {
  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  await clientApi.fetchJwks(true);

  const prod = await admin.createProduct({ slug: uid('t323-prod') });
  const pol = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 3600 });

  const bulkRes = await admin.post('/api/v1/admin/licenses/bulk', {
    product_id: prod.id,
    policy_id: pol.id,
    count: 5,
  });
  assert.ok(bulkRes.status === 200 || bulkRes.status === 201, `Bulk license generate failed: ${bulkRes.text}`);
  const items = extractBulkLicenses(bulkRes);
  assert.strictEqual(items.length, 5, `Expected 5 bulk licenses, got ${items.length}`);

  const ids = items.map((x) => x.id);
  const keys = items.map((x) => x.key);
  assert.strictEqual(new Set(ids).size, 5, 'Bulk license IDs must be unique');
  assert.strictEqual(new Set(keys).size, 5, 'Bulk license keys must be unique');

  for (const key of keys) {
    const v = await clientApi.validate({ product: prod.slug, licenseKey: key });
    assert.strictEqual(v.status, 200, `Bulk key initial validate failed: ${v.text}`);
    assert.strictEqual(v.json?.valid, true);
  }

  const bulkSusp = await admin.post('/api/v1/admin/licenses/bulk-action', {
    ids,
    action: 'suspend',
    reason: 'bulk suspend',
  });
  assert.strictEqual(bulkSusp.status, 200, `Bulk suspend failed: ${bulkSusp.text}`);

  for (const key of keys) {
    const v = await clientApi.validate({ product: prod.slug, licenseKey: key });
    assert.strictEqual(v.status, 403, `Expected 403 SUSPENDED after bulk suspend: ${v.text}`);
    assert.strictEqual(v.json?.valid, false);
    assert.strictEqual(v.json?.code, 'SUSPENDED');
  }

  const expiriesBefore = [];
  for (const id of ids) {
    const g = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(id)}`);
    assert.strictEqual(g.status, 200);
    const d = g.json?.data ?? g.json;
    const ts = Date.parse(d.expires_at ?? d.expiresAt);
    assert.ok(Number.isFinite(ts), `Invalid expires_at before bulk extend: ${g.text}`);
    expiriesBefore.push(ts);
  }

  let bulkExt = await admin.post('/api/v1/admin/licenses/bulk-action', {
    ids,
    action: 'extend',
    duration_seconds: 7200,
  });
  if (bulkExt.status === 400) {
    bulkExt = await admin.post('/api/v1/admin/licenses/bulk-action', {
      ids,
      action: 'extend',
      extend_seconds: 7200,
    });
  }
  assert.strictEqual(bulkExt.status, 200, `Bulk extend failed: ${bulkExt.text}`);

  for (let i = 0; i < ids.length; i += 1) {
    const g = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(ids[i])}`);
    assert.strictEqual(g.status, 200);
    const d = g.json?.data ?? g.json;
    const tsAfter = Date.parse(d.expires_at ?? d.expiresAt);
    assert.ok(tsAfter > expiriesBefore[i], `License ${ids[i]} expires_at did not increase after bulk extend`);
  }

  const bulkRev = await admin.post('/api/v1/admin/licenses/bulk-action', {
    ids,
    action: 'revoke',
    reason: 'bulk revoke',
  });
  assert.strictEqual(bulkRev.status, 200, `Bulk revoke failed: ${bulkRev.text}`);

  for (const key of keys) {
    const v = await clientApi.validate({ product: prod.slug, licenseKey: key });
    assert.strictEqual(v.status, 403, `Expected 403 REVOKED after bulk revoke: ${v.text}`);
    assert.strictEqual(v.json?.valid, false);
    assert.strictEqual(v.json?.code, 'REVOKED');
  }

  const reinstateRevoked = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(ids[0])}/reinstate`, {});
  assert.strictEqual(
    reinstateRevoked.status,
    409,
    `Revocation must be irreversible (reinstate expected 409, got ${reinstateRevoked.status}): ${reinstateRevoked.text}`,
  );

  const histRes = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(ids[0])}/history`);
  assert.strictEqual(histRes.status, 200, `GET license history failed: ${histRes.text}`);
  const histActions = extractList(histRes, 'history', 'entries').map((h) => String(h.action ?? '').toLowerCase());
  assert.strictEqual(histActions.some((a) => a.includes('suspend')), true, `History missing suspend: ${histRes.text}`);
  assert.strictEqual(histActions.some((a) => a.includes('extend')), true, `History missing extend: ${histRes.text}`);
  assert.strictEqual(histActions.some((a) => a.includes('revoke')), true, `History missing revoke: ${histRes.text}`);

  const verifyRes = await admin.get('/api/v1/admin/audit-logs/verify');
  assert.strictEqual(verifyRes.status, 200);
  const vData = verifyRes.json?.data ?? verifyRes.json;
  assert.strictEqual(vData.valid, true, `Audit chain verify failed: ${verifyRes.text}`);
  assert.strictEqual(vData.first_broken_sequence ?? vData.firstBrokenSequence ?? null, null);
});

test('T3-24: Scoped API key (product_ids + allowed_ips + licenses:verify) + anti-replay nonce & clock-skew rejection + API key rotation invalidating old key', async () => {
  const srv = await spawnIsolatedServer({
    prefix: 'sls-t324-',
    env: { CLOCK_SKEW_MS: '10000' },
  });
  try {
    const admin = await createLoggedInAdmin(srv.env.baseUrl, srv.env.admin);
    const clientApi = new ClientApi(srv.env.baseUrl);
    const jwks = await clientApi.fetchJwks(true);

    const prodA = await admin.createProduct({ slug: uid('t324-prodA') });
    const prodB = await admin.createProduct({ slug: uid('t324-prodB') });
    const polA = await admin.createPolicy(prodA.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
    const polB = await admin.createPolicy(prodB.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
    const licA = extractLicense(await admin.createLicense({ product_id: prodA.id, policy_id: polA.id }));
    const licB = extractLicense(await admin.createLicense({ product_id: prodB.id, policy_id: polB.id }));

    const kAllowed = extractApiKey(
      await admin.createApiKey({
        name: uid('t324-ok'),
        scopes: ['licenses:verify'],
        product_ids: [prodA.id],
        allowed_ips: ['127.0.0.1/32', '::1/128'],
      }),
    );
    const kBlockedIp = extractApiKey(
      await admin.createApiKey({
        name: uid('t324-blockip'),
        scopes: ['licenses:verify'],
        product_ids: [prodA.id],
        allowed_ips: ['203.0.113.0/24'],
      }),
    );

    const okRes = await clientApi.rpcPost('validate', kAllowed.secret, {
      product: prodA.slug,
      licenseKey: licA.key,
    });
    assert.strictEqual(okRes.status, 200, `kAllowed on prodA failed: ${okRes.text}`);
    assert.strictEqual(okRes.json?.valid, true);
    assert.strictEqual(okRes.json?.code, 'VALID');

    const crossNonce = randomNonce(24);
    const crossRes = await clientApi.rpcPost(
      'validate',
      kAllowed.secret,
      { product: prodB.slug, licenseKey: licB.key },
      { nonce: crossNonce, skipVerify: true },
    );
    if (crossRes.status === 200) {
      verifySignedResponse({
        method: 'POST',
        pathAndQuery: crossRes.pathAndQuery,
        host: crossRes.host,
        status: crossRes.status,
        headers: crossRes.headers,
        rawBody: crossRes.rawBody,
        expectedNonce: crossNonce,
        jwks,
      });
      assert.strictEqual(crossRes.json?.valid, false);
      assert.ok(
        crossRes.json?.code === 'PRODUCT_SCOPE_MISMATCH' || crossRes.json?.code === 'NOT_FOUND',
        `Expected PRODUCT_SCOPE_MISMATCH or NOT_FOUND on out-of-scope product: ${crossRes.text}`,
      );
    } else {
      assert.strictEqual(crossRes.status, 403, `Out-of-scope product must return 403 or 200 invalid: ${crossRes.text}`);
    }

    const blockedIpRes = await clientApi.rpcPost(
      'validate',
      kBlockedIp.secret,
      { product: prodA.slug, licenseKey: licA.key },
      { skipVerify: true },
    );
    assert.strictEqual(
      blockedIpRes.status,
      403,
      `API key with non-matching allowed_ips MUST return HTTP 403 (got ${blockedIpRes.status}): ${blockedIpRes.text}`,
    );

    // Server RPC /api/v1/licenses/validate: tolerate HTTP 200 (pipeline verdict per PROJECT.md §4) or HTTP 400/409 (middleware)
    const skewRes = await clientApi.rpcPost(
      'validate',
      kAllowed.secret,
      { product: prodA.slug, licenseKey: licA.key },
      { timestamp: Date.now() + 20_000 },
    );
    assert.ok(
      skewRes.status === 200 || skewRes.status === 400,
      `Server RPC CLOCK_SKEW expected HTTP 200 or 400 (got ${skewRes.status}): ${skewRes.text}`,
    );
    assert.strictEqual(skewRes.json?.valid, false);
    assert.strictEqual(skewRes.json?.code, 'CLOCK_SKEW');
    assert.ok(skewRes.verified, 'Server RPC CLOCK_SKEW must be Ed25519 verified');
    assert.ok(
      typeof skewRes.json?.serverTime === 'number' && Number.isFinite(skewRes.json.serverTime),
      'CLOCK_SKEW must include signed serverTime',
    );

    const replayNonce = randomNonce(24);
    const firstUse = await clientApi.rpcPost(
      'validate',
      kAllowed.secret,
      { product: prodA.slug, licenseKey: licA.key },
      { nonce: replayNonce },
    );
    assert.strictEqual(firstUse.status, 200);
    assert.strictEqual(firstUse.json?.valid, true);

    const secondUse = await clientApi.rpcPost(
      'validate',
      kAllowed.secret,
      { product: prodA.slug, licenseKey: licA.key },
      { nonce: replayNonce },
    );
    assert.ok(
      secondUse.status === 200 || secondUse.status === 409,
      `Server RPC REPLAY_DETECTED expected HTTP 200 or 409 (got ${secondUse.status}): ${secondUse.text}`,
    );
    assert.strictEqual(secondUse.json?.valid, false);
    assert.strictEqual(secondUse.json?.code, 'REPLAY_DETECTED');
    assert.ok(secondUse.verified, 'Server RPC REPLAY_DETECTED must be Ed25519 verified');

    // Public client /api/v1/client/validate: strictly assert HTTP 400 CLOCK_SKEW and HTTP 409 REPLAY_DETECTED
    const pubSkewRes = await clientApi.validate(
      { product: prodA.slug, licenseKey: licA.key },
      { timestamp: Date.now() + 20_000 },
    );
    assert.strictEqual(
      pubSkewRes.status,
      400,
      `Public /client/validate +20s (>10s CLOCK_SKEW_MS) MUST return HTTP 400 (got ${pubSkewRes.status}): ${pubSkewRes.text}`,
    );
    assert.strictEqual(pubSkewRes.json?.valid, false);
    assert.strictEqual(pubSkewRes.json?.code, 'CLOCK_SKEW');
    assert.ok(pubSkewRes.verified, 'Public CLOCK_SKEW must be Ed25519 verified');
    assert.ok(
      typeof pubSkewRes.json?.serverTime === 'number' && Number.isFinite(pubSkewRes.json.serverTime),
      'Public CLOCK_SKEW must include signed serverTime',
    );

    const pubReplayNonce = randomNonce(24);
    const pubFirst = await clientApi.validate(
      { product: prodA.slug, licenseKey: licA.key },
      { nonce: pubReplayNonce },
    );
    assert.strictEqual(pubFirst.status, 200);
    assert.strictEqual(pubFirst.json?.valid, true);

    const pubSecond = await clientApi.validate(
      { product: prodA.slug, licenseKey: licA.key },
      { nonce: pubReplayNonce },
    );
    assert.strictEqual(
      pubSecond.status,
      409,
      `Public /client/validate replayed nonce MUST return HTTP 409 (got ${pubSecond.status}): ${pubSecond.text}`,
    );
    assert.strictEqual(pubSecond.json?.valid, false);
    assert.strictEqual(pubSecond.json?.code, 'REPLAY_DETECTED');
    assert.ok(pubSecond.verified, 'Public REPLAY_DETECTED must be Ed25519 verified');

    const rotRes = await admin.post(`/api/v1/admin/api-keys/${encodeURIComponent(kAllowed.id)}/rotate`, {});
    assert.strictEqual(rotRes.status, 200, `API key rotate failed: ${rotRes.text}`);
    const rotatedKey = extractApiKey(rotRes.json?.data ?? rotRes.json);
    assert.notStrictEqual(rotatedKey.secret, kAllowed.secret, 'Rotated API key must have new secret');

    const oldKeyRes = await clientApi.rpcPost(
      'validate',
      kAllowed.secret,
      { product: prodA.slug, licenseKey: licA.key },
      { skipVerify: true },
    );
    assert.strictEqual(oldKeyRes.status, 401, `Old rotated-out API key MUST return HTTP 401 (got ${oldKeyRes.status}): ${oldKeyRes.text}`);

    const newKeyRes = await clientApi.rpcPost('validate', rotatedKey.secret, {
      product: prodA.slug,
      licenseKey: licA.key,
    });
    assert.strictEqual(newKeyRes.status, 200, `New rotated API key failed: ${newKeyRes.text}`);
    assert.strictEqual(newKeyRes.json?.valid, true);
    assert.strictEqual(newKeyRes.json?.code, 'VALID');
  } finally {
    await srv.stop();
  }
});
