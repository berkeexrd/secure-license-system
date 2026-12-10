import test from 'node:test';
import assert from 'node:assert/strict';
import { createDecipheriv, createHash, verify } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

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
  parseOfflineCertPem,
  randomNonce,
  verifyAndDecryptOfflineCert,
  verifySignedResponse,
} from '../lib/crypto.mjs';
import { AdminClient, ClientApi, rawRequest } from '../lib/http.mjs';
import { TlsLicenseClient } from '../lib/tls-client.mjs';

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

function decodeFlexB64(str, label) {
  assert.ok(
    typeof str === 'string' && str.length > 0 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(str),
    `${label} must be a non-empty base64/base64url string (got ${JSON.stringify(str)})`,
  );
  const norm = str.replace(/-/g, '+').replace(/_/g, '/');
  const padded = norm.padEnd(norm.length + ((4 - (norm.length % 4)) % 4), '=');
  return Buffer.from(padded, 'base64');
}

function verifyTlsServerFrame(frame, jwks, label = frame?.type ?? 'TLS server frame') {
  assert.ok(frame && typeof frame === 'object', `${label}: expected JSON object frame`);
  assert.ok(
    typeof frame.kid === 'string' && frame.kid.length > 0,
    `${label}: missing kid on signed server frame: ${JSON.stringify(frame)}`,
  );
  assert.ok(
    typeof frame.signature === 'string' && frame.signature.length > 0,
    `${label}: missing Ed25519 signature on server frame: ${JSON.stringify(frame)}`,
  );

  const sigBytes = Buffer.from(frame.signature, 'base64');
  assert.strictEqual(
    sigBytes.length === 64 && sigBytes.toString('base64') === frame.signature,
    true,
    `${label}: Ed25519 signature must be canonical 64-byte base64`,
  );

  const keys = Array.isArray(jwks?.keys) ? jwks.keys : [];
  const jwk = keys.find((entry) => entry && entry.kid === frame.kid);
  assert.ok(jwk, `${label}: signing kid "${frame.kid}" not found in JWKS`);
  assert.notStrictEqual(jwk.status, 'revoked', `${label}: signing kid "${frame.kid}" is revoked in JWKS`);
  assert.strictEqual(computeJwkThumbprint(jwk), jwk.kid, `${label}: JWK RFC 7638 thumbprint mismatch`);

  const pubKey = jwkToEd25519PublicKey(jwk);
  const { signature: _sig, ...unsigned } = frame;
  const canonical = canonicalJson(unsigned);
  assert.strictEqual(
    verify(null, Buffer.from(canonical, 'utf8'), pubKey, sigBytes),
    true,
    `${label}: Ed25519 signature verification failed for kid "${frame.kid}"`,
  );
}

function decryptTlsVariableValue(varFrame, sessionKey, expectedKey, forbiddenPlaintext) {
  assert.ok(
    Buffer.isBuffer(sessionKey) && sessionKey.length === 32,
    'decryptTlsVariableValue requires a 32-byte X25519+HKDF sessionKey',
  );
  if (typeof forbiddenPlaintext === 'string' && forbiddenPlaintext.length > 0) {
    assert.strictEqual(
      JSON.stringify(varFrame).includes(forbiddenPlaintext),
      false,
      `Encrypted TLS VARIABLE_RESPONSE MUST NOT contain plaintext secret on wire: ${JSON.stringify(varFrame)}`,
    );
  }

  const p = varFrame?.payload ?? {};
  const enc =
    (p.encrypted && typeof p.encrypted === 'object' ? p.encrypted : null) ??
    (p.variable && typeof p.variable === 'object' && typeof p.variable.ciphertext === 'string' ? p.variable : null) ??
    p;

  const ctStr = enc.ciphertext;
  const ivStr = enc.iv;
  const tagStr = enc.tag ?? enc.authTag ?? enc.auth_tag;
  assert.ok(
    typeof ctStr === 'string' &&
      ctStr.length > 0 &&
      typeof ivStr === 'string' &&
      ivStr.length > 0 &&
      typeof tagStr === 'string' &&
      tagStr.length > 0,
    `Encrypted TLS VARIABLE_RESPONSE must contain AES-256-GCM ciphertext, iv, and tag (no plaintext fallback): ${JSON.stringify(varFrame)}`,
  );

  const iv = decodeFlexB64(ivStr, 'VARIABLE_RESPONSE.iv');
  const tag = decodeFlexB64(tagStr, 'VARIABLE_RESPONSE.tag');
  const ct = decodeFlexB64(ctStr, 'VARIABLE_RESPONSE.ciphertext');
  assert.strictEqual(iv.length, 12, `VARIABLE_RESPONSE AES-256-GCM IV must be 12 bytes (got ${iv.length})`);
  assert.strictEqual(tag.length, 16, `VARIABLE_RESPONSE AES-256-GCM tag must be 16 bytes (got ${tag.length})`);
  assert.ok(ct.length > 0, 'VARIABLE_RESPONSE AES-256-GCM ciphertext must be non-empty');

  const decryptWithAad = (aadBuf) => {
    const decipher = createDecipheriv('aes-256-gcm', sessionKey, iv);
    if (aadBuf) decipher.setAAD(aadBuf);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
  };

  let plaintext;
  if (typeof enc.aad === 'string' && enc.aad.length > 0) {
    plaintext = decryptWithAad(Buffer.from(enc.aad, 'utf8'));
  } else {
    try {
      plaintext = decryptWithAad(null);
    } catch (err) {
      if (typeof expectedKey === 'string' && expectedKey.length > 0) {
        plaintext = decryptWithAad(Buffer.from(expectedKey, 'utf8'));
      } else {
        throw err;
      }
    }
  }

  let value = plaintext;
  if (plaintext.startsWith('{')) {
    try {
      const parsed = JSON.parse(plaintext);
      if (parsed && typeof parsed === 'object') {
        if (typeof parsed.value === 'string') value = parsed.value;
        else if (expectedKey && typeof parsed[expectedKey] === 'string') value = parsed[expectedKey];
      }
    } catch {
      // raw string value that merely starts with '{'
    }
  }

  return { value, ivB64: ivStr, ciphertextB64: ctStr };
}

async function assertTlsFrameRejected(tlsClient, jwks, description, expectedCodeRe) {
  let frame = null;
  let disconnectErr = null;
  try {
    frame = await tlsClient.nextFrame(3000);
  } catch (err) {
    disconnectErr = err;
  }

  if (frame !== null) {
    assert.strictEqual(
      frame.type,
      'ERROR',
      `${description}: expected ERROR frame, got ${JSON.stringify(frame)}`,
    );
    verifyTlsServerFrame(frame, jwks, `${description} ERROR frame`);
    const errCode = String(frame.payload?.code ?? frame.code ?? '');
    const errMsg = String(frame.payload?.message ?? frame.message ?? '');
    const combined = `${errCode} ${errMsg}`.trim();
    assert.ok(
      combined.length > 0,
      `${description}: ERROR frame must include non-empty code/message: ${JSON.stringify(frame)}`,
    );
    if (expectedCodeRe) {
      assert.match(
        combined,
        expectedCodeRe,
        `${description}: ERROR frame code/message "${combined}" did not match ${expectedCodeRe} (${JSON.stringify(frame)})`,
      );
    }
    return frame;
  }

  assert.ok(disconnectErr instanceof Error, `${description}: expected ERROR or disconnect`);
  assert.strictEqual(
    /timed?\s*out/i.test(disconnectErr.message),
    false,
    `${description}: timed out waiting for server rejection (${disconnectErr.message})`,
  );
  return null;
}

function extractAnomalies(res) {
  const d = res?.json?.data;
  if (Array.isArray(d)) return d;
  if (Array.isArray(d?.items)) return d.items;
  if (Array.isArray(d?.alerts)) return d.alerts;
  if (Array.isArray(d?.anomalies)) return d.anomalies;
  return [];
}

test('T3-07: Cached hot-path validation + instant license revoke + Ed25519 JWKS compromise revoke + epoch bump', async () => {
  const srv = await spawnIsolatedServer({ prefix: 'sls-t307-' });
  try {
    const admin = await createLoggedInAdmin(srv.env.baseUrl, srv.env.admin);
    const clientApi = new ClientApi(srv.env.baseUrl);
    const autoRefreshClient = new ClientApi(srv.env.baseUrl);

    const jwks1 = await clientApi.fetchJwks(true);
    await autoRefreshClient.fetchJwks(true);
    const activeJwk1 = jwks1.keys.find((k) => k.status === 'active') ?? jwks1.keys[0];
    assert.ok(activeJwk1?.kid, `Expected initial active JWK in ${JSON.stringify(jwks1)}`);
    const kid1 = activeJwk1.kid;
    assert.strictEqual(computeJwkThumbprint(activeJwk1), kid1);

    const prod = await admin.createProduct({ slug: uid('t307-prod') });
    const pol = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
    const lic1 = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));
    const lic2 = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

    const crlRes0 = await rawRequest(srv.env.baseUrl, 'GET', `/api/v1/products/${encodeURIComponent(prod.slug)}/crl`);
    const crl0 = verifySignedCrl(crlRes0, jwks1);

    let lastWarmRes = null;
    let lastWarmNonce = null;
    for (let i = 0; i < 10; i += 1) {
      const nonce = randomNonce(24);
      const warm = await clientApi.validate({ product: prod.slug, licenseKey: lic1.key }, { nonce });
      assert.strictEqual(warm.status, 200, `Hot cache warm #${i} failed: ${warm.text}`);
      assert.strictEqual(warm.json?.valid, true);
      assert.strictEqual(warm.json?.code, 'VALID');
      assert.strictEqual(warm.verified?.kid, kid1, 'Warm validation must be signed by initial kid1');
      const respTime = warm.headers.get('x-response-time');
      assert.ok(typeof respTime === 'string' && respTime.length > 0, 'X-Response-Time header missing on hot-path validate');
      lastWarmRes = warm;
      lastWarmNonce = nonce;
    }

    const revRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic1.id)}/revoke`, {
      reason: 'T3-07 instant cache eviction',
    });
    assert.strictEqual(revRes.status, 200, `License revoke failed: ${revRes.text}`);

    const postRevVal = await clientApi.validate({ product: prod.slug, licenseKey: lic1.key });
    assert.strictEqual(postRevVal.status, 403, `Expected 0ms-delay 403 REVOKED after revoke: ${postRevVal.text}`);
    assert.strictEqual(postRevVal.json?.valid, false);
    assert.strictEqual(postRevVal.json?.code, 'REVOKED');
    assert.ok(postRevVal.verified, 'Revoked response must be Ed25519 verified');

    const rotateRes = await admin.post('/api/v1/admin/signing-keys/rotate', {});
    assert.ok(rotateRes.status === 200 || rotateRes.status === 201, `Signing key rotate failed: ${rotateRes.text}`);
    const rotData = rotateRes.json?.data ?? rotateRes.json;
    const kid2 = rotData?.kid ?? rotData?.newKey?.kid ?? rotData?.key?.kid;
    assert.ok(typeof kid2 === 'string' && kid2.length > 0 && kid2 !== kid1, `Expected distinct kid2 after rotation: ${rotateRes.text}`);

    const revokeKeyRes = await admin.post(`/api/v1/admin/signing-keys/${encodeURIComponent(kid1)}/revoke`, {
      reason: 'compromise drill',
    });
    assert.strictEqual(revokeKeyRes.status, 200, `Compromise revoke of kid1 failed: ${revokeKeyRes.text}`);

    const jwks2 = await clientApi.fetchJwks(true);
    const jwk1After = jwks2.keys.find((k) => k.kid === kid1);
    assert.strictEqual(
      jwk1After === undefined || jwk1After.status === 'revoked',
      true,
      `Compromised kid1 MUST be absent from JWKS (or explicitly status==='revoked'): ${JSON.stringify(jwks2)}`,
    );
    const jwk2After = jwks2.keys.find((k) => k.kid === kid2);
    assert.ok(jwk2After, `Active kid2 missing from JWKS: ${JSON.stringify(jwks2)}`);
    assert.strictEqual(jwk2After.kty, 'OKP');
    assert.strictEqual(jwk2After.crv, 'Ed25519');
    assert.strictEqual(jwk2After.d, undefined, 'JWKS must never expose private key d');
    assert.notStrictEqual(jwk2After.status, 'revoked', 'Active kid2 must not be marked revoked in JWKS');
    assert.strictEqual(computeJwkThumbprint(jwk2After), kid2, 'Active kid2 RFC 7638 thumbprint mismatch');

    // Re-verifying pre-revocation response signed with kid1 against refreshed jwks2 MUST fail
    assert.throws(
      () =>
        verifySignedResponse({
          method: 'POST',
          pathAndQuery: lastWarmRes.pathAndQuery,
          host: lastWarmRes.host,
          status: lastWarmRes.status,
          headers: lastWarmRes.headers,
          rawBody: lastWarmRes.rawBody,
          expectedNonce: lastWarmNonce,
          jwks: jwks2,
        }),
      /not found in JWKS|marked revoked/i,
      'Pre-revocation response signed by compromised kid1 MUST fail verification against refreshed JWKS',
    );

    // Verify lifecycle statuses via Admin API (independent of optional RFC 7517 JWK status field)
    const skRes = await admin.get('/api/v1/admin/signing-keys');
    assert.strictEqual(skRes.status, 200, `GET /api/v1/admin/signing-keys failed: ${skRes.text}`);
    assert.strictEqual(skRes.text.includes('private_key_enc'), false, 'signing-keys must never leak private_key_enc');
    const signingKeys = extractList(skRes, 'keys', 'signing_keys', 'signingKeys');
    const sk1 = signingKeys.find((k) => k.kid === kid1);
    const sk2 = signingKeys.find((k) => k.kid === kid2);
    assert.ok(sk1, `Revoked kid1 missing from /admin/signing-keys: ${skRes.text}`);
    assert.strictEqual(sk1.status, 'revoked', `Expected kid1 status === 'revoked' in /admin/signing-keys, got ${sk1.status}`);
    assert.ok(sk2, `Active kid2 missing from /admin/signing-keys: ${skRes.text}`);
    assert.strictEqual(sk2.status, 'active', `Expected kid2 status === 'active' in /admin/signing-keys, got ${sk2.status}`);

    const crlRes1 = await rawRequest(srv.env.baseUrl, 'GET', `/api/v1/products/${encodeURIComponent(prod.slug)}/crl`);
    const crl1 = verifySignedCrl(crlRes1, jwks2);
    assert.ok(crl1.epoch > crl0.epoch, `Expected CRL epoch > ${crl0.epoch} (got ${crl1.epoch})`);
    assert.strictEqual(crl1.kid, kid2, `CRL must now be signed under kid2 (got ${crl1.kid})`);
    assert.strictEqual(crl1.revokedIds.includes(lic1.id), true, 'Revoked lic1 must appear in CRL');

    const valLic2 = await autoRefreshClient.validate({ product: prod.slug, licenseKey: lic2.key });
    assert.strictEqual(valLic2.status, 200, `Auto-refreshing JWKS validate for lic2 failed: ${valLic2.text}`);
    assert.strictEqual(valLic2.json?.valid, true);
    assert.strictEqual(valLic2.json?.code, 'VALID');
    assert.strictEqual(valLic2.verified?.kid, kid2, 'Post-rotation validate must verify under kid2');
  } finally {
    await srv.stop();
  }
});

test('T3-08: TLS 1.3 SERVER_HELLO challenge + X25519/HKDF session key + encrypted GET_VARIABLE + anti-replay monotonic seq', async () => {
  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  const jwks = await clientApi.fetchJwks(true);

  const prod = await admin.createProduct({ slug: uid('t308-prod') });
  const pol = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400, max_machines: 2 });
  const lic = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

  const varResCreate = await admin.post('/api/v1/admin/variables', {
    product_id: prod.id,
    scope: 'license',
    scope_id: lic.id,
    var_key: 'TLS_SECRET',
    var_value: 'x25519-hkdf-secret-42',
    is_secret: true,
  });
  assert.ok(varResCreate.status === 200 || varResCreate.status === 201, `Create TLS_SECRET failed: ${varResCreate.text}`);

  const fp1 = makeFingerprint(uid('t308-fp1'));
  let sessionKey1;
  const tlsClient1 = new TlsLicenseClient({ jwks });
  try {
    const hello = await tlsClient1.connect({
      host: env.tlsHost,
      port: env.tlsPort,
      caCertPath: env.certPath,
      pinSpki: env.spkiSha256,
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
    });
    assert.strictEqual(hello.type, 'SERVER_HELLO');
    assert.strictEqual(hello.protocol_version ?? hello.payload?.protocol_version, 2);
    assert.strictEqual(tlsClient1.protocol, 'TLSv1.3', `Expected TLSv1.3 negotiated (got ${tlsClient1.protocol})`);

    const authRes = await tlsClient1.auth({
      product: prod.slug,
      licenseKey: lic.key,
      fingerprint: fp1,
    });
    assertTlsAuthSucceeded(authRes, tlsClient1, 'T3-08 conn1 TLS auth');
    assert.ok(
      Buffer.isBuffer(tlsClient1.sessionKey) && tlsClient1.sessionKey.length === 32,
      'Expected 32-byte X25519+HKDF derived sessionKey',
    );
    sessionKey1 = Buffer.from(tlsClient1.sessionKey);

    await tlsClient1.sendFrame('GET_VARIABLE', { key: 'TLS_SECRET', encrypt: true });
    const varFrame = await tlsClient1.nextFrame(5000);
    verifyTlsServerFrame(varFrame, jwks, 'T3-08 conn1 VARIABLE_RESPONSE');
    assert.strictEqual(varFrame.type, 'VARIABLE_RESPONSE', `Expected VARIABLE_RESPONSE: ${JSON.stringify(varFrame)}`);
    const dec1 = decryptTlsVariableValue(varFrame, tlsClient1.sessionKey, 'TLS_SECRET', 'x25519-hkdf-secret-42');
    assert.strictEqual(dec1.value, 'x25519-hkdf-secret-42');

    const replayNonce = randomNonce(32);
    await tlsClient1.sendFrame('GET_VARIABLE', { key: 'TLS_SECRET', encrypt: true }, { nonce: replayNonce });
    const okFrame = await tlsClient1.nextFrame(5000);
    verifyTlsServerFrame(okFrame, jwks, 'T3-08 conn1 nonced VARIABLE_RESPONSE');
    assert.strictEqual(okFrame.type, 'VARIABLE_RESPONSE', `Initial nonced GET_VARIABLE failed: ${JSON.stringify(okFrame)}`);
    const decReplayBase = decryptTlsVariableValue(okFrame, tlsClient1.sessionKey, 'TLS_SECRET', 'x25519-hkdf-secret-42');
    assert.strictEqual(decReplayBase.value, 'x25519-hkdf-secret-42');
    assert.notStrictEqual(decReplayBase.ivB64, dec1.ivB64, 'Repeated encrypted VARIABLE_RESPONSE MUST use fresh random 12-byte IV');

    await tlsClient1.sendFrame('GET_VARIABLE', { key: 'TLS_SECRET', encrypt: true }, { nonce: replayNonce });
    await assertTlsFrameRejected(tlsClient1, jwks, 'Reused nonce GET_VARIABLE', /REPLAY|NONCE|DUPLICATE/i);
  } finally {
    await tlsClient1.close();
  }

  const tlsClient2 = new TlsLicenseClient({ jwks });
  try {
    await tlsClient2.connect({
      host: env.tlsHost,
      port: env.tlsPort,
      caCertPath: env.certPath,
      pinSpki: env.spkiSha256,
      minVersion: 'TLSv1.3',
      maxVersion: 'TLSv1.3',
    });
    const authRes2 = await tlsClient2.auth({
      product: prod.slug,
      licenseKey: lic.key,
      fingerprint: fp1,
    });
    assertTlsAuthSucceeded(authRes2, tlsClient2, 'T3-08 conn2 TLS auth');
    assert.ok(
      Buffer.isBuffer(tlsClient2.sessionKey) && tlsClient2.sessionKey.length === 32,
      'Expected 32-byte X25519+HKDF derived sessionKey on conn2',
    );
    assert.notStrictEqual(
      Buffer.compare(sessionKey1, tlsClient2.sessionKey),
      0,
      'Separate TLS sessions MUST derive distinct ephemeral X25519+HKDF session keys',
    );

    await tlsClient2.sendFrame('GET_VARIABLE', { key: 'TLS_SECRET', encrypt: true });
    const okVar2 = await tlsClient2.nextFrame(5000);
    verifyTlsServerFrame(okVar2, jwks, 'T3-08 conn2 VARIABLE_RESPONSE');
    assert.strictEqual(okVar2.type, 'VARIABLE_RESPONSE');
    const dec2 = decryptTlsVariableValue(okVar2, tlsClient2.sessionKey, 'TLS_SECRET', 'x25519-hkdf-secret-42');
    assert.strictEqual(dec2.value, 'x25519-hkdf-secret-42');

    await tlsClient2.sendFrame('GET_VARIABLE', { key: 'TLS_SECRET', encrypt: true }, { seq: 1 });
    await assertTlsFrameRejected(tlsClient2, jwks, 'Backward/duplicate seq=1 GET_VARIABLE', /SEQ|SEQUENCE|MONOTONIC|REPLAY|ORDER/i);
  } finally {
    await tlsClient2.close();
  }
});

test('T3-09: Customer Portal /portal/session + protected:false self-deactivate within HWID cooldown + offline .lic download', async () => {
  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  const jwks = await clientApi.fetchJwks(true);

  const prod = await admin.createProduct({ slug: uid('t309-prod') });
  const polSelf = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: 86400,
    allow_offline: true,
    protected: false,
    max_machines: 2,
    max_hwid_resets: 2,
    hwid_reset_cooldown_hours: 24,
  });
  const polProt = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: 86400,
    allow_offline: true,
    protected: true,
    max_machines: 2,
  });

  const licSelf = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: polSelf.id }));
  const licProt = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: polProt.id }));

  const act1 = await clientApi.activate({
    product: prod.slug,
    licenseKey: licSelf.key,
    fingerprint: makeFingerprint(uid('t309-m1')),
    machineName: 'workstation-1',
  });
  assert.strictEqual(act1.status, 200, `m1 activate failed: ${act1.text}`);

  const act2 = await clientApi.activate({
    product: prod.slug,
    licenseKey: licSelf.key,
    fingerprint: makeFingerprint(uid('t309-m2')),
    machineName: 'workstation-2',
  });
  assert.strictEqual(act2.status, 200, `m2 activate failed: ${act2.text}`);

  const actProt = await clientApi.activate({
    product: prod.slug,
    licenseKey: licProt.key,
    fingerprint: makeFingerprint(uid('t309-mprot')),
    machineName: 'protected-host',
  });
  assert.strictEqual(actProt.status, 200, `mProt activate failed: ${actProt.text}`);

  const pSessSelf = await clientApi.portalSession({ product: prod.slug, licenseKey: licSelf.key });
  assert.strictEqual(pSessSelf.status, 200, `Portal session failed: ${pSessSelf.text}`);
  const portalToken =
    pSessSelf.json?.data?.portalToken ??
    pSessSelf.json?.data?.portal_token ??
    pSessSelf.json?.data?.token ??
    pSessSelf.json?.portalToken;
  assert.ok(typeof portalToken === 'string' && portalToken.length >= 16, `Missing portalToken: ${pSessSelf.text}`);

  const pLicRes = await clientApi.portalGet('license', portalToken);
  assert.strictEqual(pLicRes.status, 200, `Portal GET /license failed: ${pLicRes.text}`);
  assert.strictEqual(pLicRes.text.includes(licSelf.key), false, 'Portal /license MUST redact full plaintext license key');
  assert.strictEqual(pLicRes.text.includes('key_hash'), false, 'Portal /license MUST NOT expose key_hash');

  const pData = pLicRes.json?.data ?? pLicRes.json;
  const machines = pData.machines ?? pData.activeMachines ?? pData.active_machines ?? [];
  assert.strictEqual(machines.length, 2, `Expected 2 active machines in portal summary: ${pLicRes.text}`);
  const m1Id = machines[0].id;
  const m2Id = machines[1].id;
  assert.ok(typeof m1Id === 'string' && typeof m2Id === 'string');

  const deact1 = await clientApi.portalPost(`machines/${encodeURIComponent(m1Id)}/deactivate`, portalToken, {});
  assert.strictEqual(deact1.status, 200, `1st portal self-deactivate failed: ${deact1.text}`);

  const deact2 = await clientApi.portalPost(`machines/${encodeURIComponent(m2Id)}/deactivate`, portalToken, {});
  assert.strictEqual(deact2.status, 429, `2nd portal self-deactivate inside 24h cooldown MUST return 429: ${deact2.text}`);
  const cooldownCode = deact2.json?.code ?? deact2.json?.error?.code;
  assert.strictEqual(cooldownCode, 'HWID_RESET_COOLDOWN', `Expected HWID_RESET_COOLDOWN: ${deact2.text}`);

  const pSessProt = await clientApi.portalSession({ product: prod.slug, licenseKey: licProt.key });
  assert.strictEqual(pSessProt.status, 200, `Protected portal session failed: ${pSessProt.text}`);
  const portalTokenProt =
    pSessProt.json?.data?.portalToken ??
    pSessProt.json?.data?.portal_token ??
    pSessProt.json?.data?.token ??
    pSessProt.json?.portalToken;
  assert.ok(typeof portalTokenProt === 'string' && portalTokenProt.length >= 16);

  const pLicProt = await clientApi.portalGet('license', portalTokenProt);
  assert.strictEqual(pLicProt.status, 200, `Portal GET /license (protected) failed: ${pLicProt.text}`);
  const pProtData = pLicProt.json?.data ?? pLicProt.json;
  const protMachines = pProtData.machines ?? pProtData.activeMachines ?? pProtData.active_machines ?? [];
  assert.strictEqual(protMachines.length, 1, `Expected 1 machine on licProt: ${pLicProt.text}`);

  const deactProt = await clientApi.portalPost(
    `machines/${encodeURIComponent(protMachines[0].id)}/deactivate`,
    portalTokenProt,
    {},
  );
  assert.strictEqual(deactProt.status, 403, `protected:true license MUST reject portal self-deactivate with 403: ${deactProt.text}`);

  const certRes = await postOfflineCert(
    (body) => clientApi.portalPost('offline-cert', portalToken, body),
    { licenseKey: licSelf.key },
    'aes-256-gcm+ed25519',
  );
  assert.strictEqual(certRes.status, 200, `Portal offline-cert download failed: ${certRes.text}`);
  const pemText = extractPem(certRes);
  const certEnv = parseOfflineCertPem(pemText);
  assert.strictEqual(
    certEnv.alg,
    'aes-256-gcm+ed25519',
    `Expected requested aes-256-gcm+ed25519 offline cert alg, got ${certEnv.alg}`,
  );
  const certPayload = verifyAndDecryptOfflineCert({
    pemText,
    domain: 'license',
    jwks,
    licenseKey: licSelf.key,
  });
  const certLicId = certPayload.license_id ?? certPayload.licenseId ?? certPayload.sub ?? certPayload.id;
  assert.strictEqual(certLicId, licSelf.id, `Decrypted portal .lic license id mismatch: ${JSON.stringify(certPayload)}`);
});

test('T3-10: Multi-component FUZZY_MOST HWID drift + component-hash blacklist blocking drifted machine + anomaly alert creation', async () => {
  const srv = await spawnIsolatedServer({
    prefix: 'sls-t310-',
    env: { TRUST_PROXY: 'true' },
  });
  try {
    const admin = await createLoggedInAdmin(srv.env.baseUrl, srv.env.admin);
    const clientApi = new ClientApi(srv.env.baseUrl);
    await clientApi.fetchJwks(true);

    const prod = await admin.createProduct({ slug: uid('t310-prod') });
    const pol = await admin.createPolicy(prod.id, {
      model: 'NODE_LOCKED',
      duration_seconds: 86400,
      max_machines: 1,
      hwid_matching_strategy: 'FUZZY_MOST',
    });

    const lic1 = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));
    const lic2 = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

    const seedBase = uid('t310-base');
    const compBase = makeComponents(seedBase);
    const fpBase = makeFingerprint(seedBase);

    const act1 = await clientApi.activate({
      product: prod.slug,
      licenseKey: lic1.key,
      fingerprint: fpBase,
      components: compBase,
    });
    assert.strictEqual(act1.status, 200, `lic1 activate failed: ${act1.text}`);
    assert.strictEqual(act1.json?.valid, true);

    const compDrifted = makeComponents(seedBase, {
      os_machine_id: `drifted-os-${uid('os')}`,
    });
    const fpDrifted = makeFingerprint(`drifted-${seedBase}`);

    const valDrift = await clientApi.validate({
      product: prod.slug,
      licenseKey: lic1.key,
      fingerprint: fpDrifted,
      components: compDrifted,
    });
    assert.strictEqual(valDrift.status, 200, `4/5 FUZZY_MOST hardware drift must succeed: ${valDrift.text}`);
    assert.strictEqual(valDrift.json?.valid, true);
    assert.strictEqual(valDrift.json?.code, 'VALID');

    let driftDetected =
      valDrift.json?.data?.drift_detected === true ||
      valDrift.json?.data?.driftDetected === true;

    if (!driftDetected) {
      const driftAuditRows = await fetchRecentAuditRows(admin, { product_id: prod.id });
      driftDetected = driftAuditRows.some((row) => {
        const rid = row.resource_id ?? row.resourceId;
        const pid = row.product_id ?? row.productId;
        const text = `${String(row.action ?? '')} ${typeof row.metadata_json === 'string' ? row.metadata_json : JSON.stringify(row.metadata ?? '')}`.toLowerCase();
        const bound = rid === lic1.id || pid === prod.id || text.includes(lic1.id.toLowerCase());
        return bound && text.includes('drift');
      });
    }

    if (!driftDetected) {
      await sleep(600);
      const db = new DatabaseSync(srv.env.dbPath, { readOnly: true });
      try {
        db.exec('PRAGMA busy_timeout = 5000;');
        const auditHit = db
          .prepare(
            "SELECT id FROM audit_logs WHERE (resource_id = ? OR product_id = ? OR lower(coalesce(metadata_json, '')) LIKE ?) AND (lower(action) LIKE '%drift%' OR lower(coalesce(metadata_json, '')) LIKE '%drift%') LIMIT 1",
          )
          .get(lic1.id, prod.id, `%${lic1.id.toLowerCase()}%`);
        const valHit = db
          .prepare(
            "SELECT id FROM validation_logs WHERE license_id = ? AND lower(coalesce(code, '')) LIKE '%drift%' LIMIT 1",
          )
          .get(lic1.id);
        if (auditHit || valHit) driftDetected = true;
      } finally {
        db.close();
      }
    }
    assert.strictEqual(
      driftDetected,
      true,
      `4/5 FUZZY_MOST hardware drift on lic1 (${lic1.id}) MUST report/log drift_detected in response, audit_logs, or validation_logs`,
    );

    const motherboardHash = compBase.find((c) => c.type === 'motherboard').hash;
    const blRes = await admin.post('/api/v1/admin/blacklists', {
      product_id: prod.id,
      type: 'component_hash',
      value: motherboardHash,
      reason: 'banned board',
    });
    assert.ok(blRes.status === 200 || blRes.status === 201, `Create component_hash blacklist failed: ${blRes.text}`);
    const blId = (blRes.json?.data ?? blRes.json).id;
    assert.ok(typeof blId === 'string' && blId.length > 0);

    const valBanned = await clientApi.validate({
      product: prod.slug,
      licenseKey: lic1.key,
      fingerprint: fpDrifted,
      components: compDrifted,
    });
    assert.strictEqual(valBanned.status, 403, `Drifted machine with banned motherboard MUST be blocked: ${valBanned.text}`);
    assert.strictEqual(valBanned.json?.valid, false);
    assert.strictEqual(valBanned.json?.code, 'BLACKLISTED');

    const delBl = await admin.delete(`/api/v1/admin/blacklists/${encodeURIComponent(blId)}`);
    assert.strictEqual(delBl.status, 200, `Delete component_hash blacklist failed: ${delBl.text}`);

    const valUnbanned = await clientApi.validate({
      product: prod.slug,
      licenseKey: lic1.key,
      fingerprint: fpDrifted,
      components: compDrifted,
    });
    assert.strictEqual(valUnbanned.status, 200, `Machine should validate after removing blacklist: ${valUnbanned.text}`);
    assert.strictEqual(valUnbanned.json?.valid, true);

    const initSeed = uid('t310-anom0');
    const act2 = await clientApi.activate(
      {
        product: prod.slug,
        licenseKey: lic2.key,
        fingerprint: makeFingerprint(initSeed),
        components: makeComponents(initSeed),
      },
      { headers: { 'X-Forwarded-For': '198.51.100.1' } },
    );
    assert.strictEqual(act2.status, 200, `lic2 initial activate failed: ${act2.text}`);

    for (let i = 1; i <= 8; i += 1) {
      const burstSeed = uid(`t310-burst-${i}`);
      const ip = `198.51.100.${i + 1}`;
      const burstVal = await clientApi.validate(
        {
          product: prod.slug,
          licenseKey: lic2.key,
          fingerprint: makeFingerprint(burstSeed),
          components: makeComponents(burstSeed),
        },
        { headers: { 'X-Forwarded-For': ip } },
      );
      assert.strictEqual(
        burstVal.status,
        403,
        `Anomaly burst validate #${i} expected HTTP 403 (got ${burstVal.status}): ${burstVal.text}`,
      );
      assert.strictEqual(burstVal.json?.valid, false);
      assert.ok(
        ['FINGERPRINT_MISMATCH', 'SUSPENDED', 'BANNED'].includes(burstVal.json?.code),
        `Unexpected burst validate #${i} code: ${burstVal.text}`,
      );
      assert.ok(burstVal.verified, `Anomaly burst validate #${i} must be Ed25519 verified`);

      const burstAct = await clientApi.activate(
        {
          product: prod.slug,
          licenseKey: lic2.key,
          fingerprint: makeFingerprint(`${burstSeed}-act`),
          components: makeComponents(`${burstSeed}-act`),
        },
        { headers: { 'X-Forwarded-For': ip } },
      );
      assert.ok(
        burstAct.status === 409 || burstAct.status === 403,
        `Anomaly burst activate #${i} expected HTTP 409 or 403 (got ${burstAct.status}): ${burstAct.text}`,
      );
      assert.strictEqual(burstAct.json?.valid, false);
      assert.ok(
        ['TOO_MANY_MACHINES', 'FINGERPRINT_MISMATCH', 'SUSPENDED', 'BANNED'].includes(burstAct.json?.code),
        `Unexpected burst activate #${i} code: ${burstAct.text}`,
      );
      assert.ok(burstAct.verified, `Anomaly burst activate #${i} must be Ed25519 verified`);
    }

    let matchedAlert = null;
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
      const anomRes = await admin.get('/api/v1/admin/anomalies', { query: { limit: 100 } });
      assert.strictEqual(anomRes.status, 200, `GET anomalies failed: ${anomRes.text}`);
      const alerts = extractAnomalies(anomRes);
      matchedAlert = alerts.find((a) => {
        const lid = a.license_id ?? a.licenseId;
        const rule = a.rule;
        return lid === lic2.id && (rule === 'KEY_SHARING_SUSPECTED' || rule === 'IP_HOPPING' || rule === 'BRUTE_FORCE_BURST');
      });
      if (matchedAlert) break;
      await sleep(250);
    }
    assert.ok(matchedAlert, 'Expected KEY_SHARING_SUSPECTED or IP_HOPPING anomaly alert for lic2');
    assert.ok(
      ['low', 'medium', 'high', 'critical'].includes(String(matchedAlert.severity ?? '').toLowerCase()),
      `Unexpected anomaly severity: ${JSON.stringify(matchedAlert)}`,
    );
    const actionTaken = matchedAlert.action_taken ?? matchedAlert.actionTaken;
    assert.ok(
      ['LOG_ONLY', 'FLAG_ALERT', 'AUTO_SUSPEND', 'AUTO_BAN'].includes(String(actionTaken ?? '')),
      `Unexpected anomaly action_taken: ${JSON.stringify(matchedAlert)}`,
    );

    const resolveRes = await admin.post(`/api/v1/admin/anomalies/${encodeURIComponent(matchedAlert.id)}/resolve`, {
      note: 'Investigated and resolved in T3-10',
    });
    assert.strictEqual(resolveRes.status, 200, `Resolve anomaly failed: ${resolveRes.text}`);
    const resolvedObj = resolveRes.json?.data ?? resolveRes.json;
    let resolvedAt = resolvedObj?.resolved_at ?? resolvedObj?.resolvedAt ?? null;
    if (!resolvedAt) {
      const verifyAnom = await admin.get('/api/v1/admin/anomalies', { query: { limit: 100 } });
      assert.strictEqual(verifyAnom.status, 200);
      const found = extractAnomalies(verifyAnom).find((a) => a.id === matchedAlert.id);
      resolvedAt = found?.resolved_at ?? found?.resolvedAt ?? null;
    }
    assert.ok(resolvedAt !== null && resolvedAt !== undefined, 'Expected resolved_at to be set after resolving anomaly');
  } finally {
    await srv.stop();
  }
});

test('T3-11: Floating offline borrow + seat occupancy blocking 2nd machine + file ticket during borrow + early lease release freeing seat', async () => {
  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  const jwks = await clientApi.fetchJwks(true);

  const prod = await admin.createProduct({ slug: uid('t311-prod') });
  const pol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 1,
    allow_offline: true,
    allow_borrow: true,
    max_borrow_seconds: 3600,
    lease_ttl_seconds: 120,
    overage_strategy: 'NO_OVERAGE',
  });
  const lic = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

  const docBuf = Buffer.from(`Floating borrow artifact ${uid('doc')}\n`.repeat(150), 'utf8');
  const expectedSha256 = createHash('sha256').update(docBuf).digest('hex');

  const upRes = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: {
      product_id: prod.id,
      fileid: 'borrow-doc',
      version: '1.0.0',
      description: 'Borrow artifact',
    },
    filename: 'borrow-doc.txt',
    content: docBuf,
    contentType: 'text/plain',
  });
  assert.ok(upRes.status === 200 || upRes.status === 201, `Upload borrow-doc failed: ${upRes.text}`);

  const fpA = makeFingerprint(uid('t311-fpA'));
  const fpB = makeFingerprint(uid('t311-fpB'));

  const actA = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: fpA,
  });
  assert.strictEqual(actA.status, 200, `Machine A activate failed: ${actA.text}`);
  const leaseA = extractLeaseToken(actA);

  const borrowRes = await clientApi.borrow({
    leaseToken: leaseA,
    durationSeconds: 600,
  });
  assert.strictEqual(borrowRes.status, 200, `Floating borrow failed: ${borrowRes.text}`);
  assert.strictEqual(borrowRes.json?.valid, true);
  const borrowPem = extractPem(borrowRes);
  const borrowEnv = parseOfflineCertPem(borrowPem);
  assert.ok(borrowEnv.kid.length > 0);

  let borrowPayload;
  try {
    borrowPayload = verifyAndDecryptOfflineCert({
      pemText: borrowPem,
      domain: 'borrow',
      jwks,
      licenseKey: lic.key,
      fingerprint: fpA,
    });
  } catch (err) {
    if (!/authenticate data|auth tag/i.test(err.message)) {
      throw err;
    }
    borrowPayload = verifyAndDecryptOfflineCert({
      pemText: borrowPem,
      domain: 'borrow',
      jwks,
      licenseKey: lic.key,
    });
  }
  const borrowLicId = borrowPayload.license_id ?? borrowPayload.licenseId ?? borrowPayload.sub ?? borrowPayload.id;
  assert.strictEqual(borrowLicId, lic.id, `Borrow cert license id mismatch: ${JSON.stringify(borrowPayload)}`);

  const actBBlocked = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: fpB,
  });
  assert.strictEqual(actBBlocked.status, 409, `Machine B must be blocked while seat borrowed: ${actBBlocked.text}`);
  assert.strictEqual(actBBlocked.json?.valid, false);
  assert.strictEqual(actBBlocked.json?.code, 'TOO_MANY_MACHINES');

  const ticketRes = await clientApi.downloadTicket('borrow-doc', { leaseToken: leaseA });
  assert.strictEqual(ticketRes.status, 200, `File ticket during active borrow failed: ${ticketRes.text}`);
  const ticket = ticketRes.json?.data?.ticket ?? ticketRes.json?.ticket;
  assert.ok(typeof ticket === 'string' && ticket.length >= 12);

  const dlRes = await clientApi.downloadFile('borrow-doc', ticket);
  assert.strictEqual(dlRes.status, 200, `Download during borrow failed: ${dlRes.status}`);
  assert.strictEqual(Buffer.compare(dlRes.rawBody, docBuf), 0, 'Downloaded bytes mismatch during borrow');
  assert.strictEqual(dlRes.headers.get('x-content-sha256')?.toLowerCase(), expectedSha256);

  const releaseRes = await clientApi.releaseLease({ leaseToken: leaseA });
  assert.strictEqual(releaseRes.status, 200, `Early lease release failed: ${releaseRes.text}`);

  const actBAllowed = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: fpB,
  });
  assert.strictEqual(actBAllowed.status, 200, `Machine B should activate after early release: ${actBAllowed.text}`);
  assert.strictEqual(actBAllowed.json?.valid, true);
  assert.strictEqual(actBAllowed.json?.code, 'VALID');

  const revokedTicketRes = await clientApi.downloadTicket('borrow-doc', { leaseToken: leaseA });
  assert.ok(
    revokedTicketRes.status === 401 || revokedTicketRes.status === 403,
    `Released leaseA must not obtain file ticket (got ${revokedTicketRes.status}): ${revokedTicketRes.text}`,
  );
  assert.strictEqual(revokedTicketRes.json?.valid, false);
});

test('T3-12: License freeze/unfreeze (remaining duration preserved) + activation conditions enforcement + usage quota preservation', async () => {
  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  await clientApi.fetchJwks(true);

  const prod = await admin.createProduct({ slug: uid('t312-prod') });
  const pol = await admin.createPolicy(prod.id, {
    model: 'METERED',
    duration_seconds: 3600,
    max_uses: 10,
    expiration_basis: 'FROM_CREATION',
    max_machines: 1,
  });
  const lic = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));
  const fp = makeFingerprint(uid('t312-fp'));

  const actRes = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: fp,
    conditions: { env: 'prod', tier: 'enterprise' },
    meta: { host: 'srv-1' },
  });
  assert.strictEqual(actRes.status, 200, `Activate with conditions failed: ${actRes.text}`);
  assert.strictEqual(actRes.json?.valid, true);

  const matchVal = await clientApi.validate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: fp,
    conditions: { env: 'prod', tier: 'enterprise' },
    incrementUsage: 2,
  });
  assert.strictEqual(matchVal.status, 200, `Matched conditions validate failed: ${matchVal.text}`);
  assert.strictEqual(matchVal.json?.valid, true);
  assert.strictEqual(matchVal.json?.code, 'VALID');
  assert.strictEqual(matchVal.json?.data?.uses ?? matchVal.json?.data?.license?.uses, 2);

  const mismatchVal = await clientApi.validate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: fp,
    conditions: { env: 'staging', tier: 'enterprise' },
    incrementUsage: 3,
  });
  assert.strictEqual(mismatchVal.status, 403, `Mismatched conditions must return 403: ${mismatchVal.text}`);
  assert.strictEqual(mismatchVal.json?.valid, false);
  assert.strictEqual(mismatchVal.json?.code, 'CONDITION_MISMATCH');

  const beforeFreezeGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.strictEqual(beforeFreezeGet.status, 200);
  const beforeData = beforeFreezeGet.json?.data ?? beforeFreezeGet.json;
  assert.strictEqual(beforeData.uses, 2, 'CONDITION_MISMATCH must deduct 0 uses');
  const expiresAtBefore = Date.parse(beforeData.expires_at ?? beforeData.expiresAt);
  assert.ok(Number.isFinite(expiresAtBefore), `Invalid expires_at before freeze: ${beforeFreezeGet.text}`);

  const freezeRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/freeze`, {
    reason: 'T3-12 billing pause',
  });
  assert.strictEqual(freezeRes.status, 200, `Freeze failed: ${freezeRes.text}`);

  const frozenVal = await clientApi.validate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: fp,
    conditions: { env: 'prod', tier: 'enterprise' },
    incrementUsage: 2,
  });
  assert.strictEqual(frozenVal.status, 403, `Frozen license must return 403 FROZEN: ${frozenVal.text}`);
  assert.strictEqual(frozenVal.json?.valid, false);
  assert.strictEqual(frozenVal.json?.code, 'FROZEN');

  const duringFreezeGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.strictEqual(duringFreezeGet.status, 200);
  assert.strictEqual((duringFreezeGet.json?.data ?? duringFreezeGet.json).uses, 2, 'FROZEN validate must deduct 0 uses');

  await sleep(2200);

  const unfreezeRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/unfreeze`, {});
  assert.strictEqual(unfreezeRes.status, 200, `Unfreeze failed: ${unfreezeRes.text}`);

  const afterUnfreezeGet = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
  assert.strictEqual(afterUnfreezeGet.status, 200);
  const afterData = afterUnfreezeGet.json?.data ?? afterUnfreezeGet.json;
  const expiresAtAfter = Date.parse(afterData.expires_at ?? afterData.expiresAt);
  assert.ok(
    expiresAtAfter > expiresAtBefore,
    `Expected expires_at to shift forward preserving remaining time (${expiresAtAfter} > ${expiresAtBefore})`,
  );
  assert.strictEqual(afterData.uses, 2, 'Unfreeze must preserve usage count of 2');

  const finalVal = await clientApi.validate({
    product: prod.slug,
    licenseKey: lic.key,
    fingerprint: fp,
    conditions: { env: 'prod', tier: 'enterprise' },
    incrementUsage: 1,
  });
  assert.strictEqual(finalVal.status, 200, `Post-unfreeze validate failed: ${finalVal.text}`);
  assert.strictEqual(finalVal.json?.valid, true);
  assert.strictEqual(finalVal.json?.data?.uses ?? finalVal.json?.data?.license?.uses, 3);
});
