import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createDecipheriv,
  createHash,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  verify,
} from 'node:crypto';
import { performance } from 'node:perf_hooks';

import {
  getTestEnv,
  makeComponents,
  makeFingerprint,
  sleep,
  uid,
  uniquePrefix,
} from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import {
  canonicalJson,
  computeJwkThumbprint,
  generateTotp,
  jwkToEd25519PublicKey,
  parseOtpauthUri,
  verifyStandardWebhook,
} from '../lib/crypto.mjs';
import { AdminClient, ClientApi, rawRequest } from '../lib/http.mjs';
import { TlsLicenseClient } from '../lib/tls-client.mjs';
import { startWebhookReceiver } from '../lib/webhook-receiver.mjs';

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

function extractUsage(res) {
  const d = res?.json?.data ?? res?.json ?? {};
  const uses = d.uses ?? d.license?.uses;
  const remaining = d.remaining ?? d.remainingUses ?? d.remaining_uses ?? d.license?.remaining;
  return { uses, remaining };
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

const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

function decodeFlexB64(str, label) {
  assert.ok(
    typeof str === 'string' && str.length > 0 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(str),
    `${label} must be a non-empty base64/base64url string (got ${JSON.stringify(str)})`,
  );
  const norm = str.replace(/-/g, '+').replace(/_/g, '/');
  const padded = norm.padEnd(norm.length + ((4 - (norm.length % 4)) % 4), '=');
  return Buffer.from(padded, 'base64');
}

function decryptX25519WrappedVariables(res, clientPrivateKey) {
  const d = res?.json?.data ?? {};
  const wrapped =
    (d.encrypted && typeof d.encrypted === 'object' ? d.encrypted : null) ??
    (d.wrapped && typeof d.wrapped === 'object' ? d.wrapped : null) ??
    (d.envelope && typeof d.envelope === 'object' ? d.envelope : null) ??
    d;

  const serverPubStr =
    wrapped.serverX25519Pub ??
    wrapped.server_x25519_pub ??
    d.serverX25519Pub ??
    d.server_x25519_pub ??
    wrapped.ephemeralPub ??
    wrapped.ephemeralPublicKey;
  const ivStr = wrapped.iv;
  const tagStr = wrapped.tag ?? wrapped.authTag ?? wrapped.auth_tag;
  const ctStr = wrapped.ciphertext ?? (typeof wrapped.data === 'string' ? wrapped.data : undefined);

  assert.ok(
    typeof serverPubStr === 'string' &&
      typeof ivStr === 'string' &&
      typeof tagStr === 'string' &&
      typeof ctStr === 'string',
    `Expected X25519+AES-256-GCM wrapped fields (serverX25519Pub, iv, tag, ciphertext) in: ${res?.text}`,
  );

  const serverPubRaw = decodeFlexB64(serverPubStr, 'serverX25519Pub');
  assert.strictEqual(serverPubRaw.length, 32, `Server ephemeral X25519 pubkey must be 32 bytes (got ${serverPubRaw.length})`);

  const ivBuf = decodeFlexB64(ivStr, 'wrapped.iv');
  assert.strictEqual(ivBuf.length, 12, `AES-256-GCM IV must be 12 bytes (got ${ivBuf.length})`);

  const tagBuf = decodeFlexB64(tagStr, 'wrapped.tag');
  assert.strictEqual(tagBuf.length, 16, `AES-256-GCM auth tag must be 16 bytes (got ${tagBuf.length})`);

  const ctBuf = decodeFlexB64(ctStr, 'wrapped.ciphertext');
  assert.ok(ctBuf.length > 0, 'AES-256-GCM ciphertext must be non-empty');

  const serverPubObj = createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, serverPubRaw]),
    format: 'der',
    type: 'spki',
  });

  const sharedSecret = diffieHellman({ privateKey: clientPrivateKey, publicKey: serverPubObj });
  const rawSalt = wrapped.salt ?? d.salt;
  const saltBuf = rawSalt ? decodeFlexB64(rawSalt, 'wrapped.salt') : Buffer.alloc(0);
  const infoStr = wrapped.info ?? d.info ?? 'sls-v2-variables';
  const aesKey = Buffer.from(hkdfSync('sha256', sharedSecret, saltBuf, Buffer.from(infoStr, 'utf8'), 32));

  const decipher = createDecipheriv('aes-256-gcm', aesKey, ivBuf);
  if (typeof wrapped.aad === 'string' && wrapped.aad.length > 0) {
    decipher.setAAD(Buffer.from(wrapped.aad, 'utf8'));
  }
  decipher.setAuthTag(tagBuf);
  const plainBuf = Buffer.concat([decipher.update(ctBuf), decipher.final()]);
  const parsed = JSON.parse(plainBuf.toString('utf8'));
  assert.ok(parsed && typeof parsed === 'object', `Decrypted X25519 payload must be a JSON object: ${plainBuf.toString('utf8')}`);
  return parsed.variables ?? parsed;
}

function extractDeliveries(res) {
  const d = res?.json?.data;
  if (Array.isArray(d)) return d;
  if (Array.isArray(d?.items)) return d.items;
  if (Array.isArray(d?.deliveries)) return d.deliveries;
  return [];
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
  const payloadBytes = Buffer.from(canonicalJson(unsigned), 'utf8');
  const pubKey = jwkToEd25519PublicKey(jwk);
  assert.strictEqual(verify(null, payloadBytes, pubKey, sigBuf), true, 'CRL Ed25519 signature verification failed');

  return { crl, epoch: crl.epoch, revokedIds, kid: crl.kid };
}

function extractVariablesMap(res) {
  const data = res?.json?.data ?? {};
  if (data.variables && typeof data.variables === 'object' && !Array.isArray(data.variables)) {
    return data.variables;
  }
  if (Array.isArray(data.variables)) {
    const out = {};
    for (const item of data.variables) {
      const k = item.var_key ?? item.key;
      if (k) out[k] = item.var_value ?? item.value;
    }
    return out;
  }
  return data;
}

test('T3-01: Admin 2FA login + session regeneration + RBAC scoped action + synchronous audit chain entry + /audit-logs/verify', async () => {
  const env = getTestEnv();
  const superAdmin = await createLoggedInAdmin(env.baseUrl, env.admin);

  const opsUser = await superAdmin.createUser({
    username: uid('t301-ops'),
    role: 'admin',
  });
  const auditorUser = await superAdmin.createUser({
    username: uid('t301-aud'),
    role: 'auditor',
  });

  const opsClient = await createLoggedInAdmin(env.baseUrl, {
    username: opsUser.username,
    password: opsUser.plainPassword,
  });

  const setupRes = await opsClient.post('/api/v1/admin/auth/totp/setup', {});
  assert.strictEqual(setupRes.status, 200, `totp/setup failed: ${setupRes.text}`);
  const setupData = setupRes.json?.data ?? setupRes.json;
  const otpauthUri = setupData?.otpauthUri ?? setupData?.otpauth_uri ?? setupData?.uri;
  assert.ok(typeof otpauthUri === 'string' && otpauthUri.startsWith('otpauth://totp/'), `Invalid otpauth URI: ${setupRes.text}`);
  const parsedOtp = parseOtpauthUri(otpauthUri);
  assert.ok(parsedOtp.secret.length >= 16, 'Parsed TOTP secret too short');

  // Avoid 30s TOTP boundary flake on totp/enable
  const enableRemMs = 30_000 - (Date.now() % 30_000);
  if (enableRemMs < 1500) {
    await sleep(enableRemMs + 250);
  }
  const enableTs = Date.now();
  const enableStep = Math.floor(enableTs / 30_000);
  const enableRes = await opsClient.post('/api/v1/admin/auth/totp/enable', {
    code: generateTotp(parsedOtp.secret, enableTs),
  });
  assert.strictEqual(enableRes.status, 200, `totp/enable failed: ${enableRes.text}`);
  const backupCodes = enableRes.json?.data?.backupCodes ?? enableRes.json?.data?.backup_codes ?? [];
  assert.ok(Array.isArray(backupCodes) && backupCodes.length >= 1, `Expected backup codes from totp/enable: ${enableRes.text}`);

  // Capture pre-logout HttpOnly session cookie before logging out
  const preLogoutCookieHeader = opsClient.getCookieHeader();
  const preLogoutHttpOnlyCookies = Object.entries(opsClient.getCookies()).filter(
    ([, entry]) => entry.attributes?.httpOnly === true && entry.value.length >= 16,
  );
  assert.ok(
    preLogoutCookieHeader.length > 0 && preLogoutHttpOnlyCookies.length >= 1,
    `Initial admin login must issue an HttpOnly session cookie: ${JSON.stringify(opsClient.getCookies())}`,
  );

  const logoutRes = await opsClient.logout();
  assert.strictEqual(logoutRes.status, 200, `ops logout failed: ${logoutRes.text}`);

  const replayLoggedOut = await rawRequest(env.baseUrl, 'GET', '/api/v1/admin/auth/session', {
    headers: { cookie: preLogoutCookieHeader },
  });
  assert.strictEqual(
    replayLoggedOut.status,
    401,
    `Logged-out session cookie MUST be rejected with 401 (got ${replayLoggedOut.status}): ${replayLoggedOut.text}`,
  );

  let loginRes = await opsClient.login(opsUser.username, opsUser.plainPassword);
  assert.strictEqual(loginRes.status, 200, `2FA login step 1 failed: ${loginRes.text}`);
  const requiresTotp =
    loginRes.json?.data?.requiresTotp ??
    loginRes.json?.data?.requires_totp ??
    loginRes.json?.requiresTotp;
  assert.strictEqual(requiresTotp, true, `Expected requiresTotp=true: ${loginRes.text}`);

  let preVerifyCookieHeader = opsClient.getCookieHeader();
  let preVerifyCookies = opsClient.getCookies();
  let preVerifyPendingToken = opsClient.pendingToken;
  assert.ok(
    preVerifyCookieHeader.length > 0 ||
      (typeof preVerifyPendingToken === 'string' && preVerifyPendingToken.length > 0),
    `2FA step 1 must issue either a pending cookie or a challengeToken: ${loginRes.text}`,
  );

  // Unconditional pre-2FA access denial on protected endpoints (using rawRequest so opsClient's pending jar is untouched)
  const preVerifyHeaders = preVerifyCookieHeader ? { cookie: preVerifyCookieHeader } : {};
  const preVerifyProdRes = await rawRequest(env.baseUrl, 'GET', '/api/v1/admin/products', {
    headers: preVerifyHeaders,
  });
  assert.ok(
    preVerifyProdRes.status === 401 || preVerifyProdRes.status === 403,
    `Pre-2FA session MUST be denied /api/v1/admin/products with 401/403 (got ${preVerifyProdRes.status}): ${preVerifyProdRes.text}`,
  );
  const preVerifySessRes = await rawRequest(env.baseUrl, 'GET', '/api/v1/admin/auth/session', {
    headers: preVerifyHeaders,
  });
  assert.ok(
    preVerifySessRes.status === 401 || preVerifySessRes.status === 403,
    `Pre-2FA session MUST be denied /api/v1/admin/auth/session with 401/403 (got ${preVerifySessRes.status}): ${preVerifySessRes.text}`,
  );

  // Capture verifyTs & verifyStep BEFORE awaiting verifyTotp to avoid 30s clock-boundary race
  const verifyTs = Date.now();
  const verifyStep = Math.floor(verifyTs / 30_000);
  let verifyRes = await opsClient.verifyTotp(generateTotp(parsedOtp.secret, verifyTs));
  if (verifyRes.status !== 200 && verifyStep === enableStep) {
    const waitMs = (enableStep + 1) * 30_000 - Date.now() + 300;
    if (waitMs > 0) await sleep(waitMs);
    opsClient.clearCookies();
    loginRes = await opsClient.login(opsUser.username, opsUser.plainPassword);
    assert.strictEqual(loginRes.status, 200, `2FA re-login failed: ${loginRes.text}`);
    const requiresTotpRetry =
      loginRes.json?.data?.requiresTotp ??
      loginRes.json?.data?.requires_totp ??
      loginRes.json?.requiresTotp;
    assert.strictEqual(requiresTotpRetry, true, `Expected requiresTotp=true on re-login: ${loginRes.text}`);

    // Recapture pre-verify state from login #2 so session regeneration is checked against the actual login
    preVerifyCookieHeader = opsClient.getCookieHeader();
    preVerifyCookies = opsClient.getCookies();
    preVerifyPendingToken = opsClient.pendingToken;

    verifyRes = await opsClient.verifyTotp(generateTotp(parsedOtp.secret, Date.now()));
  }
  assert.strictEqual(verifyRes.status, 200, `verify-totp failed: ${verifyRes.text}`);

  const postVerifyCookieHeader = opsClient.getCookieHeader();
  const postVerifyCookies = opsClient.getCookies();
  assert.ok(postVerifyCookieHeader.length > 0, 'Session cookie missing after verify-totp');

  // Unconditionally verify post-2FA HttpOnly; SameSite=Strict opaque cookie attributes
  const postHttpOnlyCookies = Object.entries(postVerifyCookies).filter(
    ([, entry]) => entry.attributes?.httpOnly === true && entry.value.length >= 16,
  );
  assert.ok(
    postHttpOnlyCookies.length >= 1,
    `Post-2FA verify-totp MUST issue an HttpOnly opaque session cookie (got: ${JSON.stringify(postVerifyCookies)})`,
  );
  for (const [name, entry] of postHttpOnlyCookies) {
    assert.strictEqual(
      String(entry.attributes?.sameSite || '').toLowerCase(),
      'strict',
      `Post-2FA HttpOnly cookie "${name}" must set SameSite=Strict`,
    );
  }

  // Unconditionally verify post-2FA session differs from pre-logout session
  assert.notStrictEqual(
    postVerifyCookieHeader,
    preLogoutCookieHeader,
    'Post-2FA session cookie MUST differ from pre-logout session cookie',
  );
  for (const [name, oldEntry] of preLogoutHttpOnlyCookies) {
    const newEntry = opsClient.getCookie(name);
    if (newEntry) {
      assert.notStrictEqual(
        newEntry.value,
        oldEntry.value,
        `HttpOnly session cookie "${name}" reused pre-logout token value`,
      );
    }
  }

  // Unconditionally verify session regeneration vs pre-verify state & single-use invalidation
  assert.notStrictEqual(
    postVerifyCookieHeader,
    preVerifyCookieHeader,
    'Session cookie MUST regenerate (differ from pre-verify state) upon verify-totp',
  );
  if (preVerifyCookieHeader.length > 0) {
    for (const [name, entry] of Object.entries(preVerifyCookies)) {
      const rotated = opsClient.getCookie(name);
      assert.ok(
        !rotated || rotated.value !== entry.value,
        `Pre-verify cookie "${name}" MUST rotate upon verify-totp`,
      );
    }
    const replayPreVerify = await rawRequest(env.baseUrl, 'GET', '/api/v1/admin/auth/session', {
      headers: { cookie: preVerifyCookieHeader },
    });
    assert.strictEqual(
      replayPreVerify.status,
      401,
      `Pre-2FA session cookie MUST be invalidated after verify-totp regeneration (got ${replayPreVerify.status}): ${replayPreVerify.text}`,
    );
  } else {
    assert.ok(
      typeof preVerifyPendingToken === 'string' && preVerifyPendingToken.length > 0,
      'Expected pending challengeToken when step 1 issued no pending cookie',
    );
    const replayChallenge = await rawRequest(env.baseUrl, 'POST', '/api/v1/admin/auth/verify-totp', {
      body: {
        code: generateTotp(parsedOtp.secret, Date.now()),
        challengeToken: preVerifyPendingToken,
      },
    });
    assert.ok(
      replayChallenge.status === 400 || replayChallenge.status === 401 || replayChallenge.status === 403,
      `Consumed 2FA challengeToken MUST be single-use and rejected on replay (got ${replayChallenge.status}): ${replayChallenge.text}`,
    );
  }

  const sessRes = await opsClient.session();
  assert.strictEqual(sessRes.status, 200, `Post-2FA session check failed: ${sessRes.text}`);

  const prod = await opsClient.createProduct({ slug: uid('t301-prod') });
  const pol = await opsClient.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400 });
  const createdLic = extractLicense(await opsClient.createLicense({ product_id: prod.id, policy_id: pol.id }));

  const auditorClient = await createLoggedInAdmin(env.baseUrl, {
    username: auditorUser.username,
    password: auditorUser.plainPassword,
  });

  const audReadRes = await auditorClient.get('/api/v1/admin/products');
  assert.strictEqual(audReadRes.status, 200, `Auditor read products failed: ${audReadRes.text}`);

  const audCreateProdRes = await auditorClient.post('/api/v1/admin/products', {
    slug: uid('t301-denied'),
    name: 'Denied Product',
    key_prefix: uniquePrefix(),
    enumeration_protection: 'STANDARD',
  });
  assert.strictEqual(audCreateProdRes.status, 403, `Auditor MUST be denied creating product: ${audCreateProdRes.text}`);

  const audCreateLicRes = await auditorClient.post('/api/v1/admin/licenses', {
    product_id: prod.id,
    policy_id: pol.id,
  });
  assert.strictEqual(audCreateLicRes.status, 403, `Auditor MUST be denied creating license: ${audCreateLicRes.text}`);

  const mutRows = await fetchRecentAuditRows(superAdmin, { product_id: prod.id });
  assert.ok(mutRows.length >= 1, 'Expected synchronous audit log entries for product/license mutations');

  const hasMutationAudit = mutRows.some((row) => {
    const resId = row.resource_id ?? row.resourceId;
    const actorId = row.actor_id ?? row.actorId;
    const meta = typeof row.metadata_json === 'string' ? row.metadata_json : JSON.stringify(row.metadata ?? '');
    const targetMatch = resId === prod.id || resId === createdLic.id || meta.includes(prod.id) || meta.includes(createdLic.id);
    return targetMatch && actorId === opsUser.id;
  });
  assert.strictEqual(
    hasMutationAudit,
    true,
    `Synchronous audit log entry missing for opsUser (${opsUser.id}) mutation on prod=${prod.id} / lic=${createdLic.id}`,
  );

  const authRows = await fetchRecentAuditRows(superAdmin, { actor_id: opsUser.id });
  const hasTotpAudit = authRows.some((row) => {
    const actorId = row.actor_id ?? row.actorId;
    const resId = row.resource_id ?? row.resourceId;
    const action = String(row.action ?? '').toLowerCase();
    const meta = typeof row.metadata_json === 'string' ? row.metadata_json : JSON.stringify(row.metadata ?? '');
    const actorBound = actorId === opsUser.id || resId === opsUser.id || meta.includes(opsUser.username);
    return actorBound && (action.includes('totp') || action.includes('2fa') || action.includes('mfa'));
  });
  assert.strictEqual(
    hasTotpAudit,
    true,
    `Synchronous audit log entry missing for TOTP/2FA event bound to opsUser (${opsUser.id})`,
  );

  const verifyChainRes = await auditorClient.get('/api/v1/admin/audit-logs/verify');
  assert.strictEqual(verifyChainRes.status, 200, `audit-logs/verify failed: ${verifyChainRes.text}`);
  const verifyData = verifyChainRes.json?.data ?? verifyChainRes.json;
  assert.strictEqual(verifyData.valid, true, `Audit chain verification failed: ${verifyChainRes.text}`);
  assert.strictEqual(
    verifyData.first_broken_sequence ?? verifyData.firstBrokenSequence ?? null,
    null,
    `Unexpected broken audit sequence: ${verifyChainRes.text}`,
  );
});

test('T3-02: Policy FROM_FIRST_ACTIVATION + UNIQUE_PER_POLICY HWID binding + trial expiry enforcement', async () => {
  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  await clientApi.fetchJwks(true);

  const prod = await admin.createProduct({ slug: uid('t302-prod') });
  const pol = await admin.createPolicy(prod.id, {
    model: 'TRIAL',
    duration_seconds: 3,
    expiration_basis: 'FROM_FIRST_ACTIVATION',
    max_machines: 1,
    hwid_matching_strategy: 'FUZZY_MOST',
    hwid_uniqueness_strategy: 'UNIQUE_PER_POLICY',
    grace_period_seconds: 0,
  });

  const lic1 = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));
  const lic2 = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

  const preRes = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic1.id)}`);
  assert.strictEqual(preRes.status, 200, `GET license failed: ${preRes.text}`);
  const preWrapper = preRes.json?.data ?? preRes.json;
  const preLic = preWrapper?.license ?? preWrapper;
  assert.strictEqual(
    preLic?.id,
    lic1.id,
    `GET /admin/licenses/:id must return license record matching lic1.id: ${preRes.text}`,
  );
  assert.ok(
    Object.hasOwn(preLic, 'expires_at') || Object.hasOwn(preLic, 'expiresAt'),
    `GET /admin/licenses/:id must explicitly include expires_at/expiresAt field: ${preRes.text}`,
  );
  const preExpiresAt = Object.hasOwn(preLic, 'expires_at') ? preLic.expires_at : preLic.expiresAt;
  assert.strictEqual(
    preExpiresAt,
    null,
    `FROM_FIRST_ACTIVATION license must start with expires_at === null (got ${JSON.stringify(preExpiresAt)}): ${preRes.text}`,
  );

  const hwSeed = uid('t302-hw');
  const comp1 = makeComponents(hwSeed);
  const fp1 = makeFingerprint(hwSeed);

  const act1 = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic1.key,
    fingerprint: fp1,
    components: comp1,
  });
  assert.strictEqual(act1.status, 200, `First trial activation failed: ${act1.text}`);
  assert.strictEqual(act1.json?.valid, true);
  assert.strictEqual(act1.json?.code, 'VALID');
  assert.ok(act1.verified, 'Activation response must be Ed25519 verified');

  const actExpiresAt =
    act1.json?.data?.expiresAt ??
    act1.json?.data?.expires_at ??
    act1.json?.data?.license?.expiresAt ??
    act1.json?.data?.license?.expires_at;
  const parsedActExp = typeof actExpiresAt === 'number' ? actExpiresAt : Date.parse(String(actExpiresAt ?? ''));
  assert.ok(
    actExpiresAt !== null && actExpiresAt !== undefined && Number.isFinite(parsedActExp),
    `First activation must synchronously set a valid expiresAt timestamp: ${act1.text}`,
  );

  const compReinstalled = makeComponents(hwSeed, {
    os_machine_id: `reinstalled-${uid('os')}`,
  });
  const fpReinstalled = makeFingerprint(`reinstalled-${hwSeed}`);

  const act2 = await clientApi.activate({
    product: prod.slug,
    licenseKey: lic2.key,
    fingerprint: fpReinstalled,
    components: compReinstalled,
  });
  assert.strictEqual(act2.status, 403, `Expected 403 TRIAL_ALREADY_USED for 2nd trial key on same hardware: ${act2.text}`);
  assert.strictEqual(act2.json?.valid, false);
  assert.strictEqual(act2.json?.code, 'TRIAL_ALREADY_USED');
  assert.ok(act2.verified, 'TRIAL_ALREADY_USED response must be Ed25519 verified');

  await sleep(3600);

  const valExpired = await clientApi.validate({
    product: prod.slug,
    licenseKey: lic1.key,
    fingerprint: fp1,
    components: comp1,
  });
  assert.strictEqual(valExpired.status, 403, `Expected 403 EXPIRED after trial duration elapsed: ${valExpired.text}`);
  assert.strictEqual(valExpired.json?.valid, false);
  assert.strictEqual(valExpired.json?.code, 'EXPIRED');
  assert.ok(valExpired.verified, 'EXPIRED response must be Ed25519 verified');
});

test('T3-03: Floating seat PER_INSTANCE + KEEP_DEAD reaper + 1_MINUTE_REVIVE resurrection + heartbeat renewal', async () => {
  const srv = await spawnIsolatedServer({ prefix: 'sls-t303-' });
  try {
    const admin = await createLoggedInAdmin(srv.env.baseUrl, srv.env.admin);
    const clientApi = new ClientApi(srv.env.baseUrl);
    await clientApi.fetchJwks(true);

    const prod = await admin.createProduct({ slug: uid('t303-prod') });
    const pol = await admin.createPolicy(prod.id, {
      model: 'FLOATING',
      duration_seconds: 86400,
      max_machines: 2,
      max_processes: 2,
      lease_ttl_seconds: 2,
      heartbeat_interval_seconds: 1,
      leasing_strategy: 'PER_INSTANCE',
      cull_strategy: 'KEEP_DEAD',
      resurrection_strategy: '1_MINUTE_REVIVE',
      overage_strategy: 'NO_OVERAGE',
    });
    const lic = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

    const fp = makeFingerprint(uid('t303-host'));
    const comps = makeComponents(uid('t303-comp'));

    const act1 = await clientApi.activate({
      product: prod.slug,
      licenseKey: lic.key,
      fingerprint: fp,
      components: comps,
      instanceId: 'inst-1',
    });
    assert.strictEqual(act1.status, 200, `inst-1 activate failed: ${act1.text}`);
    assert.strictEqual(act1.json?.valid, true);
    assert.strictEqual(act1.json?.code, 'VALID');
    let lease1 = extractLeaseToken(act1);

    const act2 = await clientApi.activate({
      product: prod.slug,
      licenseKey: lic.key,
      fingerprint: fp,
      components: comps,
      instanceId: 'inst-2',
    });
    assert.strictEqual(act2.status, 200, `inst-2 activate failed: ${act2.text}`);
    assert.strictEqual(act2.json?.valid, true);
    assert.strictEqual(act2.json?.code, 'VALID');
    let lease2 = extractLeaseToken(act2);

    const act3 = await clientApi.activate({
      product: prod.slug,
      licenseKey: lic.key,
      fingerprint: fp,
      components: comps,
      instanceId: 'inst-3',
    });
    assert.strictEqual(act3.status, 409, `Expected 409 TOO_MANY_PROCESSES for 3rd instance: ${act3.text}`);
    assert.strictEqual(act3.json?.valid, false);
    assert.strictEqual(act3.json?.code, 'TOO_MANY_PROCESSES');

    // Phase 1: Keep inst-2 continuously alive (<600ms heartbeat interval << 2000ms TTL)
    // while inst-1 ages strictly past lease_ttl_seconds: 2 without any heartbeat.
    const keepaliveUntil = Date.now() + 2500;
    while (Date.now() < keepaliveUntil) {
      await sleep(500);
      const hb2 = await clientApi.heartbeat({ leaseToken: lease2 });
      assert.strictEqual(hb2.status, 200, `inst-2 keepalive heartbeat failed during TTL wait: ${hb2.text}`);
      assert.strictEqual(hb2.json?.valid, true);
      const rotated2 = hb2.json?.data?.leaseToken ?? hb2.json?.data?.lease_token;
      if (typeof rotated2 === 'string' && rotated2.length >= 16) lease2 = rotated2;
    }

    // Phase 2: Poll until reaper marks inst-1 dead (403 HEARTBEAT_DEAD) while keeping inst-2 alive.
    let deadObserved = false;
    const deadline = Date.now() + 25_000;
    while (Date.now() < deadline) {
      const hb2 = await clientApi.heartbeat({ leaseToken: lease2 });
      assert.strictEqual(hb2.status, 200, `inst-2 keepalive heartbeat failed during reaper poll: ${hb2.text}`);
      assert.strictEqual(hb2.json?.valid, true);
      const rotated2 = hb2.json?.data?.leaseToken ?? hb2.json?.data?.lease_token;
      if (typeof rotated2 === 'string' && rotated2.length >= 16) lease2 = rotated2;

      const checkDead = await clientApi.validate({
        product: prod.slug,
        licenseKey: lic.key,
        fingerprint: fp,
        components: comps,
        instanceId: 'inst-1',
        leaseToken: lease1,
      });
      if (checkDead.status === 403 && checkDead.json?.code === 'HEARTBEAT_DEAD') {
        assert.strictEqual(checkDead.json?.valid, false);
        deadObserved = true;
        break;
      }
      await sleep(500);
    }
    assert.strictEqual(deadObserved, true, 'Expected inst-1 to transition to 403 HEARTBEAT_DEAD under KEEP_DEAD');

    const stillBlocked = await clientApi.activate({
      product: prod.slug,
      licenseKey: lic.key,
      fingerprint: fp,
      components: comps,
      instanceId: 'inst-3',
    });
    assert.strictEqual(
      stillBlocked.status,
      409,
      `KEEP_DEAD must keep dead seat occupied rather than freeing it: ${stillBlocked.text}`,
    );
    assert.strictEqual(stillBlocked.json?.code, 'TOO_MANY_PROCESSES');

    const reviveRes = await clientApi.heartbeat({ leaseToken: lease1 });
    assert.strictEqual(
      reviveRes.status,
      200,
      `1_MINUTE_REVIVE heartbeat failed inside resurrection window: ${reviveRes.text}`,
    );
    assert.strictEqual(reviveRes.json?.valid, true);
    assert.strictEqual(reviveRes.json?.code, 'VALID');
    const revivedExpiry =
      reviveRes.json?.data?.expiresAt ??
      reviveRes.json?.data?.expires_at ??
      reviveRes.json?.data?.leaseExpiresAt ??
      reviveRes.json?.data?.lease_expires_at;
    assert.ok(revivedExpiry !== null && revivedExpiry !== undefined, `Revived heartbeat must return renewed expiresAt: ${reviveRes.text}`);
    const rotated1 = reviveRes.json?.data?.leaseToken ?? reviveRes.json?.data?.lease_token;
    if (typeof rotated1 === 'string' && rotated1.length >= 16) lease1 = rotated1;

    const postReviveVal = await clientApi.validate({
      product: prod.slug,
      licenseKey: lic.key,
      fingerprint: fp,
      components: comps,
      instanceId: 'inst-1',
      leaseToken: lease1,
    });
    assert.strictEqual(postReviveVal.status, 200, `Post-revive validate failed: ${postReviveVal.text}`);
    assert.strictEqual(postReviveVal.json?.valid, true);
    assert.strictEqual(postReviveVal.json?.code, 'VALID');
  } finally {
    await srv.stop();
  }
});

test('T3-04: Kill-switch toggle + RevocationBus synchronous LRU cache eviction + live TLS 1.3 SESSION_REVOKED + signed CRL epoch bump', async () => {
  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  const jwks = await clientApi.fetchJwks(true);

  const prod = await admin.createProduct({ slug: uid('t304-prod') });
  const pol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 2,
    allow_offline: true,
    lease_ttl_seconds: 120,
  });

  const lic1 = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));
  const lic2 = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

  const crlRes0 = await rawRequest(env.baseUrl, 'GET', `/api/v1/products/${encodeURIComponent(prod.slug)}/crl`);
  const crl0 = verifySignedCrl(crlRes0, jwks);
  assert.strictEqual(crl0.revokedIds.includes(lic1.id), false, 'Fresh license must not be in initial CRL');

  for (let i = 0; i < 5; i += 1) {
    const warm = await clientApi.validate({ product: prod.slug, licenseKey: lic1.key });
    assert.strictEqual(warm.status, 200, `Cache warm ${i} failed: ${warm.text}`);
    assert.strictEqual(warm.json?.valid, true);
    assert.strictEqual(warm.json?.code, 'VALID');
  }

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

    const authFrame = await tlsClient.auth({
      product: prod.slug,
      licenseKey: lic1.key,
      fingerprint: makeFingerprint(uid('t304-tls')),
    });
    assertTlsAuthSucceeded(authFrame, tlsClient, 'T3-04 TLS auth');

    const revokedPromise = tlsClient.waitForRevoked(2000);
    // Guard against ERR_UNHANDLED_REJECTION if admin mutation fails before `await revokedPromise`
    // (does NOT suppress rejection on `await revokedPromise` below).
    revokedPromise.catch(() => {});
    const tBefore = performance.now();
    const ksOn = await admin.post(`/api/v1/admin/products/${encodeURIComponent(prod.id)}/kill-switch`, {
      enabled: true,
      message: 'Emergency halt',
    });
    const tAfterAdmin = performance.now();
    assert.strictEqual(ksOn.status, 200, `Kill-switch ON failed: ${ksOn.text}`);

    const revokedFrame = await revokedPromise;
    const tRevoked = performance.now();
    const postCommitMs = Math.max(0, tRevoked - tAfterAdmin);
    const totalMs = tRevoked - tBefore;
    assert.strictEqual(revokedFrame.type, 'SESSION_REVOKED');
    assert.ok(
      postCommitMs < 200,
      `Live TLS SESSION_REVOKED exceeded 200ms post-commit budget (postCommit=${postCommitMs.toFixed(1)}ms, total=${totalMs.toFixed(1)}ms)`,
    );
    await assert.rejects(
      () => tlsClient.nextFrame(1500),
      (err) => err instanceof Error && !/timed?\s*out/i.test(err.message),
      'Server MUST close TLS socket promptly after SESSION_REVOKED',
    );

    const immediateVal = await clientApi.validate({ product: prod.slug, licenseKey: lic1.key });
    assert.strictEqual(immediateVal.status, 503, `Expected 503 KILL_SWITCH_ACTIVE immediately: ${immediateVal.text}`);
    assert.strictEqual(immediateVal.json?.valid, false);
    assert.strictEqual(immediateVal.json?.code, 'KILL_SWITCH_ACTIVE');
  } finally {
    await tlsClient.close();
  }

  const ksOff = await admin.post(`/api/v1/admin/products/${encodeURIComponent(prod.id)}/kill-switch`, {
    enabled: false,
  });
  assert.strictEqual(ksOff.status, 200, `Kill-switch OFF failed: ${ksOff.text}`);

  const val2 = await clientApi.validate({ product: prod.slug, licenseKey: lic2.key });
  assert.strictEqual(val2.status, 200, `lic2 should validate after kill-switch OFF: ${val2.text}`);
  assert.strictEqual(val2.json?.valid, true);

  const revokeRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic1.id)}/revoke`, {
    reason: 'T3-04 CRL revocation',
  });
  assert.strictEqual(revokeRes.status, 200, `Revoke lic1 failed: ${revokeRes.text}`);

  const crlRes1 = await rawRequest(env.baseUrl, 'GET', `/api/v1/products/${encodeURIComponent(prod.slug)}/crl`);
  const crl1 = verifySignedCrl(crlRes1, jwks);
  assert.ok(crl1.epoch > crl0.epoch, `Expected CRL epoch bump (${crl1.epoch} > ${crl0.epoch})`);
  assert.strictEqual(crl1.revokedIds.includes(lic1.id), true, 'Revoked license ID missing from signed CRL');
});

test('T3-05: File vault artifact requiring entitlement + per-license entitlement expiry + scoped secret runtime variable gating', async () => {
  const env = getTestEnv();
  const admin = await createLoggedInAdmin(env.baseUrl, env.admin);
  const clientApi = new ClientApi(env.baseUrl);
  await clientApi.fetchJwks(true);

  const prod = await admin.createProduct({ slug: uid('t305-prod') });
  const ent = await admin.createEntitlement(prod.id, { slug: 'vault.pro', name: 'Vault Pro' });
  const pol = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 86400,
    max_machines: 2,
  });

  const licFree = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));
  const licPro = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));

  const grantRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(licPro.id)}/entitlements`, {
    entitlement_id: ent.id,
    expires_at: new Date(Date.now() + 3_600_000).toISOString(),
  });
  assert.ok(grantRes.status === 200 || grantRes.status === 201, `Grant entitlement failed: ${grantRes.text}`);

  const varSecretRes = await admin.post('/api/v1/admin/variables', {
    product_id: prod.id,
    scope: 'product',
    scope_id: prod.id,
    var_key: 'PRO_TOKEN',
    var_value: 'secret-pro-987',
    is_secret: true,
    required_entitlement: 'vault.pro',
  });
  assert.ok(varSecretRes.status === 200 || varSecretRes.status === 201, `Create secret var failed: ${varSecretRes.text}`);

  const varPublicRes = await admin.post('/api/v1/admin/variables', {
    product_id: prod.id,
    scope: 'product',
    scope_id: prod.id,
    var_key: 'PUBLIC_MODE',
    var_value: 'enabled',
    is_secret: false,
  });
  assert.ok(varPublicRes.status === 200 || varPublicRes.status === 201, `Create public var failed: ${varPublicRes.text}`);

  const artifactText = `T3-05 vault pro artifact payload ${uid('payload')}\n`.repeat(120);
  const artifactBuf = Buffer.from(artifactText, 'utf8');
  const expectedSha256 = createHash('sha256').update(artifactBuf).digest('hex');

  const uploadRes = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: {
      product_id: prod.id,
      fileid: 'pro-vault-doc',
      version: '1.0.0',
      description: 'Entitlement gated artifact',
      required_entitlement: 'vault.pro',
    },
    filename: 'vault-pro.txt',
    content: artifactBuf,
    contentType: 'text/plain',
  });
  assert.ok(uploadRes.status === 200 || uploadRes.status === 201, `Vault upload failed: ${uploadRes.text}`);

  const actFree = await clientApi.activate({
    product: prod.slug,
    licenseKey: licFree.key,
    fingerprint: makeFingerprint(uid('t305-free')),
  });
  assert.strictEqual(actFree.status, 200, `licFree activate failed: ${actFree.text}`);
  const leaseFree = extractLeaseToken(actFree);

  const freeVarsAll = await clientApi.variables({ leaseToken: leaseFree });
  assert.strictEqual(freeVarsAll.status, 200, `licFree variables fetch failed: ${freeVarsAll.text}`);
  assert.strictEqual(freeVarsAll.text.includes('secret-pro-987'), false, 'Unentitled license leaked PRO_TOKEN secret');
  const freeMap = extractVariablesMap(freeVarsAll);
  assert.strictEqual(freeMap.PUBLIC_MODE, 'enabled', `PUBLIC_MODE must be visible to licFree: ${freeVarsAll.text}`);
  assert.strictEqual(freeMap.PRO_TOKEN, undefined, 'PRO_TOKEN must be omitted for licFree');

  const freeVarGated = await clientApi.variables({ leaseToken: leaseFree, keys: ['PRO_TOKEN'] });
  assert.strictEqual(freeVarGated.text.includes('secret-pro-987'), false, 'Unentitled keyed fetch leaked PRO_TOKEN');
  if (freeVarGated.status !== 200) {
    assert.strictEqual(freeVarGated.status, 403, `Expected 403 ENTITLEMENT_MISSING for licFree: ${freeVarGated.text}`);
    assert.strictEqual(freeVarGated.json?.code, 'ENTITLEMENT_MISSING');
  } else {
    assert.strictEqual(extractVariablesMap(freeVarGated).PRO_TOKEN, undefined);
  }

  const freeTicket = await clientApi.downloadTicket('pro-vault-doc', { leaseToken: leaseFree });
  assert.strictEqual(freeTicket.status, 403, `licFree must be denied gated file ticket: ${freeTicket.text}`);
  assert.strictEqual(freeTicket.json?.valid, false);
  assert.strictEqual(freeTicket.json?.code, 'ENTITLEMENT_MISSING');

  const actPro = await clientApi.activate({
    product: prod.slug,
    licenseKey: licPro.key,
    fingerprint: makeFingerprint(uid('t305-pro')),
  });
  assert.strictEqual(actPro.status, 200, `licPro activate failed: ${actPro.text}`);
  const leasePro = extractLeaseToken(actPro);

  const proVarsPlain = await clientApi.variables({
    leaseToken: leasePro,
    keys: ['PRO_TOKEN', 'PUBLIC_MODE'],
  });
  assert.strictEqual(proVarsPlain.status, 200, `licPro variables fetch failed: ${proVarsPlain.text}`);
  const proMap = extractVariablesMap(proVarsPlain);
  assert.strictEqual(proMap.PRO_TOKEN, 'secret-pro-987', `PRO_TOKEN mismatch: ${proVarsPlain.text}`);
  assert.strictEqual(proMap.PUBLIC_MODE, 'enabled', `PUBLIC_MODE mismatch: ${proVarsPlain.text}`);

  const { publicKey: x25519Pub, privateKey: x25519Priv } = generateKeyPairSync('x25519');
  const spkiDer = x25519Pub.export({ type: 'spki', format: 'der' });
  const rawX25519Pub = spkiDer.subarray(spkiDer.length - 32).toString('base64url');
  const proVarsWrapped = await clientApi.variables({
    leaseToken: leasePro,
    keys: ['PRO_TOKEN'],
    clientX25519Pub: rawX25519Pub,
  });
  assert.strictEqual(proVarsWrapped.status, 200, `licPro X25519 variables fetch failed: ${proVarsWrapped.text}`);
  assert.strictEqual(proVarsWrapped.json?.valid, true);
  assert.strictEqual(proVarsWrapped.json?.code, 'VALID');
  assert.ok(
    typeof proVarsWrapped.verified?.kid === 'string' && proVarsWrapped.verified.kid.length > 0,
    'X25519 variables response must be Ed25519 verified with valid kid',
  );
  assert.strictEqual(
    proVarsWrapped.text.includes('secret-pro-987'),
    false,
    'X25519-wrapped variables response MUST NOT expose plaintext secret-pro-987 on the wire',
  );
  const unwrappedProVars = decryptX25519WrappedVariables(proVarsWrapped, x25519Priv);
  assert.strictEqual(
    unwrappedProVars.PRO_TOKEN,
    'secret-pro-987',
    `Decrypted X25519+HKDF+AES-256-GCM PRO_TOKEN mismatch: ${JSON.stringify(unwrappedProVars)}`,
  );

  const proTicketRes = await clientApi.downloadTicket('pro-vault-doc', { leaseToken: leasePro });
  assert.strictEqual(proTicketRes.status, 200, `licPro file ticket failed: ${proTicketRes.text}`);
  const ticket = proTicketRes.json?.data?.ticket ?? proTicketRes.json?.ticket;
  assert.ok(typeof ticket === 'string' && ticket.length >= 12, `Missing download ticket: ${proTicketRes.text}`);

  const dlRes = await clientApi.downloadFile('pro-vault-doc', ticket);
  assert.strictEqual(dlRes.status, 200, `licPro artifact download failed: ${dlRes.status}`);
  assert.strictEqual(Buffer.compare(dlRes.rawBody, artifactBuf), 0, 'Downloaded artifact bytes differ from uploaded plaintext');
  const contentSha = dlRes.headers.get('x-content-sha256');
  assert.strictEqual(contentSha?.toLowerCase(), expectedSha256, `X-Content-SHA256 mismatch: ${contentSha}`);

  const expireRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(licPro.id)}/entitlements`, {
    entitlement_id: ent.id,
    expires_at: new Date(Date.now() - 60_000).toISOString(),
  });
  assert.ok(expireRes.status === 200 || expireRes.status === 201, `Expire entitlement override failed: ${expireRes.text}`);

  const expiredVarRes = await clientApi.variables({ leaseToken: leasePro, keys: ['PRO_TOKEN'] });
  assert.strictEqual(expiredVarRes.text.includes('secret-pro-987'), false, 'Expired entitlement must not return PRO_TOKEN');
  if (expiredVarRes.status !== 200) {
    assert.strictEqual(expiredVarRes.status, 403, `Expected 403 ENTITLEMENT_MISSING after entitlement expiry: ${expiredVarRes.text}`);
    assert.strictEqual(expiredVarRes.json?.code, 'ENTITLEMENT_MISSING');
  } else {
    assert.strictEqual(extractVariablesMap(expiredVarRes).PRO_TOKEN, undefined);
  }

  const expiredTicketRes = await clientApi.downloadTicket('pro-vault-doc', { leaseToken: leasePro });
  assert.strictEqual(expiredTicketRes.status, 403, `Expected 403 ENTITLEMENT_MISSING on file ticket after expiry: ${expiredTicketRes.text}`);
  assert.strictEqual(expiredTicketRes.json?.valid, false);
  assert.strictEqual(expiredTicketRes.json?.code, 'ENTITLEMENT_MISSING');
});

test('T3-06: Metered license incrementUsage + Server RPC /api/v1/licenses/validate + Standard Webhook quota.exceeded delivery', async () => {
  const rx = await startWebhookReceiver({ port: 0 });
  let srv;
  try {
    srv = await spawnIsolatedServer({ prefix: 'sls-t306-', webhookAllowPort: rx.port });
    const admin = await createLoggedInAdmin(srv.env.baseUrl, srv.env.admin);
    const clientApi = new ClientApi(srv.env.baseUrl);
    await clientApi.fetchJwks(true);

    const prod = await admin.createProduct({ slug: uid('t306-prod') });
    const pol = await admin.createPolicy(prod.id, {
      model: 'METERED',
      duration_seconds: 86400,
      max_uses: 3,
    });
    const lic = extractLicense(await admin.createLicense({ product_id: prod.id, policy_id: pol.id }));
    const apiKey = extractApiKey(
      await admin.createApiKey({
        name: uid('t306-ak'),
        scopes: ['licenses:verify'],
        product_ids: [prod.id],
      }),
    );

    const whCreateRes = await admin.post('/api/v1/admin/webhooks', {
      name: uid('t306-wh'),
      product_id: prod.id,
      mode: 'outbound_event',
      url: `${rx.url}/hook`,
      events: ['quota.exceeded'],
      is_active: true,
    });
    assert.ok(whCreateRes.status === 200 || whCreateRes.status === 201, `Webhook creation failed: ${whCreateRes.text}`);
    const wh = extractWebhook(whCreateRes.json?.data ?? whCreateRes.json);

    const v1 = await clientApi.validate({
      product: prod.slug,
      licenseKey: lic.key,
      incrementUsage: 2,
    });
    assert.strictEqual(v1.status, 200, `Metered incrementUsage=2 failed: ${v1.text}`);
    assert.strictEqual(v1.json?.valid, true);
    assert.strictEqual(v1.json?.code, 'VALID');
    const u1 = extractUsage(v1);
    assert.strictEqual(u1.uses, 2, `Expected uses===2 after +2: ${v1.text}`);
    assert.strictEqual(u1.remaining, 1, `Expected remaining===1 after +2: ${v1.text}`);

    const vOverflow = await clientApi.validate({
      product: prod.slug,
      licenseKey: lic.key,
      incrementUsage: 2,
    });
    assert.strictEqual(vOverflow.status, 400, `Expected 400 QUOTA_EXCEEDED on overflow: ${vOverflow.text}`);
    assert.strictEqual(vOverflow.json?.valid, false);
    assert.strictEqual(vOverflow.json?.code, 'QUOTA_EXCEEDED');

    const checkAfterOverflow = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
    assert.strictEqual(checkAfterOverflow.status, 200);
    assert.strictEqual((checkAfterOverflow.json?.data ?? checkAfterOverflow.json).uses, 2, 'Overflow must deduct 0 uses');

    const delivered = await rx.waitForDelivery(
      (entry) => entry.url.startsWith('/hook') && extractWebhookEventName(entry) === 'quota.exceeded',
      10_000,
    );
    const sigVerdict = verifyStandardWebhook({
      secret: wh.secret,
      id: delivered.headers['webhook-id'],
      timestamp: delivered.headers['webhook-timestamp'],
      signatureHeader: delivered.headers['webhook-signature'],
      rawBody: delivered.rawBody,
    });
    assert.strictEqual(sigVerdict.valid, true, 'quota.exceeded Standard Webhook HMAC signature invalid');
    assert.strictEqual(sigVerdict.matchedCount, 1, 'Expected exactly 1 matching webhook signature');

    const rpcOverflow = await clientApi.rpcPost('validate', apiKey.secret, {
      product: prod.slug,
      licenseKey: lic.key,
      incrementUsage: 5,
    });
    assert.strictEqual(rpcOverflow.status, 200, `Server RPC must return HTTP 200 on verdict: ${rpcOverflow.text}`);
    assert.strictEqual(rpcOverflow.json?.valid, false);
    assert.strictEqual(rpcOverflow.json?.code, 'QUOTA_EXCEEDED');

    const checkAfterRpc = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}`);
    assert.strictEqual(checkAfterRpc.status, 200);
    assert.strictEqual((checkAfterRpc.json?.data ?? checkAfterRpc.json).uses, 2, 'RPC overflow must deduct 0 uses');

    const vFinal = await clientApi.validate({
      product: prod.slug,
      licenseKey: lic.key,
      incrementUsage: 1,
    });
    assert.strictEqual(vFinal.status, 200, `Final incrementUsage=1 failed: ${vFinal.text}`);
    assert.strictEqual(vFinal.json?.valid, true);
    assert.strictEqual(extractUsage(vFinal).uses, 3, `Expected uses===3 after final +1: ${vFinal.text}`);

    const deliveredMsgId = delivered.headers['webhook-id'];
    let matchedDelivery = null;
    let lastDelivText = '';
    const delivDeadline = Date.now() + 8000;
    while (Date.now() < delivDeadline) {
      const delivRes = await admin.get(`/api/v1/admin/webhooks/${encodeURIComponent(wh.id)}/deliveries`);
      assert.strictEqual(delivRes.status, 200, `Webhook deliveries list failed: ${delivRes.text}`);
      lastDelivText = delivRes.text;
      const deliveries = extractDeliveries(delivRes);
      matchedDelivery = deliveries.find(
        (d) =>
          (d.event_type ?? d.eventType) === 'quota.exceeded' &&
          d.status === 'delivered' &&
          (d.http_status ?? d.httpStatus) === 200 &&
          (!deliveredMsgId || (d.message_id ?? d.messageId) === deliveredMsgId),
      );
      if (matchedDelivery) break;
      await sleep(250);
    }
    assert.ok(matchedDelivery, `Expected delivered quota.exceeded record in deliveries within 8s: ${lastDelivText}`);
  } finally {
    if (srv) await srv.stop();
    await rx.close();
  }
});
