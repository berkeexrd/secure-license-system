import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verify as cryptoVerify } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { getTestEnv, sleep } from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import {
  mutateKeyTypo,
  verifySignedResponse,
  parseLicenseSignatureHeader,
  makeNonCanonicalEd25519Signature,
  jwkToEd25519PublicKey,
} from '../lib/crypto.mjs';

function extractKey(lic) {
  const key = lic?.licenseKey ?? lic?.license_key ?? lic?.key;
  assert.ok(typeof key === 'string' && key.length > 8, `Expected license key string, got: ${JSON.stringify(lic)}`);
  return key;
}

function extractExpiresAt(lic) {
  return lic?.expires_at ?? lic?.expiresAt ?? null;
}

async function createAuthedClients(baseUrlOverride = null, adminCreds = null) {
  const env = getTestEnv();
  const baseUrl = baseUrlOverride || env.baseUrl;
  const creds = adminCreds || env.admin;
  const admin = new AdminClient(baseUrl);
  const loginRes = await admin.login(creds.username, creds.password);
  assert.strictEqual(loginRes.status, 200, `Admin login failed: ${loginRes.text}`);
  const client = new ClientApi(baseUrl);
  return { env, admin, client };
}

function rebuildSignatureHeader(parsed, overrides = {}) {
  const merged = { ...parsed, ...overrides };
  return `keyid="${merged.keyid}", algorithm="${merged.algorithm}", headers="${merged.headers}", signature="${merged.signature}"`;
}

test('T2-F03-01: Crockford Base32 typo (check-digit failure) and illegal key format rejected pre-DB with 400 KEY_FORMAT_INVALID', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const typoKey = mutateKeyTypo(key);
  assert.notStrictEqual(typoKey, key);

  const badKeys = [
    typoKey,
    'BADKEY!@#',
    `${prod.key_prefix}-UUUUU-UUUUU-UUUUU-UUUUU-UU`,
    'SHORT',
  ];

  for (const badKey of badKeys) {
    const res = await client.validate({ product: prod.slug, licenseKey: badKey });
    assert.ok(res.verified && res.verified.kid, `KEY_FORMAT_INVALID (${badKey}) must be Ed25519-signed`);
    assert.strictEqual(res.status, 400, `Expected 400 for "${badKey}", got ${res.status}: ${res.text}`);
    assert.strictEqual(res.json?.valid, false);
    assert.strictEqual(res.json?.code, 'KEY_FORMAT_INVALID');
  }
});

test('T2-F03-02: Suspend yields 403 SUSPENDED and revoke is irreversible (403 REVOKED, reinstate returns 409)', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  // Suspend -> 403 SUSPENDED
  const suspRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/suspend`, { reason: 'billing hold' });
  assert.strictEqual(suspRes.status, 200);

  const valSusp = await client.validate({ product: prod.slug, licenseKey: key });
  assert.ok(valSusp.verified && valSusp.verified.kid);
  assert.strictEqual(valSusp.status, 403);
  assert.strictEqual(valSusp.json?.valid, false);
  assert.strictEqual(valSusp.json?.code, 'SUSPENDED');

  // Revoke -> 403 REVOKED
  const revRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/revoke`, { reason: 'chargeback fraud' });
  assert.strictEqual(revRes.status, 200);

  const valRev = await client.validate({ product: prod.slug, licenseKey: key });
  assert.ok(valRev.verified && valRev.verified.kid);
  assert.strictEqual(valRev.status, 403);
  assert.strictEqual(valRev.json?.valid, false);
  assert.strictEqual(valRev.json?.code, 'REVOKED');

  // Reinstate on revoked license MUST fail with 409 and remain revoked.
  const reinstateRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/reinstate`, { reason: 'attempt undo revoke' });
  assert.strictEqual(reinstateRes.status, 409, `Expected 409 reinstating revoked license, got ${reinstateRes.status}: ${reinstateRes.text}`);
  assert.strictEqual(reinstateRes.json?.success, false);

  const getLic = await admin.get(`/api/v1/admin/licenses/${lic.id}`);
  assert.strictEqual(getLic.status, 200);
  assert.strictEqual(getLic.json?.data?.status, 'revoked');

  const valStillRev = await client.validate({ product: prod.slug, licenseKey: key });
  assert.strictEqual(valStillRev.status, 403);
  assert.strictEqual(valStillRev.json?.code, 'REVOKED');
});

test('T2-F03-03: Ban returns 403 BANNED and unban restores 200 VALID', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const banRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/ban`, { reason: 'tos abuse' });
  assert.strictEqual(banRes.status, 200);

  const valBan = await client.validate({ product: prod.slug, licenseKey: key });
  assert.ok(valBan.verified && valBan.verified.kid);
  assert.strictEqual(valBan.status, 403);
  assert.strictEqual(valBan.json?.valid, false);
  assert.strictEqual(valBan.json?.code, 'BANNED');

  const unbanRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/unban`, { reason: 'appeal approved' });
  assert.strictEqual(unbanRes.status, 200);

  const valOk = await client.validate({ product: prod.slug, licenseKey: key });
  assert.ok(valOk.verified && valOk.verified.kid);
  assert.strictEqual(valOk.status, 200);
  assert.strictEqual(valOk.json?.valid, true);
  assert.strictEqual(valOk.json?.code, 'VALID');
});

test('T2-F03-04: Freeze returns 403 FROZEN and unfreeze shifts expires_at forward to preserve remaining time', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 3600,
    expiration_basis: 'FROM_CREATION',
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const beforeGet = await admin.get(`/api/v1/admin/licenses/${lic.id}`);
  assert.strictEqual(beforeGet.status, 200);
  const beforeExpMs = Date.parse(String(extractExpiresAt(beforeGet.json?.data)));
  assert.ok(Number.isFinite(beforeExpMs), 'Expected finite initial expires_at');

  const freezeRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/freeze`, { reason: 'vacation pause' });
  assert.strictEqual(freezeRes.status, 200);

  const valFrozen = await client.validate({ product: prod.slug, licenseKey: key });
  assert.ok(valFrozen.verified && valFrozen.verified.kid);
  assert.strictEqual(valFrozen.status, 403);
  assert.strictEqual(valFrozen.json?.valid, false);
  assert.strictEqual(valFrozen.json?.code, 'FROZEN');

  await sleep(2200);

  const unfreezeRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/unfreeze`, { reason: 'resume subscription' });
  assert.strictEqual(unfreezeRes.status, 200);

  const valRestored = await client.validate({ product: prod.slug, licenseKey: key });
  assert.ok(valRestored.verified && valRestored.verified.kid);
  assert.strictEqual(valRestored.status, 200);
  assert.strictEqual(valRestored.json?.valid, true);
  assert.strictEqual(valRestored.json?.code, 'VALID');

  const afterGet = await admin.get(`/api/v1/admin/licenses/${lic.id}`);
  const afterExpMs = Date.parse(String(extractExpiresAt(afterGet.json?.data)));
  assert.ok(
    afterExpMs >= beforeExpMs + 1000,
    `Expected unfreeze to preserve remaining duration (before=${beforeExpMs}, after=${afterExpMs})`,
  );
});

test('T2-F03-05: Bulk license generation rejects count > 1000, 0, and negative counts with 400 and creates zero rows', async () => {
  const { admin } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });

  for (const badCount of [1001, 0, -5]) {
    const res = await admin.post('/api/v1/admin/licenses/bulk', {
      product_id: prod.id,
      policy_id: pol.id,
      count: badCount,
    });
    assert.strictEqual(res.status, 400, `Expected 400 for bulk count=${badCount}, got ${res.status}: ${res.text}`);
    assert.strictEqual(res.json?.success, false);
  }

  const listRes = await admin.get('/api/v1/admin/licenses', { query: { product_id: prod.id } });
  assert.strictEqual(listRes.status, 200);
  const rows = Array.isArray(listRes.json?.data) ? listRes.json.data : listRes.json?.data?.items ?? [];
  assert.strictEqual(rows.length, 0, 'Rejected bulk generations must not create any licenses');
});

test('T2-F03-06: Plaintext license key is NEVER persisted in SQLite DB (only HMAC hash, prefix, and last4)', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);
  const strippedKey = key.replace(/-/g, '').toUpperCase();

  // Exercise validate & suspend so license_history, validation_logs, and audit_logs also receive entries.
  const valRes = await client.validate({ product: prod.slug, licenseKey: key });
  assert.strictEqual(valRes.status, 200);
  const suspRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/suspend`, { reason: 'db plaintext audit' });
  assert.strictEqual(suspRes.status, 200, `Suspend failed: ${suspRes.text}`);

  // Poll SQLite up to 3s until async validation_logs batch writer flushes >= 1 row for lic.id.
  let row = null;
  let historyRows = [];
  let validationRows = [];
  let audits = [];
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    const db = new DatabaseSync(env.dbPath, { readOnly: true });
    try {
      db.exec('PRAGMA busy_timeout = 5000;');
      row = db.prepare('SELECT * FROM licenses WHERE id = ?').get(lic.id);
      historyRows = db.prepare('SELECT * FROM license_history WHERE license_id = ?').all(lic.id);
      validationRows = db.prepare('SELECT * FROM validation_logs WHERE license_id = ?').all(lic.id);
      audits = db.prepare('SELECT * FROM audit_logs WHERE resource_id = ?').all(lic.id);
    } finally {
      db.close();
    }
    if (validationRows.length >= 1 && historyRows.length >= 1 && audits.length >= 1) break;
    await sleep(150);
  }

  assert.ok(row, 'License row must exist in SQLite');
  assert.match(String(row.key_hash), /^[0-9a-f]{64}$/i, 'key_hash must be 64-char hex HMAC-SHA256');
  assert.strictEqual(String(row.key_prefix).toUpperCase(), String(prod.key_prefix).toUpperCase());
  assert.strictEqual(String(row.key_last4).toUpperCase(), strippedKey.slice(-4));

  const rowDump = JSON.stringify(row).toUpperCase();
  assert.ok(!rowDump.includes(key.toUpperCase()), 'licenses row MUST NOT contain plaintext license key');
  assert.ok(!rowDump.includes(strippedKey), 'licenses row MUST NOT contain unhyphenated plaintext license key');

  assert.ok(historyRows.length >= 1, `Expected >= 1 license_history row for license ${lic.id} before plaintext audit`);
  assert.ok(validationRows.length >= 1, `Expected >= 1 validation_logs row for license ${lic.id} before plaintext audit`);
  assert.ok(audits.length >= 1, `Expected >= 1 audit_logs row for license ${lic.id} before plaintext audit`);

  for (const [table, entries] of [
    ['license_history', historyRows],
    ['validation_logs', validationRows],
    ['audit_logs', audits],
  ]) {
    const dump = JSON.stringify(entries).toUpperCase();
    assert.ok(!dump.includes(key.toUpperCase()), `${table} MUST NOT contain plaintext license key`);
    assert.ok(!dump.includes(strippedKey), `${table} MUST NOT contain unhyphenated plaintext key`);
  }
});

test('T2-F04-01: Tampered HTTP response body fails Digest header verification', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const res = await client.validate({ product: prod.slug, licenseKey: key });
  assert.strictEqual(res.status, 200);
  const jwks = await client.fetchJwks();
  const hdrs = Object.fromEntries(res.headers.entries());

  const tampered = Buffer.from(res.rawBody);
  const idx = tampered.indexOf(Buffer.from('VALID'));
  assert.ok(idx >= 0, 'Expected VALID in signed response rawBody');
  tampered[idx] = tampered[idx] ^ 0x01;

  assert.throws(
    () =>
      verifySignedResponse({
        method: 'POST',
        pathAndQuery: res.pathAndQuery,
        host: res.host,
        status: res.status,
        headers: hdrs,
        rawBody: tampered,
        expectedNonce: res.headers.get('x-response-nonce'),
        jwks,
      }),
    /Digest header mismatch/i,
  );
});

test('T2-F04-02: Tampered Ed25519 signature bytes fail verification', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const res = await client.validate({ product: prod.slug, licenseKey: key });
  assert.strictEqual(res.status, 200);
  const jwks = await client.fetchJwks();
  const hdrs = Object.fromEntries(res.headers.entries());
  const parsed = parseLicenseSignatureHeader(hdrs['x-license-signature']);

  const badSig = Buffer.from(res.verified.signatureBytes);
  badSig[0] ^= 0x01;
  hdrs['x-license-signature'] = rebuildSignatureHeader(parsed, { signature: badSig.toString('base64') });

  assert.throws(
    () =>
      verifySignedResponse({
        method: 'POST',
        pathAndQuery: res.pathAndQuery,
        host: res.host,
        status: res.status,
        headers: hdrs,
        rawBody: res.rawBody,
        expectedNonce: res.headers.get('x-response-nonce'),
        jwks,
      }),
    /Ed25519 signature verification failed/i,
  );
});

test('T2-F04-03: CVE-2026-33895 non-canonical Ed25519 scalar S + L is strictly rejected', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const res = await client.validate({ product: prod.slug, licenseKey: key });
  assert.strictEqual(res.status, 200);
  const jwks = await client.fetchJwks();
  const jwk = jwks.keys.find((k) => k.kid === res.verified.kid);
  assert.ok(jwk, 'Active signing JWK must exist in JWKS');
  const pubKey = jwkToEd25519PublicKey(jwk);

  // Confirm original canonical signature verifies via native node:crypto.
  const msgBytes = Buffer.from(res.verified.canonicalString, 'utf8');
  assert.strictEqual(cryptoVerify(null, msgBytes, pubKey, res.verified.signatureBytes), true);

  // Mutate S -> S + L (malleable non-canonical Ed25519 signature per CVE-2026-33895).
  const nonCanonicalSig = makeNonCanonicalEd25519Signature(res.verified.signatureBytes);
  assert.strictEqual(nonCanonicalSig.length, 64);
  assert.strictEqual(nonCanonicalSig.equals(res.verified.signatureBytes), false);

  // Direct native OpenSSL 3 / node:crypto verify MUST reject S + L.
  assert.strictEqual(
    cryptoVerify(null, msgBytes, pubKey, nonCanonicalSig),
    false,
    'node:crypto Ed25519 verify must reject non-canonical scalar S + L',
  );

  // Full response verifier MUST also reject S + L.
  const hdrs = Object.fromEntries(res.headers.entries());
  const parsed = parseLicenseSignatureHeader(hdrs['x-license-signature']);
  hdrs['x-license-signature'] = rebuildSignatureHeader(parsed, { signature: nonCanonicalSig.toString('base64') });

  assert.throws(
    () =>
      verifySignedResponse({
        method: 'POST',
        pathAndQuery: res.pathAndQuery,
        host: res.host,
        status: res.status,
        headers: hdrs,
        rawBody: res.rawBody,
        expectedNonce: res.headers.get('x-response-nonce'),
        jwks,
      }),
    /Ed25519 signature verification failed/i,
  );
});

test('T2-F04-04: Compromised signing key revocation removes kid from JWKS, bumps epoch, and invalidates old kid verification', async () => {
  const iso = await spawnIsolatedServer({ prefix: 'sls-t2-f04-' });
  try {
    const admin = new AdminClient(iso.env.baseUrl);
    assert.strictEqual((await admin.login(iso.env.admin.username, iso.env.admin.password)).status, 200);
    const client = new ClientApi(iso.env.baseUrl);

    const prod = await admin.createProduct();
    const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
    const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
    const key = extractKey(lic);

    const res1 = await client.validate({ product: prod.slug, licenseKey: key });
    assert.strictEqual(res1.status, 200);
    const kid1 = res1.verified.kid;
    assert.ok(kid1, 'Initial response must carry active kid');

    // Rotate to a new active signing key, then snapshot system epoch right before revoking kid1.
    const rotateRes = await admin.post('/api/v1/admin/signing-keys/rotate', { reason: 'scheduled rotation' });
    assert.ok(rotateRes.status === 200 || rotateRes.status === 201, `Rotate signing key failed: ${rotateRes.text}`);

    let epochBefore = 0;
    const dbBefore = new DatabaseSync(iso.env.dbPath, { readOnly: true });
    try {
      dbBefore.exec('PRAGMA busy_timeout = 5000;');
      const epRow = dbBefore.prepare("SELECT epoch FROM epochs WHERE scope = 'system'").get();
      epochBefore = Number(epRow?.epoch ?? 0);
    } finally {
      dbBefore.close();
    }

    const revokeRes = await admin.post(`/api/v1/admin/signing-keys/${encodeURIComponent(kid1)}/revoke`, {
      reason: 'key compromise simulation',
    });
    assert.strictEqual(revokeRes.status, 200, `Revoke signing key failed: ${revokeRes.text}`);

    const jwksAfter = await client.fetchJwks(true);
    const revokedEntry = jwksAfter.keys.find((k) => k.kid === kid1);
    assert.strictEqual(
      revokedEntry,
      undefined,
      `Revoked kid ${kid1} MUST be removed from /.well-known/jwks.json, found: ${JSON.stringify(revokedEntry)}`,
    );

    // New response MUST be signed with rotated kid2 !== kid1.
    const res2 = await client.validate({ product: prod.slug, licenseKey: key });
    assert.strictEqual(res2.status, 200);
    assert.ok(res2.verified && res2.verified.kid && res2.verified.kid !== kid1, 'New response must use rotated active kid');

    // Re-verifying old res1 against post-revocation JWKS MUST fail because kid1 is absent from JWKS.
    assert.throws(
      () =>
        verifySignedResponse({
          method: 'POST',
          pathAndQuery: res1.pathAndQuery,
          host: res1.host,
          status: res1.status,
          headers: Object.fromEntries(res1.headers.entries()),
          rawBody: res1.rawBody,
          expectedNonce: res1.headers.get('x-response-nonce'),
          jwks: jwksAfter,
        }),
      /not found in JWKS/i,
    );

    // Confirm system epoch bumped on signing key revocation.
    const dbAfter = new DatabaseSync(iso.env.dbPath, { readOnly: true });
    try {
      dbAfter.exec('PRAGMA busy_timeout = 5000;');
      const epRow = dbAfter.prepare("SELECT epoch FROM epochs WHERE scope = 'system'").get();
      const epochAfter = Number(epRow?.epoch ?? 0);
      assert.ok(epochAfter > epochBefore, `Expected system epoch bump on key revoke (before=${epochBefore}, after=${epochAfter})`);
    } finally {
      dbAfter.close();
    }
  } finally {
    await iso.stop();
  }
});

test('T2-F04-05: Algorithm confusion (none/hs256/rsa-sha256) and covered headers tampering are rejected', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL' });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const res = await client.validate({ product: prod.slug, licenseKey: key });
  assert.strictEqual(res.status, 200);
  const jwks = await client.fetchJwks();
  const baseHeaders = Object.fromEntries(res.headers.entries());
  const parsed = parseLicenseSignatureHeader(baseHeaders['x-license-signature']);

  for (const badAlg of ['none', 'hs256', 'rsa-sha256', 'Ed25519']) {
    const hdrs = {
      ...baseHeaders,
      'x-license-signature': rebuildSignatureHeader(parsed, { algorithm: badAlg }),
    };
    assert.throws(
      () =>
        verifySignedResponse({
          method: 'POST',
          pathAndQuery: res.pathAndQuery,
          host: res.host,
          status: res.status,
          headers: hdrs,
          rawBody: res.rawBody,
          expectedNonce: res.headers.get('x-response-nonce'),
          jwks,
        }),
      /Unsupported signature algorithm/i,
      `Expected algorithm="${badAlg}" to be rejected`,
    );
  }

  for (const badCovered of [
    '(request-target) host date x-server-time x-response-nonce',
    '(request-target) host date x-server-time digest',
    '(request-target) host',
  ]) {
    const hdrs = {
      ...baseHeaders,
      'x-license-signature': rebuildSignatureHeader(parsed, { headers: badCovered }),
    };
    assert.throws(
      () =>
        verifySignedResponse({
          method: 'POST',
          pathAndQuery: res.pathAndQuery,
          host: res.host,
          status: res.status,
          headers: hdrs,
          rawBody: res.rawBody,
          expectedNonce: res.headers.get('x-response-nonce'),
          jwks,
        }),
      /Unexpected covered headers list/i,
    );
  }
});

test('T2-F04-06: Ed25519 signing private key is AES-256-GCM encrypted at rest and never exposed via JWKS or Admin API', async () => {
  const { env, admin, client } = await createAuthedClients();

  const jwks = await client.fetchJwks(true);
  assert.ok(Array.isArray(jwks.keys) && jwks.keys.length >= 1);
  for (const jwk of jwks.keys) {
    assert.strictEqual(jwk.d, undefined, 'Public JWKS must never expose private JWK scalar "d"');
    assert.strictEqual(jwk.private_key, undefined);
    assert.strictEqual(jwk.private_key_enc, undefined);
  }

  const adminKeysRes = await admin.get('/api/v1/admin/signing-keys');
  assert.strictEqual(adminKeysRes.status, 200, `GET /admin/signing-keys failed: ${adminKeysRes.text}`);
  assert.ok(!adminKeysRes.text.includes('private_key_enc'), 'Admin signing-keys API must never expose private_key_enc');
  assert.ok(!adminKeysRes.text.includes('privateKeyEnc'), 'Admin signing-keys API must never expose privateKeyEnc');
  assert.ok(!adminKeysRes.text.includes('BEGIN PRIVATE KEY'), 'Admin signing-keys API must never expose PEM private key');
  const keysArr = Array.isArray(adminKeysRes.json?.data) ? adminKeysRes.json.data : adminKeysRes.json?.data?.items ?? [];
  assert.ok(keysArr.length >= 1);
  for (const k of keysArr) {
    assert.strictEqual(k.private_key_enc, undefined);
    assert.strictEqual(k.private_key, undefined);
    assert.strictEqual(k.d, undefined);
  }

  // Inspect SQLite signing_keys directly: private_key_enc must exist as ciphertext, never PEM/raw PKCS#8.
  const db = new DatabaseSync(env.dbPath, { readOnly: true });
  try {
    db.exec('PRAGMA busy_timeout = 5000;');
    const rows = db.prepare('SELECT kid, public_key_b64url, private_key_enc, status FROM signing_keys').all();
    assert.ok(rows.length >= 1, 'Expected at least one signing_keys row in SQLite');
    for (const row of rows) {
      const enc = String(row.private_key_enc ?? '');
      assert.ok(enc.length >= 32, 'private_key_enc must contain encrypted key envelope');
      assert.ok(!enc.includes('BEGIN PRIVATE KEY'), 'private_key_enc must not contain plaintext PEM');
      assert.ok(!enc.includes('MC4CAQAwBQYDK2VwBCIE'), 'private_key_enc must not contain raw base64 PKCS#8 Ed25519 key');
    }
  } finally {
    db.close();
  }
});
