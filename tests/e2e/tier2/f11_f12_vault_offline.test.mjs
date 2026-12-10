import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, verify as cryptoVerify } from 'node:crypto';
import { readdirSync, readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { getTestEnv, uid, makeFingerprint, sleep } from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import { AdminClient, ClientApi, rawRequest } from '../lib/http.mjs';
import {
  verifyAndDecryptOfflineCert,
  parseOfflineCertPem,
  jwkToEd25519PublicKey,
  canonicalJson,
  randomNonce,
} from '../lib/crypto.mjs';

function extractKey(lic) {
  const key = lic?.licenseKey ?? lic?.license_key ?? lic?.key;
  assert.ok(typeof key === 'string' && key.length > 8, `Expected license key string, got: ${JSON.stringify(lic)}`);
  return key;
}

function extractLeaseToken(res) {
  const token =
    res.json?.data?.leaseToken ??
    res.json?.data?.lease_token ??
    res.json?.data?.lease?.token ??
    res.json?.leaseToken;
  assert.ok(typeof token === 'string' && token.length >= 16, `Expected leaseToken, got: ${res.text}`);
  return token;
}

function extractPortalToken(res) {
  const token = res.json?.data?.portalToken ?? res.json?.data?.portal_token ?? res.json?.data?.token ?? res.json?.portalToken;
  assert.ok(typeof token === 'string' && token.length >= 16, `Expected portalToken, got: ${res.text}`);
  return token;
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

function listVaultFilesSafe(vaultDir) {
  if (!existsSync(vaultDir)) return [];
  return readdirSync(vaultDir).sort();
}

async function createAuthedClients() {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);
  const loginRes = await admin.login(env.admin.username, env.admin.password);
  assert.strictEqual(loginRes.status, 200, `Admin login failed: ${loginRes.text}`);
  const client = new ClientApi(env.baseUrl);
  return { env, admin, client };
}

test('T2-F11-01: Path traversal in upload filename/fileid and download/delete paths is rejected or strictly confined to VAULT_DIR', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 1, lease_ttl_seconds: 60 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const act = await client.activate({ product: prod.slug, licenseKey: extractKey(lic), fingerprint: makeFingerprint(`trav-${uid('f')}`) });
  assert.strictEqual(act.status, 200);
  const leaseToken = extractLeaseToken(act);

  const escapeTarget = path.resolve(env.vaultDir, '..', 'escaped-t2-f11-01.txt');
  const escapeFileIdTarget = path.resolve(env.vaultDir, '..', 'escape');
  const marker = Buffer.from('T2-F11-01-TRAVERSAL-MARKER', 'utf8');

  // 1. Path traversal in fileid & filename on upload
  const badUpload1 = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: { product_id: prod.id, fileid: '../escape', description: 'traversal test', version: '1.0.0' },
    filename: '../../etc/passwd',
    content: marker,
    contentType: 'text/plain',
  });
  assert.ok(
    badUpload1.status === 400 || badUpload1.status === 422,
    `Expected 400/422 for traversal fileid/filename upload, got ${badUpload1.status}: ${badUpload1.text}`,
  );
  assert.strictEqual(existsSync(escapeTarget), false, 'Path traversal upload must never escape VAULT_DIR');
  assert.strictEqual(existsSync(escapeFileIdTarget), false, 'Path traversal fileid "../escape" must never create file outside VAULT_DIR');

  const badUpload2 = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: { product_id: prod.id, fileid: uid('safeid'), description: 'traversal filename', version: '1.0.0' },
    filename: '../escaped-t2-f11-01.txt',
    content: marker,
    contentType: 'text/plain',
  });
  // Either rejected (400/422) or basename-sanitized inside VAULT_DIR with UUID disk name — NEVER written outside VAULT_DIR!
  assert.strictEqual(existsSync(escapeTarget), false, 'Parent directory escape file must never be created');
  assert.strictEqual(existsSync(escapeFileIdTarget), false, 'Parent directory escape target must never be created');
  if (badUpload2.status === 200 || badUpload2.status === 201) {
    const storedName = badUpload2.json?.data?.filename ?? badUpload2.json?.filename ?? '';
    assert.ok(
      typeof storedName === 'string' && storedName.length > 0,
      `Expected non-empty sanitized filename on 200/201 response, got: ${badUpload2.text}`,
    );
    assert.ok(
      !storedName.includes('..') && !storedName.includes('/') && !storedName.includes('\\'),
      `Filename must be sanitized: ${storedName}`,
    );
  } else {
    assert.ok(
      badUpload2.status === 400 || badUpload2.status === 422,
      `Expected 400/422 rejecting traversal filename upload, got ${badUpload2.status}: ${badUpload2.text}`,
    );
  }

  // 2. Path traversal in admin delete and client ticket/download endpoints
  const delTrav = await admin.delete('/api/v1/admin/files/..%2F..%2Fetc%2Fpasswd');
  assert.ok([400, 404].includes(delTrav.status), `Expected 400/404 on traversal delete, got ${delTrav.status}`);

  const ticketTrav = await client.downloadTicket('../../etc/passwd', { leaseToken });
  assert.ok(ticketTrav.verified && ticketTrav.verified.kid);
  assert.ok([400, 403, 404].includes(ticketTrav.status), `Expected 400/403/404 on traversal ticket, got ${ticketTrav.status}`);

  const dlTrav = await client.downloadFile('../../etc/passwd', randomNonce(24));
  assert.ok([400, 401, 403, 404].includes(dlTrav.status), `Expected 400/401/403/404 on traversal download, got ${dlTrav.status}`);
  assert.ok(!dlTrav.text.includes('root:x:0:0:'), 'Traversal download must never expose /etc/passwd');
});

test('T2-F11-02: Disallowed extension and magic-byte spoofing rejected cleanly with zero orphan files in VAULT_DIR', async () => {
  let iso = null;
  try {
    iso = await spawnIsolatedServer({ prefix: 'sls-t2-f11-orphan-' });
    const admin = new AdminClient(iso.env.baseUrl);
    const loginRes = await admin.login(iso.env.admin.username, iso.env.admin.password);
    assert.strictEqual(loginRes.status, 200, `Isolated admin login failed: ${loginRes.text}`);
    const prod = await admin.createProduct();

    const beforeFiles = new Set(listVaultFilesSafe(iso.env.vaultDir));

    // 1. Disallowed script extensions (.php, .sh)
    for (const [ext, mime, body] of [
      ['evil.php', 'application/x-httpd-php', Buffer.from('<?php system($_GET["c"]); ?>', 'utf8')],
      ['payload.sh', 'text/x-shellscript', Buffer.from('#!/bin/sh\nid\n', 'utf8')],
    ]) {
      const res = await admin.uploadFile('/api/v1/admin/files/upload', {
        fields: { product_id: prod.id, fileid: uid('badext'), version: '1.0.0' },
        filename: ext,
        content: body,
        contentType: mime,
      });
      assert.ok(
        res.status === 400 || res.status === 415,
        `Expected 400/415 rejecting disallowed extension ${ext}, got ${res.status}: ${res.text}`,
      );
    }

    // 2. Magic-byte spoofing: ELF executable header claiming to be avatar.png (image/png)
    const elfSpoof = Buffer.concat([
      Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]),
      Buffer.alloc(256, 0x41),
    ]);
    const spoofRes = await admin.uploadFile('/api/v1/admin/files/upload', {
      fields: { product_id: prod.id, fileid: uid('spoof'), version: '1.0.0' },
      filename: 'avatar.png',
      content: elfSpoof,
      contentType: 'image/png',
    });
    assert.ok(
      spoofRes.status === 400 || spoofRes.status === 415,
      `Expected 400/415 rejecting ELF spoofed as PNG, got ${spoofRes.status}: ${spoofRes.text}`,
    );

    // Verify ZERO orphan files left behind in isolated VAULT_DIR!
    const afterFiles = listVaultFilesSafe(iso.env.vaultDir);
    const newFiles = afterFiles.filter((f) => !beforeFiles.has(f));
    assert.strictEqual(
      newFiles.length,
      0,
      `Rejected uploads must leave zero orphan files in VAULT_DIR, found: ${newFiles.join(', ')}`,
    );
  } finally {
    if (iso) {
      try {
        await iso.stop();
      } catch {
        // Best-effort isolated server cleanup
      }
    }
  }
});

test('T2-F11-03: Single-use download ticket cannot be reused and forged tickets are rejected', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 1, lease_ttl_seconds: 60 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });

  const fileid = uid('singleuse');
  const payload = Buffer.from(`Encrypted vault payload ${uid('data')}\n`.repeat(32), 'utf8');
  const expectedSha = createHash('sha256').update(payload).digest('hex');

  const up = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: { product_id: prod.id, fileid, description: 'single use ticket test', version: '1.0.0' },
    filename: 'release.txt',
    content: payload,
    contentType: 'text/plain',
  });
  assert.ok(up.status === 200 || up.status === 201, `Upload failed: ${up.text}`);

  const act = await client.activate({ product: prod.slug, licenseKey: extractKey(lic), fingerprint: makeFingerprint(`su-${uid('f')}`) });
  assert.strictEqual(act.status, 200);
  const leaseToken = extractLeaseToken(act);

  const ticketRes = await client.downloadTicket(fileid, { leaseToken });
  assert.ok(ticketRes.verified && ticketRes.verified.kid);
  assert.strictEqual(ticketRes.status, 200, `Ticket issue failed: ${ticketRes.text}`);
  const ticket = ticketRes.json?.data?.ticket ?? ticketRes.json?.data?.token ?? ticketRes.json?.ticket;
  assert.ok(typeof ticket === 'string' && ticket.length >= 16);

  // 1st download succeeds with matching bytes & X-Content-SHA256.
  const dl1 = await client.downloadFile(fileid, ticket);
  assert.strictEqual(dl1.status, 200, `1st download failed: ${dl1.status}`);
  assert.strictEqual(createHash('sha256').update(dl1.rawBody).digest('hex'), expectedSha);
  assert.strictEqual(
    String(dl1.headers.get('x-content-sha256') || '').toLowerCase(),
    expectedSha,
    `Expected X-Content-SHA256 header to equal ${expectedSha}, got ${dl1.headers.get('x-content-sha256')}`,
  );

  // Immediate 2nd download with the SAME single-use ticket MUST fail!
  const dl2 = await client.downloadFile(fileid, ticket);
  assert.ok(
    [401, 403, 404, 410].includes(dl2.status),
    `Expected single-use ticket replay rejection (401/403/404/410), got ${dl2.status}`,
  );

  // Forged random ticket MUST fail!
  const forgedDl = await client.downloadFile(fileid, randomNonce(24));
  assert.ok([401, 403, 404].includes(forgedDl.status), `Expected forged ticket rejection, got ${forgedDl.status}`);
});

test('T2-F11-04: Vault file requiring missing entitlement or restricted role rejects ticket request with 403 and hides from listing', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const proEnt = await admin.createEntitlement(prod.id, { slug: `pro-dl-${uid('e')}`, name: 'Pro Downloads' });
  const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 1, lease_ttl_seconds: 60 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });

  const entFileId = uid('ent-file');
  const upEnt = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: {
      product_id: prod.id,
      fileid: entFileId,
      version: '1.0.0',
      required_entitlement: proEnt.slug,
    },
    filename: 'pro-build.txt',
    content: Buffer.from('PRO BUILD CONTENT', 'utf8'),
    contentType: 'text/plain',
  });
  assert.ok(upEnt.status === 200 || upEnt.status === 201, `Entitlement file upload failed: ${upEnt.text}`);

  const roleFileId = uid('role-file');
  const upRole = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: {
      product_id: prod.id,
      fileid: roleFileId,
      version: '1.0.0',
      allowed_roles: JSON.stringify(['admin', 'super_admin']),
    },
    filename: 'admin-only.txt',
    content: Buffer.from('ADMIN ONLY ARTIFACT', 'utf8'),
    contentType: 'text/plain',
  });
  assert.ok(upRole.status === 200 || upRole.status === 201, `Role file upload failed: ${upRole.text}`);

  const act = await client.activate({ product: prod.slug, licenseKey: extractKey(lic), fingerprint: makeFingerprint(`gate-${uid('f')}`) });
  assert.strictEqual(act.status, 200);
  const leaseToken = extractLeaseToken(act);

  // Neither restricted file should appear in client file listing.
  const listRes = await client.listFiles({ leaseToken });
  assert.ok(listRes.verified && listRes.verified.kid);
  assert.strictEqual(listRes.status, 200);
  const listed = Array.isArray(listRes.json?.data) ? listRes.json.data : listRes.json?.data?.files ?? [];
  assert.ok(!listed.some((f) => f.fileid === entFileId), 'Unauthorized entitlement file must not be listed');
  assert.ok(!listed.some((f) => f.fileid === roleFileId), 'Unauthorized role file must not be listed');

  // Ticket request for entitlement-gated file -> 403 ENTITLEMENT_MISSING
  const tEnt = await client.downloadTicket(entFileId, { leaseToken });
  assert.ok(tEnt.verified && tEnt.verified.kid);
  assert.strictEqual(tEnt.status, 403, `Expected 403 for missing file entitlement, got ${tEnt.status}: ${tEnt.text}`);
  assert.strictEqual(tEnt.json?.valid, false, `Expected valid:false for missing file entitlement, got: ${tEnt.text}`);
  assert.strictEqual(
    tEnt.json?.code,
    'ENTITLEMENT_MISSING',
    `Expected ENTITLEMENT_MISSING code for missing file entitlement, got ${tEnt.json?.code}: ${tEnt.text}`,
  );

  // Ticket request for role-gated file -> 403
  const tRole = await client.downloadTicket(roleFileId, { leaseToken });
  assert.ok(tRole.verified && tRole.verified.kid);
  assert.strictEqual(tRole.status, 403, `Expected 403 for unauthorized file role, got ${tRole.status}: ${tRole.text}`);
  assert.strictEqual(tRole.json?.valid, false, `Expected valid:false for unauthorized file role, got: ${tRole.text}`);
});

test('T2-F11-05: SQLi ORDER BY injection on GET /api/v1/admin/files is rejected with 400 and table remains intact', async () => {
  const { admin } = await createAuthedClients();

  const sqliQueries = [
    { sort: 'id;DROP TABLE files--', order: 'ASC' },
    { sort: 'created_at', order: 'ASC;SELECT 1--' },
    { sort: '(SELECT 1 FROM users)', order: 'DESC' },
    { sort: 'fileid UNION SELECT 1', order: 'DESC;DELETE FROM files' },
  ];

  for (const query of sqliQueries) {
    const res = await admin.get('/api/v1/admin/files', { query });
    assert.strictEqual(
      res.status,
      400,
      `Expected 400 rejecting SQLi sort/order ${JSON.stringify(query)}, got ${res.status}: ${res.text}`,
    );
    assert.strictEqual(res.json?.success, false);
  }

  // Table MUST remain intact on a valid follow-up query.
  const okList = await admin.get('/api/v1/admin/files', { query: { sort: 'created_at', order: 'DESC' } });
  assert.strictEqual(okList.status, 200, `Follow-up valid GET /admin/files failed: ${okList.text}`);
});

test('T2-F11-06: Admin file/download APIs never leak DEK, storage_name, or raw tickets, and on-disk file is AES-256-GCM ciphertext', async () => {
  let iso = null;
  try {
    iso = await spawnIsolatedServer({ prefix: 'sls-t2-f11-vault-enc-' });
    const admin = new AdminClient(iso.env.baseUrl);
    assert.strictEqual((await admin.login(iso.env.admin.username, iso.env.admin.password)).status, 200);
    const client = new ClientApi(iso.env.baseUrl);

    const prod = await admin.createProduct();
    const pol = await admin.createPolicy(prod.id, { model: 'FLOATING', duration_seconds: 86400, max_machines: 1, lease_ttl_seconds: 60 });
    const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });

    const plaintextMarker = `UNIQUE_VAULT_PLAINTEXT_MARKER_${uid('m')}`;
    const content = Buffer.from(`${plaintextMarker}\n`.repeat(16), 'utf8');
    const fileid = uid('enc-check');

    const beforeDisk = new Set(listVaultFilesSafe(iso.env.vaultDir));
    const up = await admin.uploadFile('/api/v1/admin/files/upload', {
      fields: { product_id: prod.id, fileid, version: '1.0.0' },
      filename: 'secret-doc.txt',
      content,
      contentType: 'text/plain',
    });
    assert.ok(up.status === 200 || up.status === 201, `Upload failed: ${up.text}`);
    const fileRowId = up.json?.data?.id ?? up.json?.id;
    assert.ok(fileRowId, `Expected uploaded file row id, got: ${up.text}`);

    // Verify exact storage_name in isolated SQLite DB and on-disk UUID-named ciphertext.
    let storageName = '';
    const db = new DatabaseSync(iso.env.dbPath, { readOnly: true });
    try {
      db.exec('PRAGMA busy_timeout = 5000;');
      const row = db.prepare('SELECT storage_name FROM files WHERE id = ?').get(fileRowId);
      assert.ok(row && typeof row.storage_name === 'string' && row.storage_name.length > 0, 'Expected files.storage_name in SQLite');
      storageName = row.storage_name;
    } finally {
      db.close();
    }

    const afterDisk = listVaultFilesSafe(iso.env.vaultDir);
    const createdDiskFiles = afterDisk.filter((f) => !beforeDisk.has(f));
    assert.strictEqual(createdDiskFiles.length, 1, 'Expected exactly 1 new encrypted file in isolated VAULT_DIR');
    const diskFileName = createdDiskFiles[0];
    assert.ok(!diskFileName.includes('secret-doc'), 'On-disk vault filename must be UUID, not original filename');
    assert.ok(!storageName.includes('secret-doc'), 'DB storage_name must be UUID, not original filename');
    assert.ok(
      diskFileName.includes(path.basename(storageName)) || storageName.includes(diskFileName),
      `On-disk file "${diskFileName}" must correspond to DB storage_name "${storageName}"`,
    );
    const onDiskBytes = readFileSync(path.join(iso.env.vaultDir, diskFileName));
    assert.ok(!onDiskBytes.includes(Buffer.from(plaintextMarker, 'utf8')), 'On-disk vault file must be encrypted ciphertext, not plaintext');

    // Perform a real client download so download_logs is populated.
    const act = await client.activate({ product: prod.slug, licenseKey: extractKey(lic), fingerprint: makeFingerprint(`dl-log-${uid('f')}`) });
    assert.strictEqual(act.status, 200);
    const leaseToken = extractLeaseToken(act);
    const ticketRes = await client.downloadTicket(fileid, { leaseToken });
    assert.strictEqual(ticketRes.status, 200);
    const ticket = ticketRes.json?.data?.ticket ?? ticketRes.json?.data?.token ?? ticketRes.json?.ticket;
    assert.strictEqual((await client.downloadFile(fileid, ticket)).status, 200);

    // Inspect GET /admin/files/:id for zero secret/internal leaks.
    const metaRes = await admin.get(`/api/v1/admin/files/${fileRowId}`);
    assert.strictEqual(metaRes.status, 200);
    for (const forbidden of [
      'dek_wrapped',
      'dekWrapped',
      'storage_name',
      'storageName',
      'iv_hex',
      'auth_tag_hex',
      'encryption_key',
      diskFileName,
      storageName,
    ]) {
      assert.ok(!metaRes.text.includes(forbidden), `GET /admin/files/:id must not expose "${forbidden}"`);
    }

    // Fetch GET /admin/files/:id/downloads (short poll in case download_logs completes async) and assert >= 1 record.
    let dlLogsRes = null;
    let dlLogs = [];
    const logsDeadline = Date.now() + 2000;
    while (Date.now() < logsDeadline) {
      dlLogsRes = await admin.get(`/api/v1/admin/files/${fileRowId}/downloads`);
      assert.strictEqual(dlLogsRes.status, 200, `GET /admin/files/:id/downloads failed: ${dlLogsRes.text}`);
      dlLogs = Array.isArray(dlLogsRes.json?.data)
        ? dlLogsRes.json.data
        : dlLogsRes.json?.data?.items ?? dlLogsRes.json?.data?.downloads ?? [];
      if (dlLogs.length >= 1) break;
      await sleep(150);
    }
    assert.ok(dlLogs.length >= 1, `Expected >= 1 download_logs record after client download, got: ${dlLogsRes?.text}`);

    for (const forbidden of [
      'dek_wrapped',
      'dekWrapped',
      'encryption_key',
      'storage_name',
      'storageName',
      diskFileName,
      storageName,
      ticket,
      leaseToken,
    ]) {
      assert.ok(!dlLogsRes.text.includes(forbidden), `GET /admin/files/:id/downloads must not expose "${forbidden}"`);
    }
  } finally {
    if (iso) {
      try {
        await iso.stop();
      } catch {
        // Best-effort isolated server cleanup
      }
    }
  }
});

test('T2-F12-01: Wrong machine fingerprint fails AES-256-GCM authentication tag on machine-bound offline .lic certificate', async () => {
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
  const fpGood = makeFingerprint(`off-good-${uid('f')}`);
  const fpWrong = makeFingerprint(`off-wrong-${uid('f')}`);

  const certRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/offline-cert`, {
    type: 'machine',
    domain: 'machine',
    algorithm: 'aes-256-gcm+ed25519',
    licenseKey: key,
    fingerprint: fpGood,
  });
  assert.strictEqual(certRes.status, 200, `Export machine offline cert failed: ${certRes.text}`);
  const pemText = extractCertPem(certRes);
  const jwks = await client.fetchJwks(true);

  // Control: correct fingerprint decrypts & verifies cleanly.
  const payload = verifyAndDecryptOfflineCert({
    pemText,
    domain: 'machine',
    jwks,
    licenseKey: key,
    fingerprint: fpGood,
  });
  assert.ok(payload && typeof payload === 'object');

  // Wrong fingerprint MUST fail AES-256-GCM authentication tag!
  assert.throws(
    () =>
      verifyAndDecryptOfflineCert({
        pemText,
        domain: 'machine',
        jwks,
        licenseKey: key,
        fingerprint: fpWrong,
      }),
    /Unsupported state or unable to authenticate data|auth|decrypt|tag/i,
  );
});

test('T2-F12-02: Domain separation blocks substituting a license-domain .lic certificate as machine, borrow, or refresh', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'PERPETUAL',
    allow_offline: true,
    offline_cert_ttl_seconds: 86400,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const certRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/offline-cert`, {
    type: 'license',
    domain: 'license',
    algorithm: 'aes-256-gcm+ed25519',
    licenseKey: key,
  });
  assert.strictEqual(certRes.status, 200, `Export license offline cert failed: ${certRes.text}`);
  const pemText = extractCertPem(certRes);
  const jwks = await client.fetchJwks(true);

  // Valid under 'license' domain.
  const okPayload = verifyAndDecryptOfflineCert({ pemText, domain: 'license', jwks, licenseKey: key });
  assert.ok(okPayload && typeof okPayload === 'object');

  // Substituting into any other domain MUST fail Ed25519 signature verification!
  for (const wrongDomain of ['machine', 'borrow', 'refresh']) {
    assert.throws(
      () =>
        verifyAndDecryptOfflineCert({
          pemText,
          domain: wrongDomain,
          jwks,
          licenseKey: key,
          fingerprint: makeFingerprint('cross-domain'),
        }),
      /Offline certificate Ed25519 signature invalid/i,
      `Expected domain="${wrongDomain}" substitution to fail Ed25519 verification`,
    );
  }
});

test('T2-F12-03: Tampering with offline .lic certificate payload fails Ed25519 signature verification before decryption', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'PERPETUAL',
    allow_offline: true,
    offline_cert_ttl_seconds: 86400,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const certRes = await admin.post(`/api/v1/admin/licenses/${lic.id}/offline-cert`, {
    type: 'license',
    domain: 'license',
    algorithm: 'aes-256-gcm+ed25519',
    licenseKey: key,
  });
  assert.strictEqual(certRes.status, 200);
  const pemText = extractCertPem(certRes);
  const jwks = await client.fetchJwks(true);

  // Parse envelope, mutate 1 character in enc, and re-armor into PEM.
  const envelope = parseOfflineCertPem(pemText);
  const flipChar = envelope.enc[0] === 'A' ? 'B' : 'A';
  const tamperedEnv = { ...envelope, enc: flipChar + envelope.enc.slice(1) };
  const tamperedB64 = Buffer.from(JSON.stringify(tamperedEnv), 'utf8').toString('base64');
  const tamperedPem = `-----BEGIN LICENSE CERTIFICATE-----\n${tamperedB64}\n-----END LICENSE CERTIFICATE-----\n`;

  assert.throws(
    () => verifyAndDecryptOfflineCert({ pemText: tamperedPem, domain: 'license', jwks, licenseKey: key }),
    /Offline certificate Ed25519 signature invalid/i,
  );
});

test('T2-F12-04: Policy allow_offline:false rejects both air-gapped .req activation and portal offline-cert download with 403', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: 86400,
    allow_offline: false,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);
  const fp = makeFingerprint(`no-off-${uid('f')}`);

  const offlineActRes = await client.offlineActivate({
    product: prod.slug,
    licenseKey: key,
    fingerprint: fp,
    machineName: 'airgapped-box',
  });
  assert.ok(offlineActRes.verified && offlineActRes.verified.kid);
  assert.strictEqual(offlineActRes.status, 403, `Expected 403 for allow_offline:false .req, got ${offlineActRes.status}: ${offlineActRes.text}`);
  assert.strictEqual(offlineActRes.json?.valid, false);

  const pSess = await client.portalSession({ product: prod.slug, licenseKey: key });
  assert.strictEqual(pSess.status, 200);
  const pTok = extractPortalToken(pSess);

  const portalCert = await client.portalPost('offline-cert', pTok, { licenseKey: key, fingerprint: fp });
  assert.strictEqual(portalCert.status, 403, `Expected 403 for portal offline-cert when allow_offline:false, got ${portalCert.status}: ${portalCert.text}`);
});

test('T2-F12-05: Revoked license appears in Ed25519-signed CRL with bumped epoch and tampering CRL fails verification', async () => {
  const { env, admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, { model: 'PERPETUAL', allow_offline: true });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });

  const crlBeforeRes = await rawRequest(env.baseUrl, 'GET', `/api/v1/products/${prod.id}/crl`);
  assert.strictEqual(crlBeforeRes.status, 200, `GET CRL before revoke failed: ${crlBeforeRes.text}`);
  const crlBefore = crlBeforeRes.json?.data ?? crlBeforeRes.json;
  const epochBefore = Number(crlBefore.epoch ?? 0);

  // Revoke license -> CRL epoch MUST increment and revokedLicenseIds MUST contain lic.id.
  assert.strictEqual((await admin.post(`/api/v1/admin/licenses/${lic.id}/revoke`, { reason: 'crl revoke test' })).status, 200);

  const crlAfterRes = await rawRequest(env.baseUrl, 'GET', `/api/v1/products/${prod.id}/crl`);
  assert.strictEqual(crlAfterRes.status, 200, `GET CRL after revoke failed: ${crlAfterRes.text}`);
  const crlAfter = crlAfterRes.json?.data ?? crlAfterRes.json;
  const epochAfter = Number(crlAfter.epoch ?? 0);
  assert.ok(epochAfter > epochBefore, `Expected CRL epoch bump (before=${epochBefore}, after=${epochAfter})`);

  const revokedIds = crlAfter.revokedLicenseIds ?? crlAfter.revoked_license_ids ?? [];
  assert.ok(Array.isArray(revokedIds) && revokedIds.includes(lic.id), `Expected CRL to include revoked license ${lic.id}: ${crlAfterRes.text}`);

  // Verify CRL Ed25519 signature against JWKS.
  const jwks = await client.fetchJwks(true);
  const jwk = jwks.keys.find((k) => k.kid === crlAfter.kid);
  assert.ok(jwk, `CRL signing kid "${crlAfter.kid}" not found in JWKS`);
  const pubKey = jwkToEd25519PublicKey(jwk);
  const sigBytes = Buffer.from(String(crlAfter.signature), 'base64');
  assert.strictEqual(sigBytes.length, 64, 'CRL Ed25519 signature must be 64 bytes');

  const unsignedPayload = { ...crlAfter };
  delete unsignedPayload.signature;
  const canonBytes = Buffer.from(canonicalJson(unsignedPayload), 'utf8');
  assert.strictEqual(cryptoVerify(null, canonBytes, pubKey, sigBytes), true, 'CRL Ed25519 signature must verify');

  // Tampering revokedLicenseIds MUST fail Ed25519 verification!
  const tamperedPayload = { ...unsignedPayload, revokedLicenseIds: [] };
  const tamperedBytes = Buffer.from(canonicalJson(tamperedPayload), 'utf8');
  assert.strictEqual(cryptoVerify(null, tamperedBytes, pubKey, sigBytes), false, 'Tampered CRL must fail Ed25519 verification');
});

test('T2-F12-06: Malformed air-gapped .req payloads are rejected cleanly with Ed25519-signed 400/404 responses', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: 86400,
    allow_offline: true,
    offline_cert_ttl_seconds: 86400,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const validKey = extractKey(lic);

  // 1. Empty payload missing required fields -> 400
  const emptyReq = await client.offlineActivate({});
  assert.ok(emptyReq.verified && emptyReq.verified.kid);
  assert.strictEqual(emptyReq.status, 400);
  assert.strictEqual(emptyReq.json?.valid, false);

  // 2. Malformed license key -> 400/404
  const badKeyReq = await client.offlineActivate({
    product: prod.slug,
    licenseKey: 'NOT-A-VALID-KEY!!!',
    fingerprint: makeFingerprint('malformed-req'),
  });
  assert.ok(badKeyReq.verified && badKeyReq.verified.kid);
  assert.ok([400, 404].includes(badKeyReq.status), `Expected 400/404 for bad key in .req, got ${badKeyReq.status}`);
  assert.strictEqual(badKeyReq.json?.valid, false);

  // 3. Valid allow_offline:true license key with invalid short/non-hex or empty fingerprint -> 400 (isolates fingerprint validation)
  for (const badFp of ['x', '']) {
    const badFpReq = await client.offlineActivate({
      product: prod.slug,
      licenseKey: validKey,
      fingerprint: badFp,
    });
    assert.ok(badFpReq.verified && badFpReq.verified.kid);
    assert.strictEqual(
      badFpReq.status,
      400,
      `Expected 400 for invalid fingerprint ${JSON.stringify(badFp)} with valid offline key, got ${badFpReq.status}: ${badFpReq.text}`,
    );
    assert.strictEqual(badFpReq.json?.valid, false);
  }
});
