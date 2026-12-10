import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { getTestEnv, uid, makeFingerprint, makeComponents } from '../lib/env.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';

const UUID_DISK_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:\.[a-z0-9]+)?$/i;

function pick(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

function extractList(json) {
  const d = json?.data ?? json;
  if (Array.isArray(d)) return d;
  if (Array.isArray(d?.items)) return d.items;
  if (Array.isArray(d?.files)) return d.files;
  if (Array.isArray(d?.downloads)) return d.downloads;
  if (Array.isArray(d?.logs)) return d.logs;
  return [];
}

function buildDeterministicZip(sizeBytes, sentinel) {
  const buf = Buffer.alloc(sizeBytes);
  // ZIP local header magic PK\x03\x04
  buf[0] = 0x50;
  buf[1] = 0x4b;
  buf[2] = 0x03;
  buf[3] = 0x04;
  const sentinelBuf = Buffer.from(sentinel, 'utf8');
  sentinelBuf.copy(buf, 16);
  for (let i = 16 + sentinelBuf.byteLength; i < sizeBytes; i += 1) {
    buf[i] = ((i * 53) ^ (i >> 3)) & 0xff;
  }
  return buf;
}

test('T4-14: Encrypted file vault v1 upload (AES-256-GCM on disk), entitlement/role gating, Range 206, soft-delete v2 & clean download_logs', async (t) => {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);
  const client = new ClientApi(env.baseUrl);

  const loginRes = await admin.login(env.admin.username, env.admin.password);
  assert.strictEqual(loginRes.status, 200, `admin login failed: ${loginRes.text}`);
  await client.fetchJwks(true);

  const product = await admin.createProduct({
    description: 'Tier 4 Encrypted Vault Lifecycle Product',
    enumeration_protection: 'STANDARD',
  });
  const proEnt = await admin.createEntitlement(product.id, {
    slug: 'vault-pro',
    name: 'Vault Pro Artifacts',
  });

  const proPolicy = await admin.createPolicy(product.id, {
    name: `VaultPro-${uid('pol')}`,
    model: 'SUBSCRIPTION',
    duration_seconds: 86_400 * 30,
    expiration_basis: 'FROM_CREATION',
    max_machines: 3,
    lease_ttl_seconds: 300,
    entitlement_ids: [proEnt.id],
  });
  const basicPolicy = await admin.createPolicy(product.id, {
    name: `VaultBasic-${uid('pol')}`,
    model: 'SUBSCRIPTION',
    duration_seconds: 86_400 * 30,
    expiration_basis: 'FROM_CREATION',
    max_machines: 3,
    lease_ttl_seconds: 300,
  });

  const proLic = await admin.createLicense({ product_id: product.id, policy_id: proPolicy.id });
  const basicLic = await admin.createLicense({ product_id: product.id, policy_id: basicPolicy.id });
  const proKey = pick(proLic, 'key', 'licenseKey', 'license_key');
  const basicKey = pick(basicLic, 'key', 'licenseKey', 'license_key');
  assert.ok(proKey && basicKey);
  const proLicId = pick(proLic, 'id', 'license_id', 'licenseId');
  assert.ok(proLicId, 'Pro license creation must return id');
  const attachEntRes = await admin.post(
    `/api/v1/admin/licenses/${encodeURIComponent(proLicId)}/entitlements`,
    { entitlement_id: proEnt.id },
  );
  assert.ok(
    attachEntRes.status === 200 || attachEntRes.status === 201 || attachEntRes.status === 409,
    `POST /admin/licenses/:id/entitlements failed: ${attachEntRes.status} ${attachEntRes.text}`,
  );

  // Register a role:user account on the Pro license so role gating checks run with an explicit user role
  const proUsername = uid('vusr');
  const proUserPassword = `Vlt!Usr#${crypto.randomBytes(8).toString('base64url')}7qW`;
  const proFp = makeFingerprint(`vault-pro-${proUsername}`);
  const basicFp = makeFingerprint(`vault-basic-${uid('fp')}`);

  const regRes = await client.register({
    product: product.slug,
    licenseKey: proKey,
    username: proUsername,
    email: `${proUsername}@vault.example.test`,
    password: proUserPassword,
    fingerprint: proFp,
    components: makeComponents(proFp),
  });
  assert.ok(regRes.status === 200 || regRes.status === 201, `vault user register failed: ${regRes.text}`);

  const proLoginRes = await client.login({
    product: product.slug,
    username: proUsername,
    password: proUserPassword,
    fingerprint: proFp,
    components: makeComponents(proFp),
  });
  assert.strictEqual(proLoginRes.status, 200, `vault user login failed: ${proLoginRes.text}`);
  const proLeaseToken = pick(proLoginRes.json?.data, 'leaseToken', 'lease_token');
  assert.ok(proLeaseToken, 'Pro user login must return active leaseToken');

  const basicActRes = await client.activate({
    product: product.slug,
    licenseKey: basicKey,
    fingerprint: basicFp,
    components: makeComponents(basicFp),
    machineName: 'basic-client-host',
    platform: 'linux',
  });
  assert.strictEqual(basicActRes.status, 200);
  const basicLeaseToken = pick(basicActRes.json?.data, 'leaseToken', 'lease_token');
  assert.ok(basicLeaseToken);

  const fileid = `app-payload-${uid('v')}`;
  const v1Sentinel = `VAULT-V1-CLEARTEXT-SENTINEL-${uid('s')}`;
  const v1Buf = buildDeterministicZip(128 * 1024, v1Sentinel);
  const sha256V1 = crypto.createHash('sha256').update(v1Buf).digest('hex');

  const v2Sentinel = `VAULT-V2-CLEARTEXT-SENTINEL-${uid('s')}`;
  const v2Buf = buildDeterministicZip(96 * 1024, v2Sentinel);
  const sha256V2 = crypto.createHash('sha256').update(v2Buf).digest('hex');
  assert.notStrictEqual(sha256V2, sha256V1);

  let idV1;
  let idV2;
  const issuedTickets = [];

  await t.test('1. Upload v1 .zip, confirm admin metadata redaction & verify AES-256-GCM ciphertext on disk', async () => {
    const up1 = await admin.uploadFile('/api/v1/admin/files/upload', {
      fields: {
        product_id: product.id,
        fileid,
        version: '1.0.0',
        description: 'Encrypted vault release v1',
        required_entitlement: 'vault-pro',
        allowed_roles: JSON.stringify(['user', 'admin']),
      },
      filename: 'release-v1.zip',
      content: v1Buf,
      contentType: 'application/zip',
    });
    assert.ok(up1.status === 200 || up1.status === 201, `v1 upload failed: ${up1.status} ${up1.text}`);
    const meta1 = up1.json?.data ?? up1.json;
    idV1 = pick(meta1, 'id');
    assert.ok(idV1, 'upload v1 must return file id');

    const getRes = await admin.get(`/api/v1/admin/files/${encodeURIComponent(idV1)}`);
    assert.strictEqual(getRes.status, 200);
    const details = getRes.json?.data ?? getRes.json;
    assert.strictEqual(details.version, '1.0.0');
    assert.strictEqual(pick(details, 'sha256_hash', 'sha256Hash'), sha256V1);

    for (const forbiddenField of ['dek_wrapped', 'storage_name', 'iv_hex', 'auth_tag_hex']) {
      assert.strictEqual(details[forbiddenField], undefined, `GET /admin/files/:id MUST NOT expose ${forbiddenField}`);
      assert.ok(!getRes.text.includes(forbiddenField), `GET /admin/files/:id response text leaked ${forbiddenField}`);
    }

    // Read-only SQLite lookup of UUID storage_name & verify on-disk file is encrypted ciphertext
    let storageName;
    const db = new DatabaseSync(env.dbPath, { readOnly: true });
    try {
      db.exec('PRAGMA busy_timeout = 5000;');
      const row = db.prepare('SELECT storage_name FROM files WHERE id = ?').get(idV1);
      storageName = row?.storage_name;
    } finally {
      db.close();
    }
    assert.ok(typeof storageName === 'string' && storageName.length > 0, 'files.storage_name must exist in DB');
    assert.match(storageName, UUID_DISK_RE, `on-disk storage_name must be UUID-based, got "${storageName}"`);
    assert.notStrictEqual(storageName, 'release-v1.zip', 'disk filename must not use client original filename');

    const diskBytes = await readFile(path.join(env.vaultDir, storageName));
    const startsWithZipMagic =
      diskBytes[0] === 0x50 && diskBytes[1] === 0x4b && diskBytes[2] === 0x03 && diskBytes[3] === 0x04;
    assert.strictEqual(startsWithZipMagic, false, 'on-disk vault file MUST NOT start with plaintext PK\\x03\\x04');
    assert.strictEqual(
      diskBytes.indexOf(Buffer.from(v1Sentinel, 'utf8')),
      -1,
      'on-disk vault file MUST NOT contain plaintext sentinel string',
    );
  });

  await t.test('2. Entitlement gating (403 ENTITLEMENT_MISSING) & role gating (403) enforced cleanly', async () => {
    // Basic lease lacks 'vault-pro' -> omitted from listFiles & denied 403 ENTITLEMENT_MISSING on ticket
    const basicList = await client.listFiles({ leaseToken: basicLeaseToken });
    assert.strictEqual(basicList.status, 200);
    assert.ok(basicList.verified?.kid);
    const basicIds = extractList(basicList.json).map((f) => f.fileid ?? f.fileId);
    assert.ok(!basicIds.includes(fileid), 'unauthorized license without vault-pro must not see gated file in listFiles');

    const basicTicket = await client.downloadTicket(fileid, { leaseToken: basicLeaseToken });
    assert.strictEqual(
      basicTicket.status,
      403,
      `missing entitlement ticket request MUST return 403, got ${basicTicket.status} ${basicTicket.text}`,
    );
    assert.strictEqual(basicTicket.json?.valid, false);
    assert.strictEqual(basicTicket.json?.code, 'ENTITLEMENT_MISSING');
    assert.ok(basicTicket.verified?.kid);

    // Role gating: upload admin-only file and assert role:user lease receives 403
    const adminOnlyFileid = `admin-only-${uid('f')}`;
    const adminOnlyUp = await admin.uploadFile('/api/v1/admin/files/upload', {
      fields: {
        product_id: product.id,
        fileid: adminOnlyFileid,
        version: '1.0.0',
        description: 'Admin-only utility',
        allowed_roles: JSON.stringify(['admin']),
      },
      filename: 'admin-tool.zip',
      content: buildDeterministicZip(4096, 'ADMIN-ONLY-TOOL'),
      contentType: 'application/zip',
    });
    assert.ok(adminOnlyUp.status === 200 || adminOnlyUp.status === 201);

    const roleDeniedTicket = await client.downloadTicket(adminOnlyFileid, { leaseToken: proLeaseToken });
    assert.strictEqual(
      roleDeniedTicket.status,
      403,
      `role:user lease requesting allowed_roles:['admin'] file MUST return 403, got ${roleDeniedTicket.status} ${roleDeniedTicket.text}`,
    );
    assert.strictEqual(roleDeniedTicket.json?.valid, false);

    // Authorized Pro lease sees v1 in listFiles
    const proList = await client.listFiles({ leaseToken: proLeaseToken });
    assert.strictEqual(proList.status, 200);
    assert.ok(proList.verified?.kid);
    const foundV1 = extractList(proList.json).find((f) => (f.fileid ?? f.fileId) === fileid);
    assert.ok(foundV1, 'authorized Pro lease must see gated file in listFiles');
    assert.strictEqual(foundV1.version, '1.0.0');
  });

  await t.test('3. Single-use ticket full download (200), ticket replay rejection & HTTP Range resume (206)', async () => {
    const t1Res = await client.downloadTicket(fileid, { leaseToken: proLeaseToken });
    assert.strictEqual(t1Res.status, 200, `ticket1 failed: ${t1Res.status} ${t1Res.text}`);
    assert.ok(t1Res.verified?.kid);
    const ticket1 = pick(t1Res.json?.data, 'ticket', 'token', 'downloadTicket');
    assert.ok(ticket1);
    issuedTickets.push(ticket1);

    // Full download
    const dl1 = await client.downloadFile(fileid, ticket1);
    assert.strictEqual(dl1.status, 200, `v1 full download failed: ${dl1.status}`);
    assert.strictEqual(dl1.headers.get('x-content-sha256'), sha256V1, 'X-Content-SHA256 must match v1 SHA-256');
    assert.strictEqual(dl1.rawBody.byteLength, v1Buf.byteLength);
    assert.strictEqual(Buffer.compare(dl1.rawBody, v1Buf), 0, 'v1 downloaded bytes must match original byte-for-byte');

    // Replay single-use ticket1 -> MUST fail 401/403/404
    const replay1 = await client.downloadFile(fileid, ticket1);
    assert.ok(
      replay1.status === 401 || replay1.status === 403 || replay1.status === 404,
      `replaying consumed single-use download ticket MUST return 401/403/404, got ${replay1.status}`,
    );

    // Range resume chunk 1: bytes=0-4095
    const t2Res = await client.downloadTicket(fileid, { leaseToken: proLeaseToken });
    assert.strictEqual(t2Res.status, 200);
    const ticket2 = pick(t2Res.json?.data, 'ticket', 'token', 'downloadTicket');
    assert.ok(ticket2);
    issuedTickets.push(ticket2);

    const range1 = await client.downloadFile(fileid, ticket2, {
      headers: { Range: 'bytes=0-4095' },
    });
    assert.strictEqual(range1.status, 206, `Range bytes=0-4095 MUST return 206 Partial Content, got ${range1.status}`);
    const cr1 = range1.headers.get('content-range') || '';
    assert.strictEqual(
      cr1,
      `bytes 0-4095/${v1Buf.byteLength}`,
      `unexpected Content-Range header for chunk 1: "${cr1}"`,
    );
    assert.strictEqual(range1.rawBody.byteLength, 4096);
    assert.strictEqual(Buffer.compare(range1.rawBody, v1Buf.subarray(0, 4096)), 0, 'Range 0-4095 byte content mismatch');

    // Range resume chunk 2: bytes=4096-8191
    const t3Res = await client.downloadTicket(fileid, { leaseToken: proLeaseToken });
    assert.strictEqual(t3Res.status, 200);
    const ticket3 = pick(t3Res.json?.data, 'ticket', 'token', 'downloadTicket');
    assert.ok(ticket3);
    issuedTickets.push(ticket3);

    const range2 = await client.downloadFile(fileid, ticket3, {
      headers: { Range: 'bytes=4096-8191' },
    });
    assert.strictEqual(range2.status, 206, `Range bytes=4096-8191 MUST return 206 Partial Content, got ${range2.status}`);
    const cr2 = range2.headers.get('content-range') || '';
    assert.strictEqual(
      cr2,
      `bytes 4096-8191/${v1Buf.byteLength}`,
      `unexpected Content-Range header for chunk 2: "${cr2}"`,
    );
    assert.strictEqual(range2.rawBody.byteLength, 4096);
    assert.strictEqual(Buffer.compare(range2.rawBody, v1Buf.subarray(4096, 8192)), 0, 'Range 4096-8191 byte content mismatch');
  });

  await t.test('4. Soft-delete v1 & re-upload same fileid as v2.0.0 -> client downloads exact v2 bytes', async () => {
    const delV1 = await admin.delete(`/api/v1/admin/files/${encodeURIComponent(idV1)}`);
    assert.ok(
      delV1.status === 200 || delV1.status === 204,
      `soft-delete v1 failed: ${delV1.status} ${delV1.text}`,
    );

    const up2 = await admin.uploadFile('/api/v1/admin/files/upload', {
      fields: {
        product_id: product.id,
        fileid,
        version: '2.0.0',
        description: 'Encrypted vault release v2',
        required_entitlement: 'vault-pro',
        allowed_roles: JSON.stringify(['user', 'admin']),
      },
      filename: 'release-v2.zip',
      content: v2Buf,
      contentType: 'application/zip',
    });
    assert.ok(up2.status === 200 || up2.status === 201, `v2 re-upload of same fileid failed: ${up2.status} ${up2.text}`);
    const meta2 = up2.json?.data ?? up2.json;
    idV2 = pick(meta2, 'id');
    assert.ok(idV2 && idV2 !== idV1, `v2 must create distinct file row id (v1=${idV1}, v2=${idV2})`);

    const t4Res = await client.downloadTicket(fileid, { leaseToken: proLeaseToken });
    assert.strictEqual(t4Res.status, 200);
    const ticket4 = pick(t4Res.json?.data, 'ticket', 'token', 'downloadTicket');
    assert.ok(ticket4);
    issuedTickets.push(ticket4);

    const dl2 = await client.downloadFile(fileid, ticket4);
    assert.strictEqual(dl2.status, 200, `v2 download failed: ${dl2.status}`);
    assert.strictEqual(dl2.headers.get('x-content-sha256'), sha256V2, 'X-Content-SHA256 must match v2 SHA-256');
    assert.strictEqual(dl2.rawBody.byteLength, v2Buf.byteLength);
    assert.strictEqual(Buffer.compare(dl2.rawBody, v2Buf), 0, 'v2 downloaded bytes must match v2Buf exactly');
  });

  await t.test('5. Clean download_logs audit & stats/overview with ZERO secret/ticket/DEK leakage', async () => {
    const logsV1Res = await admin.get(`/api/v1/admin/files/${encodeURIComponent(idV1)}/downloads`);
    assert.strictEqual(logsV1Res.status, 200, `v1 download logs failed: ${logsV1Res.status}`);
    const logsV1 = extractList(logsV1Res.json);
    assert.ok(logsV1.length >= 1, 'v1 download_logs must contain recorded downloads');
    assert.ok(
      logsV1.some((l) => l.status === 'completed'),
      'v1 download_logs must include completed download status',
    );

    const logsV2Res = await admin.get(`/api/v1/admin/files/${encodeURIComponent(idV2)}/downloads`);
    assert.strictEqual(logsV2Res.status, 200, `v2 download logs failed: ${logsV2Res.status}`);
    const logsV2 = extractList(logsV2Res.json);
    assert.ok(logsV2.length >= 1, 'v2 download_logs must contain recorded v2 download');
    assert.ok(
      logsV2.some((l) => l.status === 'completed'),
      'v2 download_logs must include completed download status',
    );

    const statsRes = await admin.get('/api/v1/admin/files/stats/overview');
    assert.strictEqual(statsRes.status, 200, `GET /admin/files/stats/overview failed: ${statsRes.status} ${statsRes.text}`);
    const statsData = statsRes.json?.data ?? statsRes.json;
    assert.ok(statsData && typeof statsData === 'object', 'stats/overview must return structured object');

    const combinedText = `${logsV1Res.text}\n${logsV2Res.text}\n${statsRes.text}`;
    for (const rawTicket of issuedTickets) {
      assert.ok(!combinedText.includes(rawTicket), 'download_logs/stats MUST NEVER leak raw download ticket');
    }
    for (const forbiddenKey of ['dek_wrapped', 'encryption_key', 'storage_name', 'token_hash']) {
      assert.ok(!combinedText.includes(forbiddenKey), `download_logs/stats MUST NEVER expose "${forbiddenKey}"`);
    }
  });
});
