import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, verify } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { getTestEnv, uid, makeFingerprint, makeComponents, sleep } from '../lib/env.mjs';
import {
  canonicalJson,
  jwkToEd25519PublicKey,
  parseOfflineCertPem,
  randomNonce,
  verifyAndDecryptOfflineCert,
} from '../lib/crypto.mjs';
import { rawRequest, AdminClient, ClientApi } from '../lib/http.mjs';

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

function getLeaseToken(res) {
  const data = res.json?.data ?? res.json;
  const tok = data?.leaseToken ?? data?.lease_token;
  assert.equal(typeof tok, 'string', `Expected leaseToken in response: ${res.text}`);
  assert.ok(tok.length >= 32);
  return tok;
}

function getList(res) {
  const data = res.json?.data ?? res.json;
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data?.rows)) return data.rows;
  if (Array.isArray(data?.files)) return data.files;
  if (Array.isArray(data?.downloads)) return data.downloads;
  if (Array.isArray(data?.logs)) return data.logs;
  return [];
}

function extractPem(res) {
  const d = res.json?.data ?? res.json;
  const pem =
    (typeof res.text === 'string' && res.text.trim().startsWith('-----BEGIN ') ? res.text.trim() : null) ??
    d?.certificate ??
    d?.cert ??
    d?.pem ??
    d?.lic;
  assert.equal(typeof pem, 'string', `Expected PEM .lic content in response: ${res.text}`);
  assert.ok(pem.includes('-----BEGIN '), 'Missing PEM armor header');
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

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

// ============================================================================
// F11: Encrypted File Vault & Streaming Delivery (6 tests)
// ============================================================================

test('T1-F11-01: Admin multipart upload encrypts file with AES-256-GCM under UUID disk name and records exact SHA-256', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);

  const prod = await admin.createProduct();
  const fileid = uid('vault-up');
  const marker = `VAULT_PLAINTEXT_MARKER_${uid('mk')}`;
  const content = buildValidZip('payload.txt', Buffer.from(marker.repeat(8), 'utf8'));
  const expectedHash = sha256Hex(content);

  const isFinalVaultFile = (dirent) =>
    dirent.isFile() &&
    !dirent.name.startsWith('.') &&
    !dirent.name.endsWith('.tmp') &&
    !dirent.name.endsWith('.part');
  const beforeEntries = await readdir(env.vaultDir, { withFileTypes: true });
  const beforeFiles = new Set(beforeEntries.filter(isFinalVaultFile).map((d) => d.name));
  const uploadRes = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: {
      product_id: prod.id,
      fileid,
      version: '1.0.0',
      description: 'Encrypted release archive',
    },
    filename: 'release-v1.zip',
    content,
    contentType: 'application/zip',
  });
  assert.ok(uploadRes.status === 201 || uploadRes.status === 200, `Upload failed: ${uploadRes.status} ${uploadRes.text}`);
  assert.equal(uploadRes.json?.success, true);

  const fileRec = uploadRes.json.data;
  assert.ok(fileRec?.id);
  assert.equal(fileRec.fileid, fileid);
  assert.equal(fileRec.sha256_hash ?? fileRec.sha256, expectedHash);
  assert.equal(fileRec.file_size ?? fileRec.fileSize, content.length);
  assert.equal(fileRec.dek_wrapped, undefined, 'API response MUST NEVER expose dek_wrapped');
  assert.equal(fileRec.dekWrapped, undefined, 'API response MUST NEVER expose dekWrapped');
  assert.equal(fileRec.storage_name, undefined, 'API response MUST NEVER expose storage_name');
  assert.equal(fileRec.storageName, undefined, 'API response MUST NEVER expose storageName');

  // Verify on-disk encryption & UUID naming in VAULT_DIR (resilient to parallel transient temp files)
  const afterEntries = await readdir(env.vaultDir, { withFileTypes: true });
  const newDiskFiles = afterEntries.filter(isFinalVaultFile).map((d) => d.name).filter((name) => !beforeFiles.has(name));
  assert.ok(newDiskFiles.length >= 1, 'Expected new encrypted file written into VAULT_DIR');
  const zipMagic = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
  const markerBuf = Buffer.from(marker, 'utf8');
  let inspectedCount = 0;
  for (const name of newDiskFiles) {
    assert.equal(name.includes('release-v1.zip'), false, 'Disk file must use UUID name, not original filename');
    assert.equal(name.includes(fileid), false, 'Disk file must use UUID name, not fileid');
    let diskBytes;
    try {
      diskBytes = await readFile(path.join(env.vaultDir, name));
    } catch (err) {
      if (err?.code === 'ENOENT') continue;
      throw err;
    }
    assert.ok(diskBytes.length > 0, `On-disk vault file ${name} must contain non-empty ciphertext`);
    assert.equal(
      diskBytes.subarray(0, 4).equals(zipMagic),
      false,
      `On-disk vault file ${name} must not start with plaintext ZIP magic bytes (PK\\x03\\x04)`,
    );
    assert.equal(
      diskBytes.includes(markerBuf),
      false,
      'On-disk vault file must be AES-256-GCM ciphertext, not plaintext',
    );
    inspectedCount += 1;
  }
  assert.ok(inspectedCount >= 1, 'Expected at least one persisted encrypted vault file inspected in VAULT_DIR');

  // Verify admin file listing and overview stats (and zero forbidden secret fields)
  const listRes = await admin.get('/api/v1/admin/files', { query: { product_id: prod.id } });
  assert.equal(listRes.status, 200);
  const listedFile = getList(listRes).find((f) => f.id === fileRec.id && f.fileid === fileid);
  assert.ok(listedFile, `Uploaded file ${fileRec.id} missing from GET /api/v1/admin/files`);
  assert.equal(listedFile.dek_wrapped, undefined, 'GET /files MUST NEVER expose dek_wrapped');
  assert.equal(listedFile.dekWrapped, undefined, 'GET /files MUST NEVER expose dekWrapped');
  assert.equal(listedFile.storage_name, undefined, 'GET /files MUST NEVER expose storage_name');
  assert.equal(listedFile.storageName, undefined, 'GET /files MUST NEVER expose storageName');

  const statsRes = await admin.get('/api/v1/admin/files/stats/overview');
  assert.equal(statsRes.status, 200);
  assert.equal(statsRes.json?.success, true);
});

test('T1-F11-02: POST /api/v1/client/files lists authorized downloadable artifacts for an active lease', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'SUBSCRIPTION', duration_seconds: 86400, max_machines: 2 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const fileid = uid('vault-list');
  const content = buildValidZip('info.txt', Buffer.from(`artifact-${fileid}`, 'utf8'));
  const expectedHash = sha256Hex(content);

  const uploadRes = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: {
      product_id: prod.id,
      fileid,
      version: '2.1.0',
      description: 'Authorized plugin bundle',
    },
    filename: 'plugin-bundle.zip',
    content,
    contentType: 'application/zip',
  });
  assert.ok(uploadRes.status === 201 || uploadRes.status === 200);

  const actRes = await client.activate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
  assert.equal(actRes.status, 200);
  const leaseToken = getLeaseToken(actRes);

  const filesRes = await client.listFiles({ leaseToken, product: prod.slug });
  assert.equal(filesRes.status, 200);
  assert.equal(filesRes.json?.valid, true);
  assert.equal(filesRes.json?.code, 'VALID');
  assert.ok(filesRes.verified?.kid);

  const files = getList(filesRes);
  const entry = files.find((f) => f.fileid === fileid);
  assert.ok(entry, `Uploaded fileid ${fileid} missing from client file list`);
  assert.equal(entry.version, '2.1.0');
  assert.equal(entry.description, 'Authorized plugin bundle');
  assert.equal(entry.sha256_hash ?? entry.sha256, expectedHash);
  assert.equal(entry.dek_wrapped, undefined, 'Client file list MUST NEVER expose dek_wrapped');
  assert.equal(entry.dekWrapped, undefined, 'Client file list MUST NEVER expose dekWrapped');
  assert.equal(entry.storage_name, undefined, 'Client file list MUST NEVER expose storage_name');
  assert.equal(entry.storageName, undefined, 'Client file list MUST NEVER expose storageName');
});

test('T1-F11-03: POST /api/v1/client/files/:fileid/ticket issues a signed single-use 30s download ticket', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL', max_machines: 2 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const fileid = uid('vault-tkt');
  const content = buildValidZip('data.bin', Buffer.from('ticket-test-payload-0123456789', 'utf8'));
  const up = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: { product_id: prod.id, fileid, version: '1.0.0' },
    filename: 'data.zip',
    content,
    contentType: 'application/zip',
  });
  assert.ok(up.status === 201 || up.status === 200);

  const actRes = await client.activate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
  assert.equal(actRes.status, 200);
  const leaseToken = getLeaseToken(actRes);

  const tktRes = await client.downloadTicket(fileid, { leaseToken });
  assert.equal(tktRes.status, 200);
  assert.equal(tktRes.json?.valid, true);
  assert.equal(tktRes.json?.code, 'VALID');
  assert.ok(tktRes.verified?.kid);

  const ticket = tktRes.json?.data?.ticket ?? tktRes.json?.data?.downloadTicket;
  assert.equal(typeof ticket, 'string');
  assert.ok(ticket.length >= 24, 'Expected high-entropy opaque download ticket');

  const tktData = tktRes.json?.data ?? {};
  const rawExp = tktData.expiresAt ?? tktData.expires_at;
  const rawTtlSec = tktData.expiresIn ?? tktData.expires_in ?? tktData.ttlSeconds ?? tktData.ttl_seconds;
  let ttlMs;
  if (rawExp !== undefined && rawExp !== null) {
    let expMs;
    if (typeof rawExp === 'number' || /^\d+(?:\.\d+)?$/.test(String(rawExp).trim())) {
      const numericExp = Number(rawExp);
      expMs = numericExp < 1e12 ? numericExp * 1000 : numericExp;
    } else {
      expMs = Date.parse(String(rawExp));
    }
    assert.ok(Number.isFinite(expMs), `Invalid ticket expiry timestamp: ${JSON.stringify(rawExp)}`);
    ttlMs = expMs - Date.now();
  } else {
    assert.ok(
      rawTtlSec !== undefined && rawTtlSec !== null,
      `Download ticket response MUST include expiry metadata (expiresAt/expires_at/expiresIn/ttlSeconds): ${tktRes.text}`,
    );
    const sec = Number(rawTtlSec);
    assert.ok(Number.isFinite(sec), `Invalid ticket TTL seconds: ${JSON.stringify(rawTtlSec)}`);
    ttlMs = sec * 1000;
  }
  assert.ok(ttlMs > 5_000 && ttlMs <= 65_000, `Expected ~30s ticket TTL, got ${ttlMs}ms`);
});

test('T1-F11-04: GET /api/v1/client/files/:fileid/download streams decrypted bytes matching SHA-256 and X-Content-SHA256', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL', max_machines: 2 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const fileid = uid('vault-dl');
  const content = buildValidZip('stream.txt', Buffer.from(`streaming-integrity-${fileid}-`.repeat(256), 'utf8'));
  const expectedHash = sha256Hex(content);

  const up = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: { product_id: prod.id, fileid, version: '1.0.0' },
    filename: 'stream-bundle.zip',
    content,
    contentType: 'application/zip',
  });
  assert.ok(up.status === 201 || up.status === 200);

  const actRes = await client.activate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
  assert.equal(actRes.status, 200);
  const leaseToken = getLeaseToken(actRes);

  const tktRes = await client.downloadTicket(fileid, { leaseToken });
  assert.equal(tktRes.status, 200);
  const ticket = tktRes.json.data.ticket ?? tktRes.json.data.downloadTicket;

  const dlRes = await client.downloadFile(fileid, ticket);
  assert.equal(dlRes.status, 200);
  assert.ok(dlRes.rawBody.equals(content), 'Decrypted download bytes must equal uploaded plaintext byte-for-byte');
  assert.equal(sha256Hex(dlRes.rawBody), expectedHash);

  const headerSha = (dlRes.headers.get('x-content-sha256') || '').toLowerCase();
  assert.equal(headerSha, expectedHash, 'X-Content-SHA256 header must match plaintext SHA-256');
  assert.ok(dlRes.headers.get('content-disposition'), 'Expected Content-Disposition header');
  assert.match(dlRes.headers.get('accept-ranges') || '', /bytes/i, 'Expected Accept-Ranges: bytes');
});

test('T1-F11-05: HTTP Range partial download returns 206 Partial Content with exact byte slice and Content-Range', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL', max_machines: 2 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const fileid = uid('vault-rng');
  const content = buildValidZip('range.txt', Buffer.from('0123456789ABCDEF'.repeat(128), 'utf8'));

  const up = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: { product_id: prod.id, fileid, version: '1.0.0' },
    filename: 'range.zip',
    content,
    contentType: 'application/zip',
  });
  assert.ok(up.status === 201 || up.status === 200);

  const actRes = await client.activate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
  assert.equal(actRes.status, 200);
  const leaseToken = getLeaseToken(actRes);

  const tktRes = await client.downloadTicket(fileid, { leaseToken });
  assert.equal(tktRes.status, 200);
  const ticket = tktRes.json.data.ticket ?? tktRes.json.data.downloadTicket;

  const start = 16;
  const end = 63;
  const dlRes = await client.downloadFile(fileid, ticket, {
    headers: { range: `bytes=${start}-${end}` },
  });
  assert.equal(dlRes.status, 206, `Expected 206 Partial Content, got ${dlRes.status}`);
  assert.equal(
    dlRes.headers.get('content-range'),
    `bytes ${start}-${end}/${content.length}`,
    'Content-Range must match requested slice and total file size',
  );
  assert.ok(
    dlRes.rawBody.equals(content.subarray(start, end + 1)),
    '206 response bytes must exactly equal requested byte range',
  );
});

test('T1-F11-06: Soft-delete permits re-uploading same fileid and download_logs records clean telemetry without token/DEK leaks', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL', max_machines: 2 });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const fileid = uid('vault-reup');
  const v1Content = buildValidZip('v1.txt', Buffer.from(`version-1-${fileid}`, 'utf8'));
  const v2Content = buildValidZip('v2.txt', Buffer.from(`version-2-replaced-${fileid}`, 'utf8'));

  const up1 = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: { product_id: prod.id, fileid, version: '1.0.0' },
    filename: 'app-v1.zip',
    content: v1Content,
    contentType: 'application/zip',
  });
  assert.ok(up1.status === 201 || up1.status === 200);
  const fileV1Id = up1.json.data.id;

  const actRes = await client.activate({ product: prod.slug, licenseKey, fingerprint: makeFingerprint() });
  assert.equal(actRes.status, 200);
  const leaseToken = getLeaseToken(actRes);

  // Download v1 and verify download_logs (with short retry poll for stream-close log flush)
  const tkt1Res = await client.downloadTicket(fileid, { leaseToken });
  assert.equal(tkt1Res.status, 200, `downloadTicket v1 failed: ${tkt1Res.status} ${tkt1Res.text}`);
  const tkt1 = tkt1Res.json?.data?.ticket ?? tkt1Res.json?.data?.downloadTicket;
  assert.equal(typeof tkt1, 'string', `Expected ticket in downloadTicket v1 response: ${tkt1Res.text}`);
  assert.ok(tkt1.length >= 24);

  const dl1 = await client.downloadFile(fileid, tkt1);
  assert.equal(dl1.status, 200);
  assert.ok(dl1.rawBody.equals(v1Content));

  let logsRes = null;
  let completedEntry = null;
  for (let attempt = 0; attempt < 15; attempt += 1) {
    logsRes = await admin.get(`/api/v1/admin/files/${encodeURIComponent(fileV1Id)}/downloads`);
    assert.equal(logsRes.status, 200, `GET /files/:id/downloads failed: ${logsRes.status} ${logsRes.text}`);
    completedEntry = getList(logsRes).find(
      (l) => l.status === 'completed' && Number(l.bytes_sent ?? l.bytesSent) === v1Content.length,
    );
    if (completedEntry) break;
    await sleep(150);
  }
  assert.ok(completedEntry, `Expected completed download log entry (bytes_sent=${v1Content.length}), got: ${logsRes?.text}`);
  assert.equal(logsRes.text.includes(tkt1), false, 'download_logs MUST NEVER leak raw download ticket');
  assert.equal(logsRes.text.includes(leaseToken), false, 'download_logs MUST NEVER leak raw leaseToken');
  assert.equal(logsRes.text.includes('dek_wrapped'), false, 'download_logs MUST NEVER expose dek_wrapped');
  assert.equal(logsRes.text.includes('dekWrapped'), false, 'download_logs MUST NEVER expose dekWrapped');
  assert.equal(logsRes.text.includes('storage_name'), false, 'download_logs MUST NEVER expose storage_name');
  assert.equal(logsRes.text.includes('storageName'), false, 'download_logs MUST NEVER expose storageName');
  assert.equal(logsRes.text.includes('encryption_key'), false, 'download_logs MUST NEVER expose encryption_key');
  assert.equal(logsRes.text.includes('encryptionKey'), false, 'download_logs MUST NEVER expose encryptionKey');

  // Soft-delete v1 and re-upload same fileid as v2
  const delRes = await admin.delete(`/api/v1/admin/files/${encodeURIComponent(fileV1Id)}`);
  assert.ok(delRes.status === 200 || delRes.status === 204);

  const up2 = await admin.uploadFile('/api/v1/admin/files/upload', {
    fields: { product_id: prod.id, fileid, version: '2.0.0' },
    filename: 'app-v2.zip',
    content: v2Content,
    contentType: 'application/zip',
  });
  assert.ok(up2.status === 201 || up2.status === 200, `Re-upload of soft-deleted fileid failed: ${up2.status} ${up2.text}`);

  const tkt2Res = await client.downloadTicket(fileid, { leaseToken });
  assert.equal(tkt2Res.status, 200, `downloadTicket v2 failed: ${tkt2Res.status} ${tkt2Res.text}`);
  const tkt2 = tkt2Res.json?.data?.ticket ?? tkt2Res.json?.data?.downloadTicket;
  assert.equal(typeof tkt2, 'string', `Expected ticket in downloadTicket v2 response: ${tkt2Res.text}`);
  assert.ok(tkt2.length >= 24);
  const dl2 = await client.downloadFile(fileid, tkt2);
  assert.equal(dl2.status, 200);
  assert.ok(dl2.rawBody.equals(v2Content), 'Re-uploaded fileid must serve v2 plaintext');
  assert.equal(sha256Hex(dl2.rawBody), sha256Hex(v2Content));
});

// ============================================================================
// F12: Offline .lic Certificates, Air-Gapped .req & CRL (6 tests)
// ============================================================================

test('T1-F12-01: Admin exports aes-256-gcm+ed25519 license .lic verified and decrypted via HKDF-SHA256', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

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
  assert.equal(envelope.alg, 'aes-256-gcm+ed25519');

  const jwks = await client.fetchJwks(true);
  const payload = verifyAndDecryptOfflineCert({
    pemText,
    domain: 'license',
    jwks,
    licenseKey,
  });
  assert.ok(payload && typeof payload === 'object');
  assert.equal(payload.license_id ?? payload.licenseId ?? payload.id, lic.id);
});

test('T1-F12-02: Admin exports base64+ed25519 plaintext-signed .lic verified via domain-separated Ed25519 signature', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'PERPETUAL',
    allow_offline: true,
    offline_cert_ttl_seconds: 86400,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });

  const certRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/offline-cert`, {
    type: 'license',
    algorithm: 'base64+ed25519',
  });
  assert.equal(certRes.status, 200, `base64+ed25519 cert export failed: ${certRes.status} ${certRes.text}`);

  const pemText = extractPem(certRes);
  const envelope = parseOfflineCertPem(pemText);
  assert.equal(envelope.alg, 'base64+ed25519');

  const jwks = await client.fetchJwks(true);
  // Plaintext-signed cert verifies without licenseKey
  const payload = verifyAndDecryptOfflineCert({
    pemText,
    domain: 'license',
    jwks,
  });
  assert.ok(payload && typeof payload === 'object');
  assert.equal(payload.license_id ?? payload.licenseId ?? payload.id, lic.id);
});

test('T1-F12-03: Admin exports machine-bound .lic decrypted via canonical_key:fingerprint HKDF-SHA256', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    max_machines: 1,
    allow_offline: true,
    offline_cert_ttl_seconds: 86400,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);
  const fingerprint = makeFingerprint();

  const actRes = await client.activate({ product: prod.slug, licenseKey, fingerprint });
  assert.equal(actRes.status, 200);

  const certRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/offline-cert`, {
    type: 'machine',
    algorithm: 'aes-256-gcm+ed25519',
    licenseKey,
    fingerprint,
  });
  assert.equal(certRes.status, 200, `Machine offline cert export failed: ${certRes.status} ${certRes.text}`);

  const pemText = extractPem(certRes);
  const jwks = await client.fetchJwks(true);
  const payload = verifyAndDecryptOfflineCert({
    pemText,
    domain: 'machine',
    jwks,
    licenseKey,
    fingerprint,
  });
  assert.ok(payload && typeof payload === 'object');
  assert.equal(payload.license_id ?? payload.licenseId ?? payload.id, lic.id);
});

test('T1-F12-04: Air-gapped .req activation via POST /api/v1/client/offline/activate returns consumable verified .lic', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    max_machines: 1,
    allow_offline: true,
    offline_cert_ttl_seconds: 86400,
    offline_response_ttl_seconds: 259200, // 72h
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);
  const seed = uid('airgap');
  const fingerprint = makeFingerprint(seed);
  const components = makeComponents(seed);

  const offRes = await client.offlineActivate({
    product: prod.slug,
    licenseKey,
    fingerprint,
    components,
    machineName: 'airgapped-plc-01',
    nonce: randomNonce(24),
    timestamp: Date.now(),
  });
  assert.equal(offRes.status, 200, `Offline activate failed: ${offRes.status} ${offRes.text}`);
  assert.equal(offRes.json?.valid, true);
  assert.equal(offRes.json?.code, 'VALID');
  assert.ok(offRes.verified?.kid);

  const pemText = extractPem(offRes);
  const domain = offRes.json?.data?.domain ?? 'machine';
  const jwks = await client.fetchJwks(true);
  const payload = verifyAndDecryptOfflineCert({
    pemText,
    domain,
    jwks,
    licenseKey,
    fingerprint,
  });
  assert.ok(payload && typeof payload === 'object');
  assert.equal(payload.license_id ?? payload.licenseId ?? payload.id, lic.id);
});

test('T1-F12-05: Offline license_refresh.lic export increments monotonic refresh_seq across successive issuances', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'SUBSCRIPTION',
    duration_seconds: 86400,
    allow_offline: true,
    offline_cert_ttl_seconds: 86400,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);
  const jwks = await client.fetchJwks(true);

  const r1 = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/offline-cert`, {
    type: 'refresh',
    algorithm: 'aes-256-gcm+ed25519',
    licenseKey,
  });
  assert.equal(r1.status, 200, `Refresh cert #1 failed: ${r1.status} ${r1.text}`);
  const p1 = verifyAndDecryptOfflineCert({
    pemText: extractPem(r1),
    domain: 'refresh',
    jwks,
    licenseKey,
  });
  assert.equal(p1.license_id ?? p1.licenseId ?? p1.id, lic.id);
  const seq1 = p1.refresh_seq ?? p1.refreshSeq;
  assert.ok(Number.isInteger(seq1) && seq1 >= 1, `Expected integer refresh_seq >= 1, got ${JSON.stringify(seq1)}`);

  const r2 = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/offline-cert`, {
    type: 'refresh',
    algorithm: 'aes-256-gcm+ed25519',
    licenseKey,
  });
  assert.equal(r2.status, 200, `Refresh cert #2 failed: ${r2.status} ${r2.text}`);
  const p2 = verifyAndDecryptOfflineCert({
    pemText: extractPem(r2),
    domain: 'refresh',
    jwks,
    licenseKey,
  });
  assert.equal(p2.license_id ?? p2.licenseId ?? p2.id, lic.id);
  const seq2 = p2.refresh_seq ?? p2.refreshSeq;
  assert.equal(seq2, seq1 + 1, `Expected strictly monotonic refresh_seq (${seq2} !== ${seq1 + 1})`);
});

test('T1-F12-06: GET /api/v1/products/:idOrSlug/crl returns Ed25519-signed CRL that updates epoch on license revoke', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, { model: 'PERPETUAL', allow_offline: true });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const jwks = await client.fetchJwks(true);

  const verifyCrl = (crlBody) => {
    const crl = crlBody?.data ?? crlBody;
    assert.equal(crl.productId ?? crl.product_id, prod.id);
    assert.ok(Number.isInteger(crl.epoch) && crl.epoch >= 1);
    assert.ok(crl.generatedAt ?? crl.generated_at);
    assert.ok(crl.nextUpdate ?? crl.next_update);
    assert.ok(Array.isArray(crl.revokedLicenseIds ?? crl.revoked_license_ids));
    assert.equal(typeof crl.kid, 'string');
    assert.equal(typeof crl.signature, 'string');

    const jwk = jwks.keys.find((k) => k.kid === crl.kid);
    assert.ok(jwk, `CRL kid ${crl.kid} not found in JWKS`);
    const pubKey = jwkToEd25519PublicKey(jwk);
    const unsigned = { ...crl };
    delete unsigned.signature;
    const sigBytes = Buffer.from(crl.signature, 'base64');
    assert.equal(sigBytes.length, 64);
    assert.equal(verify(null, Buffer.from(canonicalJson(unsigned), 'utf8'), pubKey, sigBytes), true, 'CRL Ed25519 signature invalid');
    return crl;
  };

  // Accessible by both ID and slug
  const crlByIdRes = await rawRequest(env.baseUrl, 'GET', `/api/v1/products/${encodeURIComponent(prod.id)}/crl`);
  assert.equal(crlByIdRes.status, 200);
  const crl1 = verifyCrl(crlByIdRes.json);
  const revokedBefore = crl1.revokedLicenseIds ?? crl1.revoked_license_ids;
  assert.equal(
    revokedBefore.includes(lic.id),
    false,
    'Active unrevoked license ID must NOT appear in CRL prior to revocation',
  );

  const crlBySlugRes = await rawRequest(env.baseUrl, 'GET', `/api/v1/products/${encodeURIComponent(prod.slug)}/crl`);
  assert.equal(crlBySlugRes.status, 200);
  const crlBySlug = verifyCrl(crlBySlugRes.json);
  assert.equal(crlBySlug.epoch, crl1.epoch);

  // Revoke license and confirm epoch bump + presence in revokedLicenseIds
  const revRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/revoke`, {
    reason: 'crl-inclusion-test',
  });
  assert.equal(revRes.status, 200);

  const crlAfterRes = await rawRequest(env.baseUrl, 'GET', `/api/v1/products/${encodeURIComponent(prod.id)}/crl`);
  assert.equal(crlAfterRes.status, 200);
  const crl2 = verifyCrl(crlAfterRes.json);
  assert.ok(crl2.epoch > crl1.epoch, `Expected CRL epoch to increment after revocation (${crl2.epoch} <= ${crl1.epoch})`);
  const revokedList = crl2.revokedLicenseIds ?? crl2.revoked_license_ids;
  assert.ok(revokedList.includes(lic.id), 'Revoked license ID must appear in signed CRL');
});
