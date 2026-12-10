import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { afterEach, describe, expect, it } from 'vitest';
import {
  closeDatabase,
  type CoreContext,
  CoreError,
  createCoreContext,
  loadConfig,
  openDatabase,
  PathTraversalError,
  resolveSafeVaultPath,
} from '../src/index.js';

async function streamToBuffer(stream: Readable): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array));
  }
  return Buffer.concat(chunks);
}

describe('Audit hash chain + immutability triggers, 12 MiB streaming FileVault & encrypted BackupService', () => {
  const tempDirs: string[] = [];
  const contexts: CoreContext[] = [];

  function makeTempCtx(): { ctx: CoreContext; dir: string; vaultDir: string } {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-vault-audit-'));
    tempDirs.push(dir);
    const vaultDir = path.join(dir, 'vault');
    const cfg = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: path.join(dir, 'test.db'),
      VAULT_DIR: vaultDir,
      MAX_UPLOAD_BYTES: String(25 * 1024 * 1024),
    });
    const ctx = createCoreContext(cfg, { sweepIntervalMs: 0 });
    contexts.push(ctx);
    return { ctx, dir, vaultDir };
  }

  afterEach(async () => {
    for (const c of contexts.splice(0)) {
      await c.close();
    }
    for (const d of tempDirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('enforces audit_logs SQL immutability triggers, Ed25519 checkpoints, tamper detection at exact row #42, and JSONL proof', () => {
    const { ctx } = makeTempCtx();

    const batch = Array.from({ length: 50 }, (_, idx) => ({
      actorType: 'admin' as const,
      actorId: 'admin-1',
      action: `test.event.${idx + 1}`,
      resourceType: 'license',
      resourceId: `lic-${idx + 1}`,
      severity: 'low' as const,
      metadata: { index: idx + 1 },
    }));
    ctx.auditLogs.appendBatch(batch);

    // SQL BEFORE UPDATE and BEFORE DELETE triggers MUST abort!
    expect(() =>
      ctx.db.prepare("UPDATE audit_logs SET action = 'tampered' WHERE sequence = 10").run(),
    ).toThrow(/audit_logs is append-only and immutable/);

    expect(() => ctx.db.prepare('DELETE FROM audit_logs WHERE sequence = 10').run()).toThrow(
      /audit_logs is append-only and immutable/,
    );

    const cp = ctx.auditLogs.createCheckpoint();
    expect(cp).not.toBeNull();
    expect(cp!.upToSequence).toBe(50);

    const intact = ctx.auditLogs.verifyChain();
    expect(intact.valid).toBe(true);
    expect(intact.checkedCount).toBe(50);
    expect(intact.checkpointsVerified).toBe(1);
    expect(intact.firstBrokenSequence).toBeNull();

    // JSONL proof export
    const jsonl = ctx.auditLogs.exportJsonlProof();
    const lines = jsonl.trim().split('\n');
    expect(lines).toHaveLength(51); // 1 header + 50 rows
    expect(JSON.parse(lines[0]).type).toBe('proof_header');

    // Simulate offline DB attacker dropping trigger & mutating row #42 -> verifyChain pinpoints exact sequence 42
    ctx.db.exec('DROP TRIGGER trg_audit_logs_no_update;');
    ctx.db
      .prepare("UPDATE audit_logs SET action = 'forged.action' WHERE sequence = 42")
      .run();

    const broken = ctx.auditLogs.verifyChain();
    expect(broken.valid).toBe(false);
    expect(broken.firstBrokenSequence).toBe(42);
    expect(broken.reason).toBe('ENTRY_HASH_MISMATCH');
  });

  it('streams 12 MiB file encrypt/decrypt + SHA-256 + Range slice + tamper detection + magic-byte orphan cleanup + soft-delete re-upload + single-use ticket', async () => {
    const { ctx, vaultDir } = makeTempCtx();
    const prod = ctx.products.create({ slug: 'vault-app', name: 'Vault App', keyPrefix: 'VLT' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Vault Policy',
      model: 'PERPETUAL',
    });
    const { license } = ctx.licenses.create({ productId: prod.id, policyId: pol.id });
    const act = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'vault-client-fp-001',
    });
    expect(act.valid).toBe(true);

    // 1. Path traversal blocked
    expect(() => resolveSafeVaultPath(vaultDir, '../etc/passwd')).toThrow(PathTraversalError);
    expect(() => resolveSafeVaultPath(vaultDir, 'subdir/file.enc')).toThrow(PathTraversalError);

    // 2. Forbidden extension & magic-byte mismatch rejected with ZERO orphan files left on disk
    await expect(
      ctx.fileVault.uploadStream({
        productId: prod.id,
        fileid: 'bad-html',
        filename: 'evil.html',
        stream: Readable.from([Buffer.from('<html><script>alert(1)</script></html>')]),
      }),
    ).rejects.toThrow(CoreError);

    await expect(
      ctx.fileVault.uploadStream({
        productId: prod.id,
        fileid: 'fake-zip',
        filename: 'payload.zip',
        stream: Readable.from([Buffer.from('NOT-A-ZIP-MAGIC-HEADER-12345')]),
      }),
    ).rejects.toThrow(CoreError);

    if (fs.existsSync(vaultDir)) {
      expect(fs.readdirSync(vaultDir)).toEqual([]);
    }

    // 3. 12 MiB streaming encrypt/decrypt + SHA-256 + byte-Range slice [1_000_000, 1_065_535]
    const twelveMiB = 12 * 1024 * 1024;
    const chunkSize = 64 * 1024;
    const totalChunks = twelveMiB / chunkSize;
    const expectedHash = crypto.createHash('sha256');
    const expectedSliceParts: Buffer[] = [];
    const rangeStart = 1_000_000;
    const rangeEnd = 1_065_535;

    // Deterministic streaming generator starting with valid ELF header (\x7fELF)
    function create12MiBSource(recordExpectations: boolean): Readable {
      let idx = 0;
      let offset = 0;
      return new Readable({
        read() {
          if (idx >= totalChunks) {
            this.push(null);
            return;
          }
          const buf = Buffer.allocUnsafe(chunkSize);
          // Fill deterministically per chunk index
          buf.fill((idx * 37 + 13) & 0xff);
          if (idx === 0) {
            buf[0] = 0x7f;
            buf[1] = 0x45;
            buf[2] = 0x4c;
            buf[3] = 0x46;
          }
          if (recordExpectations) {
            expectedHash.update(buf);
            const cStart = offset;
            const cEnd = offset + buf.byteLength - 1;
            if (cEnd >= rangeStart && cStart <= rangeEnd) {
              const s = Math.max(0, rangeStart - cStart);
              const e = Math.min(buf.byteLength, rangeEnd - cStart + 1);
              expectedSliceParts.push(Buffer.from(buf.subarray(s, e)));
            }
          }
          offset += buf.byteLength;
          idx++;
          this.push(buf);
        },
      });
    }

    const uploaded = await ctx.fileVault.uploadStream({
      productId: prod.id,
      fileid: 'core-binary',
      filename: 'engine.elf',
      version: '2.0.0',
      description: '12 MiB engine binary',
      stream: create12MiBSource(true),
    });

    const expectedSha256 = expectedHash.digest('hex');
    const expectedRangeBuf = Buffer.concat(expectedSliceParts);

    expect(uploaded.fileSize).toBe(twelveMiB);
    expect(uploaded.sha256Hash).toBe(expectedSha256);
    // Safe DTO MUST NOT expose dek_wrapped / storage_name / iv_hex / auth_tag_hex
    expect('dek_wrapped' in uploaded).toBe(false);
    expect('storage_name' in uploaded).toBe(false);

    // Full streaming decrypt & SHA-256 verification
    const fullDec = ctx.fileVault.createDecryptStream(uploaded.id);
    const actualHash = crypto.createHash('sha256');
    let actualBytes = 0;
    for await (const c of fullDec.stream) {
      const buf = Buffer.isBuffer(c) ? c : Buffer.from(c as Uint8Array);
      actualHash.update(buf);
      actualBytes += buf.byteLength;
    }
    expect(actualBytes).toBe(twelveMiB);
    expect(actualHash.digest('hex')).toBe(expectedSha256);

    // Byte-Range streaming slice [1_000_000, 1_065_535]
    const rangeDec = ctx.fileVault.createDecryptStream(uploaded.id, {
      start: rangeStart,
      end: rangeEnd,
    });
    const actualSlice = await streamToBuffer(rangeDec.stream);
    expect(actualSlice.byteLength).toBe(rangeEnd - rangeStart + 1);
    expect(actualSlice.equals(expectedRangeBuf)).toBe(true);

    // 4. Single-use 30s download ticket: 1st succeeds, 2nd rejected!
    const issued = ctx.fileVault.issueDownloadTicket({
      fileId: uploaded.id,
      leaseId: act.lease!.id,
      licenseId: license.id,
      ttlSeconds: 30,
    });
    const consumed1 = ctx.fileVault.consumeDownloadTicket(issued.ticket, uploaded.id);
    expect(consumed1.file.id).toBe(uploaded.id);
    expect(() => ctx.fileVault.consumeDownloadTicket(issued.ticket, uploaded.id)).toThrow(CoreError);

    // 5. Tampered ciphertext on disk MUST fail GCM auth tag verification during streaming decrypt
    const rowMeta = ctx.db
      .prepare('SELECT storage_name FROM files WHERE id = ?')
      .get(uploaded.id) as { storage_name: string };
    const blobPath = resolveSafeVaultPath(vaultDir, rowMeta.storage_name);
    const fd = fs.openSync(blobPath, 'r+');
    try {
      const byte = Buffer.alloc(1);
      fs.readSync(fd, byte, 0, 1, 1024);
      byte[0] ^= 0xff;
      fs.writeSync(fd, byte, 0, 1, 1024);
    } finally {
      fs.closeSync(fd);
    }
    const tamperedDec = ctx.fileVault.createDecryptStream(uploaded.id);
    await expect(streamToBuffer(tamperedDec.stream)).rejects.toThrow();

    // 6. Duplicate active fileid rejected, softDelete allows immediate re-upload of identical fileid!
    await expect(
      ctx.fileVault.uploadStream({
        productId: prod.id,
        fileid: 'core-binary',
        filename: 'v2.txt',
        stream: Readable.from([Buffer.from('duplicate active')]),
      }),
    ).rejects.toThrow(CoreError);

    ctx.fileVault.softDelete(uploaded.id, 'admin-1');
    expect(fs.existsSync(blobPath)).toBe(false);

    const reuploaded = await ctx.fileVault.uploadStream({
      productId: prod.id,
      fileid: 'core-binary',
      filename: 'engine-v2.txt',
      version: '2.0.1',
      stream: Readable.from([Buffer.from('fresh version 2.0.1 content')]),
    });
    expect(reuploaded.fileid).toBe('core-binary');
    expect(reuploaded.isActive).toBe(true);
  });

  it('creates and decrypts an AES-256-GCM encrypted online SQLite WAL backup and leaves zero plaintext temp files', async () => {
    const { ctx, dir } = makeTempCtx();
    ctx.products.create({ slug: 'backup-check', name: 'Backup Check', keyPrefix: 'BCK' });

    const backupDir = path.join(dir, 'backups');
    const result = await ctx.backups.createEncryptedBackup({
      outputDir: backupDir,
      actorId: 'admin-1',
    });

    expect(fs.existsSync(result.encryptedPath)).toBe(true);
    expect(result.sizeBytes).toBeGreaterThan(34);
    // Ensure zero .db.tmp plaintext files remain
    expect(fs.readdirSync(backupDir).filter((f) => f.endsWith('.tmp'))).toEqual([]);

    const restoredPath = path.join(dir, 'restored.db');
    await ctx.backups.decryptBackup(result.encryptedPath, restoredPath);

    const restoredDb = openDatabase(restoredPath, { readonly: true, autoMigrate: false });
    try {
      const prod = restoredDb
        .prepare("SELECT slug, name FROM products WHERE slug = 'backup-check'")
        .get() as { slug: string; name: string } | undefined;
      expect(prod).toEqual({ slug: 'backup-check', name: 'Backup Check' });
    } finally {
      closeDatabase(restoredDb);
    }

    // Wrong KEK rejected & dest cleaned up
    const badPath = path.join(dir, 'bad-restore.db');
    await expect(
      ctx.backups.decryptBackup(result.encryptedPath, badPath, crypto.randomBytes(32)),
    ).rejects.toThrow();
    expect(fs.existsSync(badPath)).toBe(false);

    await result.cleanup();
    expect(fs.existsSync(result.encryptedPath)).toBe(false);
  });
});
