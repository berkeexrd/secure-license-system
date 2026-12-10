import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type Database from 'better-sqlite3';
import {
  createAesGcmDecryptStream,
  createAesGcmEncryptStream,
} from '../crypto/aead.js';
import { CryptoError } from '../crypto/errors.js';
import { nowIso } from '../time.js';
import type { AuditLogService } from './audit-log.service.js';

const BACKUP_MAGIC = Buffer.from('SLSBK1', 'ascii'); // 6 bytes
const BACKUP_HKDF_INFO = Buffer.from('sls-db-backup-v1', 'utf8');
const BACKUP_HEADER_LEN = BACKUP_MAGIC.byteLength + 12; // 18 bytes
const AUTH_TAG_LEN = 16;

export interface EncryptedBackupResult {
  encryptedPath: string;
  sizeBytes: number;
  sha256: string;
  createdAt: string;
  cleanup: () => Promise<void>;
}

function deriveBackupKey(masterKek: Buffer, iv12: Buffer): Buffer {
  return Buffer.from(crypto.hkdfSync('sha256', masterKek, iv12, BACKUP_HKDF_INFO, 32));
}

export class BackupService {
  private readonly db: Database.Database;
  private readonly masterKek: Buffer;
  private readonly auditLogs?: AuditLogService;

  constructor(deps: {
    db: Database.Database;
    masterKek: Buffer;
    auditLogs?: AuditLogService;
  }) {
    this.db = deps.db;
    this.masterKek = deps.masterKek;
    this.auditLogs = deps.auditLogs;
  }

  /**
   * Takes a consistent online SQLite WAL backup (`db.backup(tmp)`), streams it into an
   * AES-256-GCM encrypted file (`SLSBK1` + 12B IV + ciphertext + 16B tag), and guarantees
   * immediate deletion of the temporary plaintext SQLite dump.
   */
  async createEncryptedBackup(opts?: {
    outputDir?: string;
    actorId?: string;
  }): Promise<EncryptedBackupResult> {
    const outDir = opts?.outputDir
      ? path.resolve(opts.outputDir)
      : path.join(os.tmpdir(), 'sls-backups');
    fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });

    const suffix = `${Date.now()}-${crypto.randomBytes(6).toString('hex')}`;
    const tmpPlainPath = path.join(outDir, `sls-plain-${suffix}.db.tmp`);
    const encryptedPath = path.join(outDir, `sls-backup-${suffix}.slsbk`);

    const iv = crypto.randomBytes(12);
    const key = deriveBackupKey(this.masterKek, iv);

    try {
      await this.db.backup(tmpPlainPath);

      const { transform: cipherStream, getAuthTag } = createAesGcmEncryptStream(
        key,
        BACKUP_MAGIC,
        iv,
      );
      const hash = crypto.createHash('sha256');

      const outStream = fs.createWriteStream(encryptedPath, { mode: 0o600 });
      let outStreamError: Error | null = null;
      outStream.once('error', (err) => {
        outStreamError = err;
      });

      const writeChunk = (chunk: Buffer): Promise<void> =>
        new Promise<void>((resolve, reject) => {
          if (outStreamError) {
            reject(outStreamError);
            return;
          }
          const onError = (err: Error) => {
            cleanup();
            reject(err);
          };
          const onDrain = () => {
            cleanup();
            resolve();
          };
          const cleanup = () => {
            outStream.off('error', onError);
            outStream.off('drain', onDrain);
          };
          outStream.once('error', onError);
          if (outStream.write(chunk)) {
            cleanup();
            resolve();
          } else {
            outStream.once('drain', onDrain);
          }
        });

      try {
        // Write header first and feed header into SHA-256
        const header = Buffer.concat([BACKUP_MAGIC, iv]);
        hash.update(header);
        await writeChunk(header);

        const hashTap = new Transform({
          transform(chunk: Buffer, _enc, cb) {
            hash.update(chunk);
            cb(null, chunk);
          },
        });

        // Stream ciphertext without ending outStream yet so we can append the 16B auth tag
        await pipeline(
          fs.createReadStream(tmpPlainPath),
          cipherStream,
          hashTap,
          new Transform({
            transform(chunk: Buffer, _enc, cb) {
              writeChunk(chunk).then(
                () => cb(),
                (err: unknown) => cb(err instanceof Error ? err : new Error(String(err))),
              );
            },
          }),
        );

        const authTag = getAuthTag();
        hash.update(authTag);
        await new Promise<void>((resolve, reject) => {
          if (outStreamError) {
            reject(outStreamError);
            return;
          }
          const onError = (err: Error) => {
            outStream.off('finish', onFinish);
            reject(err);
          };
          const onFinish = () => {
            outStream.off('error', onError);
            resolve();
          };
          outStream.once('error', onError);
          outStream.once('finish', onFinish);
          outStream.end(authTag);
        });
      } catch (writeErr) {
        outStream.destroy();
        throw writeErr;
      }

      const stat = fs.statSync(encryptedPath);
      const createdAt = nowIso();
      const sha256HexStr = hash.digest('hex');

      this.auditLogs?.append({
        actorType: opts?.actorId ? 'admin' : 'system',
        actorId: opts?.actorId ?? 'system',
        action: 'backup.created',
        resourceType: 'database_backup',
        resourceId: path.basename(encryptedPath),
        severity: 'high',
        metadata: { sizeBytes: stat.size, sha256: sha256HexStr },
      });

      return {
        encryptedPath,
        sizeBytes: stat.size,
        sha256: sha256HexStr,
        createdAt,
        cleanup: async () => {
          await fs.promises.unlink(encryptedPath).catch(() => {});
        },
      };
    } catch (err) {
      await fs.promises.unlink(encryptedPath).catch(() => {});
      throw err;
    } finally {
      key.fill(0);
      await fs.promises.unlink(tmpPlainPath).catch(() => {});
    }
  }

  /**
   * Streams and authenticates an encrypted `.slsbk` backup file into `destPlainPath` in O(1) RAM.
   * Cleans up `destPlainPath` if header or AES-256-GCM auth tag verification fails.
   */
  async decryptBackup(
    encryptedPath: string,
    destPlainPath: string,
    masterKek: Buffer = this.masterKek,
  ): Promise<{ sizeBytes: number }> {
    const stat = await fs.promises.stat(encryptedPath);
    if (stat.size < BACKUP_HEADER_LEN + AUTH_TAG_LEN) {
      throw new CryptoError('INVALID_ENVELOPE', 'Encrypted backup file is truncated');
    }

    const fd = await fs.promises.open(encryptedPath, 'r');
    const headerBuf = Buffer.alloc(BACKUP_HEADER_LEN);
    const tagBuf = Buffer.alloc(AUTH_TAG_LEN);
    try {
      await fd.read(headerBuf, 0, BACKUP_HEADER_LEN, 0);
      await fd.read(tagBuf, 0, AUTH_TAG_LEN, stat.size - AUTH_TAG_LEN);
    } finally {
      await fd.close();
    }

    if (!headerBuf.subarray(0, BACKUP_MAGIC.byteLength).equals(BACKUP_MAGIC)) {
      throw new CryptoError('INVALID_ENVELOPE', 'Invalid backup magic header (expected SLSBK1)');
    }

    const iv = headerBuf.subarray(BACKUP_MAGIC.byteLength, BACKUP_HEADER_LEN);
    const key = deriveBackupKey(masterKek, iv);

    const FS_IO_ERROR_CODES = new Set([
      'EACCES',
      'EPERM',
      'EROFS',
      'ENOSPC',
      'EISDIR',
      'ENOENT',
      'ENOTDIR',
      'EMFILE',
      'ENFILE',
      'EIO',
    ]);

    let createdDest = false;
    let outHandle: fs.promises.FileHandle | null = null;
    try {
      await fs.promises.mkdir(path.dirname(path.resolve(destPlainPath)), { recursive: true });
      outHandle = await fs.promises.open(destPlainPath, 'w', 0o600);
      createdDest = true;

      const ciphertextEnd = stat.size - AUTH_TAG_LEN - 1;
      const decipher = createAesGcmDecryptStream(key, iv, tagBuf, BACKUP_MAGIC);
      const readStream =
        ciphertextEnd >= BACKUP_HEADER_LEN
          ? fs.createReadStream(encryptedPath, {
              start: BACKUP_HEADER_LEN,
              end: ciphertextEnd,
            })
          : Readable.from([]); // 0-byte payload

      const writeStream = outHandle.createWriteStream({ autoClose: true });
      outHandle = null; // ownership transferred to writeStream
      await pipeline(readStream, decipher, writeStream);
      const outStat = await fs.promises.stat(destPlainPath);
      return { sizeBytes: outStat.size };
    } catch (err) {
      if (outHandle) {
        await outHandle.close().catch(() => {});
      }
      if (createdDest) {
        await fs.promises.unlink(destPlainPath).catch(() => {});
      }
      const errCode = (err as NodeJS.ErrnoException | null | undefined)?.code;
      if (typeof errCode === 'string' && FS_IO_ERROR_CODES.has(errCode)) {
        throw err;
      }
      throw new CryptoError('DECRYPTION_FAILED', 'Backup decryption or authentication failed', {
        cause: err,
      });
    } finally {
      key.fill(0);
    }
  }
}
