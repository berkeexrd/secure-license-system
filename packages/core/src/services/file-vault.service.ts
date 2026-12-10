import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { type Readable, Transform, type TransformCallback } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type Database from 'better-sqlite3';
import {
  createAesGcmDecryptStream,
  createAesGcmEncryptStream,
  generateFileDek,
  unwrapFileDek,
  wrapFileDek,
} from '../crypto/aead.js';
import { hashOpaqueToken, randomBase64Url } from '../crypto/hmac.js';
import { resolveNullableUserId, runImmediateTransaction } from '../db/connection.js';
import {
  buildAllowlistedUpdate,
  DOWNLOAD_LOG_SORT_COLUMNS,
  FILE_SORT_COLUMNS,
  FILE_UPDATE_COLUMNS,
  normalizePagination,
  type PaginationParams,
  resolveOrderBy,
} from '../db/sql-allowlist.js';
import { CoreError, PathTraversalError } from '../errors.js';
import { addSecondsIso, nowIso, parseIsoMs } from '../time.js';
import type {
  DownloadLogDto,
  DownloadStatus,
  FilePublicDto,
  PaginatedResult,
  UserRole,
} from '../types/domain.js';
import type { AuditLogService } from './audit-log.service.js';
import {
  computePolicyEntitlementDefaultExpiry,
  type EntitlementAnchorRow,
  type LicenseService,
} from './license.service.js';

interface FileRow {
  id: string;
  product_id: string;
  fileid: string;
  filename: string;
  storage_name: string;
  mime_type: string;
  description: string | null;
  version: string | null;
  file_size: number;
  sha256_hash: string;
  dek_wrapped: string;
  iv_hex: string;
  auth_tag_hex: string;
  required_entitlement: string | null;
  is_active: number;
  download_count: number;
  uploaded_by: string | null;
  created_at: string;
  updated_at: string;
}

interface DownloadLogRow {
  id: string;
  file_id: string;
  license_id: string | null;
  user_id: string | null;
  lease_id: string | null;
  client_ip: string | null;
  file_size: number;
  bytes_sent: number;
  status: DownloadStatus;
  error_message: string | null;
  started_at: string;
  completed_at: string | null;
}

const FORBIDDEN_EXTENSIONS = new Set([
  '.html',
  '.htm',
  '.xhtml',
  '.svg',
  '.js',
  '.mjs',
  '.cjs',
  '.php',
  '.phtml',
  '.jsp',
  '.asp',
  '.aspx',
  '.cgi',
  '.sh',
  '.bash',
  '.zsh',
  '.ksh',
  '.csh',
  '.bat',
  '.cmd',
  '.ps1',
  '.vbs',
  '.hta',
]);

const TEXT_EXTENSIONS = new Set([
  '.txt',
  '.json',
  '.csv',
  '.yaml',
  '.yml',
  '.lic',
  '.pem',
  '.ini',
  '.toml',
  '.md',
  '.cfg',
  '.conf',
  '.log',
]);

const SAFE_MIME_TYPE_REGEX =
  /^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$/i;

const FORBIDDEN_VAULT_MIME_TYPES = new Set([
  'text/html',
  'application/xhtml+xml',
  'image/svg+xml',
  'text/javascript',
  'application/javascript',
  'application/x-javascript',
  'text/ecmascript',
  'application/ecmascript',
]);

const STORAGE_NAME_REGEX = /^[a-f0-9-]{36}\.enc$/i;
const FILEID_REGEX = /^[a-zA-Z0-9._-]{1,128}$/;

/**
 * Validates that a vault MIME type conforms strictly to RFC 6838 `type/subtype` syntax
 * (zero whitespace, CR/LF, control chars, or parameters) and is not an active web-executable type.
 */
export function assertSafeVaultMimeType(mimeType: string): string {
  if (typeof mimeType !== 'string' || mimeType.length === 0 || mimeType.length > 128) {
    throw new CoreError(
      'VALIDATION_ERROR',
      'Invalid MIME type: must be a valid RFC 6838 type/subtype',
      400,
    );
  }
  if (!SAFE_MIME_TYPE_REGEX.test(mimeType)) {
    throw new CoreError(
      'VALIDATION_ERROR',
      'Invalid MIME type: must match RFC 6838 type/subtype with no whitespace, control characters, or parameters',
      400,
    );
  }
  const normalized = mimeType.toLowerCase();
  if (FORBIDDEN_VAULT_MIME_TYPES.has(normalized)) {
    throw new CoreError(
      'VALIDATION_ERROR',
      `MIME type "${normalized}" is forbidden in the encrypted vault`,
      400,
    );
  }
  return normalized;
}

/**
 * Defensive Content-Type header sanitizer for download streaming (falls back to
 * `application/octet-stream` if a legacy database row carries an invalid or unsafe MIME type).
 */
export function sanitizeVaultMimeTypeForHeader(mimeType: string | null | undefined): string {
  if (typeof mimeType !== 'string') {
    return 'application/octet-stream';
  }
  try {
    return assertSafeVaultMimeType(mimeType);
  } catch {
    return 'application/octet-stream';
  }
}

/**
 * Strictly enforces vault directory containment, blocking path traversal (`..`, separators, NUL).
 */
export function resolveSafeVaultPath(vaultDir: string, storageName: string): string {
  if (
    typeof storageName !== 'string' ||
    storageName.length === 0 ||
    storageName.includes('/') ||
    storageName.includes('\\') ||
    storageName.includes('..') ||
    storageName.includes('\0') ||
    !STORAGE_NAME_REGEX.test(storageName)
  ) {
    throw new PathTraversalError(`Illegal vault storage name "${storageName}"`);
  }

  const baseDir = path.resolve(vaultDir);
  const resolved = path.resolve(baseDir, storageName);
  if (!resolved.startsWith(baseDir + path.sep)) {
    throw new PathTraversalError(`Resolved path escapes vault directory "${baseDir}"`);
  }
  return resolved;
}

const HEADER_INSPECT_BYTES = 4096;
const MAX_WHITESPACE_PREFIX_BYTES = 4096;
const MAX_HEADER_BUFFER_BYTES = MAX_WHITESPACE_PREFIX_BYTES + HEADER_INSPECT_BYTES;

function isAsciiWhitespace(byte: number): boolean {
  return byte === 0x20 || byte === 0x09 || byte === 0x0a || byte === 0x0d || byte === 0x0c;
}

function hasUnsafeFilenameChar(filename: string): boolean {
  for (let i = 0; i < filename.length; i++) {
    const code = filename.charCodeAt(i);
    if (
      code <= 0x1f ||
      code === 0x7f ||
      code === 0x22 || // "
      code === 0x2f || // /
      code === 0x5c // \
    ) {
      return true;
    }
  }
  return false;
}

function assertSafeVaultFilename(filename: string): string {
  if (
    typeof filename !== 'string' ||
    filename.length === 0 ||
    filename.length > 255 ||
    filename === '.' ||
    filename === '..' ||
    hasUnsafeFilenameChar(filename)
  ) {
    throw new PathTraversalError('Illegal filename');
  }
  const ext = path.extname(filename).toLowerCase();
  if (FORBIDDEN_EXTENSIONS.has(ext)) {
    throw new CoreError(
      'FILE_TYPE_FORBIDDEN',
      `File extension "${ext}" is forbidden in the encrypted vault`,
      400,
    );
  }
  return ext;
}

export function validateFilenameAndMagicBytes(filename: string, headChunk: Buffer): void {
  const ext = assertSafeVaultFilename(filename);

  if (headChunk.byteLength === 0) {
    return; // zero-byte files allowed for non-forbidden extensions
  }

  // Strip optional UTF-8 BOM (EF BB BF) before checking web/script polyglot headers
  let inspectBuf = headChunk;
  if (
    inspectBuf.byteLength >= 3 &&
    inspectBuf[0] === 0xef &&
    inspectBuf[1] === 0xbb &&
    inspectBuf[2] === 0xbf
  ) {
    inspectBuf = inspectBuf.subarray(3);
  }

  // Skip up to MAX_WHITESPACE_PREFIX_BYTES (4096) of leading ASCII whitespace
  let wsEnd = 0;
  const maxWs = Math.min(inspectBuf.byteLength, MAX_WHITESPACE_PREFIX_BYTES);
  while (wsEnd < maxWs && isAsciiWhitespace(inspectBuf[wsEnd])) {
    wsEnd++;
  }

  // Reject HTML/SVG/XML-SVG/PHP/script polyglot payloads regardless of extension,
  // stripping XML/HTML comments (`<!-- ... -->`) so comment-padded polyglots cannot evade checks.
  const headAsciiRaw = inspectBuf
    .subarray(wsEnd, Math.min(wsEnd + HEADER_INSPECT_BYTES, inspectBuf.byteLength))
    .toString('utf8')
    .trimStart()
    .toLowerCase();
  const headAscii = headAsciiRaw.replace(/<!--[\s\S]*?-->/g, '').trimStart();

  const hasWebPolyglotTag =
    headAscii.includes('<svg') ||
    headAscii.includes('<html') ||
    headAscii.includes('<script') ||
    headAscii.includes('<?php') ||
    headAscii.includes('<!doctype html');

  if (
    headAscii.startsWith('<!doctype html') ||
    headAscii.startsWith('<html') ||
    headAscii.startsWith('<svg') ||
    headAscii.startsWith('<?php') ||
    headAscii.startsWith('<script') ||
    (headAscii.startsWith('<?xml') && hasWebPolyglotTag) ||
    (TEXT_EXTENSIONS.has(ext) && hasWebPolyglotTag)
  ) {
    throw new CoreError(
      'FILE_TYPE_FORBIDDEN',
      'Executable web/script magic header is forbidden in the vault',
      400,
    );
  }

  const startsWith = (bytes: readonly number[]): boolean => {
    if (headChunk.byteLength < bytes.length) return false;
    for (let i = 0; i < bytes.length; i++) {
      if (headChunk[i] !== bytes[i]) return false;
    }
    return true;
  };

  if (ext === '.exe' || ext === '.dll') {
    if (!startsWith([0x4d, 0x5a])) {
      throw new CoreError('FILE_TYPE_FORBIDDEN', `Magic bytes do not match PE binary for "${ext}"`, 400);
    }
  } else if (ext === '.zip' || ext === '.jar' || ext === '.whl') {
    if (!startsWith([0x50, 0x4b, 0x03, 0x04]) && !startsWith([0x50, 0x4b, 0x05, 0x06])) {
      throw new CoreError('FILE_TYPE_FORBIDDEN', `Magic bytes do not match ZIP archive for "${ext}"`, 400);
    }
  } else if (ext === '.gz' || ext === '.tgz') {
    if (!startsWith([0x1f, 0x8b])) {
      throw new CoreError('FILE_TYPE_FORBIDDEN', `Magic bytes do not match GZIP archive for "${ext}"`, 400);
    }
  } else if (ext === '.pdf') {
    if (!startsWith([0x25, 0x50, 0x44, 0x46, 0x2d])) {
      throw new CoreError('FILE_TYPE_FORBIDDEN', 'Magic bytes do not match %PDF- header', 400);
    }
  } else if (ext === '.png') {
    if (!startsWith([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
      throw new CoreError('FILE_TYPE_FORBIDDEN', 'Magic bytes do not match PNG header', 400);
    }
  } else if (ext === '.jpg' || ext === '.jpeg') {
    if (!startsWith([0xff, 0xd8, 0xff])) {
      throw new CoreError('FILE_TYPE_FORBIDDEN', 'Magic bytes do not match JPEG header', 400);
    }
  } else if (ext === '.wasm') {
    if (!startsWith([0x00, 0x61, 0x73, 0x6d])) {
      throw new CoreError('FILE_TYPE_FORBIDDEN', 'Magic bytes do not match WebAssembly header', 400);
    }
  } else if (ext === '.elf' || ext === '.so') {
    if (!startsWith([0x7f, 0x45, 0x4c, 0x46])) {
      throw new CoreError('FILE_TYPE_FORBIDDEN', 'Magic bytes do not match ELF header', 400);
    }
  } else if (TEXT_EXTENSIONS.has(ext)) {
    // Reject binary NUL bytes inside declared text files
    if (headChunk.includes(0x00)) {
      throw new CoreError('FILE_TYPE_FORBIDDEN', `Binary NUL bytes rejected for text extension "${ext}"`, 400);
    }
  }
}

/**
 * O(1) RAM byte-range slicing transform.
 * Consumes ALL upstream bytes (so AES-256-GCM decipher.final() verifies the full auth tag!)
 * while forwarding only bytes within inclusive `[start, end]`.
 */
class ByteRangeSliceTransform extends Transform {
  private offset = 0;
  private readonly rangeStart: number;
  private readonly rangeEnd: number;

  constructor(start: number, end: number) {
    super();
    this.rangeStart = start;
    this.rangeEnd = end;
  }

  override _transform(chunk: Buffer, _encoding: BufferEncoding, cb: TransformCallback): void {
    const chunkStart = this.offset;
    const chunkEnd = chunkStart + chunk.byteLength - 1;
    this.offset += chunk.byteLength;

    if (chunkEnd >= this.rangeStart && chunkStart <= this.rangeEnd) {
      const sliceStart = Math.max(0, this.rangeStart - chunkStart);
      const sliceEnd = Math.min(chunk.byteLength, this.rangeEnd - chunkStart + 1);
      this.push(chunk.subarray(sliceStart, sliceEnd));
    }
    cb();
  }
}

export interface UploadFileStreamInput {
  productId: string;
  fileid: string;
  filename: string;
  mimeType?: string;
  description?: string | null;
  version?: string | null;
  requiredEntitlement?: string | null;
  allowedRoles?: UserRole[];
  uploadedBy?: string | null;
  stream: Readable;
}

export interface FileStatsOverview {
  totalActiveFiles: number;
  totalStorageBytes: number;
  totalDownloads: number;
  completedDownloads: number;
  failedDownloads: number;
}

export class FileVaultService {
  private readonly db: Database.Database;
  private readonly vaultDir: string;
  private readonly masterKek: Buffer;
  private readonly tokenPepper: Buffer;
  private readonly maxUploadBytes: number;
  private readonly licenses?: LicenseService;
  private readonly auditLogs?: AuditLogService;

  constructor(deps: {
    db: Database.Database;
    vaultDir: string;
    masterKek: Buffer;
    tokenPepper: Buffer;
    maxUploadBytes?: number;
    licenses?: LicenseService;
    auditLogs?: AuditLogService;
  }) {
    this.db = deps.db;
    this.vaultDir = path.resolve(deps.vaultDir);
    this.masterKek = deps.masterKek;
    this.tokenPepper = deps.tokenPepper;
    this.maxUploadBytes = deps.maxUploadBytes ?? 104_857_600;
    this.licenses = deps.licenses;
    this.auditLogs = deps.auditLogs;
  }

  private getRolesForFile(fileId: string): UserRole[] {
    const rows = this.db
      .prepare('SELECT role FROM file_roles WHERE file_id = ? ORDER BY role ASC')
      .all(fileId) as Array<{ role: UserRole }>;
    return rows.map((r) => r.role);
  }

  private mapPublicDto(row: FileRow): FilePublicDto {
    return {
      id: row.id,
      productId: row.product_id,
      fileid: row.fileid,
      filename: row.filename,
      mimeType: row.mime_type,
      description: row.description,
      version: row.version,
      fileSize: row.file_size,
      sha256Hash: row.sha256_hash,
      requiredEntitlement: row.required_entitlement,
      allowedRoles: this.getRolesForFile(row.id),
      isActive: row.is_active === 1,
      downloadCount: row.download_count,
      uploadedBy: row.uploaded_by,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  /**
   * Single-pass O(1) RAM streaming AES-256-GCM upload with magic-byte verification,
   * size cap enforcement, SHA-256 plaintext hashing, and guaranteed orphan unlink on ANY error.
   */
  async uploadStream(input: UploadFileStreamInput): Promise<FilePublicDto> {
    if (!FILEID_REGEX.test(input.fileid)) {
      input.stream.resume();
      throw new CoreError('VALIDATION_ERROR', `Invalid fileid "${input.fileid}"`, 400);
    }

    // Preliminary filename, extension, and MIME type check before touching disk
    let ext: string;
    let safeMimeType: string;
    try {
      ext = assertSafeVaultFilename(input.filename);
      safeMimeType = assertSafeVaultMimeType(input.mimeType ?? 'application/octet-stream');
    } catch (err) {
      input.stream.resume();
      throw err;
    }

    fs.mkdirSync(this.vaultDir, { recursive: true, mode: 0o750 });

    const id = crypto.randomUUID();
    const storageName = `${crypto.randomUUID()}.enc`;
    const safePath = resolveSafeVaultPath(this.vaultDir, storageName);
    const dek = generateFileDek();
    const aad = `${input.productId}|${storageName}`;
    const { transform: encryptTransform, iv, getAuthTag } = createAesGcmEncryptStream(dek, aad);
    const sha256Hash = crypto.createHash('sha256');

    const isTextExt = TEXT_EXTENSIONS.has(ext);
    let totalBytes = 0;
    let inspectedHeader = false;
    let headerChunks: Buffer[] = [];
    let headerBufferedBytes = 0;
    let bomMatched = 0;
    let leadingWsBytes = 0;
    let seenNonWhitespace = false;
    let contentBufferedBytes = 0;
    const maxBytes = this.maxUploadBytes;
    const filename = input.filename;

    // Buffer up to 4096B of leading whitespace + 4096B of content (<= 8 KiB, strictly O(1) RAM)
    // before running magic-byte/polyglot validation (or run on EOF in flush) so chunk-split,
    // leading-space, and XML-comment polyglot attacks cannot evade detection.
    const inspectAndHash = new Transform({
      transform(rawChunk: Buffer | Uint8Array | string, _encoding, cb) {
        const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(rawChunk);
        totalBytes += chunk.byteLength;
        if (totalBytes > maxBytes) {
          cb(
            new CoreError(
              'FILE_TOO_LARGE',
              `Upload exceeds maximum allowed size of ${maxBytes} bytes`,
              413,
            ),
          );
          return;
        }
        if (isTextExt && chunk.includes(0x00)) {
          cb(
            new CoreError(
              'FILE_TYPE_FORBIDDEN',
              `Binary NUL bytes rejected for text extension "${ext}"`,
              400,
            ),
          );
          return;
        }

        if (!inspectedHeader) {
          if (chunk.byteLength > 0) {
            headerChunks.push(chunk);
            headerBufferedBytes += chunk.byteLength;
            if (!seenNonWhitespace) {
              for (let idx = 0; idx < chunk.byteLength; idx++) {
                const byte = chunk[idx];
                if (bomMatched === 0 && leadingWsBytes === 0 && byte === 0xef) {
                  bomMatched = 1;
                  continue;
                }
                if (bomMatched === 1 && byte === 0xbb) {
                  bomMatched = 2;
                  continue;
                }
                if (bomMatched === 2 && byte === 0xbf) {
                  bomMatched = 3;
                  continue;
                }
                bomMatched = 3;
                if (leadingWsBytes < MAX_WHITESPACE_PREFIX_BYTES && isAsciiWhitespace(byte)) {
                  leadingWsBytes++;
                  continue;
                }
                seenNonWhitespace = true;
                contentBufferedBytes += chunk.byteLength - idx;
                break;
              }
            } else {
              contentBufferedBytes += chunk.byteLength;
            }
          }
          if (
            contentBufferedBytes >= HEADER_INSPECT_BYTES ||
            headerBufferedBytes >= MAX_HEADER_BUFFER_BYTES
          ) {
            const combined = Buffer.concat(headerChunks);
            headerChunks = [];
            inspectedHeader = true;
            try {
              validateFilenameAndMagicBytes(filename, combined);
            } catch (err) {
              cb(err as Error);
              return;
            }
            sha256Hash.update(combined);
            cb(null, combined);
            return;
          }
          cb();
          return;
        }

        sha256Hash.update(chunk);
        cb(null, chunk);
      },
      flush(cb) {
        if (!inspectedHeader) {
          const combined =
            headerChunks.length > 0 ? Buffer.concat(headerChunks) : Buffer.alloc(0);
          headerChunks = [];
          inspectedHeader = true;
          try {
            validateFilenameAndMagicBytes(filename, combined);
          } catch (err) {
            cb(err as Error);
            return;
          }
          if (combined.byteLength > 0) {
            sha256Hash.update(combined);
            this.push(combined);
          }
        }
        cb();
      },
    });

    const writeStream = fs.createWriteStream(safePath, { mode: 0o600 });

    try {
      await pipeline(input.stream, inspectAndHash, encryptTransform, writeStream);

      const authTag = getAuthTag();
      const sha256HexStr = sha256Hash.digest('hex');
      const dekWrapped = wrapFileDek(dek, id, this.masterKek);
      const ts = nowIso();

      runImmediateTransaction(this.db, () => {
        try {
          this.db
            .prepare(
              `INSERT INTO files (
                id, product_id, fileid, filename, storage_name, mime_type,
                description, version, file_size, sha256_hash, dek_wrapped,
                iv_hex, auth_tag_hex, required_entitlement, is_active,
                download_count, uploaded_by, created_at, updated_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?, ?)`,
            )
            .run(
              id,
              input.productId,
              input.fileid,
              input.filename,
              storageName,
              safeMimeType,
              input.description ?? null,
              input.version ?? null,
              totalBytes,
              sha256HexStr,
              dekWrapped,
              iv.toString('hex'),
              authTag.toString('hex'),
              input.requiredEntitlement ?? null,
              resolveNullableUserId(this.db, input.uploadedBy),
              ts,
              ts,
            );
        } catch (err) {
          if (err instanceof Error && err.message.includes('UNIQUE constraint failed')) {
            throw new CoreError(
              'CONFLICT',
              `Active file with fileid "${input.fileid}" already exists for this product`,
              409,
            );
          }
          if (err instanceof Error && err.message.includes('FOREIGN KEY constraint failed')) {
            throw new CoreError('NOT_FOUND', `Product "${input.productId}" not found`, 404);
          }
          throw err;
        }

        if (input.allowedRoles && input.allowedRoles.length > 0) {
          const roleStmt = this.db.prepare(
            'INSERT OR IGNORE INTO file_roles (file_id, role) VALUES (?, ?)',
          );
          for (const role of input.allowedRoles) {
            roleStmt.run(id, role);
          }
        }
      });

      this.auditLogs?.append({
        actorType: input.uploadedBy ? 'admin' : 'system',
        actorId: input.uploadedBy ?? 'system',
        action: 'file.uploaded',
        resourceType: 'file',
        resourceId: id,
        productId: input.productId,
        severity: 'medium',
        metadata: {
          fileid: input.fileid,
          filename: input.filename,
          fileSize: totalBytes,
          sha256Hash: sha256HexStr,
        },
      });

      return this.getFileById(id)!;
    } catch (err) {
      // Guaranteed orphan cleanup on ANY error
      try {
        if (fs.existsSync(safePath)) {
          fs.unlinkSync(safePath);
        }
      } catch {
        // ignore cleanup error
      }
      throw err;
    } finally {
      dek.fill(0);
    }
  }

  /**
   * Creates an O(1) RAM streaming AES-256-GCM decrypt pipeline with optional inclusive
   * byte-range slicing `[start, end]` that still verifies the full 16-byte GCM auth tag.
   */
  createDecryptStream(
    fileId: string,
    range?: { start: number; end: number },
  ): {
    stream: Readable;
    file: FilePublicDto;
    contentLength: number;
    range?: { start: number; end: number; total: number };
  } {
    const row = this.db
      .prepare('SELECT * FROM files WHERE id = ? AND is_active = 1')
      .get(fileId) as FileRow | undefined;
    if (!row) {
      throw new CoreError('NOT_FOUND', `Active file "${fileId}" not found`, 404);
    }

    const safePath = resolveSafeVaultPath(this.vaultDir, row.storage_name);
    if (!fs.existsSync(safePath)) {
      throw new CoreError('NOT_FOUND', 'Encrypted vault object missing from disk', 404);
    }

    let resolvedRange: { start: number; end: number; total: number } | undefined;
    let contentLength = row.file_size;
    if (range) {
      if (
        !Number.isSafeInteger(range.start) ||
        !Number.isSafeInteger(range.end) ||
        range.start < 0 ||
        range.end < 0
      ) {
        throw new CoreError(
          'RANGE_NOT_SATISFIABLE',
          'Requested byte range is not satisfiable',
          416,
        );
      }
      const start = range.start;
      const end = Math.min(row.file_size - 1, range.end);
      if (row.file_size === 0 || start > end || start >= row.file_size) {
        throw new CoreError(
          'RANGE_NOT_SATISFIABLE',
          'Requested byte range is not satisfiable',
          416,
        );
      }
      resolvedRange = { start, end, total: row.file_size };
      contentLength = end - start + 1;
    }

    const dek = unwrapFileDek(row.dek_wrapped, row.id, this.masterKek);
    const iv = Buffer.from(row.iv_hex, 'hex');
    const authTag = Buffer.from(row.auth_tag_hex, 'hex');
    const aad = `${row.product_id}|${row.storage_name}`;

    let decipher: crypto.DecipherGCM;
    try {
      decipher = createAesGcmDecryptStream(dek, iv, authTag, aad);
    } finally {
      // OpenSSL already copied the key into its EVP context synchronously
      dek.fill(0);
    }

    const fileStream = fs.createReadStream(safePath);

    if (resolvedRange) {
      const slicer = new ByteRangeSliceTransform(resolvedRange.start, resolvedRange.end);
      fileStream.on('error', (e) => decipher.destroy(e));
      decipher.on('error', (e) => slicer.destroy(e));
      slicer.once('close', () => {
        if (!fileStream.destroyed) fileStream.destroy();
        if (!decipher.destroyed) decipher.destroy();
      });
      fileStream.pipe(decipher).pipe(slicer);

      return {
        stream: slicer,
        file: this.mapPublicDto(row),
        contentLength,
        range: resolvedRange,
      };
    }

    fileStream.on('error', (e) => decipher.destroy(e));
    decipher.once('close', () => {
      if (!fileStream.destroyed) fileStream.destroy();
    });
    fileStream.pipe(decipher);

    return {
      stream: decipher,
      file: this.mapPublicDto(row),
      contentLength,
    };
  }

  getFileById(id: string): FilePublicDto | null {
    const row = this.db.prepare('SELECT * FROM files WHERE id = ?').get(id) as
      | FileRow
      | undefined;
    return row ? this.mapPublicDto(row) : null;
  }

  getActiveFileByFileId(productId: string, fileid: string): FilePublicDto | null {
    const row = this.db
      .prepare('SELECT * FROM files WHERE product_id = ? AND fileid = ? AND is_active = 1')
      .get(productId, fileid) as FileRow | undefined;
    return row ? this.mapPublicDto(row) : null;
  }

  listFiles(
    filters: {
      productId?: string;
      includeInactive?: boolean;
      search?: string;
      sort?: string;
      order?: string;
    } & PaginationParams = {},
  ): PaginatedResult<FilePublicDto> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      FILE_SORT_COLUMNS,
      filters.sort,
      filters.order,
      'createdAt',
      'DESC',
    );

    const where: string[] = [];
    const params: unknown[] = [];
    if (filters.productId) {
      where.push('product_id = ?');
      params.push(filters.productId);
    }
    if (!filters.includeInactive) {
      where.push('is_active = 1');
    }
    if (filters.search) {
      where.push('(fileid LIKE ? OR filename LIKE ? OR description LIKE ?)');
      const pat = `%${filters.search}%`;
      params.push(pat, pat, pat);
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM files ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(`SELECT * FROM files ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`)
      .all(...params, limit, offset) as FileRow[];

    return {
      items: rows.map((r) => this.mapPublicDto(r)),
      meta: {
        page,
        limit,
        total: totalRow.cnt,
        totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
      },
    };
  }

  listAuthorizedFilesForLease(opts: {
    productId: string;
    activeEntitlementSlugs: readonly string[];
    userRole?: UserRole | null;
  }): FilePublicDto[] {
    const entSet = new Set(opts.activeEntitlementSlugs);
    const rows = this.db
      .prepare(
        'SELECT * FROM files WHERE product_id = ? AND is_active = 1 ORDER BY created_at DESC',
      )
      .all(opts.productId) as FileRow[];

    const out: FilePublicDto[] = [];
    for (const row of rows) {
      if (row.required_entitlement && !entSet.has(row.required_entitlement)) {
        continue;
      }
      const roles = this.getRolesForFile(row.id);
      if (roles.length > 0 && (!opts.userRole || !roles.includes(opts.userRole))) {
        continue;
      }
      out.push(this.mapPublicDto(row));
    }
    return out;
  }

  /**
   * Re-validates stored encrypted vault content against a new filename's extension rules in O(1) RAM
   * (bounded header decryption for binary magic-byte rules; streaming 64 KiB chunked decryption for
   * NUL-byte + web-polyglot enforcement on text extensions).
   */
  private validateStoredFileForRenamedFilename(
    row: FileRow,
    newFilename: string,
    nextExt: string,
  ): void {
    if (row.file_size === 0 || row.is_active !== 1) {
      validateFilenameAndMagicBytes(newFilename, Buffer.alloc(0));
      return;
    }

    const safePath = resolveSafeVaultPath(this.vaultDir, row.storage_name);
    if (!fs.existsSync(safePath)) {
      throw new CoreError('NOT_FOUND', 'Encrypted vault object missing from disk', 404);
    }

    const dek = unwrapFileDek(row.dek_wrapped, row.id, this.masterKek);
    const iv = Buffer.from(row.iv_hex, 'hex');
    const aad = `${row.product_id}|${row.storage_name}`;
    const isTextExt = TEXT_EXTENSIONS.has(nextExt);

    let fd: number | null = null;
    try {
      fd = fs.openSync(safePath, 'r');
      const decipher = crypto.createDecipheriv('aes-256-gcm', dek, iv);
      decipher.setAAD(Buffer.from(aad, 'utf8'));

      if (isTextExt) {
        const cipherBuf = Buffer.allocUnsafe(65_536);
        let headChunks: Buffer[] = [];
        let headBytes = 0;
        let headerValidated = false;
        let offset = 0;

        while (offset < row.file_size) {
          const toRead = Math.min(cipherBuf.byteLength, row.file_size - offset);
          const bytesRead = fs.readSync(fd, cipherBuf, 0, toRead, offset);
          if (bytesRead <= 0) break;
          offset += bytesRead;

          const plainChunk = decipher.update(cipherBuf.subarray(0, bytesRead));
          try {
            if (plainChunk.includes(0x00)) {
              throw new CoreError(
                'FILE_TYPE_FORBIDDEN',
                `Binary NUL bytes rejected for text extension "${nextExt}"`,
                400,
              );
            }
            if (!headerValidated) {
              const need = MAX_HEADER_BUFFER_BYTES - headBytes;
              if (need > 0 && plainChunk.byteLength > 0) {
                const take = Math.min(need, plainChunk.byteLength);
                headChunks.push(Buffer.from(plainChunk.subarray(0, take)));
                headBytes += take;
              }
              if (headBytes >= MAX_HEADER_BUFFER_BYTES) {
                const combined = Buffer.concat(headChunks);
                headChunks = [];
                headerValidated = true;
                try {
                  validateFilenameAndMagicBytes(newFilename, combined);
                } finally {
                  combined.fill(0);
                }
              }
            }
          } finally {
            plainChunk.fill(0);
          }
        }

        if (!headerValidated) {
          const combined = Buffer.concat(headChunks);
          headChunks = [];
          try {
            validateFilenameAndMagicBytes(newFilename, combined);
          } finally {
            combined.fill(0);
          }
        }
      } else {
        const inspectLen = Math.min(row.file_size, MAX_HEADER_BUFFER_BYTES);
        const cipherBuf = Buffer.allocUnsafe(inspectLen);
        let totalRead = 0;
        while (totalRead < inspectLen) {
          const bytesRead = fs.readSync(fd, cipherBuf, totalRead, inspectLen - totalRead, totalRead);
          if (bytesRead <= 0) break;
          totalRead += bytesRead;
        }
        const headPlain = decipher.update(cipherBuf.subarray(0, totalRead));
        try {
          validateFilenameAndMagicBytes(newFilename, headPlain);
        } finally {
          headPlain.fill(0);
        }
      }
    } finally {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore close error
        }
      }
      dek.fill(0);
    }
  }

  updateFile(
    id: string,
    patch: {
      filename?: string;
      description?: string | null;
      version?: string | null;
      requiredEntitlement?: string | null;
      mimeType?: string;
      allowedRoles?: UserRole[];
    },
    actorId?: string,
  ): FilePublicDto {
    const row = this.db.prepare('SELECT * FROM files WHERE id = ?').get(id) as FileRow | undefined;
    if (!row) throw new CoreError('NOT_FOUND', `File "${id}" not found`, 404);

    if (patch.filename !== undefined) {
      const nextExt = assertSafeVaultFilename(patch.filename);
      const prevExt = path.extname(row.filename).toLowerCase();
      if (nextExt !== prevExt) {
        this.validateStoredFileForRenamedFilename(row, patch.filename, nextExt);
      }
    }

    let normalizedMimeType: string | undefined;
    if (patch.mimeType !== undefined) {
      normalizedMimeType = assertSafeVaultMimeType(patch.mimeType);
    }

    const dbPatch: Record<string, unknown> = {};
    if (patch.filename !== undefined) dbPatch.filename = patch.filename;
    if (patch.description !== undefined) dbPatch.description = patch.description;
    if (patch.version !== undefined) dbPatch.version = patch.version;
    if (patch.requiredEntitlement !== undefined) {
      dbPatch.requiredEntitlement = patch.requiredEntitlement;
    }
    if (normalizedMimeType !== undefined) dbPatch.mimeType = normalizedMimeType;

    const { setClauses, values } = buildAllowlistedUpdate(FILE_UPDATE_COLUMNS, dbPatch);

    runImmediateTransaction(this.db, () => {
      if (setClauses.length > 0) {
        setClauses.push('updated_at = ?');
        values.push(nowIso(), id);
        this.db.prepare(`UPDATE files SET ${setClauses.join(', ')} WHERE id = ?`).run(...values);
      }
      if (patch.allowedRoles !== undefined) {
        this.db.prepare('DELETE FROM file_roles WHERE file_id = ?').run(id);
        const stmt = this.db.prepare('INSERT OR IGNORE INTO file_roles (file_id, role) VALUES (?, ?)');
        for (const r of patch.allowedRoles) {
          stmt.run(id, r);
        }
      }
    });

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'file.updated',
      resourceType: 'file',
      resourceId: id,
      productId: row.product_id,
      severity: 'low',
      metadata: { updatedFields: Object.keys(patch) },
    });

    return this.getFileById(id)!;
  }

  /**
   * Soft-deletes a file (`is_active = 0`) and removes its encrypted blob from disk,
   * allowing immediate re-upload of the same `(product_id, fileid)` via partial unique index.
   */
  softDelete(id: string, actorId?: string): void {
    const row = this.db.prepare('SELECT * FROM files WHERE id = ?').get(id) as FileRow | undefined;
    if (!row) throw new CoreError('NOT_FOUND', `File "${id}" not found`, 404);

    this.db
      .prepare('UPDATE files SET is_active = 0, updated_at = ? WHERE id = ?')
      .run(nowIso(), id);

    try {
      const safePath = resolveSafeVaultPath(this.vaultDir, row.storage_name);
      if (fs.existsSync(safePath)) {
        fs.unlinkSync(safePath);
      }
    } catch {
      // ignore if already unlinked
    }

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'file.soft_deleted',
      resourceType: 'file',
      resourceId: id,
      productId: row.product_id,
      severity: 'medium',
      metadata: { fileid: row.fileid, filename: row.filename },
    });
  }

  private getEffectiveEntitlementsFallback(
    licenseId: string,
    policyId: string,
    nowMs: number,
  ): Array<{ slug: string; expiresAt: string | null; maxUses: number | null; uses: number }> {
    const anchorRow = this.db
      .prepare(
        `SELECT l.starts_at, l.first_activated_at, l.first_validated_at, l.created_at, l.expires_at,
                p.expiration_basis, p.duration_seconds
         FROM licenses l
         JOIN policies p ON p.id = ?
         WHERE l.id = ?`,
      )
      .get(policyId, licenseId) as EntitlementAnchorRow | undefined;

    const policyRows = this.db
      .prepare(
        `SELECT e.id AS entitlement_id, e.slug, pe.default_duration_seconds, pe.default_max_uses
         FROM policy_entitlements pe
         JOIN entitlements e ON e.id = pe.entitlement_id
         WHERE pe.policy_id = ?`,
      )
      .all(policyId) as Array<{
      entitlement_id: string;
      slug: string;
      default_duration_seconds: number | null;
      default_max_uses: number | null;
    }>;
    const licRows = this.db
      .prepare(
        `SELECT e.id AS entitlement_id, e.slug, le.expires_at, le.max_uses, le.uses
         FROM license_entitlements le
         JOIN entitlements e ON e.id = le.entitlement_id
         WHERE le.license_id = ?`,
      )
      .all(licenseId) as Array<{
      entitlement_id: string;
      slug: string;
      expires_at: string | null;
      max_uses: number | null;
      uses: number;
    }>;

    const map = new Map<
      string,
      { slug: string; expiresAt: string | null; maxUses: number | null; uses: number }
    >();
    for (const pr of policyRows) {
      const defaultExpiresAt = anchorRow
        ? computePolicyEntitlementDefaultExpiry(anchorRow, pr.default_duration_seconds)
        : null;
      map.set(pr.entitlement_id, {
        slug: pr.slug,
        expiresAt: defaultExpiresAt,
        maxUses: pr.default_max_uses,
        uses: 0,
      });
    }
    for (const lr of licRows) {
      const existing = map.get(lr.entitlement_id);
      map.set(lr.entitlement_id, {
        slug: lr.slug,
        expiresAt: lr.expires_at ?? existing?.expiresAt ?? null,
        maxUses: lr.max_uses ?? existing?.maxUses ?? null,
        uses: lr.uses,
      });
    }
    void nowMs;
    return [...map.values()];
  }

  /**
   * Authoritatively verifies file/license/product/policy/lease/user/entitlement/role authorization
   * inside an immediate transaction for both ticket issuance and ticket consumption.
   */
  private verifyDownloadAuthorizationInTx(opts: {
    fileId: string;
    leaseId: string;
    licenseId: string;
    nowMs: number;
    mode: 'issue' | 'consume';
  }): { fileRow: FileRow; leaseUserId: string | null } {
    const { fileId, leaseId, licenseId, nowMs, mode } = opts;

    const licRow = this.db
      .prepare(
        `SELECT l.id, l.product_id, l.policy_id, l.user_id, l.status, l.starts_at, l.expires_at,
                p.kill_switch_enabled, p.kill_switch_message,
                pol.grace_period_seconds
         FROM licenses l
         JOIN products p ON p.id = l.product_id
         JOIN policies pol ON pol.id = l.policy_id
         WHERE l.id = ?`,
      )
      .get(licenseId) as
      | {
          id: string;
          product_id: string;
          policy_id: string;
          user_id: string | null;
          status: string;
          starts_at: string | null;
          expires_at: string | null;
          kill_switch_enabled: number;
          kill_switch_message: string | null;
          grace_period_seconds: number;
        }
      | undefined;

    if (!licRow) {
      if (mode === 'issue') {
        throw new CoreError('NOT_FOUND', `License "${licenseId}" not found`, 404);
      }
      throw new CoreError('DOWNLOAD_TICKET_INVALID', 'Associated license is no longer valid', 403);
    }

    // Check product kill-switch BEFORE lease status (enabling kill-switch also revokes active leases)
    if (licRow.kill_switch_enabled === 1) {
      throw new CoreError(
        'KILL_SWITCH_ACTIVE',
        licRow.kill_switch_message || 'Product kill-switch is active',
        503,
      );
    }

    const fileRow = this.db
      .prepare('SELECT * FROM files WHERE id = ? AND is_active = 1')
      .get(fileId) as FileRow | undefined;
    if (!fileRow) {
      throw new CoreError('NOT_FOUND', 'Requested file is no longer active', 404);
    }

    if (fileRow.product_id !== licRow.product_id) {
      throw new CoreError('FORBIDDEN', 'File does not belong to license product', 403);
    }

    const leaseRow = this.db
      .prepare(
        'SELECT id, license_id, product_id, user_id, status, expires_at FROM leases WHERE id = ?',
      )
      .get(leaseId) as
      | {
          id: string;
          license_id: string;
          product_id: string;
          user_id: string | null;
          status: string;
          expires_at: string;
        }
      | undefined;

    if (!leaseRow) {
      throw new CoreError(
        mode === 'issue' ? 'FORBIDDEN' : 'DOWNLOAD_TICKET_INVALID',
        'Associated lease is no longer active',
        403,
      );
    }
    if (leaseRow.license_id !== licRow.id || leaseRow.product_id !== licRow.product_id) {
      throw new CoreError('FORBIDDEN', 'Lease does not belong to specified license', 403);
    }
    if (leaseRow.status !== 'active' || parseIsoMs(leaseRow.expires_at) <= nowMs) {
      throw new CoreError(
        mode === 'issue' ? 'FORBIDDEN' : 'DOWNLOAD_TICKET_INVALID',
        'Associated lease is no longer active',
        403,
      );
    }

    if (!['active', 'inactive'].includes(licRow.status)) {
      throw new CoreError(
        mode === 'issue' ? 'FORBIDDEN' : 'DOWNLOAD_TICKET_INVALID',
        `Associated license is not valid (status: "${licRow.status}")`,
        403,
      );
    }
    if (licRow.starts_at && parseIsoMs(licRow.starts_at) > nowMs) {
      throw new CoreError(
        mode === 'issue' ? 'FORBIDDEN' : 'DOWNLOAD_TICKET_INVALID',
        'Associated license validity window has not started yet',
        403,
      );
    }
    if (
      licRow.expires_at !== null &&
      parseIsoMs(licRow.expires_at) + licRow.grace_period_seconds * 1000 <= nowMs
    ) {
      throw new CoreError(
        mode === 'issue' ? 'FORBIDDEN' : 'DOWNLOAD_TICKET_INVALID',
        'Associated license has expired',
        403,
      );
    }

    // Verify active status for BOTH current license owner AND lease user (when non-null/distinct)
    const userIds: string[] = [];
    if (licRow.user_id) userIds.push(licRow.user_id);
    if (leaseRow.user_id && leaseRow.user_id !== licRow.user_id) {
      userIds.push(leaseRow.user_id);
    }
    const userRows: Array<{ id: string; role: UserRole; status: string; ban_reason: string | null }> =
      [];
    for (const uid of userIds) {
      const uRow = this.db
        .prepare('SELECT id, role, status, ban_reason FROM users WHERE id = ?')
        .get(uid) as
        | { id: string; role: UserRole; status: string; ban_reason: string | null }
        | undefined;
      if (!uRow || uRow.status !== 'active') {
        throw new CoreError('FORBIDDEN', uRow?.ban_reason ?? 'User account is not active', 403);
      }
      userRows.push(uRow);
    }

    // Verify required_entitlement is active and within quota
    if (fileRow.required_entitlement) {
      const effective = this.licenses
        ? this.licenses.getEffectiveEntitlements(licRow.id, licRow.policy_id, nowMs)
        : this.getEffectiveEntitlementsFallback(licRow.id, licRow.policy_id, nowMs);
      const ent = effective.find((e) => e.slug === fileRow.required_entitlement);
      if (!ent || (ent.expiresAt !== null && parseIsoMs(ent.expiresAt) <= nowMs)) {
        throw new CoreError(
          'ENTITLEMENT_MISSING',
          `Required entitlement "${fileRow.required_entitlement}" is missing or expired`,
          403,
        );
      }
      if (ent.maxUses !== null && ent.uses >= ent.maxUses) {
        throw new CoreError(
          'QUOTA_EXCEEDED',
          `Usage quota for required entitlement "${fileRow.required_entitlement}" is exhausted`,
          400,
        );
      }
    }

    // Verify file_roles restriction when configured (anonymous licenses pass when file_roles is empty)
    const allowedRoles = this.getRolesForFile(fileRow.id);
    if (allowedRoles.length > 0) {
      if (userRows.length === 0 || !userRows.every((u) => allowedRoles.includes(u.role))) {
        throw new CoreError('FORBIDDEN', 'User role is not authorized to download this file', 403);
      }
    }

    return { fileRow, leaseUserId: leaseRow.user_id };
  }

  issueDownloadTicket(input: {
    fileId: string;
    leaseId: string;
    licenseId: string;
    ttlSeconds?: number;
    nowMs?: number;
  }): { ticket: string; expiresAt: string; ticketId: string } {
    const nowMs = input.nowMs ?? Date.now();
    const ttlSeconds = Math.min(Math.max(5, input.ttlSeconds ?? 30), 300);
    const ticket = randomBase64Url(32);
    const tokenHash = hashOpaqueToken(ticket, this.tokenPepper, 'ticket');
    const ticketId = crypto.randomUUID();
    const expiresAt = addSecondsIso(nowMs, ttlSeconds);

    runImmediateTransaction(this.db, () => {
      this.verifyDownloadAuthorizationInTx({
        fileId: input.fileId,
        leaseId: input.leaseId,
        licenseId: input.licenseId,
        nowMs,
        mode: 'issue',
      });

      this.db
        .prepare(
          `INSERT INTO download_tickets (id, token_hash, file_id, lease_id, license_id, expires_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(ticketId, tokenHash, input.fileId, input.leaseId, input.licenseId, expiresAt, nowIso(nowMs));
    });

    return { ticket, expiresAt, ticketId };
  }

  /**
   * Atomically consumes a single-use download ticket inside `BEGIN IMMEDIATE`,
   * re-verifying that the associated file, product, policy, license, lease, owner(s),
   * required entitlement, and role restrictions remain satisfied.
   */
  consumeDownloadTicket(
    rawTicket: string,
    expectedFileId?: string,
    nowMs: number = Date.now(),
  ): {
    file: FilePublicDto;
    leaseId: string;
    licenseId: string;
    userId: string | null;
  } {
    const tokenHash = hashOpaqueToken(rawTicket, this.tokenPepper, 'ticket');
    const now = nowIso(nowMs);

    const consumed = runImmediateTransaction(this.db, () => {
      const ticketRow = this.db
        .prepare('SELECT * FROM download_tickets WHERE token_hash = ?')
        .get(tokenHash) as
        | {
            id: string;
            file_id: string;
            lease_id: string;
            license_id: string;
            expires_at: string;
            used_at: string | null;
          }
        | undefined;

      if (!ticketRow) {
        throw new CoreError('DOWNLOAD_TICKET_INVALID', 'Download ticket not found', 403);
      }
      if (ticketRow.used_at !== null) {
        throw new CoreError('DOWNLOAD_TICKET_INVALID', 'Download ticket already consumed', 403);
      }
      if (parseIsoMs(ticketRow.expires_at) <= nowMs) {
        throw new CoreError('DOWNLOAD_TICKET_INVALID', 'Download ticket expired', 403);
      }
      if (expectedFileId && ticketRow.file_id !== expectedFileId) {
        throw new CoreError('DOWNLOAD_TICKET_INVALID', 'Ticket does not match requested file', 403);
      }

      const { fileRow, leaseUserId } = this.verifyDownloadAuthorizationInTx({
        fileId: ticketRow.file_id,
        leaseId: ticketRow.lease_id,
        licenseId: ticketRow.license_id,
        nowMs,
        mode: 'consume',
      });

      const info = this.db
        .prepare('UPDATE download_tickets SET used_at = ? WHERE id = ? AND used_at IS NULL')
        .run(now, ticketRow.id);
      if (info.changes !== 1) {
        throw new CoreError('DOWNLOAD_TICKET_INVALID', 'Download ticket already consumed', 403);
      }

      return {
        file: this.mapPublicDto(fileRow),
        leaseId: ticketRow.lease_id,
        licenseId: ticketRow.license_id,
        userId: leaseUserId,
      };
    });

    // Trigger FROM_FIRST_DOWNLOAD lazy expiry if configured
    this.licenses?.applyLazyExpiry(consumed.licenseId, 'FROM_FIRST_DOWNLOAD', nowMs);

    return consumed;
  }

  startDownloadLog(input: {
    fileId: string;
    licenseId?: string | null;
    userId?: string | null;
    leaseId?: string | null;
    clientIp?: string | null;
    fileSize: number;
  }): string {
    const id = crypto.randomUUID();
    this.db
      .prepare(
        `INSERT INTO download_logs (
          id, file_id, license_id, user_id, lease_id, client_ip,
          file_size, bytes_sent, status, started_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 'started', ?)`,
      )
      .run(
        id,
        input.fileId,
        input.licenseId ?? null,
        input.userId ?? null,
        input.leaseId ?? null,
        input.clientIp ?? null,
        input.fileSize,
        nowIso(),
      );
    return id;
  }

  completeDownloadLog(logId: string, bytesSent: number): void {
    const ts = nowIso();
    runImmediateTransaction(this.db, () => {
      const row = this.db
        .prepare('SELECT file_id FROM download_logs WHERE id = ?')
        .get(logId) as { file_id: string } | undefined;
      if (!row) return;

      this.db
        .prepare(
          `UPDATE download_logs
           SET status = 'completed', bytes_sent = ?, completed_at = ?
           WHERE id = ?`,
        )
        .run(bytesSent, ts, logId);

      this.db
        .prepare('UPDATE files SET download_count = download_count + 1 WHERE id = ?')
        .run(row.file_id);
    });
  }

  failDownloadLog(
    logId: string,
    errorMessage: string,
    bytesSent = 0,
    cancelled = false,
  ): void {
    this.db
      .prepare(
        `UPDATE download_logs
         SET status = ?, bytes_sent = ?, error_message = ?, completed_at = ?
         WHERE id = ?`,
      )
      .run(
        cancelled ? 'cancelled' : 'failed',
        bytesSent,
        errorMessage.slice(0, 512),
        nowIso(),
        logId,
      );
  }

  listDownloadLogs(
    fileId: string,
    filters: { status?: DownloadStatus; sort?: string; order?: string } & PaginationParams = {},
  ): PaginatedResult<DownloadLogDto> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      DOWNLOAD_LOG_SORT_COLUMNS,
      filters.sort,
      filters.order,
      'startedAt',
      'DESC',
    );

    const where = ['file_id = ?'];
    const params: unknown[] = [fileId];
    if (filters.status) {
      where.push('status = ?');
      params.push(filters.status);
    }
    const whereClause = `WHERE ${where.join(' AND ')}`;

    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM download_logs ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(
        `SELECT * FROM download_logs ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`,
      )
      .all(...params, limit, offset) as DownloadLogRow[];

    return {
      items: rows.map((r) => ({
        id: r.id,
        fileId: r.file_id,
        licenseId: r.license_id,
        userId: r.user_id,
        leaseId: r.lease_id,
        clientIp: r.client_ip,
        fileSize: r.file_size,
        bytesSent: r.bytes_sent,
        status: r.status,
        errorMessage: r.error_message,
        startedAt: r.started_at,
        completedAt: r.completed_at,
      })),
      meta: {
        page,
        limit,
        total: totalRow.cnt,
        totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
      },
    };
  }

  getStatsOverview(): FileStatsOverview {
    const fRow = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt, COALESCE(SUM(file_size), 0) AS bytes, COALESCE(SUM(download_count), 0) AS dl
         FROM files WHERE is_active = 1`,
      )
      .get() as { cnt: number; bytes: number; dl: number };

    const dRow = this.db
      .prepare(
        `SELECT
           SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed,
           SUM(CASE WHEN status IN ('failed', 'cancelled') THEN 1 ELSE 0 END) AS failed
         FROM download_logs`,
      )
      .get() as { completed: number | null; failed: number | null };

    return {
      totalActiveFiles: fRow.cnt,
      totalStorageBytes: fRow.bytes,
      totalDownloads: fRow.dl,
      completedDownloads: dRow.completed ?? 0,
      failedDownloads: dRow.failed ?? 0,
    };
  }
}
