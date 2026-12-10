import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import type { FastifyInstance } from 'fastify';
import { assertSafeVaultMimeType, CoreError, type FilePublicDto, type UserRole } from '@sls/core';
import { z } from 'zod';
import { okEnvelope } from '../../middleware/envelope.js';
import type { ServerContext } from '../../types.js';
import { adminOkEnvelope, normalizeAdminInput } from './compat.js';
import {
  ADMINS,
  ALL_STAFF,
  assertApiKeyProductAccess,
  assertNonEmptyPatch,
  getApiKeyProductRestriction,
  idParamSchema,
  optionalBoolQuerySchema,
  resolveScopedProductFilter,
  strictPaginationQuerySchema,
  USER_ROLES_TUPLE,
} from './helpers.js';
import { listScopedFiles } from './scoped-queries.js';

const roleSchema = z.enum(USER_ROLES_TUPLE);

const listFilesQuerySchema = strictPaginationQuerySchema.extend({
  productId: z.string().trim().min(1).max(128).optional(),
  includeInactive: optionalBoolQuerySchema,
  search: z.string().trim().min(1).max(128).optional(),
});

const safeVaultMimeTypeSchema = z
  .string()
  .min(1)
  .max(128)
  .transform((val, ctx) => {
    try {
      return assertSafeVaultMimeType(val);
    } catch (err) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: err instanceof Error ? err.message : 'Invalid or forbidden MIME type',
      });
      return z.NEVER;
    }
  });

const updateFileBodySchema = z.object({
  filename: z.string().trim().min(1).max(255).optional(),
  description: z.string().max(2000).nullable().optional(),
  version: z.string().trim().max(64).nullable().optional(),
  requiredEntitlement: z.string().trim().min(1).max(100).nullable().optional(),
  mimeType: safeVaultMimeTypeSchema.optional(),
  allowedRoles: z.array(roleSchema).max(20).optional(),
});

const downloadLogsQuerySchema = strictPaginationQuerySchema.extend({
  status: z.enum(['started', 'completed', 'failed', 'cancelled']).optional(),
});

const uploadMetadataSchema = z.object({
  productId: z.string().trim().min(1, 'productId is required').max(128),
  fileid: z.string().trim().min(1, 'fileid is required').max(128),
  filename: z.string().min(1, 'filename is required').max(255),
  mimeType: safeVaultMimeTypeSchema.optional(),
  description: z.string().max(2000).nullable().optional(),
  version: z.string().trim().max(64).nullable().optional(),
  requiredEntitlement: z.string().trim().min(1).max(100).nullable().optional(),
  allowedRoles: z.array(roleSchema).max(20).optional(),
});

function parseAllowedRolesField(values: readonly string[] | undefined): UserRole[] | undefined {
  if (!values || values.length === 0) return undefined;
  const collected: string[] = [];

  for (const raw of values) {
    const trimmed = raw.trim();
    if (trimmed === '') continue;
    if (trimmed.startsWith('[')) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        throw new CoreError('VALIDATION_ERROR', 'allowedRoles must be valid JSON array or CSV', 400);
      }
      if (!Array.isArray(parsed)) {
        throw new CoreError('VALIDATION_ERROR', 'allowedRoles JSON must be an array', 400);
      }
      for (const item of parsed) {
        if (typeof item !== 'string') {
          throw new CoreError('VALIDATION_ERROR', 'allowedRoles entries must be strings', 400);
        }
        collected.push(item.trim());
      }
    } else {
      for (const part of trimmed.split(',')) {
        const cleaned = part.trim();
        if (cleaned.length > 0) collected.push(cleaned);
      }
    }
  }

  return z.array(roleSchema).parse(collected);
}

function getScopedFileStatsOverview(
  ctx: ServerContext,
  allowedProductIds: readonly string[],
): {
  totalActiveFiles: number;
  totalStorageBytes: number;
  totalDownloads: number;
  completedDownloads: number;
  failedDownloads: number;
} {
  const placeholders = allowedProductIds.map(() => '?').join(', ');
  const fRow = ctx.core.db
    .prepare(
      `SELECT COUNT(*) AS cnt, COALESCE(SUM(file_size), 0) AS bytes, COALESCE(SUM(download_count), 0) AS dl
       FROM files
       WHERE is_active = 1 AND product_id IN (${placeholders})`,
    )
    .get(...allowedProductIds) as { cnt: number; bytes: number; dl: number };

  const dRow = ctx.core.db
    .prepare(
      `SELECT
         SUM(CASE WHEN dl.status = 'completed' THEN 1 ELSE 0 END) AS completed,
         SUM(CASE WHEN dl.status IN ('failed', 'cancelled') THEN 1 ELSE 0 END) AS failed
       FROM download_logs dl
       JOIN files f ON f.id = dl.file_id
       WHERE f.product_id IN (${placeholders})`,
    )
    .get(...allowedProductIds) as { completed: number | null; failed: number | null };

  return {
    totalActiveFiles: fRow.cnt,
    totalStorageBytes: fRow.bytes,
    totalDownloads: fRow.dl,
    completedDownloads: dRow.completed ?? 0,
    failedDownloads: dRow.failed ?? 0,
  };
}

export async function registerAdminFileRoutes(
  app: FastifyInstance,
  ctx: ServerContext,
): Promise<void> {
  // CRITICAL: Register static `/stats/overview` and `/upload` BEFORE parametric `/:id`!
  app.get('/api/v1/admin/files/stats/overview', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'files:read',
    });
    const restriction = getApiKeyProductRestriction(principal);
    const stats = restriction
      ? getScopedFileStatsOverview(ctx, restriction)
      : ctx.core.fileVault.getStatsOverview();
    return reply.code(200).send(adminOkEnvelope(stats));
  });

  app.get('/api/v1/admin/files', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'files:read',
    });
    const query = listFilesQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const scoped = resolveScopedProductFilter(principal, query.productId);

    if (scoped.allowedProductIds) {
      const scopedResult = listScopedFiles(ctx, scoped.allowedProductIds, {
        includeInactive: query.includeInactive,
        search: query.search,
        sort: query.sort,
        order: query.order,
        page: query.page,
        limit: query.limit,
      });
      return reply.code(200).send(adminOkEnvelope(scopedResult.items, scopedResult.meta));
    }

    const result = ctx.core.fileVault.listFiles({
      productId: scoped.productId,
      includeInactive: query.includeInactive,
      search: query.search,
      sort: query.sort,
      order: query.order,
      page: query.page,
      limit: query.limit,
    });
    return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
  });

  app.post('/api/v1/admin/files/upload', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'files:write',
    });

    if (!request.isMultipart()) {
      throw new CoreError('VALIDATION_ERROR', 'Request must be multipart/form-data', 400);
    }

    const stagingDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'sls-upload-'));
    await fs.promises.chmod(stagingDir, 0o700);
    const stagingPath = path.join(stagingDir, `${crypto.randomUUID()}.part`);

    let hasFile = false;
    let uploadedFilename = '';
    let uploadedMimeType = 'application/octet-stream';
    let stagingReadStream: fs.ReadStream | null = null;
    const fields = new Map<string, string[]>();

    const firstField = (...names: string[]): string | undefined => {
      for (const name of names) {
        const vals = fields.get(name);
        if (vals && vals.length > 0 && vals[0].trim().length > 0) {
          return vals[0];
        }
      }
      return undefined;
    };

    let uploaded: FilePublicDto;
    try {
      for await (const part of request.parts({ preservePath: true })) {
        if (part.type === 'file') {
          if (hasFile) {
            part.file.resume();
            throw new CoreError(
              'VALIDATION_ERROR',
              'Only a single file part is permitted per upload request',
              400,
            );
          }
          hasFile = true;
          uploadedFilename = part.filename ?? '';
          uploadedMimeType = part.mimetype || 'application/octet-stream';

          let hitSizeLimit = false;
          part.file.once('limit', () => {
            hitSizeLimit = true;
          });

          await pipeline(
            part.file,
            fs.createWriteStream(stagingPath, { flags: 'wx', mode: 0o600 }),
          );

          if (hitSizeLimit || part.file.truncated) {
            throw new CoreError(
              'FILE_TOO_LARGE',
              `Upload exceeds maximum allowed size of ${ctx.config.maxUploadBytes} bytes`,
              413,
            );
          }
        } else {
          const val = typeof part.value === 'string' ? part.value : String(part.value ?? '');
          const list = fields.get(part.fieldname) ?? [];
          list.push(val);
          fields.set(part.fieldname, list);
        }
      }

      if (!hasFile) {
        throw new CoreError('VALIDATION_ERROR', 'A file part is required for upload', 400);
      }

      const rawAllowedRoles = [
        ...(fields.get('allowedRoles') ?? []),
        ...(fields.get('allowed_roles') ?? []),
      ];
      const allowedRoles = parseAllowedRolesField(rawAllowedRoles);

      const meta = uploadMetadataSchema.parse({
        productId: firstField('productId', 'product_id') ?? '',
        fileid: firstField('fileid', 'file_id') ?? '',
        filename: firstField('filename') ?? uploadedFilename,
        mimeType: firstField('mimeType', 'mime_type') ?? uploadedMimeType,
        description: firstField('description') ?? null,
        version: firstField('version') ?? null,
        requiredEntitlement: firstField('requiredEntitlement', 'required_entitlement') ?? null,
        allowedRoles,
      });

      assertApiKeyProductAccess(principal, meta.productId);

      const product = ctx.core.products.getById(meta.productId);
      if (!product) {
        throw new CoreError('NOT_FOUND', `Product "${meta.productId}" not found`, 404);
      }

      stagingReadStream = fs.createReadStream(stagingPath);
      stagingReadStream.on('error', () => {
        // Prevent uncaught ENOENT if uploadStream rejects synchronously before fs.open finishes
      });

      uploaded = await ctx.core.fileVault.uploadStream({
        productId: meta.productId,
        fileid: meta.fileid,
        filename: meta.filename,
        mimeType: meta.mimeType,
        description: meta.description,
        version: meta.version,
        requiredEntitlement: meta.requiredEntitlement,
        allowedRoles: meta.allowedRoles,
        uploadedBy: principal.actorId,
        stream: stagingReadStream,
      });
    } finally {
      if (stagingReadStream && !stagingReadStream.destroyed) {
        stagingReadStream.destroy();
      }
      await fs.promises.rm(stagingDir, { recursive: true, force: true }).catch(() => {});
    }

    return reply.code(201).send(adminOkEnvelope(uploaded));
  });

  app.get('/api/v1/admin/files/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'files:read',
    });
    const { id } = idParamSchema.parse(request.params ?? {});

    const file = ctx.core.fileVault.getFileById(id);
    if (!file) {
      throw new CoreError('NOT_FOUND', `File "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, file.productId);

    return reply.code(200).send(adminOkEnvelope(file));
  });

  app.patch('/api/v1/admin/files/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'files:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});

    const existing = ctx.core.fileVault.getFileById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `File "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    const body = updateFileBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    assertNonEmptyPatch(body);

    const updated = ctx.core.fileVault.updateFile(id, body, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(updated));
  });

  app.delete('/api/v1/admin/files/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'files:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});

    const existing = ctx.core.fileVault.getFileById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `File "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    ctx.core.fileVault.softDelete(id, principal.actorId);
    return reply.code(200).send(okEnvelope({ deleted: true, id }));
  });

  app.get('/api/v1/admin/files/:id/downloads', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'files:read',
    });
    const { id } = idParamSchema.parse(request.params ?? {});

    const existing = ctx.core.fileVault.getFileById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `File "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    const query = downloadLogsQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const result = ctx.core.fileVault.listDownloadLogs(id, {
      status: query.status,
      sort: query.sort,
      order: query.order,
      page: query.page,
      limit: query.limit,
    });
    return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
  });
}
