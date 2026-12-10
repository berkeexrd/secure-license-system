import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import {
  CoreError,
  nowIso,
  parseIsoMs,
  resolveNullableUserId,
  runImmediateTransaction,
  type VariableScope,
} from '@sls/core';
import { z } from 'zod';
import { okEnvelope } from '../../middleware/envelope.js';
import { HttpServerError } from '../../middleware/error-handler.js';
import { applyRateLimitHeaders } from '../../middleware/rate-limit.js';
import type { ServerContext } from '../../types.js';
import { adminOkEnvelope, normalizeAdminInput } from './compat.js';
import {
  ADMIN_AND_RESELLER,
  ADMIN_RESELLER_SUPPORT,
  ADMINS,
  ALL_STAFF,
  appendAdminAudit,
  assertApiKeyProductAccess,
  assertNonEmptyPatch,
  getApiKeyProductRestriction,
  idParamSchema,
  isoDateTimeSchema,
  resolveScopedProductFilter,
  sanitizeLicense,
  setNoStoreHeaders,
  strictPaginationQuerySchema,
} from './helpers.js';
import { listScopedLicenses } from './scoped-queries.js';

const LICENSE_STATUSES = [
  'inactive',
  'active',
  'suspended',
  'frozen',
  'expired',
  'revoked',
  'banned',
] as const;

const licenseListQuerySchema = strictPaginationQuerySchema.extend({
  productId: z.string().trim().min(1).max(128).optional(),
  policyId: z.string().trim().min(1).max(128).optional(),
  userId: z.string().trim().min(1).max(128).optional(),
  batchId: z.string().trim().min(1).max(128).optional(),
  status: z.enum(LICENSE_STATUSES).optional(),
  search: z.string().trim().min(1).max(128).optional(),
});

const createLicenseBodySchema = z.object({
  productId: z.string().trim().min(1).max(128),
  policyId: z.string().trim().min(1).max(128),
  userId: z.string().trim().min(1).max(128).nullable().optional(),
  batchId: z.string().trim().min(1).max(128).nullable().optional(),
  protected: z.boolean().nullable().optional(),
  maxMachinesOverride: z.number().int().min(1).max(100_000).nullable().optional(),
  maxUsesOverride: z.number().int().min(1).max(1_000_000_000).nullable().optional(),
  startsAt: isoDateTimeSchema.nullable().optional(),
  expiresAt: isoDateTimeSchema.nullable().optional(),
  metadata: z.record(z.unknown()).nullable().optional(),
  note: z.string().max(2000).nullable().optional(),
});

const bulkCreateLicenseBodySchema = createLicenseBodySchema
  .omit({ batchId: true })
  .extend({
    count: z.number().int().min(1).max(1000),
    format: z.enum(['json', 'csv']).optional(),
  });

const bulkFormatQuerySchema = z.object({
  format: z.enum(['json', 'csv']).optional(),
});

const bulkActionBodySchema = z.object({
  ids: z.array(z.string().trim().min(1).max(128)).min(1).max(1000),
  action: z.enum(['suspend', 'extend', 'revoke', 'freeze']),
  addSeconds: z.number().int().min(1).max(315_360_000).optional(),
  reason: z.string().trim().max(500).optional(),
});

const updateLicenseBodySchema = z.object({
  policyId: z.string().trim().min(1).max(128).optional(),
  userId: z.string().trim().min(1).max(128).nullable().optional(),
  protected: z.boolean().nullable().optional(),
  maxMachinesOverride: z.number().int().min(1).max(100_000).nullable().optional(),
  maxUsesOverride: z.number().int().min(1).max(1_000_000_000).nullable().optional(),
  startsAt: isoDateTimeSchema.nullable().optional(),
  expiresAt: isoDateTimeSchema.nullable().optional(),
  metadata: z.record(z.unknown()).nullable().optional(),
  note: z.string().max(2000).nullable().optional(),
});

const optionalReasonBodySchema = z.object({
  reason: z.string().trim().max(500).optional(),
});

const extendBodySchema = z
  .object({
    addSeconds: z.number().int().min(1).max(315_360_000).optional(),
    newExpiresAt: isoDateTimeSchema.optional(),
    reason: z.string().trim().max(500).optional(),
  })
  .refine((b) => b.addSeconds !== undefined || b.newExpiresAt !== undefined, {
    message: 'Either positive addSeconds or valid ISO newExpiresAt is required',
  });

const transferBodySchema = z
  .object({
    newUserId: z.string().trim().min(1).max(128).nullable().optional(),
    newPolicyId: z.string().trim().min(1).max(128).optional(),
    clearMachines: z.boolean().optional(),
    reason: z.string().trim().max(500).optional(),
  })
  .refine(
    (b) =>
      b.newUserId !== undefined || b.newPolicyId !== undefined || b.clearMachines === true,
    { message: 'Transfer requires newUserId, newPolicyId, or clearMachines=true' },
  );

const resetHwidBodySchema = z.object({
  reason: z.string().trim().min(1, 'Reason is required for HWID reset').max(500),
  machineId: z.string().trim().min(1).max(128).optional(),
  resetQuota: z.boolean().optional(),
});

const usageBodySchema = z.object({
  action: z.enum(['increment', 'decrement', 'reset']),
  amount: z.number().int().min(1).max(1_000_000_000).optional(),
});

const offlineCertBodySchema = z.object({
  domain: z.enum(['license', 'machine', 'borrow', 'refresh']).optional(),
  alg: z.enum(['aes-256-gcm+ed25519', 'base64+ed25519']).optional(),
  licenseKey: z.string().trim().min(8).max(256).optional(),
  fingerprint: z.string().trim().min(8).max(512).nullable().optional(),
  ttlSeconds: z.number().int().min(1).max(315_360_000).optional(),
  consumableUntil: isoDateTimeSchema.nullable().optional(),
  includeVariables: z.boolean().optional(),
  includeSecrets: z.boolean().optional().default(false),
  format: z.enum(['json', 'pem']).optional(),
});

const licenseEntitlementBodySchema = z.object({
  entitlementId: z.string().trim().min(1).max(128),
  expiresAt: isoDateTimeSchema.nullable().optional(),
  maxUses: z.number().int().min(1).max(1_000_000_000).nullable().optional(),
});

const licenseEntitlementDeleteParamsSchema = z.object({
  id: z.string().trim().min(1).max(128),
  entitlementId: z.string().trim().min(1).max(128),
});

function assertUserExistsIfProvided(ctx: ServerContext, userId: string | null | undefined): void {
  if (!userId) return;
  const user = ctx.core.users.getById(userId);
  if (!user) {
    throw new CoreError('NOT_FOUND', `User "${userId}" not found`, 404);
  }
}

function syncFrozenRemainingSec(
  ctx: ServerContext,
  licenseId: string,
  nextRemainingSec: number | null,
  nowMs: number,
): void {
  const ts = nowIso(nowMs);
  const epoch = runImmediateTransaction(ctx.core.db, () => {
    const info = ctx.core.db
      .prepare(
        `UPDATE licenses
         SET frozen_remaining_sec = ?, updated_at = ?
         WHERE id = ? AND status = 'frozen'`,
      )
      .run(nextRemainingSec, ts, licenseId);
    if (info.changes === 0) return null;
    return ctx.core.epochs.bumpInTx(`license:${licenseId}`, nowMs);
  });
  if (epoch !== null) {
    ctx.core.epochs.syncCache(`license:${licenseId}`, epoch);
    ctx.core.hotCache.invalidateLicense(licenseId);
  }
}

export async function registerAdminLicenseRoutes(
  app: FastifyInstance,
  ctx: ServerContext,
): Promise<void> {
  // ---------------- List / Create / Bulk (Static routes BEFORE /:id) ----------------

  app.get('/api/v1/admin/licenses', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'licenses:read',
    });
    const query = licenseListQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const scoped = resolveScopedProductFilter(principal, query.productId);

    if (scoped.allowedProductIds) {
      const scopedResult = listScopedLicenses(ctx, scoped.allowedProductIds, {
        policyId: query.policyId,
        userId: query.userId,
        batchId: query.batchId,
        status: query.status,
        search: query.search,
        sort: query.sort,
        order: query.order,
        page: query.page,
        limit: query.limit,
      });
      return reply.code(200).send(adminOkEnvelope(scopedResult.items, scopedResult.meta));
    }

    const result = ctx.core.licenses.list({
      productId: scoped.productId,
      policyId: query.policyId,
      userId: query.userId,
      batchId: query.batchId,
      status: query.status,
      search: query.search,
      sort: query.sort,
      order: query.order,
      page: query.page,
      limit: query.limit,
    });
    return reply.code(200).send(adminOkEnvelope(result.items.map(sanitizeLicense), result.meta));
  });

  app.post('/api/v1/admin/licenses', async (request, reply) => {
    setNoStoreHeaders(reply);
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_AND_RESELLER,
      requiredScope: 'licenses:write',
    });
    const body = createLicenseBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    assertApiKeyProductAccess(principal, body.productId);

    const { license, plaintextKey } = ctx.core.licenses.create({
      ...body,
      actorId: principal.actorId,
    });
    const licOut = sanitizeLicense(license);
    return reply.code(201).send(
      adminOkEnvelope({
        ...licOut,
        key: plaintextKey,
        licenseKey: plaintextKey,
        license: licOut,
      }),
    );
  });

  app.post('/api/v1/admin/licenses/bulk', async (request, reply) => {
    setNoStoreHeaders(reply);
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_AND_RESELLER,
      requiredScope: 'licenses:write',
    });

    const rl = ctx.rateLimiters.consumeScoped(`bulk-license:${principal.actorId}`, 30, 60_000);
    applyRateLimitHeaders(reply, rl);
    if (!rl.allowed) {
      throw new HttpServerError('RATE_LIMITED', 'Bulk license creation rate limit exceeded', 429);
    }

    const query = bulkFormatQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const body = bulkCreateLicenseBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    assertApiKeyProductAccess(principal, body.productId);

    const format = body.format ?? query.format ?? 'json';
    const { format: _fmt, ...createInput } = body;

    const { batchId, items } = ctx.core.licenses.createBulk({
      ...createInput,
      actorId: principal.actorId,
    });

    if (format === 'csv') {
      const csv = ctx.core.licenses.exportBulkToCsv(items);
      reply.header('Content-Type', 'text/csv; charset=utf-8');
      reply.header('Content-Disposition', `attachment; filename="licenses-${batchId}.csv"`);
      reply.header('X-Batch-Id', batchId);
      return reply.code(201).send(csv);
    }

    return reply.code(201).send(
      adminOkEnvelope({
        batchId,
        count: items.length,
        items: items.map(({ license, plaintextKey }) => {
          const licOut = sanitizeLicense(license);
          return {
            ...licOut,
            key: plaintextKey,
            licenseKey: plaintextKey,
            license: licOut,
          };
        }),
      }),
    );
  });

  app.post('/api/v1/admin/licenses/bulk-action', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_AND_RESELLER,
      requiredScope: 'licenses:write',
    });
    const body = bulkActionBodySchema.parse(
      normalizeAdminInput(request.body ?? {}, {
        aliases: { duration_seconds: 'addSeconds', durationSeconds: 'addSeconds' },
      }),
    );

    // Resellers may suspend/extend/freeze, but irreversible revoke is strictly ADMINS only
    if (body.action === 'revoke' && principal.user && !ADMINS.includes(principal.user.role)) {
      throw new CoreError('FORBIDDEN', 'Only administrators may bulk-revoke licenses', 403);
    }

    if (body.action === 'extend' && body.addSeconds === undefined) {
      throw new CoreError('VALIDATION_ERROR', 'bulk extend requires positive addSeconds', 400);
    }

    // Verify product scope on ALL referenced licenses before mutating any of them
    const restriction = getApiKeyProductRestriction(principal);
    if (restriction) {
      const allowedSet = new Set(restriction);
      for (const licId of body.ids) {
        const lic = ctx.core.licenses.getById(licId);
        if (lic && !allowedSet.has(lic.productId)) {
          throw new HttpServerError(
            'PRODUCT_DENIED',
            `API key is not authorized for license "${licId}"`,
            403,
          );
        }
      }
    }

    // Snapshot frozen target licenses before bulk extend so frozen_remaining_sec stays coherent (M3-B10)
    const frozenRemainingBefore = new Map<string, number | null>();
    if (body.action === 'extend') {
      for (const licId of body.ids) {
        if (frozenRemainingBefore.has(licId)) continue;
        const lic = ctx.core.licenses.getById(licId);
        if (lic && lic.status === 'frozen') {
          frozenRemainingBefore.set(licId, lic.frozenRemainingSec);
        }
      }
    }

    const results = ctx.core.licenses.bulkAction(body.ids, body.action, {
      addSeconds: body.addSeconds,
      reason: body.reason,
      actorId: principal.actorId,
    });

    if (body.action === 'extend' && body.addSeconds !== undefined && frozenRemainingBefore.size > 0) {
      const nowMs = Date.now();
      for (const r of results) {
        if (!r.ok || !frozenRemainingBefore.has(r.id)) continue;
        const nextRem = (frozenRemainingBefore.get(r.id) ?? 0) + body.addSeconds;
        frozenRemainingBefore.set(r.id, nextRem);
        syncFrozenRemainingSec(ctx, r.id, nextRem, nowMs);
      }
    }

    return reply.code(200).send(
      okEnvelope({
        action: body.action,
        total: results.length,
        succeeded: results.filter((r) => r.ok).length,
        failed: results.filter((r) => !r.ok).length,
        results,
      }),
    );
  });

  // ---------------- Single License CRUD & Lifecycle ----------------

  app.get('/api/v1/admin/licenses/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'licenses:read',
    });
    const { id } = idParamSchema.parse(request.params ?? {});

    const license = ctx.core.licenses.getById(id);
    if (!license) {
      throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, license.productId);

    const entitlements = ctx.core.licenses.getEffectiveEntitlements(license.id, license.policyId);
    return reply.code(200).send(
      adminOkEnvelope({
        ...sanitizeLicense(license),
        entitlements,
      }),
    );
  });

  app.patch('/api/v1/admin/licenses/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_AND_RESELLER,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});

    const existing = ctx.core.licenses.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    const body = updateLicenseBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    assertNonEmptyPatch(body);

    // Block reseller userId/policyId reassignment bypass (M3-B13) BEFORE probing userId existence
    if (
      principal.authType === 'session' &&
      principal.user?.role === 'reseller' &&
      (body.userId !== undefined || body.policyId !== undefined)
    ) {
      throw new CoreError('FORBIDDEN', 'Resellers cannot reassign license user or policy', 403);
    }

    assertUserExistsIfProvided(ctx, body.userId);

    let updated = ctx.core.licenses.update(id, body, principal.actorId);
    if (existing.status === 'frozen' && body.expiresAt !== undefined) {
      const nowMs = Date.now();
      const nextRem =
        body.expiresAt === null
          ? null
          : Math.max(0, Math.ceil((parseIsoMs(body.expiresAt) - nowMs) / 1000));
      syncFrozenRemainingSec(ctx, id, nextRem, nowMs);
      updated = ctx.core.licenses.getById(id) ?? updated;
    }

    return reply.code(200).send(adminOkEnvelope(sanitizeLicense(updated)));
  });

  app.post('/api/v1/admin/licenses/:id/suspend', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_RESELLER_SUPPORT,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    const body = optionalReasonBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const updated = ctx.core.licenses.suspend(id, body.reason, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(sanitizeLicense(updated)));
  });

  app.post('/api/v1/admin/licenses/:id/reinstate', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_RESELLER_SUPPORT,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    const body = optionalReasonBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const updated = ctx.core.licenses.reinstate(id, body.reason, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(sanitizeLicense(updated)));
  });

  app.post('/api/v1/admin/licenses/:id/revoke', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    const body = optionalReasonBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const updated = ctx.core.licenses.revoke(id, body.reason, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(sanitizeLicense(updated)));
  });

  app.post('/api/v1/admin/licenses/:id/ban', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    const body = optionalReasonBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const updated = ctx.core.licenses.ban(id, body.reason, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(sanitizeLicense(updated)));
  });

  app.post('/api/v1/admin/licenses/:id/unban', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    const body = optionalReasonBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const updated = ctx.core.licenses.unban(id, body.reason, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(sanitizeLicense(updated)));
  });

  app.post('/api/v1/admin/licenses/:id/freeze', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_RESELLER_SUPPORT,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    const body = optionalReasonBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const updated = ctx.core.licenses.freeze(id, body.reason, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(sanitizeLicense(updated)));
  });

  app.post('/api/v1/admin/licenses/:id/unfreeze', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_RESELLER_SUPPORT,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    const body = optionalReasonBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const updated = ctx.core.licenses.unfreeze(id, body.reason, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(sanitizeLicense(updated)));
  });

  app.post('/api/v1/admin/licenses/:id/extend', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_AND_RESELLER,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    const body = extendBodySchema.parse(
      normalizeAdminInput(request.body ?? {}, {
        aliases: { duration_seconds: 'addSeconds', durationSeconds: 'addSeconds' },
      }),
    );
    const nowMs = Date.now();
    let updated = ctx.core.licenses.extend(id, {
      addSeconds: body.addSeconds,
      newExpiresAt: body.newExpiresAt,
      reason: body.reason,
      actorId: principal.actorId,
      nowMs,
    });

    // Keep frozen_remaining_sec coherent for BOTH newExpiresAt and addSeconds (M3-B10)
    if (existing.status === 'frozen') {
      const nextRem =
        body.newExpiresAt !== undefined
          ? Math.max(0, Math.ceil((parseIsoMs(body.newExpiresAt) - nowMs) / 1000))
          : body.addSeconds !== undefined
            ? (existing.frozenRemainingSec ?? 0) + body.addSeconds
            : existing.frozenRemainingSec;
      syncFrozenRemainingSec(ctx, id, nextRem, nowMs);
      updated = ctx.core.licenses.getById(id) ?? updated;
    }

    return reply.code(200).send(adminOkEnvelope(sanitizeLicense(updated)));
  });

  app.post('/api/v1/admin/licenses/:id/transfer', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    const body = transferBodySchema.parse(
      normalizeAdminInput(request.body ?? {}, {
        aliases: {
          user_id: 'newUserId',
          userId: 'newUserId',
          policy_id: 'newPolicyId',
          policyId: 'newPolicyId',
          clear_machines: 'clearMachines',
        },
      }),
    );
    assertUserExistsIfProvided(ctx, body.newUserId);

    const updated = ctx.core.licenses.transfer(id, {
      newUserId: body.newUserId,
      newPolicyId: body.newPolicyId,
      clearMachines: body.clearMachines,
      reason: body.reason,
      actorId: principal.actorId,
    });
    return reply.code(200).send(adminOkEnvelope(sanitizeLicense(updated)));
  });

  app.post('/api/v1/admin/licenses/:id/rotate', async (request, reply) => {
    setNoStoreHeaders(reply);
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    const body = optionalReasonBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const { license, newPlaintextKey } = ctx.core.licenses.rotateKey(
      id,
      body.reason,
      principal.actorId,
    );
    const licOut = sanitizeLicense(license);
    return reply.code(200).send(
      adminOkEnvelope({
        ...licOut,
        key: newPlaintextKey,
        licenseKey: newPlaintextKey,
        license: licOut,
      }),
    );
  });

  app.post('/api/v1/admin/licenses/:id/reset-hwid', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_RESELLER_SUPPORT,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    if (existing.status === 'revoked') {
      throw new CoreError(
        'INVALID_STATE_TRANSITION',
        'Cannot reset HWID on a revoked license',
        409,
      );
    }

    const body = resetHwidBodySchema.parse(normalizeAdminInput(request.body ?? {}));

    // Single-machine admin HWID override
    if (body.machineId) {
      const res = ctx.core.machinesAndLeases.deactivate({
        licenseId: id,
        machineId: body.machineId,
        isAdminOverride: true,
        isSelfService: false,
        reason: body.reason,
        actorId: principal.actorId,
      });

      if (body.resetQuota === true) {
        const nowMs = Date.now();
        const ts = nowIso(nowMs);
        const epoch = runImmediateTransaction(ctx.core.db, () => {
          const current = ctx.core.licenses.getById(id);
          if (!current) {
            throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
          }
          ctx.core.db
            .prepare(
              'UPDATE licenses SET hwid_resets_used = 0, last_hwid_reset_at = NULL, updated_at = ? WHERE id = ?',
            )
            .run(ts, id);
          ctx.core.db
            .prepare(
              `INSERT INTO license_history (
                id, license_id, action, old_state_json, new_state_json, actor_user_id, reason, created_at
              ) VALUES (?, ?, 'hwid_reset', ?, ?, ?, ?, ?)`,
            )
            .run(
              crypto.randomUUID(),
              id,
              JSON.stringify({
                hwidResetsUsed: current.hwidResetsUsed,
                lastHwidResetAt: current.lastHwidResetAt,
              }),
              JSON.stringify({
                machineId: body.machineId,
                deactivatedMachines: res.deactivated ? 1 : 0,
                revokedLeases: res.revokedLeases,
                quotaReset: true,
              }),
              resolveNullableUserId(ctx.core.db, principal.actorId),
              body.reason,
              ts,
            );
          return ctx.core.epochs.bumpInTx(`license:${id}`, nowMs);
        });
        ctx.core.epochs.syncCache(`license:${id}`, epoch);
        ctx.core.hotCache.invalidateLicense(id);

        appendAdminAudit(ctx, request, principal, {
          action: 'license.hwid_reset_admin',
          resourceType: 'license',
          resourceId: id,
          productId: existing.productId,
          severity: 'high',
          metadata: {
            machineId: body.machineId,
            reason: body.reason,
            deactivatedMachines: res.deactivated ? 1 : 0,
            revokedLeases: res.revokedLeases,
            quotaReset: true,
          },
        });
      }

      return reply.code(200).send(
        okEnvelope({
          licenseId: id,
          machineId: body.machineId,
          deactivatedMachines: res.deactivated ? 1 : 0,
          revokedLeases: res.revokedLeases,
          quotaReset: Boolean(body.resetQuota),
        }),
      );
    }

    // License-wide transactional HWID reset
    const nowMs = Date.now();
    const ts = nowIso(nowMs);
    const resetQuota = body.resetQuota !== false;

    const outcome = runImmediateTransaction(ctx.core.db, () => {
      const current = ctx.core.licenses.getById(id);
      if (!current) {
        throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
      }
      if (current.status === 'revoked') {
        throw new CoreError(
          'INVALID_STATE_TRANSITION',
          'Cannot reset HWID on a revoked license',
          409,
        );
      }

      const machRes = ctx.core.db
        .prepare(
          `UPDATE machines
           SET status = 'deactivated', deactivated_at = ?
           WHERE license_id = ? AND status IN ('active', 'dead')`,
        )
        .run(ts, id);

      const leaseRes = ctx.core.db
        .prepare(
          `UPDATE leases
           SET status = 'revoked', revoked_at = ?, revoke_reason = ?
           WHERE license_id = ? AND status IN ('active', 'dead', 'expired')`,
        )
        .run(ts, body.reason, id);

      if (resetQuota) {
        ctx.core.db
          .prepare(
            `UPDATE licenses
             SET hwid_resets_used = 0, last_hwid_reset_at = NULL, updated_at = ?
             WHERE id = ?`,
          )
          .run(ts, id);
      } else {
        ctx.core.db
          .prepare('UPDATE licenses SET last_hwid_reset_at = NULL, updated_at = ? WHERE id = ?')
          .run(ts, id);
      }

      ctx.core.db
        .prepare(
          `INSERT INTO license_history (
            id, license_id, action, old_state_json, new_state_json, actor_user_id, reason, created_at
          ) VALUES (?, ?, 'hwid_reset', ?, ?, ?, ?, ?)`,
        )
        .run(
          crypto.randomUUID(),
          id,
          JSON.stringify({
            hwidResetsUsed: current.hwidResetsUsed,
            lastHwidResetAt: current.lastHwidResetAt,
          }),
          JSON.stringify({
            deactivatedMachines: machRes.changes,
            revokedLeases: leaseRes.changes,
            quotaReset: resetQuota,
          }),
          resolveNullableUserId(ctx.core.db, principal.actorId),
          body.reason,
          ts,
        );

      const epoch = ctx.core.epochs.bumpInTx(`license:${id}`, nowMs);
      return {
        productId: current.productId,
        deactivatedMachines: machRes.changes,
        revokedLeases: leaseRes.changes,
        epoch,
      };
    });

    ctx.core.epochs.syncCache(`license:${id}`, outcome.epoch);
    ctx.core.hotCache.invalidateLicense(id);
    ctx.core.bus.emit({
      type: 'HWID_RESET',
      licenseId: id,
      productId: outcome.productId,
      reason: body.reason,
      epoch: outcome.epoch,
      at: ts,
    });

    appendAdminAudit(ctx, request, principal, {
      action: 'license.hwid_reset_admin',
      resourceType: 'license',
      resourceId: id,
      productId: outcome.productId,
      severity: 'high',
      metadata: {
        reason: body.reason,
        deactivatedMachines: outcome.deactivatedMachines,
        revokedLeases: outcome.revokedLeases,
        quotaReset: resetQuota,
      },
    });

    return reply.code(200).send(
      okEnvelope({
        licenseId: id,
        deactivatedMachines: outcome.deactivatedMachines,
        revokedLeases: outcome.revokedLeases,
        quotaReset: resetQuota,
      }),
    );
  });

  app.post('/api/v1/admin/licenses/:id/usage', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    if (existing.status === 'revoked') {
      throw new CoreError('INVALID_STATE_TRANSITION', 'Cannot modify a revoked license', 409);
    }

    const body = usageBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const res = ctx.core.licenses.adjustUsage(id, {
      action: body.action,
      amount: body.amount,
      actorId: principal.actorId,
    });

    if (!res.ok) {
      throw new CoreError('QUOTA_EXCEEDED', 'License usage quota exceeded', 400, {
        uses: res.uses,
        maxUses: res.maxUses,
        remaining: res.remaining,
      });
    }

    appendAdminAudit(ctx, request, principal, {
      action: 'license.usage.adjusted',
      resourceType: 'license',
      resourceId: id,
      productId: existing.productId,
      severity: 'medium',
      metadata: {
        action: body.action,
        amount: body.amount ?? null,
        uses: res.uses,
        maxUses: res.maxUses,
      },
    });

    return reply.code(200).send(adminOkEnvelope(res));
  });

  app.get('/api/v1/admin/licenses/:id/history', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'licenses:read',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    const query = strictPaginationQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const result = ctx.core.licenses.getHistory(id, {
      page: query.page,
      limit: query.limit,
      sort: query.sort,
      order: query.order,
    });
    return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
  });

  app.post('/api/v1/admin/licenses/:id/offline-cert', async (request, reply) => {
    setNoStoreHeaders(reply);
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_AND_RESELLER,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    const body = offlineCertBodySchema.parse(
      normalizeAdminInput(request.body ?? {}, {
        aliases: {
          type: 'domain',
          algorithm: 'alg',
        },
      }),
    );
    const domain = body.domain ?? 'license';
    const alg = body.alg ?? (body.licenseKey ? 'aes-256-gcm+ed25519' : 'base64+ed25519');
    const consumableUntilMs =
      body.consumableUntil !== undefined
        ? body.consumableUntil === null
          ? null
          : parseIsoMs(body.consumableUntil)
        : undefined;

    // Enforce privilege & encryption requirements when embedding secret variables (M3-B04)
    if (body.includeSecrets) {
      const canIncludeSecrets =
        (principal.authType === 'session' &&
          principal.user !== undefined &&
          ADMINS.includes(principal.user.role)) ||
        (principal.authType === 'api_key' &&
          principal.apiKey !== undefined &&
          (principal.apiKey.scopes.includes('variables:write') ||
            principal.apiKey.scopes.includes('admin:full') ||
            principal.apiKey.scopes.includes('*')));
      if (!canIncludeSecrets) {
        throw new CoreError(
          'FORBIDDEN',
          'Insufficient privileges to embed secret variables in offline certificates',
          403,
        );
      }
      if (alg !== 'aes-256-gcm+ed25519') {
        throw new CoreError(
          'VALIDATION_ERROR',
          'Secret runtime variables can only be embedded in encrypted aes-256-gcm+ed25519 offline certificates',
          400,
        );
      }
    }

    let resolvedVars: Record<string, unknown> | undefined;
    let revealedSecretKeys: string[] = [];
    const shouldIncludeVariables = body.includeVariables ?? body.includeSecrets;
    if (shouldIncludeVariables) {
      const effectiveEnts = ctx.core.licenses
        .getEffectiveEntitlements(existing.id, existing.policyId)
        .filter((e) => e.active)
        .map((e) => e.slug);
      const entSet = new Set(effectiveEnts);

      const scopes: Array<[VariableScope, string]> = [
        ['product', existing.productId],
        ['policy', existing.policyId],
        ['license', existing.id],
      ];
      if (existing.userId) {
        scopes.push(['user', existing.userId]);
      }

      const stmt = ctx.core.db.prepare(
        `SELECT var_key, var_value_enc, is_secret, required_entitlement
         FROM runtime_variables
         WHERE product_id = ? AND scope = ? AND scope_id = ?`,
      );
      const resolvedMeta = new Map<string, { isSecret: boolean; plainValue: string }>();
      for (const [scope, scopeId] of scopes) {
        const rows = stmt.all(existing.productId, scope, scopeId) as Array<{
          var_key: string;
          var_value_enc: string;
          is_secret: number;
          required_entitlement: string | null;
        }>;
        for (const row of rows) {
          if (row.required_entitlement && !entSet.has(row.required_entitlement)) {
            continue;
          }
          resolvedMeta.set(row.var_key, {
            isSecret: row.is_secret === 1,
            plainValue: row.var_value_enc,
          });
        }
      }

      if (!body.includeSecrets) {
        const nonSecretVars: Record<string, string> = {};
        for (const [varKey, meta] of resolvedMeta.entries()) {
          if (!meta.isSecret) {
            nonSecretVars[varKey] = meta.plainValue;
          }
        }
        resolvedVars = nonSecretVars;
      } else {
        const secretKeySet = new Set<string>();
        for (const [varKey, meta] of resolvedMeta.entries()) {
          if (meta.isSecret) {
            secretKeySet.add(varKey);
          }
        }
        const fullVars = ctx.core.variables.resolveForLease({
          productId: existing.productId,
          policyId: existing.policyId,
          licenseId: existing.id,
          userId: existing.userId,
          activeEntitlementSlugs: effectiveEnts,
        });
        resolvedVars = fullVars;
        revealedSecretKeys = Object.keys(fullVars).filter((k) => secretKeySet.has(k));
      }
    }

    const cert = ctx.core.licenses.generateOfflineCert(id, {
      domain,
      alg,
      canonicalLicenseKey: body.licenseKey,
      fingerprint: body.fingerprint ?? null,
      variables: resolvedVars,
      ttlSeconds: body.ttlSeconds,
      consumableUntilMs,
    });

    if (body.includeSecrets && revealedSecretKeys.length > 0) {
      setNoStoreHeaders(reply);
      appendAdminAudit(ctx, request, principal, {
        action: 'variable.revealed',
        resourceType: 'license',
        resourceId: id,
        productId: existing.productId,
        severity: 'high',
        metadata: {
          via: 'offline_cert',
          domain,
          alg,
          varKeys: revealedSecretKeys,
        },
      });
    }

    appendAdminAudit(ctx, request, principal, {
      action: 'license.offline_cert.issued',
      resourceType: 'license',
      resourceId: id,
      productId: existing.productId,
      severity: 'medium',
      metadata: {
        domain,
        alg,
        kid: cert.kid,
        hasFingerprint: Boolean(body.fingerprint),
        includeVariables: Boolean(shouldIncludeVariables),
        includeSecrets: Boolean(body.includeSecrets),
        refreshSeq: cert.payload.refresh_seq ?? null,
      },
    });

    if (body.format === 'pem') {
      reply.header('Content-Type', 'application/x-pem-file; charset=utf-8');
      reply.header('Content-Disposition', `attachment; filename="license-${id}.lic"`);
      return reply.code(200).send(cert.pem);
    }

    if (revealedSecretKeys.length > 0 && cert.payload.variables) {
      const maskedVariables: Record<string, unknown> = { ...cert.payload.variables };
      for (const secretKey of revealedSecretKeys) {
        if (Object.prototype.hasOwnProperty.call(maskedVariables, secretKey)) {
          maskedVariables[secretKey] = '••••••••';
        }
      }
      return reply.code(200).send(
        adminOkEnvelope({
          ...cert,
          certificate: cert.pem,
          payload: {
            ...cert.payload,
            variables: maskedVariables,
          },
        }),
      );
    }

    return reply.code(200).send(adminOkEnvelope({ ...cert, certificate: cert.pem }));
  });

  app.post('/api/v1/admin/licenses/:id/entitlements', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'licenses:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    if (existing.status === 'revoked') {
      throw new CoreError('INVALID_STATE_TRANSITION', 'Cannot modify a revoked license', 409);
    }

    const body = licenseEntitlementBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    ctx.core.licenses.setLicenseEntitlement(id, body.entitlementId, {
      expiresAt: body.expiresAt,
      maxUses: body.maxUses,
    });

    appendAdminAudit(ctx, request, principal, {
      action: 'license.entitlement.updated',
      resourceType: 'license',
      resourceId: id,
      productId: existing.productId,
      severity: 'medium',
      metadata: {
        entitlementId: body.entitlementId,
        expiresAt: body.expiresAt ?? null,
        maxUses: body.maxUses ?? null,
      },
    });

    const entitlements = ctx.core.licenses.getEffectiveEntitlements(id, existing.policyId);
    return reply.code(200).send(adminOkEnvelope({ licenseId: id, entitlements }));
  });

  app.delete('/api/v1/admin/licenses/:id/entitlements/:entitlementId', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'licenses:write',
    });
    const { id, entitlementId } = licenseEntitlementDeleteParamsSchema.parse(request.params ?? {});
    const existing = ctx.core.licenses.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    assertApiKeyProductAccess(principal, existing.productId);

    if (existing.status === 'revoked') {
      throw new CoreError('INVALID_STATE_TRANSITION', 'Cannot modify a revoked license', 409);
    }

    ctx.core.licenses.removeLicenseEntitlement(id, entitlementId);

    appendAdminAudit(ctx, request, principal, {
      action: 'license.entitlement.removed',
      resourceType: 'license',
      resourceId: id,
      productId: existing.productId,
      severity: 'medium',
      metadata: { entitlementId },
    });

    const entitlements = ctx.core.licenses.getEffectiveEntitlements(id, existing.policyId);
    return reply.code(200).send(adminOkEnvelope({ deleted: true, licenseId: id, entitlements }));
  });
}
