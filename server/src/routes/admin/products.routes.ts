import type { FastifyInstance } from 'fastify';
import { CoreError } from '@sls/core';
import { z } from 'zod';
import { okEnvelope } from '../../middleware/envelope.js';
import type { ServerContext } from '../../types.js';
import { adminOkEnvelope, normalizeAdminInput } from './compat.js';
import {
  ADMINS,
  ALL_STAFF,
  appendAdminAudit,
  assertApiKeyProductAccess,
  assertNonEmptyPatch,
  getApiKeyProductRestriction,
  idParamSchema,
  resolveScopedProductFilter,
  strictPaginationQuerySchema,
} from './helpers.js';
import { listScopedPolicies, listScopedProducts } from './scoped-queries.js';

const SHA256_HEX_REGEX = /^[0-9a-fA-F]{64}$/;
const HTTP_URL_REGEX = /^https?:\/\/[^\s/$.?#].[^\s]*$/i;

const productListQuerySchema = strictPaginationQuerySchema.extend({
  status: z.enum(['active', 'archived']).optional(),
  search: z.string().trim().min(1).max(128).optional(),
});

const createProductBodySchema = z.object({
  slug: z.string().trim().min(2).max(64),
  name: z.string().trim().min(1).max(128),
  description: z.string().max(2000).nullable().optional(),
  keyPrefix: z.string().trim().min(2).max(6),
  signingKid: z.string().trim().min(1).max(128).nullable().optional(),
  minClientVersion: z.string().trim().min(1).max(64).nullable().optional(),
  latestClientVersion: z.string().trim().min(1).max(64).nullable().optional(),
  blockedVersions: z.array(z.string().trim().min(1).max(64)).max(200).optional(),
  updateUrl: z
    .string()
    .trim()
    .max(2048)
    .refine((v) => HTTP_URL_REGEX.test(v), 'updateUrl must be a valid http(s) URL')
    .nullable()
    .optional(),
  allowedBinaryHashes: z
    .array(z.string().trim().regex(SHA256_HEX_REGEX, 'Each binary hash must be 64 hex characters'))
    .max(200)
    .optional(),
  enforceBinaryHash: z.boolean().optional(),
  killSwitchEnabled: z.boolean().optional(),
  killSwitchMessage: z.string().max(500).nullable().optional(),
  enumerationProtection: z.enum(['STANDARD', 'STRICT']).optional(),
});

const updateProductBodySchema = z.object({
  name: z.string().trim().min(1).max(128).optional(),
  description: z.string().max(2000).nullable().optional(),
  signingKid: z.string().trim().min(1).max(128).nullable().optional(),
  minClientVersion: z.string().trim().min(1).max(64).nullable().optional(),
  latestClientVersion: z.string().trim().min(1).max(64).nullable().optional(),
  blockedVersions: z.array(z.string().trim().min(1).max(64)).max(200).optional(),
  updateUrl: z
    .string()
    .trim()
    .max(2048)
    .refine((v) => HTTP_URL_REGEX.test(v), 'updateUrl must be a valid http(s) URL')
    .nullable()
    .optional(),
  allowedBinaryHashes: z
    .array(z.string().trim().regex(SHA256_HEX_REGEX, 'Each binary hash must be 64 hex characters'))
    .max(200)
    .optional(),
  enforceBinaryHash: z.boolean().optional(),
  killSwitchEnabled: z.boolean().optional(),
  killSwitchMessage: z.string().max(500).nullable().optional(),
  enumerationProtection: z.enum(['STANDARD', 'STRICT']).optional(),
  status: z.enum(['active', 'archived']).optional(),
});

const killSwitchBodySchema = z.object({
  enabled: z.boolean(),
  message: z.string().max(500).nullable().optional(),
});

const createEntitlementBodySchema = z.object({
  slug: z.string().trim().min(1).max(100),
  name: z.string().trim().min(1).max(128),
  description: z.string().max(1000).nullable().optional(),
});

const LICENSING_MODELS = [
  'PERPETUAL',
  'SUBSCRIPTION',
  'TRIAL',
  'FLOATING',
  'NODE_LOCKED',
  'METERED',
] as const;

const EXPIRATION_BASES = [
  'FROM_CREATION',
  'FROM_FIRST_VALIDATION',
  'FROM_FIRST_ACTIVATION',
  'FROM_FIRST_DOWNLOAD',
  'FROM_FIRST_USE',
] as const;

const CULL_STRATEGIES = ['DEACTIVATE_DEAD', 'KEEP_DEAD'] as const;

const RESURRECTION_STRATEGIES = [
  'NO_REVIVE',
  '1_MINUTE_REVIVE',
  '2_MINUTE_REVIVE',
  '5_MINUTE_REVIVE',
  '10_MINUTE_REVIVE',
  '15_MINUTE_REVIVE',
  'ALWAYS_REVIVE',
] as const;

const OVERAGE_STRATEGIES = [
  'NO_OVERAGE',
  'ALLOW_1_25X_OVERAGE',
  'ALLOW_1_5X_OVERAGE',
  'ALLOW_2X_OVERAGE',
] as const;

const LEASING_STRATEGIES = ['PER_MACHINE', 'PER_INSTANCE'] as const;

const HWID_MATCHING_STRATEGIES = [
  'EXACT',
  'FUZZY_MOST',
  'FUZZY_TWO',
  'LOOSE',
  'WEIGHTED_SCORE',
] as const;

const HWID_UNIQUENESS_STRATEGIES = [
  'UNIQUE_PER_MACHINE',
  'UNIQUE_PER_LICENSE',
  'UNIQUE_PER_POLICY',
  'UNIQUE_PER_PRODUCT',
  'UNIQUE_PER_ACCOUNT',
] as const;

const policyEntitlementItemSchema = z.object({
  entitlementId: z.string().trim().min(1).max(128),
  defaultDurationSeconds: z.number().int().min(1).max(315_360_000).nullable().optional(),
  defaultMaxUses: z.number().int().min(1).max(1_000_000_000).nullable().optional(),
});

const policyListQuerySchema = strictPaginationQuerySchema.extend({
  productId: z.string().trim().min(1).max(128).optional(),
  model: z.enum(LICENSING_MODELS).optional(),
});

const policyUpdatableFieldsSchema = z.object({
  name: z.string().trim().min(1).max(128).optional(),
  durationSeconds: z.number().int().min(1).max(315_360_000).nullable().optional(),
  expirationBasis: z.enum(EXPIRATION_BASES).optional(),
  maxMachines: z.number().int().min(1).max(100_000).nullable().optional(),
  maxProcesses: z.number().int().min(1).max(100_000).nullable().optional(),
  maxCores: z.number().int().min(1).max(1_000_000).nullable().optional(),
  maxMemoryBytes: z.number().int().min(1).nullable().optional(),
  maxDiskBytes: z.number().int().min(1).nullable().optional(),
  maxUses: z.number().int().min(1).max(1_000_000_000).nullable().optional(),
  leaseTtlSeconds: z.number().int().min(1).max(86_400 * 30).optional(),
  heartbeatIntervalSeconds: z.number().int().min(1).max(86_400).optional(),
  cullStrategy: z.enum(CULL_STRATEGIES).optional(),
  resurrectionStrategy: z.enum(RESURRECTION_STRATEGIES).optional(),
  overageStrategy: z.enum(OVERAGE_STRATEGIES).optional(),
  leasingStrategy: z.enum(LEASING_STRATEGIES).optional(),
  hwidMatchingStrategy: z.enum(HWID_MATCHING_STRATEGIES).optional(),
  hwidUniquenessStrategy: z.enum(HWID_UNIQUENESS_STRATEGIES).optional(),
  allowOffline: z.boolean().optional(),
  offlineCertTtlSeconds: z.number().int().min(60).max(315_360_000).optional(),
  offlineResponseTtlSeconds: z.number().int().min(60).max(315_360_000).optional(),
  allowBorrow: z.boolean().optional(),
  maxBorrowSeconds: z.number().int().min(60).max(86_400 * 365).optional(),
  blockVms: z.boolean().optional(),
  protected: z.boolean().optional(),
  maxHwidResets: z.number().int().min(0).max(10_000).nullable().optional(),
  hwidResetCooldownHours: z.number().int().min(0).max(8_760).optional(),
  rateLimitRpm: z.number().int().min(1).max(100_000).nullable().optional(),
  gracePeriodSeconds: z.number().int().min(0).max(86_400 * 90).optional(),
  entitlementIds: z.array(z.string().trim().min(1).max(128)).max(200).optional(),
  entitlements: z.array(policyEntitlementItemSchema).max(200).optional(),
});

const createPolicyBodySchema = policyUpdatableFieldsSchema.extend({
  productId: z.string().trim().min(1).max(128),
  name: z.string().trim().min(1).max(128),
  model: z.enum(LICENSING_MODELS),
});

function assertSigningKidExists(ctx: ServerContext, signingKid: string | null | undefined): void {
  if (!signingKid) return;
  const row = ctx.core.db
    .prepare('SELECT kid, status FROM signing_keys WHERE kid = ?')
    .get(signingKid) as { kid: string; status: string } | undefined;
  if (!row) {
    throw new CoreError('NOT_FOUND', `Signing key "${signingKid}" not found`, 404);
  }
  if (row.status === 'revoked') {
    throw new CoreError('VALIDATION_ERROR', `Signing key "${signingKid}" is revoked`, 400);
  }
}

export async function registerAdminProductRoutes(
  app: FastifyInstance,
  ctx: ServerContext,
): Promise<void> {
  // ---------------- Products ----------------

  app.get('/api/v1/admin/products', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'products:read',
    });
    const query = productListQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const restriction = getApiKeyProductRestriction(principal);

    if (restriction) {
      const scopedResult = listScopedProducts(ctx, restriction, {
        status: query.status,
        search: query.search,
        sort: query.sort,
        order: query.order,
        page: query.page,
        limit: query.limit,
      });
      return reply.code(200).send(adminOkEnvelope(scopedResult.items, scopedResult.meta));
    }

    const result = ctx.core.products.list({
      status: query.status,
      search: query.search,
      sort: query.sort,
      order: query.order,
      page: query.page,
      limit: query.limit,
    });
    return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
  });

  app.post('/api/v1/admin/products', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'products:write',
    });
    // Product-scoped API keys are bound to existing productIds and cannot mint new global products
    assertApiKeyProductAccess(principal, null);

    const body = createProductBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    assertSigningKidExists(ctx, body.signingKid);

    const created = ctx.core.products.create({
      ...body,
      actorId: principal.actorId,
    });
    return reply.code(201).send(adminOkEnvelope(created));
  });

  app.get('/api/v1/admin/products/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'products:read',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    assertApiKeyProductAccess(principal, id);

    const product = ctx.core.products.getById(id);
    if (!product) {
      throw new CoreError('NOT_FOUND', `Product "${id}" not found`, 404);
    }
    return reply.code(200).send(adminOkEnvelope(product));
  });

  app.patch('/api/v1/admin/products/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'products:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    assertApiKeyProductAccess(principal, id);

    const body = updateProductBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    assertNonEmptyPatch(body);
    assertSigningKidExists(ctx, body.signingKid);

    const updated = ctx.core.products.update(id, body, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(updated));
  });

  app.delete('/api/v1/admin/products/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'products:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    assertApiKeyProductAccess(principal, id);

    ctx.core.products.delete(id, principal.actorId);
    return reply.code(200).send(okEnvelope({ deleted: true, id }));
  });

  app.post('/api/v1/admin/products/:id/kill-switch', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'products:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    assertApiKeyProductAccess(principal, id);

    const body = killSwitchBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const liveBefore = body.enabled
      ? ctx.liveRegistry.listSnapshots().filter((s) => s.productId === id).length
      : 0;

    const product = ctx.core.products.toggleKillSwitch(
      id,
      body.enabled,
      body.message,
      principal.actorId,
    );

    const extraKicked = body.enabled
      ? ctx.liveRegistry.kickByProductId(
          id,
          product.killSwitchMessage ?? 'Product kill switch enabled',
        )
      : 0;

    return reply.code(200).send(
      adminOkEnvelope({
        product,
        liveSocketsKicked: body.enabled ? Math.max(liveBefore, extraKicked) : 0,
      }),
    );
  });

  // ---------------- Entitlements ----------------

  app.get('/api/v1/admin/products/:id/entitlements', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'entitlements:read',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    assertApiKeyProductAccess(principal, id);

    const product = ctx.core.products.getById(id);
    if (!product) {
      throw new CoreError('NOT_FOUND', `Product "${id}" not found`, 404);
    }

    const items = ctx.core.entitlements.listByProduct(id);
    return reply.code(200).send(adminOkEnvelope(items));
  });

  app.post('/api/v1/admin/products/:id/entitlements', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'entitlements:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    assertApiKeyProductAccess(principal, id);

    const body = createEntitlementBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const created = ctx.core.entitlements.create(id, {
      ...body,
      actorId: principal.actorId,
    });
    return reply.code(201).send(adminOkEnvelope(created));
  });

  app.delete('/api/v1/admin/entitlements/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'entitlements:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});

    const existing = ctx.core.entitlements.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Entitlement "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    ctx.core.entitlements.delete(id, principal.actorId);
    return reply.code(200).send(okEnvelope({ deleted: true, id }));
  });

  // ---------------- Policies ----------------

  app.get('/api/v1/admin/policies', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'policies:read',
    });
    const query = policyListQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const scoped = resolveScopedProductFilter(principal, query.productId);

    if (scoped.allowedProductIds) {
      const scopedResult = listScopedPolicies(ctx, scoped.allowedProductIds, {
        model: query.model,
        sort: query.sort,
        order: query.order,
        page: query.page,
        limit: query.limit,
      });
      return reply.code(200).send(adminOkEnvelope(scopedResult.items, scopedResult.meta));
    }

    const result = ctx.core.policies.list({
      productId: scoped.productId,
      model: query.model,
      sort: query.sort,
      order: query.order,
      page: query.page,
      limit: query.limit,
    });
    return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
  });

  app.post('/api/v1/admin/policies', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'policies:write',
    });
    const body = createPolicyBodySchema.parse(
      normalizeAdminInput(request.body ?? {}, { nestedArrayFields: ['entitlements'] }),
    );
    assertApiKeyProductAccess(principal, body.productId);

    const { entitlements: richEntitlements, entitlementIds, ...policyFields } = body;

    // Pre-validate rich entitlement list against target product before creating the policy
    if (richEntitlements && richEntitlements.length > 0) {
      for (const item of richEntitlements) {
        const ent = ctx.core.entitlements.getById(item.entitlementId);
        if (!ent || ent.productId !== body.productId) {
          throw new CoreError(
            'VALIDATION_ERROR',
            `Entitlement "${item.entitlementId}" does not exist or belongs to a different product`,
            400,
          );
        }
      }
    }

    const created = ctx.core.policies.create({
      ...policyFields,
      entitlementIds: richEntitlements ? undefined : entitlementIds,
      actorId: principal.actorId,
    });

    if (richEntitlements && richEntitlements.length > 0) {
      ctx.core.policies.setPolicyEntitlements(created.id, richEntitlements);
    }

    const entitlements = ctx.core.policies.getPolicyEntitlements(created.id);
    return reply.code(201).send(adminOkEnvelope({ ...created, entitlements }));
  });

  app.get('/api/v1/admin/policies/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'policies:read',
    });
    const { id } = idParamSchema.parse(request.params ?? {});

    const policy = ctx.core.policies.getById(id);
    if (!policy) {
      throw new CoreError('NOT_FOUND', `Policy "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, policy.productId);

    const entitlements = ctx.core.policies.getPolicyEntitlements(id);
    return reply.code(200).send(adminOkEnvelope({ ...policy, entitlements }));
  });

  app.patch('/api/v1/admin/policies/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'policies:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});

    const existing = ctx.core.policies.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Policy "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    const body = policyUpdatableFieldsSchema.parse(
      normalizeAdminInput(request.body ?? {}, { nestedArrayFields: ['entitlements'] }),
    );
    assertNonEmptyPatch(body);

    const { entitlements: richEntitlements, entitlementIds, ...scalarPatch } = body;

    const nextEntitlementItems =
      richEntitlements !== undefined
        ? richEntitlements
        : entitlementIds !== undefined
          ? entitlementIds.map((entitlementId) => ({ entitlementId }))
          : null;

    // Pre-validate ALL entitlement IDs against existing.productId BEFORE any scalar DB mutation (M3-B11)
    if (nextEntitlementItems !== null) {
      for (const item of nextEntitlementItems) {
        const ent = ctx.core.entitlements.getById(item.entitlementId);
        if (!ent || ent.productId !== existing.productId) {
          throw new CoreError(
            'VALIDATION_ERROR',
            `Entitlement "${item.entitlementId}" does not exist or belongs to a different product`,
            400,
          );
        }
      }
    }

    let updated = existing;
    if (Object.values(scalarPatch).some((v) => v !== undefined)) {
      updated = ctx.core.policies.update(id, scalarPatch, principal.actorId);
    }

    if (nextEntitlementItems !== null) {
      ctx.core.policies.setPolicyEntitlements(id, nextEntitlementItems);
      appendAdminAudit(ctx, request, principal, {
        action: 'policy.entitlements.updated',
        resourceType: 'policy',
        resourceId: id,
        productId: existing.productId,
        severity: 'medium',
        metadata: { entitlementCount: nextEntitlementItems.length },
      });
    }

    const entitlements = ctx.core.policies.getPolicyEntitlements(id);
    return reply.code(200).send(adminOkEnvelope({ ...updated, entitlements }));
  });

  app.delete('/api/v1/admin/policies/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'policies:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});

    const existing = ctx.core.policies.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Policy "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    ctx.core.policies.delete(id, principal.actorId);
    return reply.code(200).send(okEnvelope({ deleted: true, id }));
  });
}
