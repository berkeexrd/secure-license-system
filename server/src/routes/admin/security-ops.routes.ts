import type { FastifyInstance } from 'fastify';
import { type ApiKeyPublicDto, CoreError, normalizeIp, parseCidr } from '@sls/core';
import { z } from 'zod';
import { okEnvelope } from '../../middleware/envelope.js';
import type { AdminSseHub } from '../../realtime/sse-hub.js';
import type { AdminPrincipal, ServerContext } from '../../types.js';
import { adminOkEnvelope, normalizeAdminInput } from './compat.js';
import {
  ADMIN_AND_SUPPORT,
  ADMIN_SUPPORT_AUDITOR,
  ADMINS,
  ADMINS_AND_AUDITOR,
  ALL_STAFF,
  assertApiKeyProductAccess,
  assertNonEmptyPatch,
  idParamSchema,
  isoDateTimeSchema,
  isSuperAdminSession,
  optionalBoolQuerySchema,
  resolveScopedProductFilter,
  setNoStoreHeaders,
  strictPaginationQuerySchema,
} from './helpers.js';
import {
  listScopedAnomalies,
  listScopedBlacklists,
  listScopedVariables,
} from './scoped-queries.js';

const VARIABLE_SCOPES = ['product', 'policy', 'license', 'user'] as const;

const BLACKLIST_TYPES = [
  'ip',
  'cidr',
  'asn',
  'hwid',
  'component_hash',
  'user_id',
  'email_hash',
  'key_prefix',
  'username',
] as const;

const ANOMALY_RULES = [
  'IP_HOPPING',
  'KEY_SHARING_SUSPECTED',
  'BRUTE_FORCE_BURST',
  'REPLAY_SPIKE',
  'GEO_ASN_JUMP',
] as const;

const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;

const listVariablesQuerySchema = strictPaginationQuerySchema.extend({
  productId: z.string().trim().min(1).max(128).optional(),
  scope: z.enum(VARIABLE_SCOPES).optional(),
  scopeId: z.string().trim().min(1).max(128).optional(),
});

const upsertVariableBodySchema = z.object({
  productId: z.string().trim().min(1).max(128),
  scope: z.enum(VARIABLE_SCOPES),
  scopeId: z.string().trim().min(1).max(128),
  varKey: z.string().trim().min(1).max(128),
  value: z.string().max(65_536),
  isSecret: z.boolean().optional(),
  requiredEntitlement: z.string().trim().min(1).max(100).nullable().optional(),
});

const updateVariableBodySchema = z.object({
  value: z.string().max(65_536).optional(),
  isSecret: z.boolean().optional(),
  requiredEntitlement: z.string().trim().min(1).max(100).nullable().optional(),
});

const listBlacklistsQuerySchema = strictPaginationQuerySchema.extend({
  productId: z.string().trim().min(1).max(128).optional(),
  type: z.enum(BLACKLIST_TYPES).optional(),
  includeExpired: optionalBoolQuerySchema,
});

const addBlacklistBodySchema = z.object({
  productId: z.string().trim().min(1).max(128).nullable().optional(),
  type: z.enum(BLACKLIST_TYPES),
  value: z.string().trim().min(1).max(512),
  reason: z.string().trim().max(500).nullable().optional(),
  expiresAt: isoDateTimeSchema.nullable().optional(),
});

const listAnomaliesQuerySchema = strictPaginationQuerySchema.extend({
  productId: z.string().trim().min(1).max(128).optional(),
  licenseId: z.string().trim().min(1).max(128).optional(),
  rule: z.enum(ANOMALY_RULES).optional(),
  severity: z.enum(SEVERITIES).optional(),
  unresolvedOnly: optionalBoolQuerySchema,
});

const listApiKeysQuerySchema = strictPaginationQuerySchema.extend({
  includeRevoked: optionalBoolQuerySchema,
  environment: z.enum(['live', 'test']).optional(),
});

const ALLOWED_API_KEY_SCOPES = [
  'products:read',
  'products:write',
  'policies:read',
  'policies:write',
  'entitlements:read',
  'entitlements:write',
  'licenses:read',
  'licenses:write',
  'licenses:verify',
  'machines:read',
  'machines:write',
  'sessions:read',
  'sessions:write',
  'files:read',
  'files:write',
  'variables:read',
  'variables:write',
  'blacklists:read',
  'blacklists:write',
  'anomalies:read',
  'anomalies:write',
  'webhooks:read',
  'webhooks:write',
  'audit:read',
  'dashboard:read',
  'realtime:read',
  'admin:full',
] as const;

const createApiKeyBodySchema = z.object({
  environment: z.enum(['live', 'test']).optional(),
  name: z.string().trim().min(1).max(128),
  scopes: z.array(z.enum(ALLOWED_API_KEY_SCOPES)).min(1).max(50),
  productIds: z.array(z.string().trim().min(1).max(128)).max(100).nullable().optional(),
  allowedIps: z
    .array(
      z
        .string()
        .trim()
        .min(1)
        .max(64)
        .refine(
          (v) => normalizeIp(v) !== null || parseCidr(v) !== null,
          'Each allowedIps entry must be a valid IP or CIDR',
        ),
    )
    .max(100)
    .nullable()
    .optional(),
  expiresAt: isoDateTimeSchema.nullable().optional(),
});

const rotateSigningKeyBodySchema = z.object({
  overlapSeconds: z.number().int().min(60).max(315_360_000).optional(),
});

const revokeSigningKeyParamsSchema = z.object({
  kid: z.string().trim().min(1).max(128),
});

const revokeSigningKeyBodySchema = z.object({
  reason: z.string().trim().min(1, 'Revocation reason is required').max(500),
});

function assertCanManageApiKey(
  ctx: ServerContext,
  principal: AdminPrincipal,
  existing: ApiKeyPublicDto,
  action: 'rotate' | 'revoke',
): void {
  const hasPrivilegedScope =
    existing.scopes.includes('admin:full') || existing.scopes.includes('*');
  const creator = existing.createdBy ? ctx.core.users.getById(existing.createdBy) : null;
  const ownedBySuperAdmin = creator?.role === 'super_admin';

  if ((hasPrivilegedScope || ownedBySuperAdmin) && !isSuperAdminSession(principal)) {
    throw new CoreError(
      'FORBIDDEN',
      `Only a super_admin session may ${action} an admin:full or super_admin-created API key`,
      403,
    );
  }
}

export async function registerAdminSecurityOpsRoutes(
  app: FastifyInstance,
  ctx: ServerContext,
  sseHub: AdminSseHub,
): Promise<void> {
  // ---------------- Dynamic Runtime Variables ----------------

  app.get('/api/v1/admin/variables', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'variables:read',
    });
    const query = listVariablesQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const scoped = resolveScopedProductFilter(principal, query.productId);

    if (scoped.allowedProductIds) {
      const scopedResult = listScopedVariables(ctx, scoped.allowedProductIds, {
        scope: query.scope,
        scopeId: query.scopeId,
        sort: query.sort,
        order: query.order,
        page: query.page,
        limit: query.limit,
      });
      return reply.code(200).send(adminOkEnvelope(scopedResult.items, scopedResult.meta));
    }

    const result = ctx.core.variables.list({
      productId: scoped.productId,
      scope: query.scope,
      scopeId: query.scopeId,
      sort: query.sort,
      order: query.order,
      page: query.page,
      limit: query.limit,
    });
    return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
  });

  app.post('/api/v1/admin/variables', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'variables:write',
    });
    const body = upsertVariableBodySchema.parse(
      normalizeAdminInput(request.body ?? {}, {
        aliases: { var_value: 'value', varValue: 'value' },
      }),
    );
    assertApiKeyProductAccess(principal, body.productId);

    const product = ctx.core.products.getById(body.productId);
    if (!product) {
      throw new CoreError('NOT_FOUND', `Product "${body.productId}" not found`, 404);
    }

    // Validate scopeId ownership against body.productId (M3-B18)
    if (body.scope === 'product') {
      if (body.scopeId !== body.productId) {
        throw new CoreError(
          'VALIDATION_ERROR',
          'For scope="product", scopeId must match productId',
          400,
        );
      }
    } else if (body.scope === 'policy') {
      const policy = ctx.core.policies.getById(body.scopeId);
      if (!policy) {
        throw new CoreError('NOT_FOUND', `Policy "${body.scopeId}" not found`, 404);
      }
      if (policy.productId !== body.productId) {
        throw new CoreError(
          'VALIDATION_ERROR',
          `Policy "${body.scopeId}" does not belong to product "${body.productId}"`,
          400,
        );
      }
    } else if (body.scope === 'license') {
      const license = ctx.core.licenses.getById(body.scopeId);
      if (!license) {
        throw new CoreError('NOT_FOUND', `License "${body.scopeId}" not found`, 404);
      }
      if (license.productId !== body.productId) {
        throw new CoreError(
          'VALIDATION_ERROR',
          `License "${body.scopeId}" does not belong to product "${body.productId}"`,
          400,
        );
      }
    } else if (body.scope === 'user') {
      const user = ctx.core.users.getById(body.scopeId);
      if (!user) {
        throw new CoreError('NOT_FOUND', `User "${body.scopeId}" not found`, 404);
      }
    }

    const created = ctx.core.variables.upsert({
      ...body,
      actorId: principal.actorId,
    });
    return reply.code(201).send(adminOkEnvelope(created));
  });

  app.patch('/api/v1/admin/variables/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'variables:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.variables.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Runtime variable "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    const body = updateVariableBodySchema.parse(
      normalizeAdminInput(request.body ?? {}, {
        aliases: { var_value: 'value', varValue: 'value' },
      }),
    );
    assertNonEmptyPatch(body);

    // Block silent secret-to-plaintext downgrade without explicit replacement value (M3-B14)
    if (existing.isSecret && body.isSecret === false && body.value === undefined) {
      throw new CoreError(
        'VALIDATION_ERROR',
        'Provide a new value when converting a secret variable to non-secret; use POST /:id/reveal to inspect the secret',
        400,
      );
    }

    const updated = ctx.core.variables.update(id, body, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(updated));
  });

  app.delete('/api/v1/admin/variables/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'variables:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.variables.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Runtime variable "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    ctx.core.variables.delete(id, principal.actorId);
    return reply.code(200).send(okEnvelope({ deleted: true, id }));
  });

  app.post('/api/v1/admin/variables/:id/reveal', async (request, reply) => {
    setNoStoreHeaders(reply);
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'variables:write',
      requireCsrf: true,
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.variables.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Runtime variable "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    const revealed = ctx.core.variables.reveal(id, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(revealed));
  });

  // ---------------- Multi-Dimensional Blacklists ----------------

  app.get('/api/v1/admin/blacklists', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_SUPPORT_AUDITOR,
      requiredScope: 'blacklists:read',
    });
    const query = listBlacklistsQuerySchema.parse(normalizeAdminInput(request.query ?? {}));

    const requestedProductId = query.productId === 'global' ? undefined : query.productId;
    if (query.productId === 'global') {
      assertApiKeyProductAccess(principal, null);
      const result = ctx.core.blacklists.list({
        productId: null,
        type: query.type,
        includeExpired: query.includeExpired,
        sort: query.sort,
        order: query.order,
        page: query.page,
        limit: query.limit,
      });
      return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
    }

    const scoped = resolveScopedProductFilter(principal, requestedProductId);
    if (scoped.allowedProductIds) {
      const scopedResult = listScopedBlacklists(ctx, scoped.allowedProductIds, {
        type: query.type,
        includeExpired: query.includeExpired,
        sort: query.sort,
        order: query.order,
        page: query.page,
        limit: query.limit,
      });
      return reply.code(200).send(adminOkEnvelope(scopedResult.items, scopedResult.meta));
    }

    const result = ctx.core.blacklists.list({
      productId: scoped.productId,
      type: query.type,
      includeExpired: query.includeExpired,
      sort: query.sort,
      order: query.order,
      page: query.page,
      limit: query.limit,
    });
    return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
  });

  app.post('/api/v1/admin/blacklists', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'blacklists:write',
    });
    const body = addBlacklistBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const productId = body.productId ?? null;
    assertApiKeyProductAccess(principal, productId);

    if (productId !== null) {
      const product = ctx.core.products.getById(productId);
      if (!product) {
        throw new CoreError('NOT_FOUND', `Product "${productId}" not found`, 404);
      }
    }

    const created = ctx.core.blacklists.add({
      productId,
      type: body.type,
      value: body.value,
      reason: body.reason ?? null,
      expiresAt: body.expiresAt ?? null,
      actorId: principal.actorId,
    });
    return reply.code(201).send(adminOkEnvelope(created));
  });

  app.delete('/api/v1/admin/blacklists/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'blacklists:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.blacklists.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Blacklist entry "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    ctx.core.blacklists.remove(id, principal.actorId);
    return reply.code(200).send(okEnvelope({ deleted: true, id }));
  });

  // ---------------- Security Anomalies ----------------

  app.get('/api/v1/admin/anomalies', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_SUPPORT_AUDITOR,
      requiredScope: 'anomalies:read',
    });
    const query = listAnomaliesQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const scoped = resolveScopedProductFilter(principal, query.productId);

    if (scoped.allowedProductIds) {
      const scopedResult = listScopedAnomalies(ctx, scoped.allowedProductIds, {
        licenseId: query.licenseId,
        rule: query.rule,
        severity: query.severity,
        unresolvedOnly: query.unresolvedOnly,
        sort: query.sort,
        order: query.order,
        page: query.page,
        limit: query.limit,
      });
      return reply.code(200).send(adminOkEnvelope(scopedResult.items, scopedResult.meta));
    }

    const result = ctx.core.anomalies.listAlerts({
      productId: scoped.productId,
      licenseId: query.licenseId,
      rule: query.rule,
      severity: query.severity,
      unresolvedOnly: query.unresolvedOnly,
      sort: query.sort,
      order: query.order,
      page: query.page,
      limit: query.limit,
    });
    return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
  });

  app.post('/api/v1/admin/anomalies/:id/resolve', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_AND_SUPPORT,
      requiredScope: 'anomalies:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.anomalies.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Anomaly alert "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    const resolved = ctx.core.anomalies.resolveAlert(id, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(resolved));
  });

  // ---------------- Scoped API Keys ----------------

  app.get('/api/v1/admin/api-keys', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS_AND_AUDITOR,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const query = listApiKeysQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const result = ctx.core.apiKeys.list({
      includeRevoked: query.includeRevoked,
      environment: query.environment,
      sort: query.sort,
      order: query.order,
      page: query.page,
      limit: query.limit,
    });
    return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
  });

  app.post('/api/v1/admin/api-keys', async (request, reply) => {
    setNoStoreHeaders(reply);
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const body = createApiKeyBodySchema.parse(normalizeAdminInput(request.body ?? {}));

    // Only a super_admin session may mint an admin:full API key (M3-B02)
    if (body.scopes.includes('admin:full') && !isSuperAdminSession(principal)) {
      throw new CoreError(
        'FORBIDDEN',
        'Only a super_admin session may create an API key with admin:full scope',
        403,
      );
    }

    if (body.productIds && body.productIds.length > 0) {
      for (const pid of body.productIds) {
        if (!ctx.core.products.getById(pid)) {
          throw new CoreError('NOT_FOUND', `Product "${pid}" not found`, 404);
        }
      }
    }

    const created = ctx.core.apiKeys.create({
      ...body,
      scopes: [...new Set(body.scopes)],
      actorId: principal.actorId,
    });
    return reply.code(201).send(
      adminOkEnvelope({
        ...created.apiKey,
        key: created.rawKey,
        rawKey: created.rawKey,
        apiKey: created.apiKey,
      }),
    );
  });

  app.post('/api/v1/admin/api-keys/:id/rotate', async (request, reply) => {
    setNoStoreHeaders(reply);
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.apiKeys.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `API key "${id}" not found`, 404);
    }
    assertCanManageApiKey(ctx, principal, existing, 'rotate');

    const rotated = ctx.core.apiKeys.rotate(id, principal.actorId);
    sseHub.disconnectApiKey(id, 'API key rotated');
    return reply.code(200).send(
      adminOkEnvelope({
        ...rotated.apiKey,
        key: rotated.rawKey,
        rawKey: rotated.rawKey,
        apiKey: rotated.apiKey,
      }),
    );
  });

  app.delete('/api/v1/admin/api-keys/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.apiKeys.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `API key "${id}" not found`, 404);
    }
    assertCanManageApiKey(ctx, principal, existing, 'revoke');

    ctx.core.apiKeys.revoke(id, principal.actorId);
    sseHub.disconnectApiKey(id, 'API key revoked');
    return reply.code(200).send(okEnvelope({ revoked: true, id }));
  });

  // ---------------- Ed25519 Signing Keys & JWKS Rotation ----------------

  app.get('/api/v1/admin/signing-keys', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS_AND_AUDITOR,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const keys = ctx.core.signingKeys.listKeys();
    return reply.code(200).send(adminOkEnvelope(keys));
  });

  app.post('/api/v1/admin/signing-keys/rotate', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      allowApiKey: false,
    });
    const body = rotateSigningKeyBodySchema.parse(normalizeAdminInput(request.body ?? {}));

    const created = ctx.core.signingKeys.rotate({
      overlapSeconds: body.overlapSeconds,
      actorId: principal.actorId,
    });
    return reply.code(200).send(adminOkEnvelope(created));
  });

  app.post('/api/v1/admin/signing-keys/:kid/revoke', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      allowApiKey: false,
    });
    const { kid } = revokeSigningKeyParamsSchema.parse(request.params ?? {});
    const body = revokeSigningKeyBodySchema.parse(normalizeAdminInput(request.body ?? {}));

    const outcome = ctx.core.signingKeys.revoke(kid, body.reason, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(outcome));
  });
}
