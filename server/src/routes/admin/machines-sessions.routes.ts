import type { FastifyInstance } from 'fastify';
import { CoreError } from '@sls/core';
import { z } from 'zod';
import { okEnvelope } from '../../middleware/envelope.js';
import type { AdminSseHub } from '../../realtime/sse-hub.js';
import type { ServerContext } from '../../types.js';
import { adminOkEnvelope, normalizeAdminInput } from './compat.js';
import {
  ADMIN_AND_SUPPORT,
  ADMIN_RESELLER_SUPPORT,
  ADMINS,
  ADMINS_AND_AUDITOR,
  ALL_STAFF,
  appendAdminAudit,
  assertApiKeyProductAccess,
  getApiKeyProductRestriction,
  hasApiKeyAdminFull,
  idParamSchema,
  isSuperAdminSession,
  resolveScopedProductFilter,
  revokeAdminSessionsAtomic,
  sanitizeLease,
  strictPaginationQuerySchema,
} from './helpers.js';
import { listScopedLeases, listScopedMachines } from './scoped-queries.js';

const machinesQuerySchema = strictPaginationQuerySchema.extend({
  licenseId: z.string().trim().min(1).max(128).optional(),
  productId: z.string().trim().min(1).max(128).optional(),
  status: z.enum(['active', 'dead', 'deactivated', 'revoked']).optional(),
});

const sessionsQuerySchema = strictPaginationQuerySchema.extend({
  licenseId: z.string().trim().min(1).max(128).optional(),
  productId: z.string().trim().min(1).max(128).optional(),
  userId: z.string().trim().min(1).max(128).optional(),
  status: z.enum(['active', 'expired', 'dead', 'released', 'revoked']).optional(),
  sessionType: z.enum(['client_http', 'client_tls', 'borrow', 'portal']).optional(),
});

const optionalReasonBodySchema = z.object({
  reason: z.string().trim().max(500).optional(),
});

export async function registerAdminMachineSessionRoutes(
  app: FastifyInstance,
  ctx: ServerContext,
  sseHub: AdminSseHub,
): Promise<void> {
  app.get('/api/v1/admin/machines', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'machines:read',
    });
    const query = machinesQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const scoped = resolveScopedProductFilter(principal, query.productId);

    if (scoped.allowedProductIds) {
      const scopedResult = listScopedMachines(ctx, scoped.allowedProductIds, {
        licenseId: query.licenseId,
        status: query.status,
        sort: query.sort,
        order: query.order,
        page: query.page,
        limit: query.limit,
      });
      return reply.code(200).send(adminOkEnvelope(scopedResult.items, scopedResult.meta));
    }

    const result = ctx.core.machinesAndLeases.listMachines({
      licenseId: query.licenseId,
      productId: scoped.productId,
      status: query.status,
      sort: query.sort,
      order: query.order,
      page: query.page,
      limit: query.limit,
    });
    return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
  });

  app.delete('/api/v1/admin/machines/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_RESELLER_SUPPORT,
      requiredScope: 'machines:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const body = optionalReasonBodySchema.parse(request.body ?? {});

    const row = ctx.core.db
      .prepare('SELECT id, product_id, license_id FROM machines WHERE id = ?')
      .get(id) as { id: string; product_id: string; license_id: string } | undefined;
    if (!row) {
      throw new CoreError('NOT_FOUND', `Machine "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, row.product_id);

    const reason =
      body.reason && body.reason.trim().length > 0
        ? body.reason.trim()
        : 'Deactivated by administrator';

    const outcome = ctx.core.machinesAndLeases.deactivate({
      machineId: id,
      isAdminOverride: true,
      isSelfService: false,
      reason,
      actorId: principal.actorId,
    });

    return reply.code(200).send(okEnvelope(outcome));
  });

  app.get('/api/v1/admin/sessions', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'sessions:read',
    });
    const query = sessionsQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const scoped = resolveScopedProductFilter(principal, query.productId);
    const restriction = getApiKeyProductRestriction(principal);

    let leasesItems;
    let leasesMeta;
    if (scoped.allowedProductIds) {
      const scopedResult = listScopedLeases(ctx, scoped.allowedProductIds, {
        licenseId: query.licenseId,
        userId: query.userId,
        status: query.status,
        sessionType: query.sessionType,
        sort: query.sort,
        order: query.order,
        page: query.page,
        limit: query.limit,
      });
      leasesItems = scopedResult.items;
      leasesMeta = scopedResult.meta;
    } else {
      const result = ctx.core.machinesAndLeases.listLeases({
        licenseId: query.licenseId,
        productId: scoped.productId,
        userId: query.userId,
        status: query.status,
        sessionType: query.sessionType,
        sort: query.sort,
        order: query.order,
        page: query.page,
        limit: query.limit,
      });
      leasesItems = result.items.map(sanitizeLease);
      leasesMeta = result.meta;
    }

    let liveTls = ctx.liveRegistry.listSnapshots();
    if (query.productId) {
      liveTls = liveTls.filter((s) => s.productId === query.productId);
    } else if (restriction) {
      const allowedSet = new Set(restriction);
      liveTls = liveTls.filter((s) => s.productId !== null && allowedSet.has(s.productId));
    }
    if (query.licenseId) {
      liveTls = liveTls.filter((s) => s.licenseId === query.licenseId);
    }
    if (query.userId) {
      liveTls = liveTls.filter((s) => s.userId === query.userId);
    }

    const canViewAdminSessions =
      (principal.authType === 'session' &&
        principal.user !== undefined &&
        ADMINS_AND_AUDITOR.includes(principal.user.role)) ||
      (principal.authType === 'api_key' &&
        !restriction &&
        principal.apiKey !== undefined &&
        (principal.apiKey.scopes.includes('admin:full') || principal.apiKey.scopes.includes('*')));

    const adminSessions = canViewAdminSessions
      ? ctx.core.adminSessions.listActiveSessions(query.userId)
      : [];

    return reply.code(200).send(
      adminOkEnvelope({
        liveTls,
        leases: leasesItems,
        leasesMeta,
        adminSessions,
      }),
    );
  });

  app.delete('/api/v1/admin/sessions/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_AND_SUPPORT,
      requiredScope: 'sessions:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const body = optionalReasonBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const reason =
      body.reason && body.reason.trim().length > 0
        ? body.reason.trim()
        : 'Session terminated by administrator';

    // 1. Check client lease by ID
    const lease = ctx.core.machinesAndLeases.getLeaseById(id);
    if (lease) {
      assertApiKeyProductAccess(principal, lease.productId);
      const kicked = ctx.core.machinesAndLeases.kickLease(id, reason, principal.actorId);
      return reply.code(200).send(
        adminOkEnvelope({
          type: 'lease',
          terminated: true,
          lease: sanitizeLease(kicked),
        }),
      );
    }

    // 2. Check live TLS connectionId
    const tlsSnap = ctx.liveRegistry.listSnapshots().find((s) => s.connectionId === id);
    if (tlsSnap) {
      assertApiKeyProductAccess(principal, tlsSnap.productId);
      if (tlsSnap.leaseId) {
        const kicked = ctx.core.machinesAndLeases.kickLease(
          tlsSnap.leaseId,
          reason,
          principal.actorId,
        );
        return reply.code(200).send(
          adminOkEnvelope({
            type: 'tls_connection',
            connectionId: id,
            terminated: true,
            lease: sanitizeLease(kicked),
          }),
        );
      }
      // Unauthenticated/lease-less TLS socket fallback: cannot target individually without leaseId
      return reply.code(200).send(
        okEnvelope({
          type: 'tls_connection',
          connectionId: id,
          terminated: false,
        }),
      );
    }

    // 3. Check admin web session by ID
    const adminRow = ctx.core.db
      .prepare('SELECT id, user_id, revoked_at FROM admin_sessions WHERE id = ?')
      .get(id) as { id: string; user_id: string; revoked_at: string | null } | undefined;

    if (adminRow) {
      assertApiKeyProductAccess(principal, null);
      if (principal.authType === 'api_key' && !hasApiKeyAdminFull(principal)) {
        throw new CoreError('FORBIDDEN', 'admin:full scope required to revoke admin sessions', 403);
      }
      if (principal.authType === 'session' && principal.user && !ADMINS.includes(principal.user.role)) {
        throw new CoreError('FORBIDDEN', 'Only administrators may revoke admin web sessions', 403);
      }
      const targetUser = ctx.core.users.getById(adminRow.user_id);
      if (targetUser?.role === 'super_admin' && !isSuperAdminSession(principal)) {
        throw new CoreError(
          'FORBIDDEN',
          'Only a super_admin may revoke a super_admin web session',
          403,
        );
      }

      const { revokedCount } = revokeAdminSessionsAtomic(ctx, {
        userId: adminRow.user_id,
        sessionId: id,
      });
      const revoked = revokedCount > 0;
      sseHub.disconnectSession(id, reason);

      appendAdminAudit(ctx, request, principal, {
        action: 'admin_session.revoked',
        resourceType: 'admin_session',
        resourceId: id,
        severity: 'high',
        metadata: {
          targetUserId: adminRow.user_id,
          reason,
          alreadyRevoked: !revoked,
        },
      });

      return reply.code(200).send(
        okEnvelope({
          type: 'admin_session',
          id,
          terminated: true,
        }),
      );
    }

    throw new CoreError('NOT_FOUND', `Session "${id}" not found`, 404);
  });
}
