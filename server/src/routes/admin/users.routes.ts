import type { FastifyInstance } from 'fastify';
import { CoreError } from '@sls/core';
import { z } from 'zod';
import { okEnvelope } from '../../middleware/envelope.js';
import type { AdminSseHub } from '../../realtime/sse-hub.js';
import type { AdminPrincipal, ServerContext } from '../../types.js';
import { adminOkEnvelope, normalizeAdminInput } from './compat.js';
import {
  ADMIN_AND_SUPPORT,
  ADMIN_SUPPORT_AUDITOR,
  ADMINS,
  assertApiKeyProductAccess,
  assertNonEmptyPatch,
  hasApiKeyAdminFull,
  idParamSchema,
  isSuperAdminSession,
  setNoStoreHeaders,
  strictPaginationQuerySchema,
  USER_ROLES_TUPLE,
} from './helpers.js';

const USER_STATUSES = ['active', 'suspended', 'banned'] as const;

const listUsersQuerySchema = strictPaginationQuerySchema.extend({
  role: z.enum(USER_ROLES_TUPLE).optional(),
  status: z.enum(USER_STATUSES).optional(),
  search: z.string().trim().min(1).max(128).optional(),
});

const createUserBodySchema = z.object({
  username: z.string().trim().min(3).max(64),
  email: z.string().trim().min(3).max(254),
  password: z.string().min(1).max(256),
  role: z.enum(USER_ROLES_TUPLE).optional(),
  status: z.enum(USER_STATUSES).optional(),
});

const updateUserBodySchema = z.object({
  username: z.string().trim().min(3).max(64).optional(),
  email: z.string().trim().min(3).max(254).optional(),
  role: z.enum(USER_ROLES_TUPLE).optional(),
  status: z.enum(USER_STATUSES).optional(),
  banReason: z.string().max(500).nullable().optional(),
});

const banBodySchema = z.object({
  reason: z.string().trim().min(1).max(500).optional(),
});

const resetPasswordBodySchema = z.object({
  newPassword: z.string().min(1).max(256),
});

const kickSessionsBodySchema = z.object({
  reason: z.string().trim().min(1).max(500).optional(),
});

function assertCanManageSuperAdmin(principal: AdminPrincipal, message: string): void {
  if (!isSuperAdminSession(principal)) {
    throw new CoreError('FORBIDDEN', message, 403);
  }
}

function assertNotLastActiveSuperAdmin(ctx: ServerContext, targetUserId: string): void {
  const row = ctx.core.db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM users
       WHERE role = 'super_admin' AND status = 'active' AND id != ?`,
    )
    .get(targetUserId) as { cnt: number };
  if (row.cnt === 0) {
    throw new CoreError(
      'CONFLICT',
      'Cannot delete, ban, suspend, or demote the last active super_admin account',
      409,
    );
  }
}

export async function registerAdminUserRoutes(
  app: FastifyInstance,
  ctx: ServerContext,
  sseHub: AdminSseHub,
): Promise<void> {
  // CRITICAL: Register static `/stats/overview` BEFORE parametric `/:id`!
  app.get('/api/v1/admin/users/stats/overview', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_SUPPORT_AUDITOR,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const stats = ctx.core.users.getStatsOverview();
    return reply.code(200).send(adminOkEnvelope(stats));
  });

  app.get('/api/v1/admin/users', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_SUPPORT_AUDITOR,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const query = listUsersQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const result = ctx.core.users.list({
      role: query.role,
      status: query.status,
      search: query.search,
      sort: query.sort,
      order: query.order,
      page: query.page,
      limit: query.limit,
    });
    return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
  });

  app.post('/api/v1/admin/users', async (request, reply) => {
    setNoStoreHeaders(reply);
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const body = createUserBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    if (body.role === 'super_admin') {
      assertCanManageSuperAdmin(principal, 'Only a super_admin session may create a super_admin account');
    }

    const created = await ctx.core.users.create({
      username: body.username,
      email: body.email,
      password: body.password,
      role: body.role,
      status: body.status,
      actorId: principal.actorId,
    });
    return reply.code(201).send(adminOkEnvelope(created));
  });

  app.get('/api/v1/admin/users/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_SUPPORT_AUDITOR,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const { id } = idParamSchema.parse(request.params ?? {});
    const user = ctx.core.users.getById(id);
    if (!user) {
      throw new CoreError('NOT_FOUND', `User "${id}" not found`, 404);
    }
    return reply.code(200).send(adminOkEnvelope(user));
  });

  app.patch('/api/v1/admin/users/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const { id } = idParamSchema.parse(request.params ?? {});
    const target = ctx.core.users.getById(id);
    if (!target) {
      throw new CoreError('NOT_FOUND', `User "${id}" not found`, 404);
    }

    const body = updateUserBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    assertNonEmptyPatch(body);

    if (target.role === 'super_admin' || body.role === 'super_admin') {
      assertCanManageSuperAdmin(
        principal,
        'Only a super_admin session may modify or promote a super_admin account',
      );
    }

    if (principal.user && principal.user.id === target.id) {
      if (body.role !== undefined && body.role !== target.role) {
        throw new CoreError('FORBIDDEN', 'You cannot change your own role', 403);
      }
      if (body.status === 'banned' || body.status === 'suspended') {
        throw new CoreError('FORBIDDEN', 'You cannot ban or suspend your own account', 403);
      }
    }

    const demotingSuperAdmin =
      target.role === 'super_admin' && body.role !== undefined && body.role !== 'super_admin';
    const disablingSuperAdmin =
      target.role === 'super_admin' &&
      target.status === 'active' &&
      body.status !== undefined &&
      body.status !== 'active';

    if (demotingSuperAdmin || disablingSuperAdmin) {
      assertNotLastActiveSuperAdmin(ctx, target.id);
    }

    const updated = ctx.core.users.update(id, body, principal.actorId);
    if (updated.status !== 'active' || updated.role === 'user') {
      sseHub.disconnectUser(id, 'Account updated');
    }

    return reply.code(200).send(adminOkEnvelope(updated));
  });

  app.delete('/api/v1/admin/users/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const { id } = idParamSchema.parse(request.params ?? {});
    const target = ctx.core.users.getById(id);
    if (!target) {
      throw new CoreError('NOT_FOUND', `User "${id}" not found`, 404);
    }

    if (principal.user && principal.user.id === target.id) {
      throw new CoreError('FORBIDDEN', 'You cannot delete your own account', 403);
    }

    if (target.role === 'super_admin') {
      assertCanManageSuperAdmin(principal, 'Only a super_admin session may delete a super_admin account');
      assertNotLastActiveSuperAdmin(ctx, target.id);
    }

    ctx.core.users.delete(id, principal.actorId);
    sseHub.disconnectUser(id, 'User account deleted');
    return reply.code(200).send(okEnvelope({ deleted: true, id }));
  });

  app.post('/api/v1/admin/users/:id/ban', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const { id } = idParamSchema.parse(request.params ?? {});
    const target = ctx.core.users.getById(id);
    if (!target) {
      throw new CoreError('NOT_FOUND', `User "${id}" not found`, 404);
    }

    if (principal.user && principal.user.id === target.id) {
      throw new CoreError('FORBIDDEN', 'You cannot ban your own account', 403);
    }

    if (target.role === 'super_admin') {
      assertCanManageSuperAdmin(principal, 'Only a super_admin session may ban a super_admin account');
      assertNotLastActiveSuperAdmin(ctx, target.id);
    }

    const body = banBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const reason = body.reason ?? 'Banned by administrator';
    const updated = ctx.core.users.ban(id, reason, principal.actorId);
    sseHub.disconnectUser(id, reason);

    return reply.code(200).send(adminOkEnvelope(updated));
  });

  app.post('/api/v1/admin/users/:id/unban', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const { id } = idParamSchema.parse(request.params ?? {});
    const target = ctx.core.users.getById(id);
    if (!target) {
      throw new CoreError('NOT_FOUND', `User "${id}" not found`, 404);
    }

    if (target.role === 'super_admin') {
      assertCanManageSuperAdmin(principal, 'Only a super_admin session may unban a super_admin account');
    }

    const updated = ctx.core.users.unban(id, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(updated));
  });

  app.post('/api/v1/admin/users/:id/reset-password', async (request, reply) => {
    setNoStoreHeaders(reply);
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const { id } = idParamSchema.parse(request.params ?? {});
    const target = ctx.core.users.getById(id);
    if (!target) {
      throw new CoreError('NOT_FOUND', `User "${id}" not found`, 404);
    }

    if (principal.user && principal.user.id === target.id) {
      throw new CoreError(
        'FORBIDDEN',
        'You cannot reset your own password via admin reset; use POST /api/v1/admin/auth/change-password',
        403,
      );
    }

    if (target.role === 'super_admin') {
      assertCanManageSuperAdmin(
        principal,
        'Only a super_admin session may reset a super_admin password',
      );
    }

    const body = resetPasswordBodySchema.parse(
      normalizeAdminInput(request.body ?? {}, { aliases: { password: 'newPassword' } }),
    );
    await ctx.core.users.resetPassword(id, body.newPassword, principal.actorId);
    sseHub.disconnectUser(id, 'Password reset by administrator');

    return reply.code(200).send(adminOkEnvelope({ passwordReset: true, userId: id }));
  });

  app.post('/api/v1/admin/users/:id/kick-sessions', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMIN_AND_SUPPORT,
      requiredScope: 'sessions:write',
    });
    assertApiKeyProductAccess(principal, null);

    const { id } = idParamSchema.parse(request.params ?? {});
    const target = ctx.core.users.getById(id);
    if (!target) {
      throw new CoreError('NOT_FOUND', `User "${id}" not found`, 404);
    }

    if (principal.authType === 'api_key' && target.role !== 'user' && !hasApiKeyAdminFull(principal)) {
      throw new CoreError(
        'FORBIDDEN',
        'admin:full scope required to kick staff user sessions',
        403,
      );
    }

    if (principal.authType === 'session' && principal.user?.role === 'support' && target.role !== 'user') {
      throw new CoreError(
        'FORBIDDEN',
        'Support staff may only kick end-user (role=user) sessions',
        403,
      );
    }

    if (target.role === 'super_admin') {
      assertCanManageSuperAdmin(
        principal,
        'Only a super_admin session may kick super_admin sessions',
      );
    }

    const body = kickSessionsBodySchema.parse(request.body ?? {});
    const reason = body.reason ?? 'Sessions kicked by administrator';
    const counts = ctx.core.users.kickAllSessions(id, reason, principal.actorId);
    sseHub.disconnectUser(id, reason);

    return reply.code(200).send(
      okEnvelope({
        userId: id,
        ...counts,
      }),
    );
  });
}
