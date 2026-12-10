import type { FastifyInstance } from 'fastify';
import { parseIsoMs } from '@sls/core';
import type { AdminSseHub } from '../../realtime/sse-hub.js';
import type { ServerContext } from '../../types.js';
import { ALL_STAFF } from './helpers.js';

export async function registerAdminRealtimeRoutes(
  app: FastifyInstance,
  ctx: ServerContext,
  sseHub: AdminSseHub,
): Promise<void> {
  app.get(
    '/api/v1/admin/realtime/stream',
    { config: { compress: false } },
    async (request, reply) => {
      const principal = ctx.auth.authenticateAdminRequest(request, {
        requiredRoles: ALL_STAFF,
        requiredScope: 'realtime:read',
        requireCsrf: false,
      });

      const expiresAtIso =
        principal.authType === 'session'
          ? (principal.session?.expiresAt ?? null)
          : (principal.apiKey?.expiresAt ?? null);
      const parsedExp = expiresAtIso ? parseIsoMs(expiresAtIso) : null;

      sseHub.attachClient(request, reply, principal, {
        role: principal.user?.role ?? null,
        scopes: principal.apiKey ? new Set(principal.apiKey.scopes) : null,
        expiresAtMs: parsedExp !== null && Number.isFinite(parsedExp) ? parsedExp : null,
      });
      return reply;
    },
  );
}
