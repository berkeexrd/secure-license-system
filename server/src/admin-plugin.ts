import type { FastifyInstance } from 'fastify';
import { AdminSseHub } from './realtime/sse-hub.js';
import { registerAdminAuditDashboardRoutes } from './routes/admin/audit-dashboard.routes.js';
import { registerAdminAuthRoutes } from './routes/admin/auth.routes.js';
import { registerAdminFileRoutes } from './routes/admin/files.routes.js';
import { registerAdminLicenseRoutes } from './routes/admin/licenses.routes.js';
import { registerAdminMachineSessionRoutes } from './routes/admin/machines-sessions.routes.js';
import { registerAdminProductRoutes } from './routes/admin/products.routes.js';
import { registerAdminRealtimeRoutes } from './routes/admin/realtime.routes.js';
import { registerAdminSecurityOpsRoutes } from './routes/admin/security-ops.routes.js';
import { registerAdminUserRoutes } from './routes/admin/users.routes.js';
import { registerAdminWebhookRoutes } from './routes/admin/webhooks.routes.js';
import type { ServerContext } from './types.js';

/**
 * Complete Admin Control Plane API & Authenticated Realtime SSE Stream plugin.
 *
 * Mounted by `server/src/app.ts` strictly after Helmet, CORS, cookie, multipart,
 * compress, maintenance gate, global rate limiter, and error handler, and strictly
 * before static SPA fallback and 404 handler.
 */
export async function registerAdminPlugin(
  app: FastifyInstance,
  ctx: ServerContext,
): Promise<void> {
  const sseHub = new AdminSseHub(ctx);

  app.addHook('preClose', async () => {
    sseHub.closeAll();
  });

  app.addHook('onClose', async () => {
    sseHub.closeAll();
  });

  await registerAdminAuthRoutes(app, ctx, sseHub);
  await registerAdminProductRoutes(app, ctx);
  await registerAdminLicenseRoutes(app, ctx);
  await registerAdminMachineSessionRoutes(app, ctx, sseHub);
  await registerAdminUserRoutes(app, ctx, sseHub);
  await registerAdminFileRoutes(app, ctx);
  await registerAdminSecurityOpsRoutes(app, ctx, sseHub);
  await registerAdminWebhookRoutes(app, ctx);
  await registerAdminAuditDashboardRoutes(app, ctx, sseHub);
  await registerAdminRealtimeRoutes(app, ctx, sseHub);
}
