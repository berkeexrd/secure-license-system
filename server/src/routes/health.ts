import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { authorizeMetricsRequest } from '../middleware/auth.js';
import { okEnvelope } from '../middleware/envelope.js';
import type { ServerContext } from '../types.js';

export function registerHealthRoutes(app: FastifyInstance, ctx: ServerContext): void {
  // GET /health — zero DB queries, < 1ms liveness probe
  app.get('/health', async (_request: FastifyRequest, reply: FastifyReply) => {
    const uptimeSec = Number(((Date.now() - ctx.serverStartedAt) / 1000).toFixed(2));
    return reply.code(200).send(
      okEnvelope({
        status: 'ok',
        uptimeSec,
        version: ctx.version,
      }),
    );
  });

  // GET /ready — active DB ping + loaded Ed25519 signing key + TLS socket status (503 if degraded)
  app.get('/ready', async (_request: FastifyRequest, reply: FastifyReply) => {
    let dbOk = false;
    try {
      const row = ctx.core.db.prepare('SELECT 1 AS ok').get() as { ok: number } | undefined;
      dbOk = row?.ok === 1;
    } catch {
      dbOk = false;
    }

    let signingKeyOk = false;
    let activeKid: string | null = null;
    try {
      const dbActiveRow = ctx.core.db
        .prepare("SELECT kid FROM signing_keys WHERE status = 'active' ORDER BY created_at DESC LIMIT 1")
        .get() as { kid: string } | undefined;
      if (dbActiveRow?.kid) {
        const key = ctx.core.signingKeys.getActiveSigningKey(dbActiveRow.kid);
        signingKeyOk = Boolean(key?.kid);
        activeKid = key?.kid ?? null;
      }
    } catch {
      signingKeyOk = false;
      activeKid = null;
    }

    const tlsStatus = ctx.getTlsStatus();
    const tlsOk = !tlsStatus.enabled || tlsStatus.listening;
    const ready = dbOk && signingKeyOk && tlsOk;

    return reply.code(ready ? 200 : 503).send({
      success: ready,
      data: {
        status: ready ? 'ready' : 'degraded',
        db: dbOk,
        signingKey: signingKeyOk,
        activeKid,
        tlsSocket: {
          enabled: tlsStatus.enabled,
          listening: tlsStatus.listening,
          port: tlsStatus.port,
        },
      },
    });
  });

  // GET /metrics — Prometheus exposition format gated by METRICS_TOKEN, admin:full API key, or admin/auditor cookie session
  app.get(
    '/metrics',
    { config: { compress: false } },
    async (request: FastifyRequest, reply: FastifyReply) => {
      authorizeMetricsRequest(request, ctx);

      const cacheStats = ctx.core.hotCache.stats();
      const totalHits =
        cacheStats.products.hits +
        cacheStats.licenses.hits +
        cacheStats.dashboard.hits;
      const totalMisses =
        cacheStats.products.misses +
        cacheStats.licenses.misses +
        cacheStats.dashboard.misses;
      const totalSize =
        cacheStats.products.size +
        cacheStats.licenses.size +
        cacheStats.dashboard.size;
      const hitRate = totalHits + totalMisses > 0 ? totalHits / (totalHits + totalMisses) : 0;

      const text = ctx.metrics.renderPrometheusText({
        activeTlsConnections: ctx.liveRegistry.count(),
        hotCacheHitRate: hitRate,
        hotCacheSize: totalSize,
        telemetryQueueDepth: ctx.telemetryBatcher.queueDepth(),
        uptimeSeconds: (Date.now() - ctx.serverStartedAt) / 1000,
      });

      return reply
        .code(200)
        .header('Content-Type', 'text/plain; version=0.0.4; charset=utf-8')
        .header('Cache-Control', 'no-store')
        .send(text);
    },
  );
}
