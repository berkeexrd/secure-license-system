import crypto from 'node:crypto';
import fs from 'node:fs';
import type net from 'node:net';
import path from 'node:path';
import compress from '@fastify/compress';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import multipart from '@fastify/multipart';
import fastifyStatic from '@fastify/static';
import Fastify, {
  type FastifyBaseLogger,
  type FastifyInstance,
  type FastifyReply,
  type FastifyRequest,
  LogController,
} from 'fastify';
import {
  type AnomalyAction,
  type AnomalyRule,
  createCoreContext,
  createLogger,
} from '@sls/core';
import { registerAdminPlugin } from './admin-plugin.js';
import { loadServerConfig } from './config.js';
import { ServerMetrics } from './metrics.js';
import { createAdminAuthHelpers } from './middleware/auth.js';
import {
  clientEnvelope,
  errorEnvelope,
  isApiOrSystemPath,
  isSignedApiPath,
  sanitizeResponseNonce,
  stripQueryString,
} from './middleware/envelope.js';
import { registerGlobalErrorHandler } from './middleware/error-handler.js';
import {
  applyRateLimitHeaders,
  createServerRateLimiters,
} from './middleware/rate-limit.js';
import { registerSigningAndTimingHooks } from './middleware/signing.js';
import { registerClientRoutes } from './routes/client/index.js';
import { registerDiscoveryRoutes } from './routes/discovery.js';
import { registerHealthRoutes } from './routes/health.js';
import { registerServerRpcLicenseRoutes } from './routes/licenses/index.js';
import { registerPortalRoutes } from './routes/portal/index.js';
import { TlsConnectionRegistry } from './socket/registry.js';
import { TlsSocketServer } from './socket/tls-server.js';
import type {
  BackgroundWorkersHandle,
  BuildServerOptions,
  BuiltServer,
  ServerContext,
} from './types.js';
import { LeaseReaperWorker } from './workers/lease-reaper.js';
import { TelemetryBatcher } from './workers/telemetry-batcher.js';
import { WebhookDeliveryWorker } from './workers/webhook-worker.js';

const SERVER_VERSION = '2.0.0';
const MAINTENANCE_CACHE_TTL_MS = 2_000;

function isMaintenanceExemptPath(url: string): boolean {
  const pathname = stripQueryString(url);
  if (
    pathname === '/health' ||
    pathname === '/ready' ||
    pathname === '/metrics' ||
    pathname === '/.well-known/jwks.json' ||
    pathname === '/api/v1/admin' ||
    pathname.startsWith('/api/v1/admin/')
  ) {
    return true;
  }
  // Gate all non-admin API surfaces (/api/v1/client/*, /api/v1/portal/*, /api/v1/licenses/*, etc.)
  // while keeping Admin Console SPA routes (`/`, `/login`, `/settings`, `/assets/*`) accessible.
  if (pathname === '/api' || pathname.startsWith('/api/')) {
    return false;
  }
  return true;
}

const VALID_ANOMALY_ACTIONS = new Set<AnomalyAction>([
  'LOG_ONLY',
  'FLAG_ALERT',
  'AUTO_SUSPEND',
  'AUTO_BAN',
]);

export async function buildServer(options: BuildServerOptions = {}): Promise<BuiltServer> {
  const config = options.config ?? loadServerConfig(options.env);
  const logger =
    options.logger ??
    createLogger({
      level: config.logLevel,
      service: 'sls-server',
      env: config.nodeEnv,
    });

  const core = createCoreContext(config, options.coreOptions);
  const serverStartedAt = Date.now();
  const metrics = new ServerMetrics();
  const rateLimiters = createServerRateLimiters(core, config, metrics);
  const auth = createAdminAuthHelpers(core, config);

  let maintenanceCachedValue = false;
  let maintenanceExpiresAtMs = 0;

  const isMaintenanceMode = (): boolean => {
    const nowMs = Date.now();
    if (nowMs < maintenanceExpiresAtMs) {
      return maintenanceCachedValue;
    }
    try {
      maintenanceCachedValue = Boolean(
        core.telemetryAndSettings.getTypedSetting<boolean>('maintenance_mode', false),
      );
    } catch {
      maintenanceCachedValue = false;
    }
    maintenanceExpiresAtMs = nowMs + MAINTENANCE_CACHE_TTL_MS;
    return maintenanceCachedValue;
  };

  const invalidateMaintenanceCache = (): void => {
    maintenanceExpiresAtMs = 0;
  };

  const reloadAnomalyConfigFromSettings = (): void => {
    try {
      const ipHopping = core.telemetryAndSettings.getTypedSetting<number>(
        'anomaly_ip_hopping_threshold_1h',
        5,
      );
      const bruteForce = core.telemetryAndSettings.getTypedSetting<number>(
        'anomaly_brute_force_threshold_5m',
        20,
      );
      const replaySpike = core.telemetryAndSettings.getTypedSetting<number>(
        'anomaly_replay_spike_threshold_10m',
        5,
      );
      const actionRec = core.telemetryAndSettings.getSetting('anomaly_action');
      const defaultActionRec = core.telemetryAndSettings.getSetting('anomaly_default_action');
      const validAction: AnomalyAction | null =
        actionRec && VALID_ANOMALY_ACTIONS.has(actionRec.settingValue as AnomalyAction)
          ? (actionRec.settingValue as AnomalyAction)
          : null;
      const validDefaultAction: AnomalyAction | null =
        defaultActionRec &&
        VALID_ANOMALY_ACTIONS.has(defaultActionRec.settingValue as AnomalyAction)
          ? (defaultActionRec.settingValue as AnomalyAction)
          : null;

      let defaultAction: AnomalyAction = 'FLAG_ALERT';
      if (validAction && validDefaultAction) {
        const actionTs = Date.parse(actionRec!.updatedAt);
        const defaultTs = Date.parse(defaultActionRec!.updatedAt);
        // Prefer whichever key was written more recently; canonical anomaly_default_action wins ties
        defaultAction =
          Number.isFinite(actionTs) && Number.isFinite(defaultTs) && actionTs > defaultTs
            ? validAction
            : validDefaultAction;
      } else if (validDefaultAction) {
        defaultAction = validDefaultAction;
      } else if (validAction) {
        defaultAction = validAction;
      }

      const ruleActions: Partial<Record<AnomalyRule, AnomalyAction>> = {};
      const ruleSettingMap: Array<[string, AnomalyRule]> = [
        ['anomaly_key_sharing_action', 'KEY_SHARING_SUSPECTED'],
        ['anomaly_replay_action', 'REPLAY_SPIKE'],
        ['anomaly_ip_hopping_action', 'IP_HOPPING'],
        ['anomaly_brute_force_action', 'BRUTE_FORCE_BURST'],
        ['anomaly_geo_asn_jump_action', 'GEO_ASN_JUMP'],
      ];
      for (const [settingKey, rule] of ruleSettingMap) {
        const raw = core.telemetryAndSettings.getTypedSetting<string>(settingKey, '');
        if (raw && VALID_ANOMALY_ACTIONS.has(raw as AnomalyAction)) {
          ruleActions[rule] = raw as AnomalyAction;
        }
      }

      core.anomalies.configure({
        ipHoppingThreshold1h: Number.isFinite(ipHopping) && ipHopping > 0 ? ipHopping : 5,
        bruteForceThreshold5m: Number.isFinite(bruteForce) && bruteForce > 0 ? bruteForce : 20,
        replaySpikeThreshold10m: Number.isFinite(replaySpike) && replaySpike > 0 ? replaySpike : 5,
        defaultAction,
        ruleActions,
      });
    } catch (err) {
      logger.warn({ err }, 'Could not load anomaly thresholds from system_settings');
    }
  };

  reloadAnomalyConfigFromSettings();

  const liveRegistry = new TlsConnectionRegistry({ core, logger, metrics });
  const telemetryBatcher = new TelemetryBatcher({ core, config, logger });
  const webhookWorker = new WebhookDeliveryWorker({ core, config, logger, metrics });
  const leaseReaper = new LeaseReaperWorker({ core, config, logger, liveRegistry });

  const tlsServer = new TlsSocketServer({
    core,
    config,
    logger,
    metrics,
    registry: liveRegistry,
    telemetryBatcher,
    isMaintenanceMode,
  });

  const workers: BackgroundWorkersHandle = {
    startAll(): void {
      telemetryBatcher.start();
      webhookWorker.start();
      leaseReaper.start();
    },
    async stopAll(): Promise<void> {
      leaseReaper.stop();
      await webhookWorker.stop();
      // Flush telemetry & audit batches synchronously before DB closes
      telemetryBatcher.stop();
    },
  };

  const ctx: ServerContext = {
    core,
    config,
    logger,
    liveRegistry,
    metrics,
    rateLimiters,
    telemetryBatcher,
    webhookWorker,
    leaseReaper,
    workers,
    auth,
    serverStartedAt,
    version: SERVER_VERSION,
    isMaintenanceMode,
    invalidateMaintenanceCache,
    reloadAnomalyConfigFromSettings,
    getTlsStatus: () => tlsServer.getStatus(),
  };

  // Fastify 5 requires `loggerInstance` (NOT `logger`) when passing an instantiated Pino logger
  const app: FastifyInstance = Fastify({
    loggerInstance: logger as unknown as FastifyBaseLogger,
    logController: new LogController({ disableRequestLogging: true }),
    trustProxy: config.trustProxy,
    bodyLimit: 1_048_576,
    keepAliveTimeout: 65_000,
    requestIdHeader: 'x-request-id',
    genReqId: () => crypto.randomUUID(),
  });

  // 1. Strict Helmet security headers & CSP
  await app.register(helmet, {
    global: true,
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:', 'blob:'],
        fontSrc: ["'self'", 'data:'],
        connectSrc: ["'self'", 'ws:', 'wss:'],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        upgradeInsecureRequests: config.nodeEnv === 'production' ? [] : null,
      },
    },
    hsts:
      config.nodeEnv === 'production'
        ? { maxAge: 31_536_000, includeSubDomains: true }
        : false,
    crossOriginResourcePolicy: { policy: 'same-origin' },
    referrerPolicy: { policy: 'no-referrer' },
  });

  // 2. Explicit allowlist CORS (never reflects arbitrary Origin, never emits '*', never throws 500)
  const allowedCorsOrigins = new Set(
    config.corsOrigins.map((o) => o.trim().replace(/\/+$/, '')),
  );
  await app.register(cors, {
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'X-CSRF-Token',
      'X-Request-Nonce',
      'X-Request-Timestamp',
      'X-Request-Id',
      'X-Portal-Token',
      'Accept-Signature',
      'Range',
    ],
    exposedHeaders: [
      'Date',
      'X-Server-Time',
      'X-Response-Nonce',
      'Digest',
      'X-License-Signature',
      'Content-Digest',
      'Signature-Input',
      'Signature',
      'X-Response-Time',
      'X-Content-SHA256',
      'Content-Range',
      'Accept-Ranges',
      'Retry-After',
      'X-RateLimit-Limit',
      'X-RateLimit-Remaining',
      'X-RateLimit-Reset',
    ],
    origin: (origin, cb) => {
      if (!origin) {
        cb(null, false);
        return;
      }
      const normalized = origin.trim().replace(/\/+$/, '');
      cb(null, allowedCorsOrigins.has(normalized) ? normalized : false);
    },
  });

  // 3. Cookies, Multipart & Compression
  await app.register(cookie);
  await app.register(multipart, {
    limits: {
      fileSize: config.maxUploadBytes,
      files: 1,
      fields: 20,
    },
  });
  await app.register(compress, {
    global: true,
    threshold: 1024,
    encodings: ['br', 'gzip', 'deflate'],
  });

  // 4. Ed25519 HTTP Response Signing, X-Response-Time & signed-prefix compression stripping
  registerSigningAndTimingHooks(app, ctx);

  // 5. Maintenance Mode gate & Global IP Rate Limiter
  app.addHook('onRequest', async (request: FastifyRequest, reply: FastifyReply) => {
    const pathname = stripQueryString(request.url);

    // Maintenance mode gates all non-admin, non-health/ready/metrics endpoints with 503
    if (!isMaintenanceExemptPath(pathname) && isMaintenanceMode()) {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;
      if (isSignedApiPath(pathname)) {
        return reply.code(503).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: 'MAINTENANCE_MODE',
            message: 'Service is temporarily in maintenance mode',
            serverTime: nowMs,
            nonce: sanitizeResponseNonce(request.slsResponseNonce),
            data: null,
          }),
        );
      }
      return reply
        .code(503)
        .send(
          errorEnvelope(
            'MAINTENANCE_MODE',
            'Service is temporarily in maintenance mode',
            request.id,
          ),
        );
    }

    // Global IP rate limiter on API endpoints (never throttle /health or /ready)
    if (pathname.startsWith('/api/')) {
      const rl = ctx.rateLimiters.consumeGlobalIp(request.slsClientIp);
      applyRateLimitHeaders(reply, rl);
      if (!rl.allowed) {
        const nowMs = Date.now();
        request.slsServerTimeMs = nowMs;
        if (isSignedApiPath(pathname)) {
          return reply.code(429).send(
            clientEnvelope({
              success: false,
              valid: false,
              code: 'RATE_LIMITED',
              message: 'Global IP rate limit exceeded',
              serverTime: nowMs,
              nonce: sanitizeResponseNonce(request.slsResponseNonce),
              data: null,
            }),
          );
        }
        return reply
          .code(429)
          .send(errorEnvelope('RATE_LIMITED', 'Global IP rate limit exceeded', request.id));
      }
    }
  });

  // 6. Sanitized Global Error Handler
  registerGlobalErrorHandler(app, ctx);

  // 7. Register all M2 routes
  registerHealthRoutes(app, ctx);
  registerDiscoveryRoutes(app, ctx);
  registerClientRoutes(app, ctx);
  registerServerRpcLicenseRoutes(app, ctx);
  registerPortalRoutes(app, ctx);

  // 8. Pluggable M3 Admin Control Plane & Realtime SSE hook
  const adminPluginFn = options.adminPlugin ?? registerAdminPlugin;
  await adminPluginFn(app, ctx);

  // 9. Optional Static SPA serving (ONLY when STATIC_DIR & index.html exist)
  const resolvedStaticDir = path.resolve(config.staticDir);
  const spaIndexPath = path.join(resolvedStaticDir, 'index.html');
  const hasStaticSpa = fs.existsSync(resolvedStaticDir) && fs.existsSync(spaIndexPath);

  if (hasStaticSpa) {
    await app.register(fastifyStatic, {
      root: resolvedStaticDir,
      wildcard: false,
      dotfiles: 'deny',
      index: ['index.html'],
    });
  }

  // 10. Strict Not-Found handler: NEVER serves index.html for /api/*, /.well-known/*, /health, /ready, /metrics
  app.setNotFoundHandler((request: FastifyRequest, reply: FastifyReply) => {
    const pathname = stripQueryString(request.url);

    if (isSignedApiPath(pathname)) {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;
      return reply.code(404).send(
        clientEnvelope({
          success: false,
          valid: false,
          code: 'NOT_FOUND',
          message: 'Endpoint not found',
          serverTime: nowMs,
          nonce: sanitizeResponseNonce(request.slsResponseNonce),
          data: null,
        }),
      );
    }

    if (isApiOrSystemPath(pathname) || request.method !== 'GET') {
      return reply
        .code(404)
        .send(errorEnvelope('NOT_FOUND', `Route ${request.method} ${pathname} not found`, request.id));
    }

    if (hasStaticSpa) {
      return reply.code(200).sendFile('index.html');
    }

    return reply
      .code(404)
      .send(errorEnvelope('NOT_FOUND', `Route ${request.method} ${pathname} not found`, request.id));
  });

  let started = false;
  let stopped = false;

  return {
    app,
    ctx,

    async start() {
      if (started) {
        const addr = app.server.address() as net.AddressInfo | null;
        const tlsStat = tlsServer.getStatus();
        return {
          httpUrl: addr ? `http://${config.httpHost}:${addr.port}` : null,
          httpPort: addr ? addr.port : null,
          tlsHost: tlsStat.listening ? tlsStat.host : null,
          tlsPort: tlsStat.listening ? tlsStat.port : null,
        };
      }
      started = true;
      stopped = false;

      if (options.coreOptions?.pubSubAdapter) {
        await core.bus.start();
      }

      let httpUrl: string | null = null;
      let httpPort: number | null = null;
      if (config.serverMode !== 'socket') {
        await app.listen({ host: config.httpHost, port: config.httpPort });
        const addr = app.server.address() as net.AddressInfo | null;
        httpPort = addr ? addr.port : config.httpPort;
        httpUrl = `http://${config.httpHost}:${httpPort}`;
        logger.info({ host: config.httpHost, port: httpPort }, 'Fastify 5 HTTP server listening');
      }

      let tlsHost: string | null = null;
      let tlsPort: number | null = null;
      if (config.tlsEnabled && config.serverMode !== 'http') {
        const bound = await tlsServer.start();
        tlsHost = bound.host;
        tlsPort = bound.port;
      }

      if (options.startWorkersOnStart !== false) {
        workers.startAll();
      }

      return { httpUrl, httpPort, tlsHost, tlsPort };
    },

    async stop() {
      if (stopped) return;
      stopped = true;
      started = false;

      // 1. Stop background workers (flushes telemetry & audits synchronously!)
      await workers.stopAll();

      // 2. Gracefully revoke & drain live TLS connections and close TLS listener
      await tlsServer.stop();

      // 3. Close Fastify HTTP listener
      try {
        await app.close();
      } catch (err) {
        logger.warn({ err }, 'Error closing Fastify HTTP server');
      }

      // 4. Unsubscribe live registry from RevocationBus & close CoreContext
      liveRegistry.close();
      await core.close();
    },
  };
}
