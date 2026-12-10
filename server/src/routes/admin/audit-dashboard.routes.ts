import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { FastifyInstance } from 'fastify';
import { CoreError, parseIsoMs } from '@sls/core';
import { z } from 'zod';
import { okEnvelope } from '../../middleware/envelope.js';
import { HttpServerError } from '../../middleware/error-handler.js';
import { applyRateLimitHeaders } from '../../middleware/rate-limit.js';
import type { AdminSseHub } from '../../realtime/sse-hub.js';
import type { ServerContext } from '../../types.js';
import { adminOkEnvelope, normalizeAdminInput } from './compat.js';
import {
  ADMINS,
  ADMINS_AND_AUDITOR,
  ALL_STAFF,
  assertApiKeyProductAccess,
  isoDateTimeSchema,
  optionalBoolQuerySchema,
  resolveScopedProductFilter,
  setNoStoreHeaders,
  strictPaginationQuerySchema,
} from './helpers.js';
import { listScopedAuditLogs } from './scoped-queries.js';

const strictSequenceInt = z.preprocess(
  (v) => {
    if (v === undefined || v === '') return undefined;
    if (typeof v === 'number') return v;
    if (typeof v === 'string' && /^\d+$/.test(v.trim())) {
      return Number(v.trim());
    }
    return v;
  },
  z.number().int().min(1).max(Number.MAX_SAFE_INTEGER).optional(),
);

const listAuditLogsQuerySchema = strictPaginationQuerySchema.extend({
  action: z.string().trim().min(1).max(128).optional(),
  severity: z.enum(['low', 'medium', 'high', 'critical']).optional(),
  actorType: z.enum(['admin', 'api_key', 'client', 'system']).optional(),
  actorId: z.string().trim().min(1).max(128).optional(),
  resourceType: z.string().trim().min(1).max(128).optional(),
  resourceId: z.string().trim().min(1).max(128).optional(),
  productId: z.string().trim().min(1).max(128).optional(),
  from: isoDateTimeSchema.optional(),
  to: isoDateTimeSchema.optional(),
});

const sequenceRangeQuerySchema = z
  .object({
    fromSequence: strictSequenceInt,
    toSequence: strictSequenceInt,
    includeHeader: optionalBoolQuerySchema,
  })
  .refine(
    (q) =>
      q.fromSequence === undefined ||
      q.toSequence === undefined ||
      q.toSequence >= q.fromSequence,
    { message: 'toSequence must be greater than or equal to fromSequence' },
  );

const overviewQuerySchema = z.object({
  fresh: optionalBoolQuerySchema,
});

const chartParamsSchema = z.object({
  type: z.enum(['validations', 'downloads', 'security', 'licenses']),
});

const chartQuerySchema = z.object({
  range: z.enum(['24h', '7d', '30d']).default('7d'),
});

const settingValueSchema = z.union([
  z.string().max(16_384),
  z.number().finite(),
  z.boolean(),
  z.record(z.unknown()),
  z.array(z.unknown()),
]);

const VALID_ANOMALY_ACTIONS = new Set(['LOG_ONLY', 'FLAG_ALERT', 'AUTO_SUSPEND', 'AUTO_BAN']);
const FORBIDDEN_SETTING_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const VALID_SETTING_KEY_REGEX = /^[a-zA-Z0-9._-]{1,128}$/;

const isIntInRange = (val: unknown, min: number, max: number): boolean =>
  typeof val === 'number' && Number.isInteger(val) && val >= min && val <= max;

const BUILTIN_SETTING_VALIDATORS: Readonly<Record<string, (val: unknown) => string | null>> =
  Object.freeze({
    maintenance_mode: (v) =>
      typeof v === 'boolean' ? null : 'Setting "maintenance_mode" must be a boolean',
    allow_registration: (v) =>
      typeof v === 'boolean' ? null : 'Setting "allow_registration" must be a boolean',
    max_login_attempts: (v) =>
      isIntInRange(v, 1, 100)
        ? null
        : 'Setting "max_login_attempts" must be an integer between 1 and 100',
    lockout_duration_seconds: (v) =>
      isIntInRange(v, 10, 86_400)
        ? null
        : 'Setting "lockout_duration_seconds" must be an integer between 10 and 86400',
    max_concurrent_admin_sessions: (v) =>
      isIntInRange(v, 1, 100)
        ? null
        : 'Setting "max_concurrent_admin_sessions" must be an integer between 1 and 100',
    admin_session_ttl_seconds: (v) =>
      isIntInRange(v, 300, 2_592_000)
        ? null
        : 'Setting "admin_session_ttl_seconds" must be an integer between 300 and 2592000',
    file_chunk_size_min: (v) =>
      isIntInRange(v, 4_096, 262_144)
        ? null
        : 'Setting "file_chunk_size_min" must be an integer between 4096 and 262144',
    file_chunk_size_max: (v) =>
      isIntInRange(v, 4_096, 262_144)
        ? null
        : 'Setting "file_chunk_size_max" must be an integer between 4096 and 262144',
    file_chunk_size_default: (v) =>
      isIntInRange(v, 4_096, 262_144)
        ? null
        : 'Setting "file_chunk_size_default" must be an integer between 4096 and 262144',
    default_offline_cert_ttl_seconds: (v) =>
      isIntInRange(v, 60, 315_360_000)
        ? null
        : 'Setting "default_offline_cert_ttl_seconds" must be an integer between 60 and 315360000',
    audit_checkpoint_interval: (v) =>
      isIntInRange(v, 1, 1_000_000)
        ? null
        : 'Setting "audit_checkpoint_interval" must be an integer between 1 and 1000000',
    clock_skew_ms: (v) =>
      isIntInRange(v, 1_000, 3_600_000)
        ? null
        : 'Setting "clock_skew_ms" must be an integer between 1000 and 3600000',
    default_lease_ttl_seconds: (v) =>
      isIntInRange(v, 10, 2_592_000)
        ? null
        : 'Setting "default_lease_ttl_seconds" must be an integer between 10 and 2592000',
    default_heartbeat_interval_seconds: (v) =>
      isIntInRange(v, 5, 86_400)
        ? null
        : 'Setting "default_heartbeat_interval_seconds" must be an integer between 5 and 86400',
    anomaly_ip_hopping_threshold_1h: (v) =>
      isIntInRange(v, 1, 10_000)
        ? null
        : 'Setting "anomaly_ip_hopping_threshold_1h" must be an integer between 1 and 10000',
    anomaly_brute_force_threshold_5m: (v) =>
      isIntInRange(v, 1, 10_000)
        ? null
        : 'Setting "anomaly_brute_force_threshold_5m" must be an integer between 1 and 10000',
    anomaly_replay_spike_threshold_10m: (v) =>
      isIntInRange(v, 1, 10_000)
        ? null
        : 'Setting "anomaly_replay_spike_threshold_10m" must be an integer between 1 and 10000',
    anomaly_default_action: (v) =>
      typeof v === 'string' && VALID_ANOMALY_ACTIONS.has(v)
        ? null
        : 'Setting "anomaly_default_action" must be one of LOG_ONLY, FLAG_ALERT, AUTO_SUSPEND, AUTO_BAN',
    anomaly_action: (v) =>
      typeof v === 'string' && VALID_ANOMALY_ACTIONS.has(v)
        ? null
        : 'Setting "anomaly_action" must be one of LOG_ONLY, FLAG_ALERT, AUTO_SUSPEND, AUTO_BAN',
    anomaly_key_sharing_action: (v) =>
      typeof v === 'string' && VALID_ANOMALY_ACTIONS.has(v)
        ? null
        : 'Setting "anomaly_key_sharing_action" must be one of LOG_ONLY, FLAG_ALERT, AUTO_SUSPEND, AUTO_BAN',
    anomaly_replay_action: (v) =>
      typeof v === 'string' && VALID_ANOMALY_ACTIONS.has(v)
        ? null
        : 'Setting "anomaly_replay_action" must be one of LOG_ONLY, FLAG_ALERT, AUTO_SUSPEND, AUTO_BAN',
    anomaly_ip_hopping_action: (v) =>
      typeof v === 'string' && VALID_ANOMALY_ACTIONS.has(v)
        ? null
        : 'Setting "anomaly_ip_hopping_action" must be one of LOG_ONLY, FLAG_ALERT, AUTO_SUSPEND, AUTO_BAN',
    anomaly_brute_force_action: (v) =>
      typeof v === 'string' && VALID_ANOMALY_ACTIONS.has(v)
        ? null
        : 'Setting "anomaly_brute_force_action" must be one of LOG_ONLY, FLAG_ALERT, AUTO_SUSPEND, AUTO_BAN',
    anomaly_geo_asn_jump_action: (v) =>
      typeof v === 'string' && VALID_ANOMALY_ACTIONS.has(v)
        ? null
        : 'Setting "anomaly_geo_asn_jump_action" must be one of LOG_ONLY, FLAG_ALERT, AUTO_SUSPEND, AUTO_BAN',
  });

const backupQuerySchema = z.object({
  format: z.enum(['stream', 'json']).optional(),
});

async function safeFileSizeBytes(filePath: string): Promise<number> {
  try {
    const st = await fs.promises.stat(filePath);
    return st.size;
  } catch {
    return 0;
  }
}

async function readDiskStats(ctx: ServerContext): Promise<{
  totalBytes: number;
  freeBytes: number;
  availableBytes: number;
  usedBytes: number;
  usedPercent: number;
} | null> {
  const candidates: string[] = [];
  if (ctx.config.vaultDir) {
    candidates.push(ctx.config.vaultDir);
  }
  if (ctx.config.dbPath && ctx.config.dbPath !== ':memory:') {
    candidates.push(path.dirname(ctx.config.dbPath));
  }
  candidates.push(process.cwd());

  for (const dir of candidates) {
    try {
      const resolved = path.resolve(dir);
      if (!fs.existsSync(resolved)) continue;
      const stats = await fs.promises.statfs(resolved);
      const bsize = Number(stats.bsize);
      const totalBytes = Number(stats.blocks) * bsize;
      const freeBytes = Number(stats.bfree) * bsize;
      const availableBytes = Number(stats.bavail) * bsize;
      const usedBytes = Math.max(0, totalBytes - freeBytes);
      const usedPercent = totalBytes > 0 ? Math.round((usedBytes / totalBytes) * 10000) / 100 : 0;
      return { totalBytes, freeBytes, availableBytes, usedBytes, usedPercent };
    } catch {
      // try next candidate
    }
  }
  return null;
}

export async function registerAdminAuditDashboardRoutes(
  app: FastifyInstance,
  ctx: ServerContext,
  sseHub: AdminSseHub,
): Promise<void> {
  // ---------------- Tamper-Evident Audit Logs ----------------

  app.get('/api/v1/admin/audit-logs', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS_AND_AUDITOR,
      requiredScope: 'audit:read',
    });
    const query = listAuditLogsQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const scoped = resolveScopedProductFilter(principal, query.productId);

    if (ctx.telemetryBatcher.queueDepth() > 0) {
      ctx.telemetryBatcher.flush();
    }

    if (scoped.allowedProductIds) {
      const scopedResult = listScopedAuditLogs(ctx, scoped.allowedProductIds, {
        action: query.action,
        severity: query.severity,
        actorType: query.actorType,
        actorId: query.actorId,
        resourceType: query.resourceType,
        resourceId: query.resourceId,
        from: query.from,
        to: query.to,
        sort: query.sort,
        order: query.order,
        page: query.page,
        limit: query.limit,
      });
      return reply.code(200).send(adminOkEnvelope(scopedResult.items, scopedResult.meta));
    }

    const result = ctx.core.auditLogs.list({
      action: query.action,
      severity: query.severity,
      actorType: query.actorType,
      actorId: query.actorId,
      resourceType: query.resourceType,
      resourceId: query.resourceId,
      productId: scoped.productId,
      from: query.from,
      to: query.to,
      sort: query.sort,
      order: query.order,
      page: query.page,
      limit: query.limit,
    });
    return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
  });

  app.get('/api/v1/admin/audit-logs/verify', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS_AND_AUDITOR,
      requiredScope: 'audit:read',
    });
    assertApiKeyProductAccess(principal, null);

    const query = sequenceRangeQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    if (ctx.telemetryBatcher.queueDepth() > 0) {
      ctx.telemetryBatcher.flush();
    }

    const result = ctx.core.auditLogs.verifyChain({
      fromSequence: query.fromSequence,
      toSequence: query.toSequence,
    });
    return reply.code(200).send(adminOkEnvelope(result));
  });

  app.post('/api/v1/admin/audit-logs/checkpoint', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    if (ctx.telemetryBatcher.queueDepth() > 0) {
      ctx.telemetryBatcher.flush();
    }

    const checkpoint = ctx.core.auditLogs.createCheckpoint();
    return reply.code(200).send(adminOkEnvelope(checkpoint));
  });

  app.get('/api/v1/admin/audit-logs/export', async (request, reply) => {
    setNoStoreHeaders(reply);
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS_AND_AUDITOR,
      requiredScope: 'audit:read',
    });
    assertApiKeyProductAccess(principal, null);

    const rl = ctx.rateLimiters.consumeScoped(`audit-export:${principal.actorId}`, 20, 60_000);
    applyRateLimitHeaders(reply, rl);
    if (!rl.allowed) {
      throw new HttpServerError('RATE_LIMITED', 'Audit log export rate limit exceeded', 429);
    }

    const query = sequenceRangeQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    if (ctx.telemetryBatcher.queueDepth() > 0) {
      ctx.telemetryBatcher.flush();
    }

    const includeHeader = query.includeHeader === true;
    const bundle = ctx.core.auditLogs.exportJsonlProof({
      fromSequence: query.fromSequence,
      toSequence: query.toSequence,
      includeHeader,
      snakeCaseAliases: true,
    });

    const latestCp = ctx.core.auditLogs.listCheckpoints()[0];
    if (latestCp) {
      reply.header('X-Audit-Checkpoint-Seq', String(latestCp.upToSequence));
      reply.header('X-Audit-Checkpoint-Sig', latestCp.signature);
    }
    reply.header('Content-Type', 'application/x-ndjson; charset=utf-8');
    reply.header('Content-Disposition', 'attachment; filename="audit-proof.jsonl"');
    return reply.code(200).send(bundle);
  });

  // ---------------- Dashboard Analytics & System Status ----------------

  app.get('/api/v1/admin/dashboard/overview', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'dashboard:read',
    });
    assertApiKeyProductAccess(principal, null);

    const query = overviewQuerySchema.parse(request.query ?? {});

    if (ctx.telemetryBatcher.queueDepth() > 0) {
      ctx.telemetryBatcher.flush();
    }

    const stats = ctx.core.telemetryAndSettings.getOverviewStats(
      Date.now(),
      query.fresh === true,
    );

    return reply.code(200).send(
      okEnvelope({
        ...stats,
        activeTlsConnections: ctx.liveRegistry.count(),
        httpLatency: ctx.metrics.getHttpLatencySummary(),
        validationLatency: ctx.metrics.getValidationLatencySummary(),
        maintenanceMode: ctx.isMaintenanceMode(),
      }),
    );
  });

  app.get('/api/v1/admin/dashboard/charts/:type', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'dashboard:read',
    });
    assertApiKeyProductAccess(principal, null);

    const { type } = chartParamsSchema.parse(request.params ?? {});
    const { range } = chartQuerySchema.parse(request.query ?? {});

    if (ctx.telemetryBatcher.queueDepth() > 0) {
      ctx.telemetryBatcher.flush();
    }

    const buckets = ctx.core.telemetryAndSettings.getChartSeries(type, range);
    return reply.code(200).send(okEnvelope({ type, range, buckets }));
  });

  app.get('/api/v1/admin/dashboard/system-status', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ALL_STAFF,
      requiredScope: 'dashboard:read',
    });
    assertApiKeyProductAccess(principal, null);

    const isMemoryDb = ctx.config.dbPath === ':memory:';
    const [disk, dbBytes, walBytes, shmBytes] = await Promise.all([
      readDiskStats(ctx),
      isMemoryDb ? Promise.resolve(0) : safeFileSizeBytes(ctx.config.dbPath),
      isMemoryDb ? Promise.resolve(0) : safeFileSizeBytes(`${ctx.config.dbPath}-wal`),
      isMemoryDb ? Promise.resolve(0) : safeFileSizeBytes(`${ctx.config.dbPath}-shm`),
    ]);

    const mem = process.memoryUsage();
    const totalMemBytes = os.totalmem();
    const freeMemBytes = os.freemem();

    const tlsRaw = ctx.getTlsStatus();
    let certDaysRemaining: number | null = null;
    let certExpired: boolean | null = null;
    if (tlsRaw.certValidTo) {
      const validToMs = Date.parse(tlsRaw.certValidTo);
      if (Number.isFinite(validToMs)) {
        const diffMs = validToMs - Date.now();
        certDaysRemaining = Math.floor(diffMs / 86_400_000);
        certExpired = diffMs <= 0;
      }
    }

    let activeSigningKid: string | null = null;
    try {
      activeSigningKid = ctx.core.signingKeys.getActiveSigningKey().kid;
    } catch {
      activeSigningKid = null;
    }

    // Strictly sanitized: ZERO filesystem paths, ZERO secrets, ZERO env credentials!
    return reply.code(200).send(
      okEnvelope({
        status: activeSigningKid ? 'healthy' : 'degraded',
        version: ctx.version,
        nodeVersion: process.version,
        uptimeSec: Math.max(0, Math.floor((Date.now() - ctx.serverStartedAt) / 1000)),
        maintenanceMode: ctx.isMaintenanceMode(),
        activeSigningKid,
        database: {
          dialect: ctx.config.dbDialect,
          inMemory: isMemoryDb,
          dbBytes,
          walBytes,
          shmBytes,
          totalBytes: dbBytes + walBytes + shmBytes,
        },
        disk,
        memory: {
          rssBytes: mem.rss,
          heapUsedBytes: mem.heapUsed,
          heapTotalBytes: mem.heapTotal,
          externalBytes: mem.external,
          systemTotalBytes: totalMemBytes,
          systemFreeBytes: freeMemBytes,
        },
        tls: {
          enabled: tlsRaw.enabled,
          listening: tlsRaw.listening,
          port: tlsRaw.port,
          activeConnections: tlsRaw.activeConnections,
          certSubject: tlsRaw.certSubject,
          certValidTo: tlsRaw.certValidTo,
          certDaysRemaining,
          certExpired,
          spkiSha256: tlsRaw.spkiSha256,
        },
        latency: {
          http: ctx.metrics.getHttpLatencySummary(),
          validation: ctx.metrics.getValidationLatencySummary(),
        },
        hotCache: ctx.core.hotCache.stats(),
        telemetryQueueDepth: ctx.telemetryBatcher.queueDepth(),
        realtimeSseClients: sseHub.clientCount,
        serverTime: new Date().toISOString(),
      }),
    );
  });

  // ---------------- System Settings CRUD ----------------

  app.get('/api/v1/admin/settings', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS_AND_AUDITOR,
      requiredScope: 'admin:full',
    });
    assertApiKeyProductAccess(principal, null);

    const settings = ctx.core.telemetryAndSettings.getAllSettings();
    return reply.code(200).send(adminOkEnvelope(settings));
  });

  app.patch('/api/v1/admin/settings', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      allowApiKey: false,
    });

    const rawBody = request.body;
    if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
      throw new CoreError('VALIDATION_ERROR', 'Settings payload must be a JSON object', 400);
    }

    const bodyRecord = rawBody as Record<string, unknown>;
    const candidateEntries =
      'settings' in bodyRecord &&
      Object.keys(bodyRecord).length === 1 &&
      bodyRecord.settings !== null &&
      typeof bodyRecord.settings === 'object' &&
      !Array.isArray(bodyRecord.settings)
        ? bodyRecord.settings
        : bodyRecord;

    const entries = z.record(z.string().min(1).max(128), settingValueSchema).parse(
      candidateEntries,
    );

    if (Object.keys(entries).length === 0) {
      throw new CoreError('VALIDATION_ERROR', 'At least one setting key is required', 400);
    }

    // Normalize trimmed keys + strict operational setting validation BEFORE persisting (M3-B09, M3-C02)
    const normalizedEntries: Record<string, z.infer<typeof settingValueSchema>> = Object.create(
      null,
    ) as Record<string, z.infer<typeof settingValueSchema>>;

    for (const [rawKey, rawVal] of Object.entries(entries)) {
      const normalizedKey = rawKey.trim();
      if (normalizedKey.length === 0) {
        throw new CoreError('VALIDATION_ERROR', 'Setting key must not be empty', 400);
      }
      if (FORBIDDEN_SETTING_KEYS.has(normalizedKey) || !VALID_SETTING_KEY_REGEX.test(normalizedKey)) {
        throw new CoreError(
          'VALIDATION_ERROR',
          'Setting key contains forbidden or invalid characters',
          400,
        );
      }
      if (Object.prototype.hasOwnProperty.call(normalizedEntries, normalizedKey)) {
        throw new CoreError(
          'VALIDATION_ERROR',
          `Duplicate setting key "${normalizedKey}" after trimming whitespace`,
          400,
        );
      }
      if (Object.prototype.hasOwnProperty.call(BUILTIN_SETTING_VALIDATORS, normalizedKey)) {
        const errMessage = BUILTIN_SETTING_VALIDATORS[normalizedKey](rawVal);
        if (errMessage !== null) {
          throw new CoreError('VALIDATION_ERROR', errMessage, 400);
        }
      }
      normalizedEntries[normalizedKey] = rawVal;
    }

    // Keep alias `anomaly_action` and canonical `anomaly_default_action` synchronized (C1-03)
    const hasAnomalyAction = Object.prototype.hasOwnProperty.call(
      normalizedEntries,
      'anomaly_action',
    );
    const hasAnomalyDefaultAction = Object.prototype.hasOwnProperty.call(
      normalizedEntries,
      'anomaly_default_action',
    );
    if (hasAnomalyAction && hasAnomalyDefaultAction) {
      if (normalizedEntries['anomaly_action'] !== normalizedEntries['anomaly_default_action']) {
        throw new CoreError(
          'VALIDATION_ERROR',
          'Conflicting values for alias keys "anomaly_action" and "anomaly_default_action"',
          400,
        );
      }
    } else if (hasAnomalyAction) {
      normalizedEntries['anomaly_default_action'] = normalizedEntries['anomaly_action'];
    } else if (hasAnomalyDefaultAction) {
      normalizedEntries['anomaly_action'] = normalizedEntries['anomaly_default_action'];
    }

    // Cross-field validation for TLS file transfer chunk bounds (M3-C02): 4096 <= min <= default <= max <= 262144
    const hasChunkSetting =
      Object.prototype.hasOwnProperty.call(normalizedEntries, 'file_chunk_size_min') ||
      Object.prototype.hasOwnProperty.call(normalizedEntries, 'file_chunk_size_default') ||
      Object.prototype.hasOwnProperty.call(normalizedEntries, 'file_chunk_size_max');

    if (hasChunkSetting) {
      const readEffectiveChunk = (key: string, fallback: number): number => {
        if (Object.prototype.hasOwnProperty.call(normalizedEntries, key)) {
          const incoming = normalizedEntries[key];
          if (typeof incoming === 'number') return incoming;
        }
        const existing = ctx.core.telemetryAndSettings.getTypedSetting<number>(key, fallback);
        return isIntInRange(existing, 4_096, 262_144) ? existing : fallback;
      };

      const effectiveMin = readEffectiveChunk('file_chunk_size_min', 4_096);
      const effectiveDefault = readEffectiveChunk('file_chunk_size_default', 65_536);
      const effectiveMax = readEffectiveChunk('file_chunk_size_max', 262_144);

      if (effectiveMin > effectiveMax) {
        throw new CoreError(
          'VALIDATION_ERROR',
          `file_chunk_size_min (${effectiveMin}) cannot exceed file_chunk_size_max (${effectiveMax})`,
          400,
        );
      }
      if (effectiveDefault < effectiveMin || effectiveDefault > effectiveMax) {
        throw new CoreError(
          'VALIDATION_ERROR',
          `file_chunk_size_default (${effectiveDefault}) must be between file_chunk_size_min (${effectiveMin}) and file_chunk_size_max (${effectiveMax})`,
          400,
        );
      }
    }

    const updated = ctx.core.telemetryAndSettings.bulkUpdateSettings(
      normalizedEntries,
      principal.actorId,
    );

    // Immediately propagate runtime operational config changes across server caches
    ctx.invalidateMaintenanceCache();
    ctx.reloadAnomalyConfigFromSettings();
    ctx.core.hotCache.invalidateDashboard();

    return reply.code(200).send(adminOkEnvelope(updated));
  });

  // ---------------- Encrypted SQLite Backup (`SLSBK1`) ----------------

  app.post(
    '/api/v1/admin/backup',
    { config: { compress: false } },
    async (request, reply) => {
      setNoStoreHeaders(reply);
      const principal = ctx.auth.authenticateAdminRequest(request, {
        requiredRoles: ADMINS,
        allowApiKey: false,
      });

      const rl = ctx.rateLimiters.consumeScoped(`backup:${principal.actorId}`, 10, 60_000);
      applyRateLimitHeaders(reply, rl);
      if (!rl.allowed) {
        throw new HttpServerError('RATE_LIMITED', 'Backup rate limit exceeded', 429);
      }

      const query = backupQuerySchema.parse(request.query ?? {});
      const backupDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'sls-backup-'));
      await fs.promises.chmod(backupDir, 0o700);

      let backup: Awaited<ReturnType<typeof ctx.core.backups.createEncryptedBackup>>;
      try {
        backup = await ctx.core.backups.createEncryptedBackup({
          outputDir: backupDir,
          actorId: principal.actorId,
        });
      } catch (err) {
        await fs.promises.rm(backupDir, { recursive: true, force: true }).catch(() => {});
        throw err;
      }

      const cleanupBackupDir = async (): Promise<void> => {
        await backup.cleanup().catch(() => {});
        await fs.promises.rm(backupDir, { recursive: true, force: true }).catch(() => {});
      };

      if (query.format === 'json') {
        await cleanupBackupDir();
        return reply.code(200).send(
          okEnvelope({
            sizeBytes: backup.sizeBytes,
            sha256: backup.sha256,
            createdAt: backup.createdAt,
            format: 'SLSBK1',
          }),
        );
      }

      let cleanedUp = false;
      const cleanupOnce = (): void => {
        if (cleanedUp) return;
        cleanedUp = true;
        void cleanupBackupDir();
      };

      try {
        const readStream = fs.createReadStream(backup.encryptedPath);
        readStream.once('close', cleanupOnce);
        readStream.once('error', cleanupOnce);
        reply.raw.once('close', cleanupOnce);

        const safeTs = parseIsoMs(backup.createdAt);
        const filename = `sls-backup-${safeTs}.slsbk`;
        reply.header('Content-Type', 'application/octet-stream');
        reply.header('Content-Disposition', `attachment; filename="${filename}"`);
        reply.header('Content-Length', String(backup.sizeBytes));
        reply.header('X-Content-SHA256', backup.sha256);
        reply.header('X-Backup-Created-At', backup.createdAt);

        return reply.code(200).send(readStream);
      } catch (err) {
        cleanupOnce();
        throw err;
      }
    },
  );
}
