import {
  type CoreConfig,
  loadConfig,
  type LoadConfigOptions,
  sanitizeConfigForLogging,
} from '@sls/core';

export interface ServerOperationalConfig {
  readonly tlsMaxConnections: number;
  readonly tlsMaxConnectionsPerIp: number;
  readonly tlsHandshakeTimeoutMs: number;
  readonly tlsIdleTimeoutMs: number;
  readonly leaseReaperIntervalMs: number;
  readonly webhookWorkerIntervalMs: number;
  readonly webhookTimeoutMs: number;
  readonly webhookMaxResponseBytes: number;
  readonly telemetryFlushIntervalMs: number;
  readonly telemetryBatchSize: number;
  readonly portalTokenTtlSeconds: number;
  readonly shutdownTimeoutMs: number;
}

export type ServerConfig = CoreConfig & ServerOperationalConfig;

function parseBoundedInt(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number,
): number {
  if (raw === undefined || raw.trim() === '') return fallback;
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) return fallback;
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

export function loadServerConfig(
  env: Record<string, string | undefined> = process.env,
  options?: LoadConfigOptions,
): ServerConfig {
  const coreCfg = loadConfig(env, options);

  const operational: ServerOperationalConfig = {
    tlsMaxConnections: parseBoundedInt(env.TLS_MAX_CONNECTIONS, 2_000, 1, 100_000),
    tlsMaxConnectionsPerIp: parseBoundedInt(env.TLS_MAX_CONNECTIONS_PER_IP, 50, 1, 10_000),
    tlsHandshakeTimeoutMs: parseBoundedInt(env.TLS_HANDSHAKE_TIMEOUT_MS, 15_000, 500, 120_000),
    tlsIdleTimeoutMs: parseBoundedInt(env.TLS_IDLE_TIMEOUT_MS, 300_000, 1_000, 86_400_000),
    leaseReaperIntervalMs: parseBoundedInt(
      env.LEASE_REAPER_INTERVAL_MS,
      coreCfg.nodeEnv === 'test' ? 1_000 : 5_000,
      0,
      3_600_000,
    ),
    webhookWorkerIntervalMs: parseBoundedInt(env.WEBHOOK_WORKER_INTERVAL_MS, 2_000, 0, 300_000),
    webhookTimeoutMs: parseBoundedInt(env.WEBHOOK_TIMEOUT_MS, 5_000, 500, 30_000),
    webhookMaxResponseBytes: parseBoundedInt(
      env.WEBHOOK_MAX_RESPONSE_BYTES,
      65_536,
      1_024,
      1_048_576,
    ),
    telemetryFlushIntervalMs: parseBoundedInt(env.TELEMETRY_FLUSH_INTERVAL_MS, 2_000, 0, 60_000),
    telemetryBatchSize: parseBoundedInt(env.TELEMETRY_BATCH_SIZE, 250, 1, 5_000),
    portalTokenTtlSeconds: parseBoundedInt(env.PORTAL_TOKEN_TTL_SECONDS, 1_800, 60, 86_400),
    shutdownTimeoutMs: parseBoundedInt(env.SHUTDOWN_TIMEOUT_MS, 10_000, 500, 120_000),
  };

  const merged = Object.assign({}, coreCfg, operational) as ServerConfig;

  Object.defineProperty(merged, 'toJSON', {
    enumerable: false,
    configurable: false,
    writable: false,
    value: () => ({
      ...sanitizeConfigForLogging(coreCfg),
      ...operational,
    }),
  });

  return Object.freeze(merged);
}
