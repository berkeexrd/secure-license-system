import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type {
  AdminSessionRecord,
  ApiKeyPublicDto,
  AppendAuditInput,
  CoreContext,
  CreateCoreContextOptions,
  Logger,
  UserPublicDto,
  UserRole,
  ValidationLogInput,
} from '@sls/core';
import type { ServerConfig } from './config.js';
import type { ServerMetrics } from './metrics.js';

export interface LiveTlsConnectionSnapshot {
  connectionId: string;
  authenticated: boolean;
  leaseId: string | null;
  licenseId: string | null;
  machineId: string | null;
  productId: string | null;
  userId: string | null;
  clientIp: string;
  clientVersion: string | null;
  connectedAt: string;
  lastActivityAt: string;
  tlsProtocol: string | null;
  cipherName: string | null;
}

export interface TlsServerStatus {
  enabled: boolean;
  listening: boolean;
  host: string;
  port: number | null;
  activeConnections: number;
  certSubject: string | null;
  certValidTo: string | null;
  spkiSha256: string | null;
}

export interface TlsRegistryHandle {
  count(): number;
  countByIp(ip: string): number;
  listSnapshots(): LiveTlsConnectionSnapshot[];
  kickByLeaseId(leaseId: string, reason: string): number;
  kickByLicenseId(licenseId: string, reason: string): number;
  kickByMachineId(machineId: string, reason: string): number;
  kickByUserId(userId: string, reason: string): number;
  kickByProductId(productId: string, reason: string): number;
  kickAll(reason: string): number;
  sweepDeadLeases(nowMs?: number): number;
}

export interface RateLimitCheckOutcome {
  allowed: boolean;
  remaining: number;
  limit: number;
  retryAfterMs: number;
  resetAtMs: number;
}

export interface ServerRateLimiters {
  consumeGlobalIp(ip: string, nowMs?: number): RateLimitCheckOutcome;
  consumeAuthIp(ip: string, nowMs?: number): RateLimitCheckOutcome;
  consumeScoped(key: string, limit: number, windowMs?: number, nowMs?: number): RateLimitCheckOutcome;
}

export interface TelemetryBatcherHandle {
  enqueueValidation(entry: ValidationLogInput): void;
  enqueueAudit(entry: AppendAuditInput): void;
  queueDepth(): number;
  flush(): { validationsFlushed: number; auditsFlushed: number; checkpointCreated: boolean };
  start(): void;
  stop(): void;
}

export interface WebhookProxyExecutionInput {
  webhookId: string;
  productId: string;
  licenseId: string;
  leaseId: string;
  payload: Record<string, unknown>;
}

export interface WebhookProxyExecutionResult {
  statusCode: number;
  headers: Record<string, string>;
  body: string;
  latencyMs: number;
}

export interface WebhookWorkerHandle {
  start(): void;
  stop(): Promise<void>;
  processDueOnce(nowMs?: number): Promise<{ claimed: number; delivered: number; failed: number }>;
  deliverDeliveryNow(deliveryId: string, nowMs?: number): Promise<{
    delivered: boolean;
    httpStatus: number | null;
    errorMessage: string | null;
    latencyMs: number;
  }>;
  executeClientProxy(input: WebhookProxyExecutionInput): Promise<WebhookProxyExecutionResult>;
}

export interface LeaseReaperHandle {
  start(): void;
  stop(): void;
  runOnce(nowMs?: number): {
    reapedLeases: number;
    deactivatedMachines: number;
    markedDeadMachines: number;
    purgedNonces: number;
    kickedSockets: number;
  };
}

export interface BackgroundWorkersHandle {
  startAll(): void;
  stopAll(): Promise<void>;
}

export interface AdminPrincipal {
  authType: 'session' | 'api_key';
  actorId: string;
  user?: UserPublicDto;
  session?: AdminSessionRecord;
  csrfTokenHash?: string;
  apiKey?: ApiKeyPublicDto;
}

export interface AdminAuthHelpers {
  readonly sessionCookieName: string;
  setSessionCookie(
    reply: FastifyReply,
    sessionToken: string,
    maxAgeSec?: number,
    opts?: { pendingTotp?: boolean },
  ): void;
  clearSessionCookie(reply: FastifyReply): void;
  extractBearerToken(request: FastifyRequest): string | null;
  authenticateAdminSession(
    request: FastifyRequest,
    opts?: { allowPendingTotp?: boolean; touchActivity?: boolean },
  ): AdminPrincipal | null;
  authenticateAdminRequest(
    request: FastifyRequest,
    opts?: {
      requiredRoles?: readonly UserRole[];
      requiredScope?: string;
      allowApiKey?: boolean;
      requireCsrf?: boolean;
      allowPendingTotp?: boolean;
      touchActivity?: boolean;
    },
  ): AdminPrincipal;
}

export interface ServerContext {
  readonly core: CoreContext;
  readonly config: ServerConfig;
  readonly logger: Logger;
  readonly liveRegistry: TlsRegistryHandle;
  readonly metrics: ServerMetrics;
  readonly rateLimiters: ServerRateLimiters;
  readonly telemetryBatcher: TelemetryBatcherHandle;
  readonly webhookWorker: WebhookWorkerHandle;
  readonly leaseReaper: LeaseReaperHandle;
  readonly workers: BackgroundWorkersHandle;
  readonly auth: AdminAuthHelpers;
  readonly serverStartedAt: number;
  readonly version: string;
  isMaintenanceMode(): boolean;
  invalidateMaintenanceCache(): void;
  reloadAnomalyConfigFromSettings(): void;
  getTlsStatus(): TlsServerStatus;
}

export interface BuildServerOptions {
  config?: ServerConfig;
  env?: Record<string, string | undefined>;
  coreOptions?: CreateCoreContextOptions;
  logger?: Logger;
  adminPlugin?: (app: FastifyInstance, ctx: ServerContext) => Promise<void> | void;
  startWorkersOnStart?: boolean;
}

export interface BuiltServer {
  readonly app: FastifyInstance;
  readonly ctx: ServerContext;
  start(): Promise<{
    httpUrl: string | null;
    httpPort: number | null;
    tlsHost: string | null;
    tlsPort: number | null;
  }>;
  stop(): Promise<void>;
}
