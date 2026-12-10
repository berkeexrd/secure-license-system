import type Database from 'better-sqlite3';
import { HotCache, type HotCacheOptions } from '../cache/hot-cache.js';
import type { CoreConfig } from '../config/index.js';
import { closeDatabase, openDatabase } from '../db/connection.js';
import { type PubSubAdapter, RevocationBus } from '../events/revocation-bus.js';
import { NonceStore } from '../rate-limit/nonce-store.js';
import { SlidingWindowRateLimiter } from '../rate-limit/rate-limiter.js';
import { AdminSessionService } from './admin-session.service.js';
import { type AnomalyPolicyConfig, AnomalyService } from './anomaly.service.js';
import { ApiKeyService } from './api-key.service.js';
import { AuditLogService } from './audit-log.service.js';
import { BackupService } from './backup.service.js';
import { BlacklistService } from './blacklist.service.js';
import { EntitlementService } from './entitlement.service.js';
import { EpochService } from './epoch.service.js';
import { FileVaultService } from './file-vault.service.js';
import { LicenseService } from './license.service.js';
import { MachineAndLeaseService } from './machine-lease.service.js';
import { PolicyService } from './policy.service.js';
import { ProductService } from './product.service.js';
import { SigningKeyService } from './signing-key.service.js';
import { TelemetryAndSettingsService } from './telemetry-settings.service.js';
import { UserService } from './user.service.js';
import { ValidationPipelineService } from './validation-pipeline.service.js';
import { VariableService } from './variable.service.js';
import { WebhookService } from './webhook.service.js';

export interface CoreContext {
  readonly db: Database.Database;
  readonly config: CoreConfig;
  readonly bus: RevocationBus;
  readonly hotCache: HotCache;
  readonly rateLimiter: SlidingWindowRateLimiter;
  readonly nonceStore: NonceStore;
  readonly epochs: EpochService;
  readonly signingKeys: SigningKeyService;
  readonly products: ProductService;
  readonly entitlements: EntitlementService;
  readonly policies: PolicyService;
  readonly users: UserService;
  readonly licenses: LicenseService;
  readonly machinesAndLeases: MachineAndLeaseService;
  readonly validationPipeline: ValidationPipelineService;
  readonly adminSessions: AdminSessionService;
  readonly apiKeys: ApiKeyService;
  readonly fileVault: FileVaultService;
  readonly variables: VariableService;
  readonly blacklists: BlacklistService;
  readonly anomalies: AnomalyService;
  readonly webhooks: WebhookService;
  readonly auditLogs: AuditLogService;
  readonly telemetryAndSettings: TelemetryAndSettingsService;
  readonly backups: BackupService;
  close(): Promise<void>;
}

export interface CreateCoreContextOptions {
  db?: Database.Database;
  pubSubAdapter?: PubSubAdapter;
  autoMigrate?: boolean;
  bootstrapSigningKey?: boolean; // default: true
  hotCacheOptions?: HotCacheOptions;
  anomalyConfig?: AnomalyPolicyConfig;
  sweepIntervalMs?: number;
}

export function createCoreContext(
  config: CoreConfig,
  options: CreateCoreContextOptions = {},
): CoreContext {
  const ownsDb = !options.db;
  const db =
    options.db ??
    openDatabase(config.dbPath, {
      autoMigrate: options.autoMigrate ?? true,
    });

  const bus = new RevocationBus({
    adapter: options.pubSubAdapter,
    ownsAdapter: false,
  });
  const epochs = new EpochService(db, bus);
  epochs.ensureBaseEpochs();
  const hotCache = new HotCache(bus, {
    ...options.hotCacheOptions,
    epochReader: options.hotCacheOptions?.epochReader ?? epochs,
  });
  const rateLimiter = new SlidingWindowRateLimiter({
    sweepIntervalMs: options.sweepIntervalMs ?? 60_000,
  });
  const nonceStore = new NonceStore(db, {
    defaultHotTtlMs: config.clockSkewMs * 2 + 60_000,
    sweepIntervalMs: options.sweepIntervalMs ?? 60_000,
  });

  const auditLogs = new AuditLogService(db, { bus });
  const signingKeys = new SigningKeyService({
    db,
    masterKek: config.masterKekBuf,
    epochs,
    bus,
    auditLogs,
  });
  auditLogs.setSigner(signingKeys);

  if (options.bootstrapSigningKey !== false) {
    signingKeys.bootstrapIfNeeded();
  } else {
    signingKeys.reloadFromDb();
  }

  const products = new ProductService({ db, epochs, hotCache, bus, auditLogs });
  const entitlements = new EntitlementService({ db, epochs, hotCache, bus, auditLogs });
  const policies = new PolicyService({ db, epochs, hotCache, bus, auditLogs });
  const users = new UserService({
    db,
    masterKek: config.masterKekBuf,
    tokenPepper: config.tokenPepperBuf,
    argon2Opts: {
      memoryCost: config.argon2MemoryKib,
      timeCost: config.argon2TimeCost,
      parallelism: config.argon2Parallelism,
    },
    epochs,
    hotCache,
    nonceStore,
    bus,
    auditLogs,
  });

  const blacklists = new BlacklistService({
    db,
    epochs,
    bus,
    auditLogs,
    keyPepper: config.keyPepperBuf,
  });
  const variables = new VariableService({ db, masterKek: config.masterKekBuf, auditLogs });
  const webhooks = new WebhookService({
    db,
    masterKek: config.masterKekBuf,
    nodeEnv: config.nodeEnv,
    webhookTestAllowPort: config.webhookTestAllowPort,
    auditLogs,
  });
  signingKeys.setWebhooks(webhooks);

  const licenses = new LicenseService({
    db,
    keyPepper: config.keyPepperBuf,
    epochs,
    hotCache,
    products,
    policies,
    signingKeys,
    bus,
    auditLogs,
    webhooks,
  });

  const machinesAndLeases = new MachineAndLeaseService({
    db,
    keyPepper: config.keyPepperBuf,
    tokenPepper: config.tokenPepperBuf,
    epochs,
    hotCache,
    products,
    policies,
    licenses,
    variables,
    blacklists,
    bus,
    auditLogs,
    webhooks,
  });

  const validationPipeline = new ValidationPipelineService({
    db,
    config: {
      clockSkewMs: config.clockSkewMs,
      rateLimitEnabled: config.rateLimitEnabled,
      rateLimitValidateRpm: config.rateLimitValidateRpm,
    },
    rateLimiter,
    nonceStore,
    products,
    licenses,
    machinesAndLeases,
    blacklists,
    webhooks,
  });

  const adminSessions = new AdminSessionService({ db, tokenPepper: config.tokenPepperBuf });
  const apiKeys = new ApiKeyService({ db, tokenPepper: config.tokenPepperBuf, auditLogs });
  const fileVault = new FileVaultService({
    db,
    vaultDir: config.vaultDir,
    masterKek: config.masterKekBuf,
    tokenPepper: config.tokenPepperBuf,
    maxUploadBytes: config.maxUploadBytes,
    licenses,
    auditLogs,
  });
  const anomalies = new AnomalyService({
    db,
    licenses,
    bus,
    auditLogs,
    webhooks,
    config: options.anomalyConfig,
  });
  const telemetryAndSettings = new TelemetryAndSettingsService({ db, hotCache, auditLogs });
  const backups = new BackupService({ db, masterKek: config.masterKekBuf, auditLogs });

  // Wire blacklist cache invalidation when remote/local BLACKLIST_UPDATED arrives
  bus.on('BLACKLIST_UPDATED', () => {
    blacklists.invalidateCache();
  });

  return {
    db,
    config,
    bus,
    hotCache,
    rateLimiter,
    nonceStore,
    epochs,
    signingKeys,
    products,
    entitlements,
    policies,
    users,
    licenses,
    machinesAndLeases,
    validationPipeline,
    adminSessions,
    apiKeys,
    fileVault,
    variables,
    blacklists,
    anomalies,
    webhooks,
    auditLogs,
    telemetryAndSettings,
    backups,
    async close(): Promise<void> {
      signingKeys.close();
      hotCache.close();
      epochs.close();
      rateLimiter.close();
      nonceStore.close();
      await bus.close();
      if (ownsDb) {
        closeDatabase(db);
      }
    },
  };
}
