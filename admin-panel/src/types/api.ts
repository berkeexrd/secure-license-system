export interface PaginationMeta {
  page: number;
  limit: number;
  total: number;
  totalPages: number;
}

export interface StandardSuccessEnvelope<T> {
  success: true;
  data: T;
  meta?: PaginationMeta;
}

export interface StandardErrorEnvelope {
  success: false;
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
  requestId?: string;
}

export interface ClientValidationEnvelope<T = Record<string, unknown> | null> {
  success: boolean;
  valid: boolean;
  code: string;
  message: string;
  serverTime: number;
  nonce: string;
  data: T;
}

export type SigningKeyStatus = 'active' | 'retiring' | 'revoked';
export type EnumerationProtection = 'STANDARD' | 'STRICT';
export type ProductStatus = 'active' | 'archived';
export type LicensingModel =
  | 'PERPETUAL'
  | 'SUBSCRIPTION'
  | 'TRIAL'
  | 'FLOATING'
  | 'NODE_LOCKED'
  | 'METERED';
export type ExpirationBasis =
  | 'FROM_CREATION'
  | 'FROM_FIRST_VALIDATION'
  | 'FROM_FIRST_ACTIVATION'
  | 'FROM_FIRST_DOWNLOAD'
  | 'FROM_FIRST_USE';
export type CullStrategy = 'DEACTIVATE_DEAD' | 'KEEP_DEAD';
export type ResurrectionStrategy =
  | 'NO_REVIVE'
  | '1_MINUTE_REVIVE'
  | '2_MINUTE_REVIVE'
  | '5_MINUTE_REVIVE'
  | '10_MINUTE_REVIVE'
  | '15_MINUTE_REVIVE'
  | 'ALWAYS_REVIVE';
export type OverageStrategy =
  | 'NO_OVERAGE'
  | 'ALLOW_1_25X_OVERAGE'
  | 'ALLOW_1_5X_OVERAGE'
  | 'ALLOW_2X_OVERAGE';
export type LeasingStrategy = 'PER_MACHINE' | 'PER_INSTANCE';
export type HwidMatchingStrategy =
  | 'EXACT'
  | 'FUZZY_MOST'
  | 'FUZZY_TWO'
  | 'LOOSE'
  | 'WEIGHTED_SCORE';
export type HwidUniquenessStrategy =
  | 'UNIQUE_PER_MACHINE'
  | 'UNIQUE_PER_LICENSE'
  | 'UNIQUE_PER_POLICY'
  | 'UNIQUE_PER_PRODUCT'
  | 'UNIQUE_PER_ACCOUNT';
export type UserRole = 'super_admin' | 'admin' | 'reseller' | 'support' | 'auditor' | 'user';
export type StaffRole = Exclude<UserRole, 'user'>;
export type UserStatus = 'active' | 'suspended' | 'banned';
export type LicenseStatus =
  | 'inactive'
  | 'active'
  | 'suspended'
  | 'frozen'
  | 'expired'
  | 'revoked'
  | 'banned';
export type MachineStatus = 'active' | 'dead' | 'deactivated' | 'revoked';
export type LeaseSessionType = 'client_http' | 'client_tls' | 'borrow' | 'portal';
export type LeaseStatus = 'active' | 'expired' | 'dead' | 'released' | 'revoked';
export type DownloadStatus = 'started' | 'completed' | 'failed' | 'cancelled';
export type VariableScope = 'product' | 'policy' | 'license' | 'user';
export type BlacklistType =
  | 'ip'
  | 'cidr'
  | 'asn'
  | 'hwid'
  | 'component_hash'
  | 'user_id'
  | 'email_hash'
  | 'key_prefix'
  | 'username';
export type AnomalyRule =
  | 'IP_HOPPING'
  | 'KEY_SHARING_SUSPECTED'
  | 'BRUTE_FORCE_BURST'
  | 'REPLAY_SPIKE'
  | 'GEO_ASN_JUMP';
export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type AnomalyAction = 'LOG_ONLY' | 'FLAG_ALERT' | 'AUTO_SUSPEND' | 'AUTO_BAN';
export type WebhookMode = 'outbound_event' | 'client_proxy';
export type WebhookDeliveryStatus = 'pending' | 'delivered' | 'retrying' | 'dead_letter' | 'failed';
export type AuditActorType = 'admin' | 'api_key' | 'client' | 'system';
export type SettingType = 'string' | 'number' | 'boolean' | 'json';
export type OfflineCertDomain = 'license' | 'machine' | 'borrow' | 'refresh';
export type OfflineCertAlg = 'aes-256-gcm+ed25519' | 'base64+ed25519';

export interface UserPublicDto {
  id: string;
  username: string;
  email: string;
  role: UserRole;
  status: UserStatus;
  banReason: string | null;
  totpEnabled: boolean;
  tokenVersion: number;
  loginAttempts: number;
  lockedUntil: string | null;
  lastLoginAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface AuthSessionData {
  authenticated: boolean;
  requiresTotp: boolean;
  user: UserPublicDto;
  csrfToken: string;
  session: {
    id: string;
    issuedAt: string;
    expiresAt: string;
    lastActivityAt: string;
    totpVerified: boolean;
  };
}

export interface AuthLoginData {
  requiresTotp: boolean;
  user: UserPublicDto;
  csrfToken: string;
}

export interface VerifyTotpData {
  verified: true;
  method: 'totp' | 'backup_code';
  user: UserPublicDto;
  csrfToken: string;
}

export interface ChangePasswordData {
  passwordChanged: true;
  sessionRegenerated?: boolean;
  reauthRequired?: boolean;
  csrfToken?: string;
}

export interface TotpSetupData {
  secretBase32: string;
  otpauthUri: string;
}

export interface TotpEnableData {
  enabled: true;
  backupCodes: string[];
  csrfToken: string;
}

export interface ProductRecord {
  id: string;
  slug: string;
  name: string;
  description: string | null;
  keyPrefix: string;
  signingKid: string | null;
  minClientVersion: string | null;
  latestClientVersion: string | null;
  blockedVersions: string[];
  updateUrl: string | null;
  allowedBinaryHashes: string[];
  enforceBinaryHash: boolean;
  killSwitchEnabled: boolean;
  killSwitchMessage: string | null;
  enumerationProtection: EnumerationProtection;
  status: ProductStatus;
  createdAt: string;
  updatedAt: string;
}

export interface EntitlementRecord {
  id: string;
  productId: string;
  slug: string;
  name: string;
  description: string | null;
  createdAt: string;
}

export interface PolicyEntitlementRecord {
  policyId: string;
  entitlementId: string;
  slug: string;
  name: string;
  defaultDurationSeconds: number | null;
  defaultMaxUses: number | null;
}

export interface PolicyRecord {
  id: string;
  productId: string;
  name: string;
  model: LicensingModel;
  durationSeconds: number | null;
  expirationBasis: ExpirationBasis;
  maxMachines: number | null;
  maxProcesses: number | null;
  maxCores: number | null;
  maxMemoryBytes: number | null;
  maxDiskBytes: number | null;
  maxUses: number | null;
  leaseTtlSeconds: number;
  heartbeatIntervalSeconds: number;
  cullStrategy: CullStrategy;
  resurrectionStrategy: ResurrectionStrategy;
  overageStrategy: OverageStrategy;
  leasingStrategy: LeasingStrategy;
  hwidMatchingStrategy: HwidMatchingStrategy;
  hwidUniquenessStrategy: HwidUniquenessStrategy;
  allowOffline: boolean;
  offlineCertTtlSeconds: number;
  offlineResponseTtlSeconds: number;
  allowBorrow: boolean;
  maxBorrowSeconds: number;
  blockVms: boolean;
  protected: boolean;
  maxHwidResets: number | null;
  hwidResetCooldownHours: number;
  rateLimitRpm: number | null;
  gracePeriodSeconds: number;
  createdAt: string;
  updatedAt: string;
  entitlements?: PolicyEntitlementRecord[];
}

export interface EffectiveEntitlement {
  entitlementId: string;
  slug: string;
  name: string;
  expiresAt: string | null;
  maxUses: number | null;
  uses: number;
  active: boolean;
}

export interface SanitizedLicense {
  id: string;
  productId: string;
  policyId: string;
  userId: string | null;
  batchId: string | null;
  keyPrefix: string;
  keyLast4: string;
  keyMasked: string;
  status: LicenseStatus;
  protected: boolean | null;
  maxMachinesOverride: number | null;
  maxUsesOverride: number | null;
  uses: number;
  hwidResetsUsed: number;
  lastHwidResetAt: string | null;
  refreshSeq: number;
  startsAt: string | null;
  expiresAt: string | null;
  frozenAt: string | null;
  frozenRemainingSec: number | null;
  firstValidatedAt: string | null;
  firstActivatedAt: string | null;
  revokedAt: string | null;
  revokeReason: string | null;
  metadata: Record<string, unknown> | null;
  note: string | null;
  createdBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface LicenseDetail extends SanitizedLicense {
  entitlements: EffectiveEntitlement[];
}

export interface LicenseHistoryRecord {
  id: string;
  licenseId: string;
  action: string;
  oldState: Record<string, unknown> | null;
  newState: Record<string, unknown> | null;
  actorUserId: string | null;
  reason: string | null;
  createdAt: string;
}

export interface OfflineCertJsonResponse {
  pem: string;
  payload: Record<string, unknown>;
  kid: string;
}

export interface MachineRecord {
  id: string;
  licenseId: string;
  productId: string;
  policyId: string;
  fingerprintHash: string;
  name: string | null;
  platform: string | null;
  osInfo: string | null;
  ipAddress: string | null;
  cores: number | null;
  memoryBytes: number | null;
  diskBytes: number | null;
  isVm: boolean;
  conditions: Record<string, unknown> | null;
  meta: Record<string, unknown> | null;
  status: MachineStatus;
  lastHeartbeatAt: string | null;
  heartbeatDeadAt: string | null;
  activatedAt: string;
  lastSeenAt: string;
  deactivatedAt: string | null;
}

export interface SanitizedLease {
  id: string;
  licenseId: string;
  machineId: string | null;
  productId: string;
  userId: string | null;
  instanceId: string | null;
  sessionType: LeaseSessionType;
  clientIp: string | null;
  clientVersion: string | null;
  lastSeq: number;
  epochAtIssue: number;
  isBorrowed: boolean;
  status: LeaseStatus;
  issuedAt: string;
  expiresAt: string;
  lastHeartbeatAt: string;
  deadAt: string | null;
  revokedAt: string | null;
  revokeReason: string | null;
}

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

export interface AdminSessionRecord {
  id: string;
  userId: string;
  tokenVersion: number;
  clientIp: string | null;
  userAgent: string | null;
  totpVerified: boolean;
  issuedAt: string;
  expiresAt: string;
  lastActivityAt: string;
  revokedAt: string | null;
}

export interface SessionsOverviewData {
  liveTls: LiveTlsConnectionSnapshot[];
  leases: SanitizedLease[];
  leasesMeta: PaginationMeta;
  adminSessions: AdminSessionRecord[];
}

export interface UserStatsOverview {
  totalUsers: number;
  activeUsers: number;
  suspendedUsers: number;
  bannedUsers: number;
  totpEnabledUsers: number;
  expiringLicenses30d: number;
}

export interface FilePublicDto {
  id: string;
  productId: string;
  fileid: string;
  filename: string;
  mimeType: string;
  description: string | null;
  version: string | null;
  fileSize: number;
  sha256Hash: string;
  requiredEntitlement: string | null;
  allowedRoles: UserRole[];
  isActive: boolean;
  downloadCount: number;
  uploadedBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface FileStatsOverview {
  totalActiveFiles: number;
  totalStorageBytes: number;
  totalDownloads: number;
  completedDownloads: number;
  failedDownloads: number;
}

export interface DownloadLogDto {
  id: string;
  fileId: string;
  licenseId: string | null;
  userId: string | null;
  leaseId: string | null;
  clientIp: string | null;
  fileSize: number;
  bytesSent: number;
  status: DownloadStatus;
  errorMessage: string | null;
  startedAt: string;
  completedAt: string | null;
}

export interface RuntimeVariableDto {
  id: string;
  productId: string;
  scope: VariableScope;
  scopeId: string;
  varKey: string;
  value: string;
  isSecret: boolean;
  requiredEntitlement: string | null;
  updatedBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface BlacklistRecord {
  id: string;
  productId: string | null;
  type: BlacklistType;
  value: string;
  valueHash: string;
  reason: string | null;
  expiresAt: string | null;
  createdBy: string | null;
  createdAt: string;
}

export interface AnomalyAlertRecord {
  id: string;
  productId: string | null;
  licenseId: string | null;
  rule: AnomalyRule;
  severity: Severity;
  actionTaken: AnomalyAction;
  clientIp: string | null;
  details: Record<string, unknown> | null;
  resolvedAt: string | null;
  resolvedBy: string | null;
  createdAt: string;
}

export interface ApiKeyPublicDto {
  id: string;
  publicId: string;
  environment: 'live' | 'test';
  name: string;
  scopes: string[];
  productIds: string[] | null;
  allowedIps: string[] | null;
  createdBy: string | null;
  expiresAt: string | null;
  lastUsedAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export interface SigningKeyPublicDto {
  id: string;
  kid: string;
  algorithm: 'ed25519';
  publicKeyB64Url: string;
  status: SigningKeyStatus;
  revokeReason: string | null;
  notBefore: string | null;
  expiresAt: string | null;
  createdAt: string;
}

export interface Ed25519Jwk {
  kty: 'OKP';
  crv: 'Ed25519';
  use: 'sig';
  alg: 'EdDSA' | 'Ed25519';
  kid: string;
  x: string;
  status?: 'active' | 'retiring';
  not_before?: string | null;
  expires_at?: string | null;
}

export interface JwksDocument {
  keys: Ed25519Jwk[];
}

export interface WebhookPublicDto {
  id: string;
  productId: string | null;
  name: string;
  mode: WebhookMode;
  url: string;
  hasPreviousSecret: boolean;
  secretRotateUntil: string | null;
  events: string[];
  isActive: boolean;
  failureCount: number;
  lastStatusCode: number | null;
  lastTriggeredAt: string | null;
  createdBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface WebhookDeliveryRecord {
  id: string;
  messageId: string;
  webhookId: string;
  eventType: string;
  payloadJson: string;
  status: WebhookDeliveryStatus;
  httpStatus: number | null;
  latencyMs: number | null;
  attempt: number;
  maxAttempts: number;
  nextRetryAt: string | null;
  errorMessage: string | null;
  responseSnippet: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface AuditLogRecord {
  id: string;
  sequence: number;
  timestamp: string;
  actorType: AuditActorType;
  actorId: string;
  action: string;
  resourceType: string;
  resourceId: string;
  productId: string | null;
  severity: Severity;
  clientIp: string | null;
  userAgent: string | null;
  metadata: Record<string, unknown> | null;
  prevHash: string;
  entryHash: string;
}

export interface AuditCheckpointRecord {
  id: string;
  upToSequence: number;
  headHash: string;
  kid: string;
  signature: string;
  createdAt: string;
}

export interface AuditChainVerifyResult {
  valid: boolean;
  checkedCount: number;
  headSequence: number;
  headHash: string;
  firstBrokenSequence: number | null;
  reason?: string;
  expectedHash?: string;
  actualHash?: string;
  checkpointsVerified: number;
}

export interface LatencySummary {
  count: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  meanMs: number;
}

export interface LruCacheStats {
  size: number;
  maxEntries: number;
  hits: number;
  misses: number;
  evictions: number;
  hitRate: number;
}

export interface DashboardOverviewData {
  totalProducts: number;
  totalLicenses: number;
  activeLicenses: number;
  revokedLicenses: number;
  expiringSoon30d: number;
  activeMachines: number;
  activeLeases: number;
  totalUsers: number;
  totalFiles: number;
  unresolvedAnomalies: number;
  validations24h: number;
  failedValidations24h: number;
  generatedAt: string;
  activeTlsConnections: number;
  httpLatency: LatencySummary;
  validationLatency: LatencySummary;
  maintenanceMode: boolean;
}

export type DashboardChartType = 'validations' | 'downloads' | 'security' | 'licenses';
export type DashboardChartRange = '24h' | '7d' | '30d';

export interface DashboardChartData {
  type: DashboardChartType;
  range: DashboardChartRange;
  buckets: Array<{
    bucket: string;
    total: number;
    success?: number;
    failed?: number;
  }>;
}

export interface SystemStatusData {
  status: 'healthy' | 'degraded';
  version: string;
  nodeVersion: string;
  uptimeSec: number;
  maintenanceMode: boolean;
  activeSigningKid: string | null;
  database: {
    dialect: 'sqlite';
    inMemory: boolean;
    dbBytes: number;
    walBytes: number;
    shmBytes: number;
    totalBytes: number;
  };
  disk: {
    totalBytes: number;
    freeBytes: number;
    availableBytes: number;
    usedBytes: number;
    usedPercent: number;
  } | null;
  memory: {
    rssBytes: number;
    heapUsedBytes: number;
    heapTotalBytes: number;
    externalBytes: number;
    systemTotalBytes: number;
    systemFreeBytes: number;
  };
  tls: {
    enabled: boolean;
    listening: boolean;
    port: number | null;
    activeConnections: number;
    certSubject: string | null;
    certValidTo: string | null;
    certDaysRemaining: number | null;
    certExpired: boolean | null;
    spkiSha256: string | null;
  };
  latency: {
    http: LatencySummary;
    validation: LatencySummary;
  };
  hotCache: {
    licenses: LruCacheStats;
    products: LruCacheStats;
    dashboard: LruCacheStats;
  };
  telemetryQueueDepth: number;
  realtimeSseClients: number;
  serverTime: string;
}

export interface SystemSettingRecord {
  settingKey: string;
  settingValue: string;
  settingType: SettingType;
  description: string | null;
  updatedBy: string | null;
  updatedAt: string;
}

export type SseEventName =
  | 'connected'
  | 'disconnected'
  | 'audit'
  | 'validation'
  | 'anomaly'
  | 'kill_switch'
  | 'blacklist'
  | 'session'
  | 'signing_key'
  | 'revocation';

export interface LiveEventItem {
  id: string;
  event: SseEventName;
  receivedAt: string;
  payload: Record<string, unknown>;
}

export const ALL_API_KEY_SCOPES = [
  'products:read',
  'products:write',
  'policies:read',
  'policies:write',
  'entitlements:read',
  'entitlements:write',
  'licenses:read',
  'licenses:write',
  'licenses:verify',
  'machines:read',
  'machines:write',
  'sessions:read',
  'sessions:write',
  'files:read',
  'files:write',
  'variables:read',
  'variables:write',
  'blacklists:read',
  'blacklists:write',
  'anomalies:read',
  'anomalies:write',
  'webhooks:read',
  'webhooks:write',
  'audit:read',
  'dashboard:read',
  'realtime:read',
  'admin:full',
] as const;

export type ApiKeyScope = (typeof ALL_API_KEY_SCOPES)[number];
