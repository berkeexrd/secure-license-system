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

export type UserRole =
  | 'super_admin'
  | 'admin'
  | 'reseller'
  | 'support'
  | 'auditor'
  | 'user';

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

export type HwidComponentType =
  | 'cpu_id'
  | 'motherboard'
  | 'disk'
  | 'os_machine_id'
  | 'mac'
  | 'custom';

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

export type WebhookDeliveryStatus =
  | 'pending'
  | 'delivered'
  | 'retrying'
  | 'dead_letter'
  | 'failed';

export type AuditActorType = 'admin' | 'api_key' | 'client' | 'system';

export type SettingType = 'string' | 'number' | 'boolean' | 'json';

export type EpochScope =
  | 'system'
  | 'blacklist'
  | `product:${string}`
  | `license:${string}`;

export interface PaginatedResult<T> {
  items: T[];
  meta: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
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
}

export interface PolicyEntitlementRecord {
  policyId: string;
  entitlementId: string;
  slug: string;
  name: string;
  defaultDurationSeconds: number | null;
  defaultMaxUses: number | null;
}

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

export interface LicenseRecord {
  id: string;
  productId: string;
  policyId: string;
  userId: string | null;
  batchId: string | null;
  keyPrefix: string;
  keyLast4: string;
  keyHash: string;
  pepperVersion: number;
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

export interface EffectiveEntitlement {
  entitlementId: string;
  slug: string;
  name: string;
  expiresAt: string | null;
  maxUses: number | null;
  uses: number;
  active: boolean;
}

export interface MachineComponentInput {
  type: HwidComponentType;
  value?: string;
  hash?: string;
}

export interface NormalizedMachineComponentInput {
  type: HwidComponentType;
  value: string;
}

export interface MachineComponentRecord {
  id: string;
  machineId: string;
  licenseId: string;
  productId: string;
  policyId: string;
  componentType: HwidComponentType;
  componentHash: string;
  createdAt: string;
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

export interface LeaseRecord {
  id: string;
  tokenHash: string;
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

export interface ValidationLogInput {
  productId: string | null;
  licenseId: string | null;
  keyPrefix: string | null;
  endpoint: string;
  code: string;
  valid: boolean;
  clientIp: string | null;
  fingerprintHash: string | null;
  clientVersion: string | null;
  latencyMs: number;
  createdAt?: string;
}

export interface SystemSettingRecord {
  settingKey: string;
  settingValue: string;
  settingType: SettingType;
  description: string | null;
  updatedBy: string | null;
  updatedAt: string;
}
