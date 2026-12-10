import { CoreError } from '../errors.js';

export type SortDirection = 'ASC' | 'DESC';

export interface PaginationParams {
  page?: number;
  limit?: number;
}

export interface NormalizedPagination {
  page: number;
  limit: number;
  offset: number;
}

export const MAX_PAGINATION_PAGE = 1_000_000;

export function normalizePagination(
  input?: PaginationParams,
  options?: { defaultLimit?: number; maxLimit?: number },
): NormalizedPagination {
  const defaultLimit = options?.defaultLimit ?? 25;
  const maxLimit = options?.maxLimit ?? 200;

  const rawPage = input?.page ?? 1;
  const rawLimit = input?.limit ?? defaultLimit;

  const page =
    Number.isFinite(rawPage) && rawPage >= 1
      ? Math.min(Math.floor(rawPage), MAX_PAGINATION_PAGE)
      : 1;
  const clampedLimit =
    Number.isFinite(rawLimit) && rawLimit >= 1
      ? Math.min(Math.floor(rawLimit), maxLimit)
      : defaultLimit;

  return {
    page,
    limit: clampedLimit,
    offset: (page - 1) * clampedLimit,
  };
}

/**
 * Maps user-supplied sort key + direction exclusively through an Object.freeze() allowlist.
 * Uses Object.prototype.hasOwnProperty.call() to defeat prototype pollution (__proto__/constructor).
 */
export function resolveOrderBy<T extends Readonly<Record<string, string>>>(
  allowlist: T,
  requestedSort: string | undefined,
  requestedOrder: string | undefined,
  defaultKey: keyof T & string,
  defaultOrder: SortDirection = 'DESC',
  strict = true,
): { sql: string; column: string; direction: SortDirection } {
  let column: string;
  if (requestedSort === undefined || requestedSort.trim() === '') {
    column = allowlist[defaultKey];
  } else {
    const trimmed = requestedSort.trim();
    if (Object.prototype.hasOwnProperty.call(allowlist, trimmed)) {
      column = allowlist[trimmed];
    } else if (strict) {
      throw new CoreError(
        'VALIDATION_ERROR',
        `Invalid sort column "${trimmed}"`,
        400,
        { allowed: Object.keys(allowlist) },
      );
    } else {
      column = allowlist[defaultKey];
    }
  }

  let direction: SortDirection = defaultOrder;
  if (requestedOrder !== undefined && requestedOrder.trim() !== '') {
    const upper = requestedOrder.trim().toUpperCase();
    if (upper === 'ASC' || upper === 'DESC') {
      direction = upper;
    } else if (strict) {
      throw new CoreError(
        'VALIDATION_ERROR',
        `Invalid sort direction "${requestedOrder}"; expected ASC or DESC`,
        400,
      );
    }
  }

  return {
    sql: `${column} ${direction}`,
    column,
    direction,
  };
}

/**
 * Iterates ONLY over Object.keys(allowlist) — NEVER over Object.keys(patch)!
 * Permanently eliminates dynamic column SQLi and mass-assignment vulnerabilities.
 */
export function buildAllowlistedUpdate<T extends Readonly<Record<string, string>>>(
  allowlist: T,
  patch: Partial<Record<keyof T, unknown>>,
): { setClauses: string[]; values: unknown[] } {
  const setClauses: string[] = [];
  const values: unknown[] = [];

  for (const key of Object.keys(allowlist) as Array<keyof T & string>) {
    if (!Object.prototype.hasOwnProperty.call(patch, key)) continue;
    const val = patch[key];
    if (val === undefined) continue;
    setClauses.push(`${allowlist[key]} = ?`);
    values.push(val);
  }

  return { setClauses, values };
}

export const PRODUCT_SORT_COLUMNS = Object.freeze({
  id: 'id',
  slug: 'slug',
  name: 'name',
  status: 'status',
  createdAt: 'created_at',
  created_at: 'created_at',
  updatedAt: 'updated_at',
  updated_at: 'updated_at',
});

export const PRODUCT_UPDATE_COLUMNS = Object.freeze({
  name: 'name',
  description: 'description',
  signingKid: 'signing_kid',
  minClientVersion: 'min_client_version',
  latestClientVersion: 'latest_client_version',
  blockedVersionsJson: 'blocked_versions_json',
  updateUrl: 'update_url',
  allowedBinaryHashesJson: 'allowed_binary_hashes_json',
  enforceBinaryHash: 'enforce_binary_hash',
  killSwitchEnabled: 'kill_switch_enabled',
  killSwitchMessage: 'kill_switch_message',
  enumerationProtection: 'enumeration_protection',
  status: 'status',
});

export const POLICY_SORT_COLUMNS = Object.freeze({
  id: 'id',
  name: 'name',
  model: 'model',
  createdAt: 'created_at',
  created_at: 'created_at',
  updatedAt: 'updated_at',
  updated_at: 'updated_at',
});

export const POLICY_UPDATE_COLUMNS = Object.freeze({
  name: 'name',
  durationSeconds: 'duration_seconds',
  expirationBasis: 'expiration_basis',
  maxMachines: 'max_machines',
  maxProcesses: 'max_processes',
  maxCores: 'max_cores',
  maxMemoryBytes: 'max_memory_bytes',
  maxDiskBytes: 'max_disk_bytes',
  maxUses: 'max_uses',
  leaseTtlSeconds: 'lease_ttl_seconds',
  heartbeatIntervalSeconds: 'heartbeat_interval_seconds',
  cullStrategy: 'cull_strategy',
  resurrectionStrategy: 'resurrection_strategy',
  overageStrategy: 'overage_strategy',
  leasingStrategy: 'leasing_strategy',
  hwidMatchingStrategy: 'hwid_matching_strategy',
  hwidUniquenessStrategy: 'hwid_uniqueness_strategy',
  allowOffline: 'allow_offline',
  offlineCertTtlSeconds: 'offline_cert_ttl_seconds',
  offlineResponseTtlSeconds: 'offline_response_ttl_seconds',
  allowBorrow: 'allow_borrow',
  maxBorrowSeconds: 'max_borrow_seconds',
  blockVms: 'block_vms',
  protected: 'protected',
  maxHwidResets: 'max_hwid_resets',
  hwidResetCooldownHours: 'hwid_reset_cooldown_hours',
  rateLimitRpm: 'rate_limit_rpm',
  gracePeriodSeconds: 'grace_period_seconds',
});

export const USER_SORT_COLUMNS = Object.freeze({
  id: 'id',
  username: 'username',
  email: 'email',
  role: 'role',
  status: 'status',
  lastLoginAt: 'last_login_at',
  last_login_at: 'last_login_at',
  createdAt: 'created_at',
  created_at: 'created_at',
});

export const USER_UPDATE_COLUMNS = Object.freeze({
  username: 'username',
  email: 'email',
  role: 'role',
  status: 'status',
  banReason: 'ban_reason',
});

export const LICENSE_SORT_COLUMNS = Object.freeze({
  id: 'id',
  keyPrefix: 'key_prefix',
  key_prefix: 'key_prefix',
  status: 'status',
  uses: 'uses',
  expiresAt: 'expires_at',
  expires_at: 'expires_at',
  createdAt: 'created_at',
  created_at: 'created_at',
  updatedAt: 'updated_at',
  updated_at: 'updated_at',
});

export const LICENSE_UPDATE_COLUMNS = Object.freeze({
  policyId: 'policy_id',
  userId: 'user_id',
  protected: 'protected',
  maxMachinesOverride: 'max_machines_override',
  maxUsesOverride: 'max_uses_override',
  startsAt: 'starts_at',
  expiresAt: 'expires_at',
  metadataJson: 'metadata_json',
  note: 'note',
});

export const MACHINE_SORT_COLUMNS = Object.freeze({
  id: 'id',
  name: 'name',
  platform: 'platform',
  status: 'status',
  activatedAt: 'activated_at',
  activated_at: 'activated_at',
  lastHeartbeatAt: 'last_heartbeat_at',
  last_heartbeat_at: 'last_heartbeat_at',
  lastSeenAt: 'last_seen_at',
  last_seen_at: 'last_seen_at',
});

export const LEASE_SORT_COLUMNS = Object.freeze({
  id: 'id',
  sessionType: 'session_type',
  session_type: 'session_type',
  status: 'status',
  issuedAt: 'issued_at',
  issued_at: 'issued_at',
  expiresAt: 'expires_at',
  expires_at: 'expires_at',
  lastHeartbeatAt: 'last_heartbeat_at',
  last_heartbeat_at: 'last_heartbeat_at',
});

export const API_KEY_SORT_COLUMNS = Object.freeze({
  id: 'id',
  publicId: 'public_id',
  public_id: 'public_id',
  name: 'name',
  environment: 'environment',
  lastUsedAt: 'last_used_at',
  last_used_at: 'last_used_at',
  expiresAt: 'expires_at',
  expires_at: 'expires_at',
  createdAt: 'created_at',
  created_at: 'created_at',
});

export const API_KEY_UPDATE_COLUMNS = Object.freeze({
  name: 'name',
  scopesJson: 'scopes_json',
  productIdsJson: 'product_ids_json',
  allowedIpsJson: 'allowed_ips_json',
  expiresAt: 'expires_at',
});

export const FILE_SORT_COLUMNS = Object.freeze({
  id: 'id',
  fileid: 'fileid',
  filename: 'filename',
  version: 'version',
  fileSize: 'file_size',
  file_size: 'file_size',
  downloadCount: 'download_count',
  download_count: 'download_count',
  isActive: 'is_active',
  is_active: 'is_active',
  createdAt: 'created_at',
  created_at: 'created_at',
  updatedAt: 'updated_at',
  updated_at: 'updated_at',
});

export const FILE_UPDATE_COLUMNS = Object.freeze({
  filename: 'filename',
  description: 'description',
  version: 'version',
  requiredEntitlement: 'required_entitlement',
  mimeType: 'mime_type',
});

export const DOWNLOAD_LOG_SORT_COLUMNS = Object.freeze({
  id: 'id',
  status: 'status',
  fileSize: 'file_size',
  file_size: 'file_size',
  bytesSent: 'bytes_sent',
  bytes_sent: 'bytes_sent',
  startedAt: 'started_at',
  started_at: 'started_at',
  completedAt: 'completed_at',
  completed_at: 'completed_at',
});

export const VARIABLE_SORT_COLUMNS = Object.freeze({
  id: 'id',
  scope: 'scope',
  varKey: 'var_key',
  var_key: 'var_key',
  isSecret: 'is_secret',
  is_secret: 'is_secret',
  createdAt: 'created_at',
  created_at: 'created_at',
  updatedAt: 'updated_at',
  updated_at: 'updated_at',
});

export const VARIABLE_UPDATE_COLUMNS = Object.freeze({
  varValueEnc: 'var_value_enc',
  isSecret: 'is_secret',
  requiredEntitlement: 'required_entitlement',
});

export const BLACKLIST_SORT_COLUMNS = Object.freeze({
  id: 'id',
  type: 'type',
  value: 'value',
  expiresAt: 'expires_at',
  expires_at: 'expires_at',
  createdAt: 'created_at',
  created_at: 'created_at',
});

export const ANOMALY_SORT_COLUMNS = Object.freeze({
  id: 'id',
  rule: 'rule',
  severity: 'severity',
  actionTaken: 'action_taken',
  action_taken: 'action_taken',
  resolvedAt: 'resolved_at',
  resolved_at: 'resolved_at',
  createdAt: 'created_at',
  created_at: 'created_at',
});

export const WEBHOOK_SORT_COLUMNS = Object.freeze({
  id: 'id',
  name: 'name',
  mode: 'mode',
  isActive: 'is_active',
  is_active: 'is_active',
  failureCount: 'failure_count',
  failure_count: 'failure_count',
  lastTriggeredAt: 'last_triggered_at',
  last_triggered_at: 'last_triggered_at',
  createdAt: 'created_at',
  created_at: 'created_at',
});

export const WEBHOOK_UPDATE_COLUMNS = Object.freeze({
  name: 'name',
  url: 'url',
  eventsJson: 'events_json',
  headersEnc: 'headers_enc',
  isActive: 'is_active',
});

export const WEBHOOK_DELIVERY_SORT_COLUMNS = Object.freeze({
  id: 'id',
  status: 'status',
  attempt: 'attempt',
  httpStatus: 'http_status',
  http_status: 'http_status',
  latencyMs: 'latency_ms',
  latency_ms: 'latency_ms',
  createdAt: 'created_at',
  created_at: 'created_at',
});

export const AUDIT_LOG_SORT_COLUMNS = Object.freeze({
  sequence: 'sequence',
  timestamp: 'timestamp',
  action: 'action',
  severity: 'severity',
  actorType: 'actor_type',
  actor_type: 'actor_type',
  resourceType: 'resource_type',
  resource_type: 'resource_type',
});

export const LICENSE_HISTORY_SORT_COLUMNS = Object.freeze({
  id: 'id',
  action: 'action',
  createdAt: 'created_at',
  created_at: 'created_at',
});

export const VALIDATION_LOG_SORT_COLUMNS = Object.freeze({
  id: 'id',
  code: 'code',
  valid: 'valid',
  latencyMs: 'latency_ms',
  latency_ms: 'latency_ms',
  createdAt: 'created_at',
  created_at: 'created_at',
});
