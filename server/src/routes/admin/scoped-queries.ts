import {
  ANOMALY_SORT_COLUMNS,
  type AnomalyAction,
  type AnomalyAlertRecord,
  type AnomalyRule,
  AUDIT_LOG_SORT_COLUMNS,
  type AuditActorType,
  type AuditLogRecord,
  BLACKLIST_SORT_COLUMNS,
  type BlacklistRecord,
  type BlacklistType,
  type CullStrategy,
  type EnumerationProtection,
  type ExpirationBasis,
  FILE_SORT_COLUMNS,
  type FilePublicDto,
  type HwidMatchingStrategy,
  type HwidUniquenessStrategy,
  LEASE_SORT_COLUMNS,
  type LeaseSessionType,
  type LeaseStatus,
  type LeasingStrategy,
  LICENSE_SORT_COLUMNS,
  type LicenseStatus,
  type LicensingModel,
  MACHINE_SORT_COLUMNS,
  type MachineRecord,
  type MachineStatus,
  normalizePagination,
  nowIso,
  type OverageStrategy,
  type PaginatedResult,
  parseWebhookEventsJson,
  POLICY_SORT_COLUMNS,
  type PolicyRecord,
  PRODUCT_SORT_COLUMNS,
  type ProductRecord,
  type ProductStatus,
  resolveOrderBy,
  type ResurrectionStrategy,
  type RuntimeVariableDto,
  type Severity,
  type UserRole,
  VARIABLE_SORT_COLUMNS,
  type VariableScope,
  WEBHOOK_SORT_COLUMNS,
  type WebhookMode,
  type WebhookPublicDto,
} from '@sls/core';
import type { ServerContext } from '../../types.js';
import type { SanitizedLease, SanitizedLicense } from './helpers.js';

const SECRET_MASK = '••••••••';

function buildInPlaceholders(values: readonly string[]): string {
  return values.map(() => '?').join(', ');
}

function emptyPage<T>(page: number, limit: number): PaginatedResult<T> {
  return {
    items: [],
    meta: { page, limit, total: 0, totalPages: 1 },
  };
}

// 1. Products (scoped by id IN (...))
interface ScopedProductRow {
  id: string;
  slug: string;
  name: string;
  description: string | null;
  key_prefix: string;
  signing_kid: string | null;
  min_client_version: string | null;
  latest_client_version: string | null;
  blocked_versions_json: string | null;
  update_url: string | null;
  allowed_binary_hashes_json: string | null;
  enforce_binary_hash: number;
  kill_switch_enabled: number;
  kill_switch_message: string | null;
  enumeration_protection: EnumerationProtection;
  status: ProductStatus;
  created_at: string;
  updated_at: string;
}

export function listScopedProducts(
  ctx: ServerContext,
  allowedProductIds: readonly string[],
  filters: {
    status?: ProductStatus;
    search?: string;
    sort?: string;
    order?: string;
    page?: number;
    limit?: number;
  },
): PaginatedResult<ProductRecord> {
  const { page, limit, offset } = normalizePagination(filters);
  const { sql: orderBySql } = resolveOrderBy(
    PRODUCT_SORT_COLUMNS,
    filters.sort,
    filters.order,
    'createdAt',
    'DESC',
    true,
  );
  if (allowedProductIds.length === 0) return emptyPage(page, limit);

  const where: string[] = [`id IN (${buildInPlaceholders(allowedProductIds)})`];
  const params: unknown[] = [...allowedProductIds];

  if (filters.status) {
    where.push('status = ?');
    params.push(filters.status);
  }
  if (filters.search) {
    where.push('(name LIKE ? OR slug LIKE ?)');
    const pat = `%${filters.search}%`;
    params.push(pat, pat);
  }

  const whereClause = `WHERE ${where.join(' AND ')}`;
  const totalRow = ctx.core.db
    .prepare(`SELECT COUNT(*) AS cnt FROM products ${whereClause}`)
    .get(...params) as { cnt: number };

  const rows = ctx.core.db
    .prepare(
      `SELECT id, slug, name, description, key_prefix, signing_kid,
              min_client_version, latest_client_version, blocked_versions_json,
              update_url, allowed_binary_hashes_json, enforce_binary_hash,
              kill_switch_enabled, kill_switch_message, enumeration_protection,
              status, created_at, updated_at
       FROM products ${whereClause}
       ORDER BY ${orderBySql}
       LIMIT ? OFFSET ?`,
    )
    .all(...params, limit, offset) as ScopedProductRow[];

  return {
    items: rows.map((row) => ({
      id: row.id,
      slug: row.slug,
      name: row.name,
      description: row.description,
      keyPrefix: row.key_prefix,
      signingKid: row.signing_kid,
      minClientVersion: row.min_client_version,
      latestClientVersion: row.latest_client_version,
      blockedVersions: row.blocked_versions_json
        ? (JSON.parse(row.blocked_versions_json) as string[])
        : [],
      updateUrl: row.update_url,
      allowedBinaryHashes: row.allowed_binary_hashes_json
        ? (JSON.parse(row.allowed_binary_hashes_json) as string[])
        : [],
      enforceBinaryHash: row.enforce_binary_hash === 1,
      killSwitchEnabled: row.kill_switch_enabled === 1,
      killSwitchMessage: row.kill_switch_message,
      enumerationProtection: row.enumeration_protection,
      status: row.status,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    })),
    meta: {
      page,
      limit,
      total: totalRow.cnt,
      totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
    },
  };
}

// 2. Policies (scoped by product_id IN (...))
interface ScopedPolicyRow {
  id: string;
  product_id: string;
  name: string;
  model: LicensingModel;
  duration_seconds: number | null;
  expiration_basis: ExpirationBasis;
  max_machines: number | null;
  max_processes: number | null;
  max_cores: number | null;
  max_memory_bytes: number | null;
  max_disk_bytes: number | null;
  max_uses: number | null;
  lease_ttl_seconds: number;
  heartbeat_interval_seconds: number;
  cull_strategy: CullStrategy;
  resurrection_strategy: ResurrectionStrategy;
  overage_strategy: OverageStrategy;
  leasing_strategy: LeasingStrategy;
  hwid_matching_strategy: HwidMatchingStrategy;
  hwid_uniqueness_strategy: HwidUniquenessStrategy;
  allow_offline: number;
  offline_cert_ttl_seconds: number;
  offline_response_ttl_seconds: number;
  allow_borrow: number;
  max_borrow_seconds: number;
  block_vms: number;
  protected: number;
  max_hwid_resets: number | null;
  hwid_reset_cooldown_hours: number;
  rate_limit_rpm: number | null;
  grace_period_seconds: number;
  created_at: string;
  updated_at: string;
}

export function listScopedPolicies(
  ctx: ServerContext,
  allowedProductIds: readonly string[],
  filters: {
    model?: LicensingModel;
    sort?: string;
    order?: string;
    page?: number;
    limit?: number;
  },
): PaginatedResult<PolicyRecord> {
  const { page, limit, offset } = normalizePagination(filters);
  const { sql: orderBySql } = resolveOrderBy(
    POLICY_SORT_COLUMNS,
    filters.sort,
    filters.order,
    'createdAt',
    'DESC',
    true,
  );
  if (allowedProductIds.length === 0) return emptyPage(page, limit);

  const where: string[] = [`product_id IN (${buildInPlaceholders(allowedProductIds)})`];
  const params: unknown[] = [...allowedProductIds];

  if (filters.model) {
    where.push('model = ?');
    params.push(filters.model);
  }

  const whereClause = `WHERE ${where.join(' AND ')}`;
  const totalRow = ctx.core.db
    .prepare(`SELECT COUNT(*) AS cnt FROM policies ${whereClause}`)
    .get(...params) as { cnt: number };

  const rows = ctx.core.db
    .prepare(
      `SELECT id, product_id, name, model, duration_seconds, expiration_basis,
              max_machines, max_processes, max_cores, max_memory_bytes, max_disk_bytes, max_uses,
              lease_ttl_seconds, heartbeat_interval_seconds, cull_strategy, resurrection_strategy,
              overage_strategy, leasing_strategy, hwid_matching_strategy, hwid_uniqueness_strategy,
              allow_offline, offline_cert_ttl_seconds, offline_response_ttl_seconds,
              allow_borrow, max_borrow_seconds, block_vms, protected,
              max_hwid_resets, hwid_reset_cooldown_hours, rate_limit_rpm, grace_period_seconds,
              created_at, updated_at
       FROM policies ${whereClause}
       ORDER BY ${orderBySql}
       LIMIT ? OFFSET ?`,
    )
    .all(...params, limit, offset) as ScopedPolicyRow[];

  return {
    items: rows.map((row) => ({
      id: row.id,
      productId: row.product_id,
      name: row.name,
      model: row.model,
      durationSeconds: row.duration_seconds,
      expirationBasis: row.expiration_basis,
      maxMachines: row.max_machines,
      maxProcesses: row.max_processes,
      maxCores: row.max_cores,
      maxMemoryBytes: row.max_memory_bytes,
      maxDiskBytes: row.max_disk_bytes,
      maxUses: row.max_uses,
      leaseTtlSeconds: row.lease_ttl_seconds,
      heartbeatIntervalSeconds: row.heartbeat_interval_seconds,
      cullStrategy: row.cull_strategy,
      resurrectionStrategy: row.resurrection_strategy,
      overageStrategy: row.overage_strategy,
      leasingStrategy: row.leasing_strategy,
      hwidMatchingStrategy: row.hwid_matching_strategy,
      hwidUniquenessStrategy: row.hwid_uniqueness_strategy,
      allowOffline: row.allow_offline === 1,
      offlineCertTtlSeconds: row.offline_cert_ttl_seconds,
      offlineResponseTtlSeconds: row.offline_response_ttl_seconds,
      allowBorrow: row.allow_borrow === 1,
      maxBorrowSeconds: row.max_borrow_seconds,
      blockVms: row.block_vms === 1,
      protected: row.protected === 1,
      maxHwidResets: row.max_hwid_resets,
      hwidResetCooldownHours: row.hwid_reset_cooldown_hours,
      rateLimitRpm: row.rate_limit_rpm,
      gracePeriodSeconds: row.grace_period_seconds,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    })),
    meta: {
      page,
      limit,
      total: totalRow.cnt,
      totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
    },
  };
}

// 3. Licenses (scoped by product_id IN (...); NEVER selects key_hash or pepper_version)
interface ScopedLicenseRow {
  id: string;
  product_id: string;
  policy_id: string;
  user_id: string | null;
  batch_id: string | null;
  key_prefix: string;
  key_last4: string;
  status: LicenseStatus;
  protected: number | null;
  max_machines_override: number | null;
  max_uses_override: number | null;
  uses: number;
  hwid_resets_used: number;
  last_hwid_reset_at: string | null;
  refresh_seq: number;
  starts_at: string | null;
  expires_at: string | null;
  frozen_at: string | null;
  frozen_remaining_sec: number | null;
  first_validated_at: string | null;
  first_activated_at: string | null;
  revoked_at: string | null;
  revoke_reason: string | null;
  metadata_json: string | null;
  note: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export function listScopedLicenses(
  ctx: ServerContext,
  allowedProductIds: readonly string[],
  filters: {
    policyId?: string;
    userId?: string;
    batchId?: string;
    status?: LicenseStatus;
    search?: string;
    sort?: string;
    order?: string;
    page?: number;
    limit?: number;
  },
): PaginatedResult<SanitizedLicense> {
  const { page, limit, offset } = normalizePagination(filters);
  const { sql: orderBySql } = resolveOrderBy(
    LICENSE_SORT_COLUMNS,
    filters.sort,
    filters.order,
    'createdAt',
    'DESC',
    true,
  );
  if (allowedProductIds.length === 0) return emptyPage(page, limit);

  const where: string[] = [`product_id IN (${buildInPlaceholders(allowedProductIds)})`];
  const params: unknown[] = [...allowedProductIds];

  if (filters.policyId) {
    where.push('policy_id = ?');
    params.push(filters.policyId);
  }
  if (filters.userId) {
    where.push('user_id = ?');
    params.push(filters.userId);
  }
  if (filters.batchId) {
    where.push('batch_id = ?');
    params.push(filters.batchId);
  }
  if (filters.status) {
    where.push('status = ?');
    params.push(filters.status);
  }
  if (filters.search) {
    where.push('(key_prefix LIKE ? OR key_last4 LIKE ? OR note LIKE ?)');
    const pat = `%${filters.search}%`;
    params.push(pat, pat, pat);
  }

  const whereClause = `WHERE ${where.join(' AND ')}`;
  const totalRow = ctx.core.db
    .prepare(`SELECT COUNT(*) AS cnt FROM licenses ${whereClause}`)
    .get(...params) as { cnt: number };

  const rows = ctx.core.db
    .prepare(
      `SELECT id, product_id, policy_id, user_id, batch_id, key_prefix, key_last4,
              status, protected, max_machines_override, max_uses_override, uses,
              hwid_resets_used, last_hwid_reset_at, refresh_seq, starts_at, expires_at,
              frozen_at, frozen_remaining_sec, first_validated_at, first_activated_at,
              revoked_at, revoke_reason, metadata_json, note, created_by, created_at, updated_at
       FROM licenses ${whereClause}
       ORDER BY ${orderBySql}
       LIMIT ? OFFSET ?`,
    )
    .all(...params, limit, offset) as ScopedLicenseRow[];

  return {
    items: rows.map((row) => ({
      id: row.id,
      productId: row.product_id,
      policyId: row.policy_id,
      userId: row.user_id,
      batchId: row.batch_id,
      keyPrefix: row.key_prefix,
      keyLast4: row.key_last4,
      keyMasked: `${row.key_prefix}-••••-••••-••••-••${row.key_last4}`,
      status: row.status,
      protected: row.protected === null ? null : row.protected === 1,
      maxMachinesOverride: row.max_machines_override,
      maxUsesOverride: row.max_uses_override,
      uses: row.uses,
      hwidResetsUsed: row.hwid_resets_used,
      lastHwidResetAt: row.last_hwid_reset_at,
      refreshSeq: row.refresh_seq,
      startsAt: row.starts_at,
      expiresAt: row.expires_at,
      frozenAt: row.frozen_at,
      frozenRemainingSec: row.frozen_remaining_sec,
      firstValidatedAt: row.first_validated_at,
      firstActivatedAt: row.first_activated_at,
      revokedAt: row.revoked_at,
      revokeReason: row.revoke_reason,
      metadata: row.metadata_json
        ? (JSON.parse(row.metadata_json) as Record<string, unknown>)
        : null,
      note: row.note,
      createdBy: row.created_by,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    })),
    meta: {
      page,
      limit,
      total: totalRow.cnt,
      totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
    },
  };
}

// 4. Machines (scoped by product_id IN (...))
interface ScopedMachineRow {
  id: string;
  license_id: string;
  product_id: string;
  policy_id: string;
  fingerprint_hash: string;
  name: string | null;
  platform: string | null;
  os_info: string | null;
  ip_address: string | null;
  cores: number | null;
  memory_bytes: number | null;
  disk_bytes: number | null;
  is_vm: number;
  conditions_json: string | null;
  meta_json: string | null;
  status: MachineStatus;
  last_heartbeat_at: string | null;
  heartbeat_dead_at: string | null;
  activated_at: string;
  last_seen_at: string;
  deactivated_at: string | null;
}

export function listScopedMachines(
  ctx: ServerContext,
  allowedProductIds: readonly string[],
  filters: {
    licenseId?: string;
    status?: MachineStatus;
    sort?: string;
    order?: string;
    page?: number;
    limit?: number;
  },
): PaginatedResult<MachineRecord> {
  const { page, limit, offset } = normalizePagination(filters);
  const { sql: orderBySql } = resolveOrderBy(
    MACHINE_SORT_COLUMNS,
    filters.sort,
    filters.order,
    'activatedAt',
    'DESC',
    true,
  );
  if (allowedProductIds.length === 0) return emptyPage(page, limit);

  const where: string[] = [`product_id IN (${buildInPlaceholders(allowedProductIds)})`];
  const params: unknown[] = [...allowedProductIds];

  if (filters.licenseId) {
    where.push('license_id = ?');
    params.push(filters.licenseId);
  }
  if (filters.status) {
    where.push('status = ?');
    params.push(filters.status);
  }

  const whereClause = `WHERE ${where.join(' AND ')}`;
  const totalRow = ctx.core.db
    .prepare(`SELECT COUNT(*) AS cnt FROM machines ${whereClause}`)
    .get(...params) as { cnt: number };

  const rows = ctx.core.db
    .prepare(
      `SELECT id, license_id, product_id, policy_id, fingerprint_hash, name, platform, os_info,
              ip_address, cores, memory_bytes, disk_bytes, is_vm, conditions_json, meta_json,
              status, last_heartbeat_at, heartbeat_dead_at, activated_at, last_seen_at, deactivated_at
       FROM machines ${whereClause}
       ORDER BY ${orderBySql}
       LIMIT ? OFFSET ?`,
    )
    .all(...params, limit, offset) as ScopedMachineRow[];

  return {
    items: rows.map((row) => ({
      id: row.id,
      licenseId: row.license_id,
      productId: row.product_id,
      policyId: row.policy_id,
      fingerprintHash: row.fingerprint_hash,
      name: row.name,
      platform: row.platform,
      osInfo: row.os_info,
      ipAddress: row.ip_address,
      cores: row.cores,
      memoryBytes: row.memory_bytes,
      diskBytes: row.disk_bytes,
      isVm: row.is_vm === 1,
      conditions: row.conditions_json
        ? (JSON.parse(row.conditions_json) as Record<string, unknown>)
        : null,
      meta: row.meta_json ? (JSON.parse(row.meta_json) as Record<string, unknown>) : null,
      status: row.status,
      lastHeartbeatAt: row.last_heartbeat_at,
      heartbeatDeadAt: row.heartbeat_dead_at,
      activatedAt: row.activated_at,
      lastSeenAt: row.last_seen_at,
      deactivatedAt: row.deactivated_at,
    })),
    meta: {
      page,
      limit,
      total: totalRow.cnt,
      totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
    },
  };
}

// 5. Leases (scoped by product_id IN (...); NEVER selects token_hash)
interface ScopedLeaseRow {
  id: string;
  license_id: string;
  machine_id: string | null;
  product_id: string;
  user_id: string | null;
  instance_id: string | null;
  session_type: LeaseSessionType;
  client_ip: string | null;
  client_version: string | null;
  last_seq: number;
  epoch_at_issue: number;
  is_borrowed: number;
  status: LeaseStatus;
  issued_at: string;
  expires_at: string;
  last_heartbeat_at: string;
  dead_at: string | null;
  revoked_at: string | null;
  revoke_reason: string | null;
}

export function listScopedLeases(
  ctx: ServerContext,
  allowedProductIds: readonly string[],
  filters: {
    licenseId?: string;
    userId?: string;
    status?: LeaseStatus;
    sessionType?: LeaseSessionType;
    sort?: string;
    order?: string;
    page?: number;
    limit?: number;
  },
): PaginatedResult<SanitizedLease> {
  const { page, limit, offset } = normalizePagination(filters);
  const { sql: orderBySql } = resolveOrderBy(
    LEASE_SORT_COLUMNS,
    filters.sort,
    filters.order,
    'issuedAt',
    'DESC',
    true,
  );
  if (allowedProductIds.length === 0) return emptyPage(page, limit);

  const where: string[] = [`product_id IN (${buildInPlaceholders(allowedProductIds)})`];
  const params: unknown[] = [...allowedProductIds];

  if (filters.licenseId) {
    where.push('license_id = ?');
    params.push(filters.licenseId);
  }
  if (filters.userId) {
    where.push('user_id = ?');
    params.push(filters.userId);
  }
  if (filters.status) {
    where.push('status = ?');
    params.push(filters.status);
  }
  if (filters.sessionType) {
    where.push('session_type = ?');
    params.push(filters.sessionType);
  }

  const whereClause = `WHERE ${where.join(' AND ')}`;
  const totalRow = ctx.core.db
    .prepare(`SELECT COUNT(*) AS cnt FROM leases ${whereClause}`)
    .get(...params) as { cnt: number };

  const rows = ctx.core.db
    .prepare(
      `SELECT id, license_id, machine_id, product_id, user_id, instance_id, session_type,
              client_ip, client_version, last_seq, epoch_at_issue, is_borrowed, status,
              issued_at, expires_at, last_heartbeat_at, dead_at, revoked_at, revoke_reason
       FROM leases ${whereClause}
       ORDER BY ${orderBySql}
       LIMIT ? OFFSET ?`,
    )
    .all(...params, limit, offset) as ScopedLeaseRow[];

  return {
    items: rows.map((row) => ({
      id: row.id,
      licenseId: row.license_id,
      machineId: row.machine_id,
      productId: row.product_id,
      userId: row.user_id,
      instanceId: row.instance_id,
      sessionType: row.session_type,
      clientIp: row.client_ip,
      clientVersion: row.client_version,
      lastSeq: row.last_seq,
      epochAtIssue: row.epoch_at_issue,
      isBorrowed: row.is_borrowed === 1,
      status: row.status,
      issuedAt: row.issued_at,
      expiresAt: row.expires_at,
      lastHeartbeatAt: row.last_heartbeat_at,
      deadAt: row.dead_at,
      revokedAt: row.revoked_at,
      revokeReason: row.revoke_reason,
    })),
    meta: {
      page,
      limit,
      total: totalRow.cnt,
      totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
    },
  };
}

// 6. Files (scoped by product_id IN (...); NEVER selects dek_wrapped/iv_hex/auth_tag_hex/storage_name)
interface ScopedFileRow {
  id: string;
  product_id: string;
  fileid: string;
  filename: string;
  mime_type: string;
  description: string | null;
  version: string | null;
  file_size: number;
  sha256_hash: string;
  required_entitlement: string | null;
  is_active: number;
  download_count: number;
  uploaded_by: string | null;
  created_at: string;
  updated_at: string;
}

export function listScopedFiles(
  ctx: ServerContext,
  allowedProductIds: readonly string[],
  filters: {
    includeInactive?: boolean;
    search?: string;
    sort?: string;
    order?: string;
    page?: number;
    limit?: number;
  },
): PaginatedResult<FilePublicDto> {
  const { page, limit, offset } = normalizePagination(filters);
  const { sql: orderBySql } = resolveOrderBy(
    FILE_SORT_COLUMNS,
    filters.sort,
    filters.order,
    'createdAt',
    'DESC',
    true,
  );
  if (allowedProductIds.length === 0) return emptyPage(page, limit);

  const where: string[] = [`product_id IN (${buildInPlaceholders(allowedProductIds)})`];
  const params: unknown[] = [...allowedProductIds];

  if (!filters.includeInactive) {
    where.push('is_active = 1');
  }
  if (filters.search) {
    where.push('(fileid LIKE ? OR filename LIKE ? OR description LIKE ?)');
    const pat = `%${filters.search}%`;
    params.push(pat, pat, pat);
  }

  const whereClause = `WHERE ${where.join(' AND ')}`;
  const totalRow = ctx.core.db
    .prepare(`SELECT COUNT(*) AS cnt FROM files ${whereClause}`)
    .get(...params) as { cnt: number };

  const rows = ctx.core.db
    .prepare(
      `SELECT id, product_id, fileid, filename, mime_type, description, version, file_size,
              sha256_hash, required_entitlement, is_active, download_count, uploaded_by,
              created_at, updated_at
       FROM files ${whereClause}
       ORDER BY ${orderBySql}
       LIMIT ? OFFSET ?`,
    )
    .all(...params, limit, offset) as ScopedFileRow[];

  const rolesByFileId = new Map<string, UserRole[]>();
  if (rows.length > 0) {
    const fileIds = rows.map((r) => r.id);
    const roleRows = ctx.core.db
      .prepare(
        `SELECT file_id, role FROM file_roles
         WHERE file_id IN (${buildInPlaceholders(fileIds)})
         ORDER BY role ASC`,
      )
      .all(...fileIds) as Array<{ file_id: string; role: UserRole }>;
    for (const rr of roleRows) {
      const list = rolesByFileId.get(rr.file_id) ?? [];
      list.push(rr.role);
      rolesByFileId.set(rr.file_id, list);
    }
  }

  return {
    items: rows.map((row) => ({
      id: row.id,
      productId: row.product_id,
      fileid: row.fileid,
      filename: row.filename,
      mimeType: row.mime_type,
      description: row.description,
      version: row.version,
      fileSize: row.file_size,
      sha256Hash: row.sha256_hash,
      requiredEntitlement: row.required_entitlement,
      allowedRoles: rolesByFileId.get(row.id) ?? [],
      isActive: row.is_active === 1,
      downloadCount: row.download_count,
      uploadedBy: row.uploaded_by,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    })),
    meta: {
      page,
      limit,
      total: totalRow.cnt,
      totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
    },
  };
}

// 7. Runtime Variables (scoped by product_id IN (...); masks is_secret = 1 without decrypting)
interface ScopedVariableRow {
  id: string;
  product_id: string;
  scope: VariableScope;
  scope_id: string;
  var_key: string;
  var_value_enc: string;
  is_secret: number;
  required_entitlement: string | null;
  updated_by: string | null;
  created_at: string;
  updated_at: string;
}

export function listScopedVariables(
  ctx: ServerContext,
  allowedProductIds: readonly string[],
  filters: {
    scope?: VariableScope;
    scopeId?: string;
    sort?: string;
    order?: string;
    page?: number;
    limit?: number;
  },
): PaginatedResult<RuntimeVariableDto> {
  const { page, limit, offset } = normalizePagination(filters);
  const { sql: orderBySql } = resolveOrderBy(
    VARIABLE_SORT_COLUMNS,
    filters.sort,
    filters.order,
    'varKey',
    'ASC',
    true,
  );
  if (allowedProductIds.length === 0) return emptyPage(page, limit);

  const where: string[] = [`product_id IN (${buildInPlaceholders(allowedProductIds)})`];
  const params: unknown[] = [...allowedProductIds];

  if (filters.scope) {
    where.push('scope = ?');
    params.push(filters.scope);
  }
  if (filters.scopeId) {
    where.push('scope_id = ?');
    params.push(filters.scopeId);
  }

  const whereClause = `WHERE ${where.join(' AND ')}`;
  const totalRow = ctx.core.db
    .prepare(`SELECT COUNT(*) AS cnt FROM runtime_variables ${whereClause}`)
    .get(...params) as { cnt: number };

  const rows = ctx.core.db
    .prepare(
      `SELECT id, product_id, scope, scope_id, var_key,
              CASE WHEN is_secret = 1 THEN '' ELSE var_value_enc END AS var_value_enc,
              is_secret, required_entitlement, updated_by, created_at, updated_at
       FROM runtime_variables ${whereClause}
       ORDER BY ${orderBySql}
       LIMIT ? OFFSET ?`,
    )
    .all(...params, limit, offset) as ScopedVariableRow[];

  return {
    items: rows.map((row) => {
      const isSecret = row.is_secret === 1;
      return {
        id: row.id,
        productId: row.product_id,
        scope: row.scope,
        scopeId: row.scope_id,
        varKey: row.var_key,
        value: isSecret ? SECRET_MASK : row.var_value_enc,
        isSecret,
        requiredEntitlement: row.required_entitlement,
        updatedBy: row.updated_by,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
      };
    }),
    meta: {
      page,
      limit,
      total: totalRow.cnt,
      totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
    },
  };
}

// 8. Blacklists (scoped by product_id IN (...); excludes global NULL rows)
interface ScopedBlacklistRow {
  id: string;
  product_id: string | null;
  type: BlacklistType;
  value: string;
  value_hash: string;
  reason: string | null;
  expires_at: string | null;
  created_by: string | null;
  created_at: string;
}

export function listScopedBlacklists(
  ctx: ServerContext,
  allowedProductIds: readonly string[],
  filters: {
    type?: BlacklistType;
    includeExpired?: boolean;
    sort?: string;
    order?: string;
    page?: number;
    limit?: number;
  },
): PaginatedResult<BlacklistRecord> {
  const { page, limit, offset } = normalizePagination(filters);
  const { sql: orderBySql } = resolveOrderBy(
    BLACKLIST_SORT_COLUMNS,
    filters.sort,
    filters.order,
    'createdAt',
    'DESC',
    true,
  );
  if (allowedProductIds.length === 0) return emptyPage(page, limit);

  const where: string[] = [`product_id IN (${buildInPlaceholders(allowedProductIds)})`];
  const params: unknown[] = [...allowedProductIds];

  if (filters.type) {
    where.push('type = ?');
    params.push(filters.type);
  }
  if (!filters.includeExpired) {
    where.push('(expires_at IS NULL OR expires_at > ?)');
    params.push(nowIso());
  }

  const whereClause = `WHERE ${where.join(' AND ')}`;
  const totalRow = ctx.core.db
    .prepare(`SELECT COUNT(*) AS cnt FROM blacklists ${whereClause}`)
    .get(...params) as { cnt: number };

  const rows = ctx.core.db
    .prepare(
      `SELECT id, product_id, type, value, value_hash, reason, expires_at, created_by, created_at
       FROM blacklists ${whereClause}
       ORDER BY ${orderBySql}
       LIMIT ? OFFSET ?`,
    )
    .all(...params, limit, offset) as ScopedBlacklistRow[];

  return {
    items: rows.map((row) => ({
      id: row.id,
      productId: row.product_id,
      type: row.type,
      value: row.value,
      valueHash: row.value_hash,
      reason: row.reason,
      expiresAt: row.expires_at,
      createdBy: row.created_by,
      createdAt: row.created_at,
    })),
    meta: {
      page,
      limit,
      total: totalRow.cnt,
      totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
    },
  };
}

// 9. Anomalies (scoped by product_id IN (...))
interface ScopedAnomalyRow {
  id: string;
  product_id: string | null;
  license_id: string | null;
  rule: AnomalyRule;
  severity: Severity;
  action_taken: AnomalyAction;
  client_ip: string | null;
  details_json: string | null;
  resolved_at: string | null;
  resolved_by: string | null;
  created_at: string;
}

export function listScopedAnomalies(
  ctx: ServerContext,
  allowedProductIds: readonly string[],
  filters: {
    licenseId?: string;
    rule?: AnomalyRule;
    severity?: Severity;
    unresolvedOnly?: boolean;
    sort?: string;
    order?: string;
    page?: number;
    limit?: number;
  },
): PaginatedResult<AnomalyAlertRecord> {
  const { page, limit, offset } = normalizePagination(filters);
  const { sql: orderBySql } = resolveOrderBy(
    ANOMALY_SORT_COLUMNS,
    filters.sort,
    filters.order,
    'createdAt',
    'DESC',
    true,
  );
  if (allowedProductIds.length === 0) return emptyPage(page, limit);

  const where: string[] = [`product_id IN (${buildInPlaceholders(allowedProductIds)})`];
  const params: unknown[] = [...allowedProductIds];

  if (filters.licenseId) {
    where.push('license_id = ?');
    params.push(filters.licenseId);
  }
  if (filters.rule) {
    where.push('rule = ?');
    params.push(filters.rule);
  }
  if (filters.severity) {
    where.push('severity = ?');
    params.push(filters.severity);
  }
  if (filters.unresolvedOnly) {
    where.push('resolved_at IS NULL');
  }

  const whereClause = `WHERE ${where.join(' AND ')}`;
  const totalRow = ctx.core.db
    .prepare(`SELECT COUNT(*) AS cnt FROM anomaly_alerts ${whereClause}`)
    .get(...params) as { cnt: number };

  const rows = ctx.core.db
    .prepare(
      `SELECT id, product_id, license_id, rule, severity, action_taken,
              client_ip, details_json, resolved_at, resolved_by, created_at
       FROM anomaly_alerts ${whereClause}
       ORDER BY ${orderBySql}
       LIMIT ? OFFSET ?`,
    )
    .all(...params, limit, offset) as ScopedAnomalyRow[];

  return {
    items: rows.map((row) => ({
      id: row.id,
      productId: row.product_id,
      licenseId: row.license_id,
      rule: row.rule,
      severity: row.severity,
      actionTaken: row.action_taken,
      clientIp: row.client_ip,
      details: row.details_json ? (JSON.parse(row.details_json) as Record<string, unknown>) : null,
      resolvedAt: row.resolved_at,
      resolvedBy: row.resolved_by,
      createdAt: row.created_at,
    })),
    meta: {
      page,
      limit,
      total: totalRow.cnt,
      totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
    },
  };
}

// 10. Webhooks (scoped by product_id IN (...); NEVER selects secret_enc/prev_secret_enc/headers_enc)
interface ScopedWebhookRow {
  id: string;
  product_id: string | null;
  name: string;
  mode: WebhookMode;
  url: string;
  has_prev_secret: number;
  secret_rotate_until: string | null;
  events_json: string;
  is_active: number;
  failure_count: number;
  last_status_code: number | null;
  last_triggered_at: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

export function listScopedWebhooks(
  ctx: ServerContext,
  allowedProductIds: readonly string[],
  filters: {
    mode?: WebhookMode;
    isActive?: boolean;
    sort?: string;
    order?: string;
    page?: number;
    limit?: number;
  },
): PaginatedResult<WebhookPublicDto> {
  const { page, limit, offset } = normalizePagination(filters);
  const { sql: orderBySql } = resolveOrderBy(
    WEBHOOK_SORT_COLUMNS,
    filters.sort,
    filters.order,
    'createdAt',
    'DESC',
    true,
  );
  if (allowedProductIds.length === 0) return emptyPage(page, limit);

  const where: string[] = [`product_id IN (${buildInPlaceholders(allowedProductIds)})`];
  const params: unknown[] = [...allowedProductIds];

  if (filters.mode) {
    where.push('mode = ?');
    params.push(filters.mode);
  }
  if (filters.isActive !== undefined) {
    where.push('is_active = ?');
    params.push(filters.isActive ? 1 : 0);
  }

  const whereClause = `WHERE ${where.join(' AND ')}`;
  const totalRow = ctx.core.db
    .prepare(`SELECT COUNT(*) AS cnt FROM webhooks ${whereClause}`)
    .get(...params) as { cnt: number };

  const rows = ctx.core.db
    .prepare(
      `SELECT id, product_id, name, mode, url,
              CASE WHEN prev_secret_enc IS NOT NULL THEN 1 ELSE 0 END AS has_prev_secret,
              secret_rotate_until, events_json, is_active, failure_count,
              last_status_code, last_triggered_at, created_by, created_at, updated_at
       FROM webhooks ${whereClause}
       ORDER BY ${orderBySql}
       LIMIT ? OFFSET ?`,
    )
    .all(...params, limit, offset) as ScopedWebhookRow[];

  return {
    items: rows.map((row) => ({
      id: row.id,
      productId: row.product_id,
      name: row.name,
      mode: row.mode,
      url: row.url,
      hasPreviousSecret: row.has_prev_secret === 1,
      secretRotateUntil: row.secret_rotate_until,
      events: parseWebhookEventsJson(row.events_json),
      isActive: row.is_active === 1,
      failureCount: row.failure_count,
      lastStatusCode: row.last_status_code,
      lastTriggeredAt: row.last_triggered_at,
      createdBy: row.created_by,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    })),
    meta: {
      page,
      limit,
      total: totalRow.cnt,
      totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
    },
  };
}

// 11. Audit Logs (scoped by product_id IN (...))
interface ScopedAuditRow {
  id: string;
  sequence: number;
  timestamp: string;
  actor_type: AuditActorType;
  actor_id: string;
  action: string;
  resource_type: string;
  resource_id: string;
  product_id: string | null;
  severity: Severity;
  client_ip: string | null;
  user_agent: string | null;
  metadata_json: string | null;
  prev_hash: string;
  entry_hash: string;
}

export function listScopedAuditLogs(
  ctx: ServerContext,
  allowedProductIds: readonly string[],
  filters: {
    action?: string;
    severity?: Severity;
    actorType?: AuditActorType;
    actorId?: string;
    resourceType?: string;
    resourceId?: string;
    from?: string;
    to?: string;
    sort?: string;
    order?: string;
    page?: number;
    limit?: number;
  },
): PaginatedResult<AuditLogRecord> {
  const { page, limit, offset } = normalizePagination(filters);
  const { sql: orderBySql } = resolveOrderBy(
    AUDIT_LOG_SORT_COLUMNS,
    filters.sort,
    filters.order,
    'sequence',
    'DESC',
    true,
  );
  if (allowedProductIds.length === 0) return emptyPage(page, limit);

  const where: string[] = [`product_id IN (${buildInPlaceholders(allowedProductIds)})`];
  const params: unknown[] = [...allowedProductIds];

  if (filters.action) {
    where.push('action = ?');
    params.push(filters.action);
  }
  if (filters.severity) {
    where.push('severity = ?');
    params.push(filters.severity);
  }
  if (filters.actorType) {
    where.push('actor_type = ?');
    params.push(filters.actorType);
  }
  if (filters.actorId) {
    where.push('actor_id = ?');
    params.push(filters.actorId);
  }
  if (filters.resourceType) {
    where.push('resource_type = ?');
    params.push(filters.resourceType);
  }
  if (filters.resourceId) {
    where.push('resource_id = ?');
    params.push(filters.resourceId);
  }
  if (filters.from) {
    where.push('timestamp >= ?');
    params.push(filters.from);
  }
  if (filters.to) {
    where.push('timestamp <= ?');
    params.push(filters.to);
  }

  const whereClause = `WHERE ${where.join(' AND ')}`;
  const totalRow = ctx.core.db
    .prepare(`SELECT COUNT(*) AS cnt FROM audit_logs ${whereClause}`)
    .get(...params) as { cnt: number };

  const rows = ctx.core.db
    .prepare(
      `SELECT id, sequence, timestamp, actor_type, actor_id, action,
              resource_type, resource_id, product_id, severity,
              client_ip, user_agent, metadata_json, prev_hash, entry_hash
       FROM audit_logs ${whereClause}
       ORDER BY ${orderBySql}
       LIMIT ? OFFSET ?`,
    )
    .all(...params, limit, offset) as ScopedAuditRow[];

  return {
    items: rows.map((row) => ({
      id: row.id,
      sequence: row.sequence,
      timestamp: row.timestamp,
      actorType: row.actor_type,
      actorId: row.actor_id,
      action: row.action,
      resourceType: row.resource_type,
      resourceId: row.resource_id,
      productId: row.product_id,
      severity: row.severity,
      clientIp: row.client_ip,
      userAgent: row.user_agent,
      metadata: row.metadata_json
        ? (JSON.parse(row.metadata_json) as Record<string, unknown>)
        : null,
      prevHash: row.prev_hash,
      entryHash: row.entry_hash,
    })),
    meta: {
      page,
      limit,
      total: totalRow.cnt,
      totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
    },
  };
}
