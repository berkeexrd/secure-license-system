import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import type { HotCache } from '../cache/hot-cache.js';
import { runImmediateTransaction } from '../db/connection.js';
import {
  buildAllowlistedUpdate,
  normalizePagination,
  type PaginationParams,
  POLICY_SORT_COLUMNS,
  POLICY_UPDATE_COLUMNS,
  resolveOrderBy,
} from '../db/sql-allowlist.js';
import { CoreError } from '../errors.js';
import type { RevocationBus } from '../events/revocation-bus.js';
import { nowIso } from '../time.js';
import type {
  CullStrategy,
  ExpirationBasis,
  HwidMatchingStrategy,
  HwidUniquenessStrategy,
  LeasingStrategy,
  LicensingModel,
  OverageStrategy,
  PaginatedResult,
  PolicyEntitlementRecord,
  PolicyRecord,
  ResurrectionStrategy,
} from '../types/domain.js';
import type { AuditLogService } from './audit-log.service.js';
import type { EpochService } from './epoch.service.js';

interface PolicyRow {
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

export interface CreatePolicyInput {
  productId: string;
  name: string;
  model: LicensingModel;
  durationSeconds?: number | null;
  expirationBasis?: ExpirationBasis;
  maxMachines?: number | null;
  maxProcesses?: number | null;
  maxCores?: number | null;
  maxMemoryBytes?: number | null;
  maxDiskBytes?: number | null;
  maxUses?: number | null;
  leaseTtlSeconds?: number;
  heartbeatIntervalSeconds?: number;
  cullStrategy?: CullStrategy;
  resurrectionStrategy?: ResurrectionStrategy;
  overageStrategy?: OverageStrategy;
  leasingStrategy?: LeasingStrategy;
  hwidMatchingStrategy?: HwidMatchingStrategy;
  hwidUniquenessStrategy?: HwidUniquenessStrategy;
  allowOffline?: boolean;
  offlineCertTtlSeconds?: number;
  offlineResponseTtlSeconds?: number;
  allowBorrow?: boolean;
  maxBorrowSeconds?: number;
  blockVms?: boolean;
  protected?: boolean;
  maxHwidResets?: number | null;
  hwidResetCooldownHours?: number;
  rateLimitRpm?: number | null;
  gracePeriodSeconds?: number;
  entitlementIds?: string[];
  actorId?: string;
}

export type UpdatePolicyInput = Partial<Omit<CreatePolicyInput, 'productId' | 'model' | 'actorId' | 'entitlementIds'>>;

export function mapPolicyRow(row: PolicyRow): PolicyRecord {
  return {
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
  };
}

export class PolicyService {
  private readonly db: Database.Database;
  private readonly epochs: EpochService;
  private readonly hotCache: HotCache;
  private readonly bus?: RevocationBus;
  private readonly auditLogs?: AuditLogService;

  constructor(deps: {
    db: Database.Database;
    epochs: EpochService;
    hotCache: HotCache;
    bus?: RevocationBus;
    auditLogs?: AuditLogService;
  }) {
    this.db = deps.db;
    this.epochs = deps.epochs;
    this.hotCache = deps.hotCache;
    this.bus = deps.bus;
    this.auditLogs = deps.auditLogs;
  }

  create(input: CreatePolicyInput): PolicyRecord {
    const id = crypto.randomUUID();
    const ts = nowIso();

    runImmediateTransaction(this.db, () => {
      try {
        this.db
          .prepare(
            `INSERT INTO policies (
              id, product_id, name, model, duration_seconds, expiration_basis,
              max_machines, max_processes, max_cores, max_memory_bytes, max_disk_bytes, max_uses,
              lease_ttl_seconds, heartbeat_interval_seconds, cull_strategy, resurrection_strategy,
              overage_strategy, leasing_strategy, hwid_matching_strategy, hwid_uniqueness_strategy,
              allow_offline, offline_cert_ttl_seconds, offline_response_ttl_seconds,
              allow_borrow, max_borrow_seconds, block_vms, protected,
              max_hwid_resets, hwid_reset_cooldown_hours, rate_limit_rpm, grace_period_seconds,
              created_at, updated_at
            ) VALUES (
              ?, ?, ?, ?, ?, ?,
              ?, ?, ?, ?, ?, ?,
              ?, ?, ?, ?,
              ?, ?, ?, ?,
              ?, ?, ?,
              ?, ?, ?, ?,
              ?, ?, ?, ?,
              ?, ?
            )`,
          )
          .run(
            id,
            input.productId,
            input.name.trim(),
            input.model,
            input.durationSeconds ?? null,
            input.expirationBasis ?? 'FROM_CREATION',
            input.maxMachines ?? null,
            input.maxProcesses ?? null,
            input.maxCores ?? null,
            input.maxMemoryBytes ?? null,
            input.maxDiskBytes ?? null,
            input.maxUses ?? null,
            input.leaseTtlSeconds ?? 600,
            input.heartbeatIntervalSeconds ?? 120,
            input.cullStrategy ?? 'DEACTIVATE_DEAD',
            input.resurrectionStrategy ?? 'NO_REVIVE',
            input.overageStrategy ?? 'NO_OVERAGE',
            input.leasingStrategy ?? 'PER_MACHINE',
            input.hwidMatchingStrategy ?? 'EXACT',
            input.hwidUniquenessStrategy ?? 'UNIQUE_PER_MACHINE',
            input.allowOffline ? 1 : 0,
            input.offlineCertTtlSeconds ?? 259200,
            input.offlineResponseTtlSeconds ?? 259200,
            input.allowBorrow ? 1 : 0,
            input.maxBorrowSeconds ?? 604800,
            input.blockVms ? 1 : 0,
            input.protected ? 1 : 0,
            input.maxHwidResets ?? null,
            input.hwidResetCooldownHours ?? 24,
            input.rateLimitRpm ?? null,
            input.gracePeriodSeconds ?? 0,
            ts,
            ts,
          );
      } catch (err) {
        if (err instanceof Error && err.message.includes('FOREIGN KEY constraint failed')) {
          throw new CoreError('NOT_FOUND', `Product "${input.productId}" not found`, 404);
        }
        throw err;
      }

      if (input.entitlementIds && input.entitlementIds.length > 0) {
        const checkEntStmt = this.db.prepare(
          'SELECT id, product_id FROM entitlements WHERE id = ?',
        );
        const attachStmt = this.db.prepare(
          'INSERT OR IGNORE INTO policy_entitlements (policy_id, entitlement_id) VALUES (?, ?)',
        );
        for (const entId of input.entitlementIds) {
          const ent = checkEntStmt.get(entId) as { id: string; product_id: string } | undefined;
          if (!ent || ent.product_id !== input.productId) {
            throw new CoreError(
              'VALIDATION_ERROR',
              `Entitlement "${entId}" does not exist or belongs to a different product`,
              400,
            );
          }
          attachStmt.run(id, entId);
        }
      }
    });

    this.auditLogs?.append({
      actorType: input.actorId ? 'admin' : 'system',
      actorId: input.actorId ?? 'system',
      action: 'policy.created',
      resourceType: 'policy',
      resourceId: id,
      productId: input.productId,
      severity: 'low',
      metadata: { name: input.name.trim(), model: input.model },
    });

    return this.getById(id)!;
  }

  getById(id: string): PolicyRecord | null {
    const row = this.db.prepare('SELECT * FROM policies WHERE id = ?').get(id) as
      | PolicyRow
      | undefined;
    return row ? mapPolicyRow(row) : null;
  }

  list(
    filters: { productId?: string; model?: LicensingModel; sort?: string; order?: string } & PaginationParams = {},
  ): PaginatedResult<PolicyRecord> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      POLICY_SORT_COLUMNS,
      filters.sort,
      filters.order,
      'createdAt',
      'DESC',
    );

    const where: string[] = [];
    const params: unknown[] = [];
    if (filters.productId) {
      where.push('product_id = ?');
      params.push(filters.productId);
    }
    if (filters.model) {
      where.push('model = ?');
      params.push(filters.model);
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM policies ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(`SELECT * FROM policies ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`)
      .all(...params, limit, offset) as PolicyRow[];

    return {
      items: rows.map(mapPolicyRow),
      meta: {
        page,
        limit,
        total: totalRow.cnt,
        totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
      },
    };
  }

  update(id: string, patch: UpdatePolicyInput, actorId?: string): PolicyRecord {
    const existing = this.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Policy "${id}" not found`, 404);
    }

    const dbPatch: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(patch)) {
      if (v === undefined) continue;
      if (typeof v === 'boolean') {
        dbPatch[k] = v ? 1 : 0;
      } else {
        dbPatch[k] = v;
      }
    }

    const { setClauses, values } = buildAllowlistedUpdate(POLICY_UPDATE_COLUMNS, dbPatch);
    if (setClauses.length === 0) {
      return existing;
    }

    const ts = nowIso();
    setClauses.push('updated_at = ?');
    values.push(ts, id);

    this.db.prepare(`UPDATE policies SET ${setClauses.join(', ')} WHERE id = ?`).run(...values);
    const epoch = this.epochs.bump(`product:${existing.productId}`);
    this.hotCache.invalidateProduct(existing.productId);
    this.bus?.emit({
      type: 'PRODUCT_UPDATED',
      productId: existing.productId,
      epoch,
      at: ts,
    });

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'policy.updated',
      resourceType: 'policy',
      resourceId: id,
      productId: existing.productId,
      severity: 'medium',
      metadata: { updatedFields: Object.keys(dbPatch) },
    });

    return this.getById(id)!;
  }

  delete(id: string, actorId?: string): void {
    const existing = this.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Policy "${id}" not found`, 404);
    }

    const licCount = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM licenses WHERE policy_id = ?')
      .get(id) as { cnt: number };
    if (licCount.cnt > 0) {
      throw new CoreError(
        'CONFLICT',
        `Cannot delete policy "${id}" while ${licCount.cnt} licenses reference it`,
        409,
      );
    }

    this.db.prepare('DELETE FROM policies WHERE id = ?').run(id);
    const epoch = this.epochs.bump(`product:${existing.productId}`);
    this.hotCache.invalidateProduct(existing.productId);
    this.bus?.emit({
      type: 'PRODUCT_UPDATED',
      productId: existing.productId,
      epoch,
      at: nowIso(),
    });

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'policy.deleted',
      resourceType: 'policy',
      resourceId: id,
      productId: existing.productId,
      severity: 'medium',
      metadata: { name: existing.name },
    });
  }

  attachEntitlement(
    policyId: string,
    entitlementId: string,
    defaults?: { defaultDurationSeconds?: number | null; defaultMaxUses?: number | null },
  ): void {
    const policy = this.getById(policyId);
    if (!policy) throw new CoreError('NOT_FOUND', `Policy "${policyId}" not found`, 404);

    const ent = this.db
      .prepare('SELECT id, product_id FROM entitlements WHERE id = ?')
      .get(entitlementId) as { id: string; product_id: string } | undefined;
    if (!ent || ent.product_id !== policy.productId) {
      throw new CoreError(
        'VALIDATION_ERROR',
        'Entitlement does not exist or belongs to a different product',
        400,
      );
    }

    this.db
      .prepare(
        `INSERT INTO policy_entitlements (policy_id, entitlement_id, default_duration_seconds, default_max_uses)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(policy_id, entitlement_id) DO UPDATE SET
           default_duration_seconds = excluded.default_duration_seconds,
           default_max_uses = excluded.default_max_uses`,
      )
      .run(
        policyId,
        entitlementId,
        defaults?.defaultDurationSeconds ?? null,
        defaults?.defaultMaxUses ?? null,
      );

    const epoch = this.epochs.bump(`product:${policy.productId}`);
    this.hotCache.invalidateProduct(policy.productId);
    this.bus?.emit({
      type: 'PRODUCT_UPDATED',
      productId: policy.productId,
      epoch,
      at: nowIso(),
    });
  }

  detachEntitlement(policyId: string, entitlementId: string): void {
    const policy = this.getById(policyId);
    if (!policy) throw new CoreError('NOT_FOUND', `Policy "${policyId}" not found`, 404);

    this.db
      .prepare('DELETE FROM policy_entitlements WHERE policy_id = ? AND entitlement_id = ?')
      .run(policyId, entitlementId);
    const epoch = this.epochs.bump(`product:${policy.productId}`);
    this.hotCache.invalidateProduct(policy.productId);
    this.bus?.emit({
      type: 'PRODUCT_UPDATED',
      productId: policy.productId,
      epoch,
      at: nowIso(),
    });
  }

  setPolicyEntitlements(
    policyId: string,
    items: Array<{
      entitlementId: string;
      defaultDurationSeconds?: number | null;
      defaultMaxUses?: number | null;
    }>,
  ): void {
    const policy = this.getById(policyId);
    if (!policy) throw new CoreError('NOT_FOUND', `Policy "${policyId}" not found`, 404);

    runImmediateTransaction(this.db, () => {
      const checkEntStmt = this.db.prepare(
        'SELECT id, product_id FROM entitlements WHERE id = ?',
      );
      for (const item of items) {
        const ent = checkEntStmt.get(item.entitlementId) as
          | { id: string; product_id: string }
          | undefined;
        if (!ent || ent.product_id !== policy.productId) {
          throw new CoreError(
            'VALIDATION_ERROR',
            `Entitlement "${item.entitlementId}" does not exist or belongs to a different product`,
            400,
          );
        }
      }
      this.db.prepare('DELETE FROM policy_entitlements WHERE policy_id = ?').run(policyId);
      const stmt = this.db.prepare(
        `INSERT INTO policy_entitlements (policy_id, entitlement_id, default_duration_seconds, default_max_uses)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(policy_id, entitlement_id) DO UPDATE SET
           default_duration_seconds = excluded.default_duration_seconds,
           default_max_uses = excluded.default_max_uses`,
      );
      for (const item of items) {
        stmt.run(
          policyId,
          item.entitlementId,
          item.defaultDurationSeconds ?? null,
          item.defaultMaxUses ?? null,
        );
      }
    });

    const epoch = this.epochs.bump(`product:${policy.productId}`);
    this.hotCache.invalidateProduct(policy.productId);
    this.bus?.emit({
      type: 'PRODUCT_UPDATED',
      productId: policy.productId,
      epoch,
      at: nowIso(),
    });
  }

  getPolicyEntitlements(policyId: string): PolicyEntitlementRecord[] {
    const rows = this.db
      .prepare(
        `SELECT pe.policy_id, pe.entitlement_id, e.slug, e.name,
                pe.default_duration_seconds, pe.default_max_uses
         FROM policy_entitlements pe
         JOIN entitlements e ON e.id = pe.entitlement_id
         WHERE pe.policy_id = ?
         ORDER BY e.slug ASC`,
      )
      .all(policyId) as Array<{
      policy_id: string;
      entitlement_id: string;
      slug: string;
      name: string;
      default_duration_seconds: number | null;
      default_max_uses: number | null;
    }>;

    return rows.map((r) => ({
      policyId: r.policy_id,
      entitlementId: r.entitlement_id,
      slug: r.slug,
      name: r.name,
      defaultDurationSeconds: r.default_duration_seconds,
      defaultMaxUses: r.default_max_uses,
    }));
  }
}
