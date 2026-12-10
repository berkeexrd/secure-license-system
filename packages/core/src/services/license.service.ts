import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import type { CachedLicenseBundle, HotCache } from '../cache/hot-cache.js';
import { canonicalizeJson } from '../crypto/canonical-json.js';
import { randomBase64Url, safeEqual } from '../crypto/hmac.js';
import {
  generateLicenseKey,
  hashLicenseKey,
  parseAndValidateLicenseKey,
} from '../crypto/license-key.js';
import {
  createOfflineCert,
  type OfflineCertAlg,
  type OfflineCertDomain,
  type OfflineCertPayload,
} from '../crypto/offline-cert.js';
import { resolveNullableUserId, runImmediateTransaction } from '../db/connection.js';
import {
  buildAllowlistedUpdate,
  LICENSE_HISTORY_SORT_COLUMNS,
  LICENSE_SORT_COLUMNS,
  LICENSE_UPDATE_COLUMNS,
  normalizePagination,
  type PaginationParams,
  resolveOrderBy,
} from '../db/sql-allowlist.js';
import { CoreError } from '../errors.js';
import type { RevocationBus } from '../events/revocation-bus.js';
import { addSecondsIso, nowIso, parseIsoMs } from '../time.js';
import type {
  EffectiveEntitlement,
  ExpirationBasis,
  LicenseHistoryRecord,
  LicenseRecord,
  LicenseStatus,
  PaginatedResult,
  PolicyRecord,
  ProductRecord,
} from '../types/domain.js';
import type { AuditLogService } from './audit-log.service.js';
import type { EpochService } from './epoch.service.js';
import type { PolicyService } from './policy.service.js';
import type { ProductService } from './product.service.js';
import type { SigningKeyService } from './signing-key.service.js';
import type { WebhookService } from './webhook.service.js';

interface LicenseRow {
  id: string;
  product_id: string;
  policy_id: string;
  user_id: string | null;
  batch_id: string | null;
  key_prefix: string;
  key_last4: string;
  key_hash: string;
  pepper_version: number;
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

export interface CreateLicenseInput {
  productId: string;
  policyId: string;
  userId?: string | null;
  batchId?: string | null;
  protected?: boolean | null;
  maxMachinesOverride?: number | null;
  maxUsesOverride?: number | null;
  startsAt?: string | null;
  expiresAt?: string | null;
  metadata?: Record<string, unknown> | null;
  note?: string | null;
  actorId?: string | null;
  nowMs?: number;
}

export interface BulkCreateLicenseInput extends Omit<CreateLicenseInput, 'batchId'> {
  count: number;
}

export interface LicenseLookupResult {
  formatValid: boolean;
  canonicalKey?: string;
  keyHash?: string;
  bundle?: CachedLicenseBundle;
}

export interface SignedCrlDocument {
  productId: string;
  epoch: number;
  generatedAt: string;
  nextUpdate: string;
  revokedLicenseIds: string[];
  kid: string;
  signature: string;
}

export interface EntitlementAnchorRow {
  starts_at: string | null;
  first_activated_at: string | null;
  first_validated_at: string | null;
  created_at: string;
  expires_at: string | null;
  expiration_basis: ExpirationBasis;
  duration_seconds: number | null;
}

/**
 * Computes the effective default expiration timestamp for a policy entitlement
 * with `default_duration_seconds`, anchored to the license's lifecycle clock.
 */
export function computePolicyEntitlementDefaultExpiry(
  anchor: EntitlementAnchorRow,
  defaultDurationSeconds: number | null,
): string | null {
  if (defaultDurationSeconds === null || defaultDurationSeconds <= 0) {
    return null;
  }

  let anchorMs: number | null = null;
  switch (anchor.expiration_basis) {
    case 'FROM_FIRST_ACTIVATION':
      anchorMs = anchor.first_activated_at ? parseIsoMs(anchor.first_activated_at) : null;
      break;
    case 'FROM_FIRST_VALIDATION':
      anchorMs = anchor.first_validated_at ? parseIsoMs(anchor.first_validated_at) : null;
      break;
    case 'FROM_FIRST_DOWNLOAD':
    case 'FROM_FIRST_USE':
      if (anchor.expires_at !== null && anchor.duration_seconds !== null) {
        anchorMs = parseIsoMs(anchor.expires_at) - anchor.duration_seconds * 1000;
      } else if (anchor.first_activated_at) {
        anchorMs = parseIsoMs(anchor.first_activated_at);
      } else if (anchor.first_validated_at) {
        anchorMs = parseIsoMs(anchor.first_validated_at);
      }
      break;
    case 'FROM_CREATION':
    default:
      anchorMs = parseIsoMs(anchor.starts_at ?? anchor.created_at);
      break;
  }

  if (anchorMs === null || !Number.isFinite(anchorMs)) {
    return null;
  }
  return addSecondsIso(anchorMs, defaultDurationSeconds);
}

export function mapLicenseRow(row: LicenseRow): LicenseRecord {
  return {
    id: row.id,
    productId: row.product_id,
    policyId: row.policy_id,
    userId: row.user_id,
    batchId: row.batch_id,
    keyPrefix: row.key_prefix,
    keyLast4: row.key_last4,
    keyHash: row.key_hash,
    pepperVersion: row.pepper_version,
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
  };
}

function csvEscape(val: string | number | null | undefined): string {
  const s = val === null || val === undefined ? '' : String(val);
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function isSqliteForeignKeyError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const code = (err as { code?: unknown }).code;
  return (
    code === 'SQLITE_CONSTRAINT_FOREIGNKEY' ||
    err.message.includes('FOREIGN KEY constraint failed')
  );
}

export class LicenseService {
  private readonly db: Database.Database;
  private readonly keyPepper: Buffer;
  private readonly epochs: EpochService;
  private readonly hotCache: HotCache;
  private readonly products: ProductService;
  private readonly policies: PolicyService;
  private readonly signingKeys: SigningKeyService;
  private readonly bus?: RevocationBus;
  private readonly auditLogs?: AuditLogService;
  private readonly webhooks?: WebhookService;

  constructor(deps: {
    db: Database.Database;
    keyPepper: Buffer;
    epochs: EpochService;
    hotCache: HotCache;
    products: ProductService;
    policies: PolicyService;
    signingKeys: SigningKeyService;
    bus?: RevocationBus;
    auditLogs?: AuditLogService;
    webhooks?: WebhookService;
  }) {
    this.db = deps.db;
    this.keyPepper = deps.keyPepper;
    this.epochs = deps.epochs;
    this.hotCache = deps.hotCache;
    this.products = deps.products;
    this.policies = deps.policies;
    this.signingKeys = deps.signingKeys;
    this.bus = deps.bus;
    this.auditLogs = deps.auditLogs;
    this.webhooks = deps.webhooks;
  }

  private recordHistoryInTx(
    licenseId: string,
    action: string,
    oldState: Record<string, unknown> | null,
    newState: Record<string, unknown> | null,
    actorUserId?: string | null,
    reason?: string | null,
    ts?: string,
  ): void {
    this.db
      .prepare(
        `INSERT INTO license_history (
          id, license_id, action, old_state_json, new_state_json, actor_user_id, reason, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        crypto.randomUUID(),
        licenseId,
        action,
        oldState ? JSON.stringify(oldState) : null,
        newState ? JSON.stringify(newState) : null,
        resolveNullableUserId(this.db, actorUserId),
        reason ?? null,
        ts ?? nowIso(),
      );
  }

  private resolveProductAndPolicy(
    productId: string,
    policyId: string,
  ): { product: ProductRecord; policy: PolicyRecord } {
    const product = this.products.getById(productId);
    if (!product) {
      throw new CoreError('NOT_FOUND', `Product "${productId}" not found`, 404);
    }
    const policy = this.policies.getById(policyId);
    if (!policy) {
      throw new CoreError('NOT_FOUND', `Policy "${policyId}" not found`, 404);
    }
    if (policy.productId !== product.id) {
      throw new CoreError(
        'VALIDATION_ERROR',
        `Policy "${policyId}" does not belong to product "${productId}"`,
        400,
      );
    }
    return { product, policy };
  }

  private verifyReferencesInTx(
    productId: string,
    policyId: string,
    userId?: string | null,
  ): void {
    const productRow = this.db.prepare('SELECT id FROM products WHERE id = ?').get(productId) as
      | { id: string }
      | undefined;
    if (!productRow) {
      throw new CoreError('NOT_FOUND', `Product "${productId}" not found`, 404);
    }
    const policyRow = this.db
      .prepare('SELECT id, product_id FROM policies WHERE id = ?')
      .get(policyId) as { id: string; product_id: string } | undefined;
    if (!policyRow) {
      throw new CoreError('NOT_FOUND', `Policy "${policyId}" not found`, 404);
    }
    if (policyRow.product_id !== productId) {
      throw new CoreError(
        'VALIDATION_ERROR',
        `Policy "${policyId}" does not belong to product "${productId}"`,
        400,
      );
    }
    if (userId) {
      const userRow = this.db.prepare('SELECT id FROM users WHERE id = ?').get(userId) as
        | { id: string }
        | undefined;
      if (!userRow) {
        throw new CoreError('NOT_FOUND', `User "${userId}" not found`, 404);
      }
    }
  }

  create(input: CreateLicenseInput): { license: LicenseRecord; plaintextKey: string } {
    const { product, policy } = this.resolveProductAndPolicy(input.productId, input.policyId);
    const nowMs = input.nowMs ?? Date.now();
    const ts = nowIso(nowMs);
    const generated = generateLicenseKey(product.keyPrefix, this.keyPepper);
    const id = crypto.randomUUID();

    let expiresAt = input.expiresAt ?? null;
    if (
      expiresAt === null &&
      policy.expirationBasis === 'FROM_CREATION' &&
      policy.durationSeconds !== null
    ) {
      expiresAt = addSecondsIso(nowMs, policy.durationSeconds);
    }

    runImmediateTransaction(this.db, () => {
      this.verifyReferencesInTx(product.id, policy.id, input.userId);
      try {
        this.db
          .prepare(
            `INSERT INTO licenses (
              id, product_id, policy_id, user_id, batch_id,
              key_prefix, key_last4, key_hash, pepper_version, status,
              protected, max_machines_override, max_uses_override,
              starts_at, expires_at, metadata_json, note, created_by, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 'inactive', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(
            id,
            product.id,
            policy.id,
            input.userId ?? null,
            input.batchId ?? null,
            generated.keyPrefix,
            generated.keyLast4,
            generated.keyHash,
            input.protected === undefined || input.protected === null
              ? null
              : input.protected
                ? 1
                : 0,
            input.maxMachinesOverride ?? null,
            input.maxUsesOverride ?? null,
            input.startsAt ?? null,
            expiresAt,
            input.metadata ? JSON.stringify(input.metadata) : null,
            input.note ?? null,
            resolveNullableUserId(this.db, input.actorId),
            ts,
            ts,
          );

        this.recordHistoryInTx(
          id,
          'created',
          null,
          { status: 'inactive', policyId: policy.id, expiresAt },
          input.actorId,
          input.note,
          ts,
        );
      } catch (err) {
        if (isSqliteForeignKeyError(err)) {
          throw new CoreError('NOT_FOUND', 'Product, policy, or referenced entity not found', 404);
        }
        throw err;
      }
    });

    const license = this.getById(id)!;

    this.auditLogs?.append({
      actorType: input.actorId ? 'admin' : 'system',
      actorId: input.actorId ?? 'system',
      action: 'license.created',
      resourceType: 'license',
      resourceId: id,
      productId: product.id,
      severity: 'low',
      metadata: { keyPrefix: generated.keyPrefix, policyId: policy.id },
    });

    this.webhooks?.enqueueEvent(
      'license.created',
      { licenseId: id, productId: product.id, policyId: policy.id, keyPrefix: generated.keyPrefix },
      product.id,
      nowMs,
    );

    return { license, plaintextKey: generated.canonicalKey };
  }

  createBulk(input: BulkCreateLicenseInput): {
    batchId: string;
    items: Array<{ license: LicenseRecord; plaintextKey: string }>;
  } {
    if (!Number.isSafeInteger(input.count) || input.count < 1 || input.count > 1000) {
      throw new CoreError(
        'VALIDATION_ERROR',
        'Bulk license generation count must be an integer between 1 and 1000',
        400,
      );
    }

    const { product, policy } = this.resolveProductAndPolicy(input.productId, input.policyId);
    const nowMs = input.nowMs ?? Date.now();
    const ts = nowIso(nowMs);
    const batchId = crypto.randomUUID();

    let expiresAt = input.expiresAt ?? null;
    if (
      expiresAt === null &&
      policy.expirationBasis === 'FROM_CREATION' &&
      policy.durationSeconds !== null
    ) {
      expiresAt = addSecondsIso(nowMs, policy.durationSeconds);
    }

    const prepared = Array.from({ length: input.count }, () => ({
      id: crypto.randomUUID(),
      generated: generateLicenseKey(product.keyPrefix, this.keyPepper),
    }));

    const insertedIds = runImmediateTransaction(this.db, () => {
      this.verifyReferencesInTx(product.id, policy.id, input.userId);
      const licStmt = this.db.prepare(
        `INSERT INTO licenses (
          id, product_id, policy_id, user_id, batch_id,
          key_prefix, key_last4, key_hash, pepper_version, status,
          protected, max_machines_override, max_uses_override,
          starts_at, expires_at, metadata_json, note, created_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 'inactive', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      const histStmt = this.db.prepare(
        `INSERT INTO license_history (
          id, license_id, action, old_state_json, new_state_json, actor_user_id, reason, created_at
        ) VALUES (?, ?, 'created', NULL, ?, ?, ?, ?)`,
      );

      const newStateJson = JSON.stringify({ status: 'inactive', policyId: policy.id, batchId, expiresAt });
      const metaJson = input.metadata ? JSON.stringify(input.metadata) : null;
      const actorFk = resolveNullableUserId(this.db, input.actorId);
      const protVal =
        input.protected === undefined || input.protected === null
          ? null
          : input.protected
            ? 1
            : 0;

      try {
        for (const item of prepared) {
          licStmt.run(
            item.id,
            product.id,
            policy.id,
            input.userId ?? null,
            batchId,
            item.generated.keyPrefix,
            item.generated.keyLast4,
            item.generated.keyHash,
            protVal,
            input.maxMachinesOverride ?? null,
            input.maxUsesOverride ?? null,
            input.startsAt ?? null,
            expiresAt,
            metaJson,
            input.note ?? null,
            actorFk,
            ts,
            ts,
          );
          histStmt.run(
            crypto.randomUUID(),
            item.id,
            newStateJson,
            actorFk,
            input.note ?? null,
            ts,
          );
        }
      } catch (err) {
        if (isSqliteForeignKeyError(err)) {
          throw new CoreError('NOT_FOUND', 'Product, policy, or referenced entity not found', 404);
        }
        throw err;
      }

      return prepared.map((p) => p.id);
    });

    const items = insertedIds.map((id, idx) => ({
      license: this.getById(id)!,
      plaintextKey: prepared[idx].generated.canonicalKey,
    }));

    this.auditLogs?.append({
      actorType: input.actorId ? 'admin' : 'system',
      actorId: input.actorId ?? 'system',
      action: 'license.bulk_created',
      resourceType: 'license_batch',
      resourceId: batchId,
      productId: product.id,
      severity: 'medium',
      metadata: { count: input.count, policyId: policy.id },
    });

    return { batchId, items };
  }

  exportBulkToCsv(items: ReadonlyArray<{ license: LicenseRecord; plaintextKey: string }>): string {
    const header = 'id,product_id,policy_id,batch_id,license_key,key_prefix,status,expires_at,created_at';
    const rows = items.map(({ license, plaintextKey }) =>
      [
        csvEscape(license.id),
        csvEscape(license.productId),
        csvEscape(license.policyId),
        csvEscape(license.batchId),
        csvEscape(plaintextKey),
        csvEscape(license.keyPrefix),
        csvEscape(license.status),
        csvEscape(license.expiresAt),
        csvEscape(license.createdAt),
      ].join(','),
    );
    return `${[header, ...rows].join('\n')}\n`;
  }

  getById(id: string): LicenseRecord | null {
    const row = this.db.prepare('SELECT * FROM licenses WHERE id = ?').get(id) as
      | LicenseRow
      | undefined;
    return row ? mapLicenseRow(row) : null;
  }

  getEffectiveEntitlements(
    licenseId: string,
    policyId: string,
    nowMs: number = Date.now(),
  ): EffectiveEntitlement[] {
    const anchorRow = this.db
      .prepare(
        `SELECT l.starts_at, l.first_activated_at, l.first_validated_at, l.created_at, l.expires_at,
                p.expiration_basis, p.duration_seconds
         FROM licenses l
         JOIN policies p ON p.id = ?
         WHERE l.id = ?`,
      )
      .get(policyId, licenseId) as EntitlementAnchorRow | undefined;

    const policyRows = this.db
      .prepare(
        `SELECT e.id AS entitlement_id, e.slug, e.name,
                pe.default_duration_seconds, pe.default_max_uses
         FROM policy_entitlements pe
         JOIN entitlements e ON e.id = pe.entitlement_id
         WHERE pe.policy_id = ?`,
      )
      .all(policyId) as Array<{
      entitlement_id: string;
      slug: string;
      name: string;
      default_duration_seconds: number | null;
      default_max_uses: number | null;
    }>;

    const licRows = this.db
      .prepare(
        `SELECT e.id AS entitlement_id, e.slug, e.name,
                le.expires_at, le.max_uses, le.uses
         FROM license_entitlements le
         JOIN entitlements e ON e.id = le.entitlement_id
         WHERE le.license_id = ?`,
      )
      .all(licenseId) as Array<{
      entitlement_id: string;
      slug: string;
      name: string;
      expires_at: string | null;
      max_uses: number | null;
      uses: number;
    }>;

    const map = new Map<string, EffectiveEntitlement>();

    for (const pr of policyRows) {
      const defaultExpiresAt = anchorRow
        ? computePolicyEntitlementDefaultExpiry(anchorRow, pr.default_duration_seconds)
        : null;
      const notExpired = defaultExpiresAt === null || parseIsoMs(defaultExpiresAt) > nowMs;
      const withinUses = pr.default_max_uses === null || pr.default_max_uses > 0;
      map.set(pr.entitlement_id, {
        entitlementId: pr.entitlement_id,
        slug: pr.slug,
        name: pr.name,
        expiresAt: defaultExpiresAt,
        maxUses: pr.default_max_uses,
        uses: 0,
        active: notExpired && withinUses,
      });
    }

    for (const lr of licRows) {
      const existing = map.get(lr.entitlement_id);
      const expiresAt = lr.expires_at ?? existing?.expiresAt ?? null;
      const maxUses = lr.max_uses ?? existing?.maxUses ?? null;
      const notExpired = expiresAt === null || parseIsoMs(expiresAt) > nowMs;
      const withinUses = maxUses === null || lr.uses < maxUses;
      map.set(lr.entitlement_id, {
        entitlementId: lr.entitlement_id,
        slug: lr.slug,
        name: lr.name,
        expiresAt,
        maxUses,
        uses: lr.uses,
        active: notExpired && withinUses,
      });
    }

    return [...map.values()].sort((a, b) => (a.slug < b.slug ? -1 : a.slug > b.slug ? 1 : 0));
  }

  /**
   * Pre-DB Crockford Base32 check-digit validation followed by epoch-verified HotCache lookup.
   */
  lookupByKey(rawKey: string, nowMs: number = Date.now()): LicenseLookupResult {
    const parsed = parseAndValidateLicenseKey(rawKey);
    if (!parsed.valid || !parsed.canonicalKey) {
      return { formatValid: false };
    }

    const keyHash = hashLicenseKey(parsed.canonicalKey, this.keyPepper);
    const cached = this.hotCache.getLicenseBundle(keyHash, this.epochs, nowMs);
    if (cached) {
      // Refresh active flag on entitlements against current time
      const refreshedEntitlements = cached.entitlements.map((e) => ({
        ...e,
        active:
          (e.expiresAt === null || parseIsoMs(e.expiresAt) > nowMs) &&
          (e.maxUses === null || e.uses < e.maxUses),
      }));
      return {
        formatValid: true,
        canonicalKey: parsed.canonicalKey,
        keyHash,
        bundle: { ...cached, entitlements: refreshedEntitlements },
      };
    }

    const row = this.db.prepare('SELECT * FROM licenses WHERE key_hash = ?').get(keyHash) as
      | LicenseRow
      | undefined;
    if (!row) {
      return { formatValid: true, canonicalKey: parsed.canonicalKey, keyHash };
    }

    const license = mapLicenseRow(row);
    const product = this.products.getById(license.productId);
    const policy = this.policies.getById(license.policyId);
    if (!product || !policy) {
      return { formatValid: true, canonicalKey: parsed.canonicalKey, keyHash };
    }

    const entitlements = this.getEffectiveEntitlements(license.id, policy.id, nowMs);
    const bundle: CachedLicenseBundle = {
      license,
      policy,
      product,
      entitlements,
      systemEpoch: this.epochs.get('system'),
      productEpoch: this.epochs.get(`product:${product.id}`),
      licenseEpoch: this.epochs.get(`license:${license.id}`),
    };

    this.hotCache.setLicenseBundle(keyHash, bundle, nowMs);
    return {
      formatValid: true,
      canonicalKey: parsed.canonicalKey,
      keyHash,
      bundle,
    };
  }

  list(
    filters: {
      productId?: string;
      policyId?: string;
      userId?: string;
      batchId?: string;
      status?: LicenseStatus;
      search?: string;
      sort?: string;
      order?: string;
    } & PaginationParams = {},
  ): PaginatedResult<LicenseRecord> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      LICENSE_SORT_COLUMNS,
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

    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM licenses ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(`SELECT * FROM licenses ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`)
      .all(...params, limit, offset) as LicenseRow[];

    return {
      items: rows.map(mapLicenseRow),
      meta: {
        page,
        limit,
        total: totalRow.cnt,
        totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
      },
    };
  }

  update(
    id: string,
    patch: {
      policyId?: string;
      userId?: string | null;
      protected?: boolean | null;
      maxMachinesOverride?: number | null;
      maxUsesOverride?: number | null;
      startsAt?: string | null;
      expiresAt?: string | null;
      metadata?: Record<string, unknown> | null;
      note?: string | null;
    },
    actorId?: string,
  ): LicenseRecord {
    const existing = this.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    if (existing.status === 'revoked') {
      throw new CoreError('INVALID_STATE_TRANSITION', 'Cannot modify a revoked license', 409);
    }

    const dbPatch: Record<string, unknown> = {};
    if (patch.policyId !== undefined) {
      const pol = this.policies.getById(patch.policyId);
      if (!pol || pol.productId !== existing.productId) {
        throw new CoreError('VALIDATION_ERROR', 'Target policy must belong to same product', 400);
      }
      dbPatch.policyId = patch.policyId;
    }
    if (patch.userId !== undefined) dbPatch.userId = patch.userId;
    if (patch.protected !== undefined) {
      dbPatch.protected = patch.protected === null ? null : patch.protected ? 1 : 0;
    }
    if (patch.maxMachinesOverride !== undefined) {
      dbPatch.maxMachinesOverride = patch.maxMachinesOverride;
    }
    if (patch.maxUsesOverride !== undefined) dbPatch.maxUsesOverride = patch.maxUsesOverride;
    if (patch.startsAt !== undefined) dbPatch.startsAt = patch.startsAt;
    if (patch.expiresAt !== undefined) dbPatch.expiresAt = patch.expiresAt;
    if (patch.metadata !== undefined) {
      dbPatch.metadataJson = patch.metadata ? JSON.stringify(patch.metadata) : null;
    }
    if (patch.note !== undefined) dbPatch.note = patch.note;

    const { setClauses, values } = buildAllowlistedUpdate(LICENSE_UPDATE_COLUMNS, dbPatch);
    if (setClauses.length === 0) return existing;

    const ts = nowIso();
    setClauses.push('updated_at = ?');
    values.push(ts, id);

    runImmediateTransaction(this.db, () => {
      this.db
        .prepare(`UPDATE licenses SET ${setClauses.join(', ')} WHERE id = ?`)
        .run(...values);
      this.recordHistoryInTx(id, 'updated', { status: existing.status }, dbPatch, actorId, null, ts);
    });

    const epoch = this.epochs.bump(`license:${id}`);
    this.hotCache.invalidateLicense(id);
    this.bus?.emit({
      type: 'LICENSE_UPDATED',
      licenseId: id,
      productId: existing.productId,
      epoch,
      at: ts,
    });
    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'license.updated',
      resourceType: 'license',
      resourceId: id,
      productId: existing.productId,
      severity: 'medium',
      metadata: { updatedFields: Object.keys(dbPatch) },
    });

    return this.getById(id)!;
  }

  private getRowForTransition(id: string): LicenseRow {
    const row = this.db.prepare('SELECT * FROM licenses WHERE id = ?').get(id) as
      | LicenseRow
      | undefined;
    if (!row) throw new CoreError('NOT_FOUND', `License "${id}" not found`, 404);
    return row;
  }

  private determineRestoredStatus(row: LicenseRow, nowMs: number): LicenseStatus {
    if (row.expires_at && parseIsoMs(row.expires_at) <= nowMs) {
      return 'expired';
    }
    return row.first_activated_at || row.first_validated_at ? 'active' : 'inactive';
  }

  suspend(id: string, reason?: string, actorId?: string, nowMs: number = Date.now()): LicenseRecord {
    const ts = nowIso(nowMs);
    const updated = runImmediateTransaction(this.db, () => {
      const row = this.getRowForTransition(id);
      if (!['inactive', 'active', 'frozen'].includes(row.status)) {
        throw new CoreError(
          'INVALID_STATE_TRANSITION',
          `Cannot suspend license in status "${row.status}"`,
          409,
        );
      }

      this.db
        .prepare("UPDATE licenses SET status = 'suspended', updated_at = ? WHERE id = ?")
        .run(ts, id);
      this.db
        .prepare(
          `UPDATE leases SET status = 'revoked', revoked_at = ?, revoke_reason = ?
           WHERE license_id = ? AND status IN ('active', 'dead', 'expired')`,
        )
        .run(ts, reason ?? 'License suspended', id);

      this.recordHistoryInTx(id, 'suspended', { status: row.status }, { status: 'suspended' }, actorId, reason, ts);
      return this.getById(id)!;
    });

    const epoch = this.epochs.bump(`license:${id}`, nowMs);
    this.hotCache.invalidateLicense(id);
    this.bus?.emit({
      type: 'LICENSE_SUSPENDED',
      licenseId: id,
      productId: updated.productId,
      reason,
      epoch,
      at: ts,
    });
    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'license.suspended',
      resourceType: 'license',
      resourceId: id,
      productId: updated.productId,
      severity: 'high',
      metadata: { reason: reason ?? null },
    });
    this.webhooks?.enqueueEvent(
      'license.suspended',
      { licenseId: id, productId: updated.productId, reason: reason ?? null },
      updated.productId,
      nowMs,
    );
    return updated;
  }

  reinstate(id: string, reason?: string, actorId?: string, nowMs: number = Date.now()): LicenseRecord {
    const ts = nowIso(nowMs);
    const updated = runImmediateTransaction(this.db, () => {
      const row = this.getRowForTransition(id);
      if (row.status !== 'suspended') {
        throw new CoreError(
          'INVALID_STATE_TRANSITION',
          `Cannot reinstate license in status "${row.status}" (only suspended licenses may be reinstated; revoked is irreversible)`,
          409,
        );
      }
      const nextStatus = this.determineRestoredStatus(row, nowMs);
      this.db
        .prepare('UPDATE licenses SET status = ?, updated_at = ? WHERE id = ?')
        .run(nextStatus, ts, id);
      this.recordHistoryInTx(id, 'reinstated', { status: row.status }, { status: nextStatus }, actorId, reason, ts);
      return this.getById(id)!;
    });

    const epoch = this.epochs.bump(`license:${id}`, nowMs);
    this.hotCache.invalidateLicense(id);
    this.bus?.emit({
      type: 'LICENSE_UPDATED',
      licenseId: id,
      productId: updated.productId,
      reason,
      epoch,
      at: ts,
    });
    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'license.reinstated',
      resourceType: 'license',
      resourceId: id,
      productId: updated.productId,
      severity: 'medium',
      metadata: { status: updated.status, reason: reason ?? null },
    });
    return updated;
  }

  /**
   * Irreversibly revokes a license, revoking all active leases and machines, bumping
   * product + license epochs, evicting HotCache synchronously, and emitting LICENSE_REVOKED.
   */
  revoke(id: string, reason?: string, actorId?: string, nowMs: number = Date.now()): LicenseRecord {
    const ts = nowIso(nowMs);
    const updated = runImmediateTransaction(this.db, () => {
      const row = this.getRowForTransition(id);
      if (row.status === 'revoked') {
        return mapLicenseRow(row);
      }

      this.db
        .prepare(
          `UPDATE licenses
           SET status = 'revoked', revoked_at = ?, revoke_reason = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(ts, reason ?? 'Revoked by administrator', ts, id);

      this.db
        .prepare(
          `UPDATE leases
           SET status = 'revoked', revoked_at = ?, revoke_reason = ?
           WHERE license_id = ? AND status IN ('active', 'dead', 'expired')`,
        )
        .run(ts, reason ?? 'License revoked', id);

      this.db
        .prepare(
          `UPDATE machines
           SET status = 'revoked', deactivated_at = COALESCE(deactivated_at, ?)
           WHERE license_id = ? AND status IN ('active', 'dead')`,
        )
        .run(ts, id);

      this.recordHistoryInTx(
        id,
        'revoked',
        { status: row.status },
        { status: 'revoked', revokedAt: ts },
        actorId,
        reason,
        ts,
      );
      return this.getById(id)!;
    });

    this.epochs.bump(`product:${updated.productId}`, nowMs);
    const licEpoch = this.epochs.bump(`license:${id}`, nowMs);
    this.hotCache.invalidateLicense(id);

    this.bus?.emit({
      type: 'LICENSE_REVOKED',
      licenseId: id,
      productId: updated.productId,
      reason,
      epoch: licEpoch,
      at: ts,
    });

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'license.revoked',
      resourceType: 'license',
      resourceId: id,
      productId: updated.productId,
      severity: 'critical',
      metadata: { reason: reason ?? null },
    });

    this.webhooks?.enqueueEvent(
      'license.revoked',
      { licenseId: id, productId: updated.productId, reason: reason ?? null },
      updated.productId,
      nowMs,
    );

    return updated;
  }

  ban(id: string, reason?: string, actorId?: string, nowMs: number = Date.now()): LicenseRecord {
    const ts = nowIso(nowMs);
    const updated = runImmediateTransaction(this.db, () => {
      const row = this.getRowForTransition(id);
      if (row.status === 'revoked') {
        throw new CoreError('INVALID_STATE_TRANSITION', 'Cannot ban a revoked license', 409);
      }
      this.db
        .prepare(
          `UPDATE licenses SET status = 'banned', revoke_reason = ?, updated_at = ? WHERE id = ?`,
        )
        .run(reason ?? 'Banned', ts, id);

      this.db
        .prepare(
          `UPDATE leases SET status = 'revoked', revoked_at = ?, revoke_reason = ?
           WHERE license_id = ? AND status IN ('active', 'dead', 'expired')`,
        )
        .run(ts, reason ?? 'License banned', id);

      this.recordHistoryInTx(id, 'banned', { status: row.status }, { status: 'banned' }, actorId, reason, ts);
      return this.getById(id)!;
    });

    this.epochs.bump(`product:${updated.productId}`, nowMs);
    const licEpoch = this.epochs.bump(`license:${id}`, nowMs);
    this.hotCache.invalidateLicense(id);
    this.bus?.emit({
      type: 'LICENSE_BANNED',
      licenseId: id,
      productId: updated.productId,
      reason,
      epoch: licEpoch,
      at: ts,
    });
    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'license.banned',
      resourceType: 'license',
      resourceId: id,
      productId: updated.productId,
      severity: 'critical',
      metadata: { reason: reason ?? null },
    });
    this.webhooks?.enqueueEvent(
      'license.banned',
      { licenseId: id, productId: updated.productId, reason: reason ?? null },
      updated.productId,
      nowMs,
    );
    return updated;
  }

  unban(id: string, reason?: string, actorId?: string, nowMs: number = Date.now()): LicenseRecord {
    const ts = nowIso(nowMs);
    const updated = runImmediateTransaction(this.db, () => {
      const row = this.getRowForTransition(id);
      if (row.status !== 'banned') {
        throw new CoreError(
          'INVALID_STATE_TRANSITION',
          `Cannot unban license in status "${row.status}"`,
          409,
        );
      }
      const nextStatus = this.determineRestoredStatus(row, nowMs);
      this.db
        .prepare('UPDATE licenses SET status = ?, revoke_reason = NULL, updated_at = ? WHERE id = ?')
        .run(nextStatus, ts, id);
      this.recordHistoryInTx(id, 'unbanned', { status: row.status }, { status: nextStatus }, actorId, reason, ts);
      return this.getById(id)!;
    });

    this.epochs.bump(`product:${updated.productId}`, nowMs);
    const licEpoch = this.epochs.bump(`license:${id}`, nowMs);
    this.hotCache.invalidateLicense(id);
    this.bus?.emit({
      type: 'LICENSE_UPDATED',
      licenseId: id,
      productId: updated.productId,
      reason,
      epoch: licEpoch,
      at: ts,
    });
    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'license.unbanned',
      resourceType: 'license',
      resourceId: id,
      productId: updated.productId,
      severity: 'medium',
      metadata: { status: updated.status, reason: reason ?? null },
    });
    return updated;
  }

  freeze(id: string, reason?: string, actorId?: string, nowMs: number = Date.now()): LicenseRecord {
    const ts = nowIso(nowMs);
    const updated = runImmediateTransaction(this.db, () => {
      const row = this.getRowForTransition(id);
      if (row.status !== 'active' && row.status !== 'inactive') {
        throw new CoreError(
          'INVALID_STATE_TRANSITION',
          `Cannot freeze license in status "${row.status}"`,
          409,
        );
      }

      let frozenRemainingSec: number | null = null;
      if (row.expires_at) {
        const remainingMs = parseIsoMs(row.expires_at) - nowMs;
        if (remainingMs <= 0) {
          throw new CoreError(
            'INVALID_STATE_TRANSITION',
            'Cannot freeze an already-expired license',
            409,
          );
        }
        frozenRemainingSec = Math.ceil(remainingMs / 1000);
      }

      this.db
        .prepare(
          `UPDATE licenses
           SET status = 'frozen', frozen_at = ?, frozen_remaining_sec = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(ts, frozenRemainingSec, ts, id);

      this.db
        .prepare(
          `UPDATE leases SET status = 'revoked', revoked_at = ?, revoke_reason = ?
           WHERE license_id = ? AND status IN ('active', 'dead', 'expired')`,
        )
        .run(ts, reason ?? 'License frozen', id);

      this.recordHistoryInTx(
        id,
        'frozen',
        { status: row.status, expiresAt: row.expires_at },
        { status: 'frozen', frozenAt: ts, frozenRemainingSec },
        actorId,
        reason,
        ts,
      );
      return this.getById(id)!;
    });

    const epoch = this.epochs.bump(`license:${id}`, nowMs);
    this.hotCache.invalidateLicense(id);
    this.bus?.emit({
      type: 'LICENSE_FROZEN',
      licenseId: id,
      productId: updated.productId,
      reason,
      epoch,
      at: ts,
    });
    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'license.frozen',
      resourceType: 'license',
      resourceId: id,
      productId: updated.productId,
      severity: 'medium',
      metadata: { frozenRemainingSec: updated.frozenRemainingSec, reason: reason ?? null },
    });
    return updated;
  }

  unfreeze(id: string, reason?: string, actorId?: string, nowMs: number = Date.now()): LicenseRecord {
    const ts = nowIso(nowMs);
    const updated = runImmediateTransaction(this.db, () => {
      const row = this.getRowForTransition(id);
      if (row.status !== 'frozen') {
        throw new CoreError(
          'INVALID_STATE_TRANSITION',
          `Cannot unfreeze license in status "${row.status}"`,
          409,
        );
      }

      const nextExpiresAt =
        row.frozen_remaining_sec !== null
          ? addSecondsIso(nowMs, row.frozen_remaining_sec)
          : row.expires_at;
      // Preserve running-clock resumption semantics (e.g. FROM_CREATION subscriptions whose
      // paused `frozen_remaining_sec` countdown resumes as `'active'`, per T1-F03-05), while
      // restoring never-used lazy-expiry/perpetual licenses (`nextExpiresAt === null`) via
      // `determineRestoredStatus()` so unused licenses stay `'inactive'`.
      const nextStatus: LicenseStatus =
        nextExpiresAt !== null
          ? parseIsoMs(nextExpiresAt) <= nowMs
            ? 'expired'
            : 'active'
          : this.determineRestoredStatus({ ...row, expires_at: nextExpiresAt }, nowMs);

      this.db
        .prepare(
          `UPDATE licenses
           SET status = ?, expires_at = ?, frozen_at = NULL, frozen_remaining_sec = NULL, updated_at = ?
           WHERE id = ?`,
        )
        .run(nextStatus, nextExpiresAt, ts, id);

      this.recordHistoryInTx(
        id,
        'unfrozen',
        { status: 'frozen', frozenRemainingSec: row.frozen_remaining_sec },
        { status: nextStatus, expiresAt: nextExpiresAt },
        actorId,
        reason,
        ts,
      );
      return this.getById(id)!;
    });

    const epoch = this.epochs.bump(`license:${id}`, nowMs);
    this.hotCache.invalidateLicense(id);
    this.bus?.emit({
      type: 'LICENSE_UPDATED',
      licenseId: id,
      productId: updated.productId,
      reason,
      epoch,
      at: ts,
    });
    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'license.unfrozen',
      resourceType: 'license',
      resourceId: id,
      productId: updated.productId,
      severity: 'medium',
      metadata: { status: updated.status, expiresAt: updated.expiresAt, reason: reason ?? null },
    });
    return updated;
  }

  extend(
    id: string,
    opts: { addSeconds?: number; newExpiresAt?: string; reason?: string; actorId?: string; nowMs?: number },
  ): LicenseRecord {
    const nowMs = opts.nowMs ?? Date.now();
    const ts = nowIso(nowMs);
    const updated = runImmediateTransaction(this.db, () => {
      const row = this.getRowForTransition(id);
      if (row.status === 'revoked') {
        throw new CoreError('INVALID_STATE_TRANSITION', 'Cannot extend a revoked license', 409);
      }

      let nextExpiresAt: string;
      if (opts.newExpiresAt) {
        nextExpiresAt = opts.newExpiresAt;
      } else if (opts.addSeconds !== undefined && opts.addSeconds > 0) {
        const baseMs =
          row.expires_at && parseIsoMs(row.expires_at) > nowMs
            ? parseIsoMs(row.expires_at)
            : nowMs;
        nextExpiresAt = addSecondsIso(baseMs, opts.addSeconds);
      } else {
        throw new CoreError(
          'VALIDATION_ERROR',
          'extend requires positive addSeconds or newExpiresAt',
          400,
        );
      }

      const nextStatus: LicenseStatus =
        row.status === 'expired' && parseIsoMs(nextExpiresAt) > nowMs ? 'active' : row.status;

      this.db
        .prepare('UPDATE licenses SET expires_at = ?, status = ?, updated_at = ? WHERE id = ?')
        .run(nextExpiresAt, nextStatus, ts, id);

      this.recordHistoryInTx(
        id,
        'extended',
        { expiresAt: row.expires_at, status: row.status },
        { expiresAt: nextExpiresAt, status: nextStatus },
        opts.actorId,
        opts.reason,
        ts,
      );
      return this.getById(id)!;
    });

    const epoch = this.epochs.bump(`license:${id}`, nowMs);
    this.hotCache.invalidateLicense(id);
    this.bus?.emit({
      type: 'LICENSE_UPDATED',
      licenseId: id,
      productId: updated.productId,
      epoch,
      at: ts,
    });
    this.auditLogs?.append({
      actorType: opts.actorId ? 'admin' : 'system',
      actorId: opts.actorId ?? 'system',
      action: 'license.extended',
      resourceType: 'license',
      resourceId: id,
      productId: updated.productId,
      severity: 'medium',
      metadata: { expiresAt: updated.expiresAt, reason: opts.reason ?? null },
    });
    return updated;
  }

  transfer(
    id: string,
    opts: {
      newUserId?: string | null;
      newPolicyId?: string;
      clearMachines?: boolean;
      reason?: string;
      actorId?: string;
      nowMs?: number;
    },
  ): LicenseRecord {
    const nowMs = opts.nowMs ?? Date.now();
    const ts = nowIso(nowMs);
    const updated = runImmediateTransaction(this.db, () => {
      const row = this.getRowForTransition(id);
      if (row.status === 'revoked') {
        throw new CoreError('INVALID_STATE_TRANSITION', 'Cannot transfer a revoked license', 409);
      }

      const nextPolicyId = opts.newPolicyId ?? row.policy_id;
      if (opts.newPolicyId) {
        const pol = this.policies.getById(opts.newPolicyId);
        if (!pol || pol.productId !== row.product_id) {
          throw new CoreError(
            'VALIDATION_ERROR',
            'Target policy must exist and belong to the same product',
            400,
          );
        }
      }
      const nextUserId = opts.newUserId !== undefined ? opts.newUserId : row.user_id;

      this.db
        .prepare('UPDATE licenses SET user_id = ?, policy_id = ?, updated_at = ? WHERE id = ?')
        .run(nextUserId, nextPolicyId, ts, id);

      if (opts.clearMachines) {
        this.db
          .prepare(
            `UPDATE machines SET status = 'deactivated', deactivated_at = ?
             WHERE license_id = ? AND status IN ('active', 'dead')`,
          )
          .run(ts, id);
        this.db
          .prepare(
            `UPDATE leases SET status = 'revoked', revoked_at = ?, revoke_reason = 'License transferred'
             WHERE license_id = ? AND status IN ('active', 'dead', 'expired')`,
          )
          .run(ts, id);
      }

      this.recordHistoryInTx(
        id,
        'transferred',
        { userId: row.user_id, policyId: row.policy_id },
        { userId: nextUserId, policyId: nextPolicyId, clearMachines: Boolean(opts.clearMachines) },
        opts.actorId,
        opts.reason,
        ts,
      );
      return this.getById(id)!;
    });

    const epoch = this.epochs.bump(`license:${id}`, nowMs);
    this.hotCache.invalidateLicense(id);
    this.bus?.emit({
      type: 'LICENSE_UPDATED',
      licenseId: id,
      productId: updated.productId,
      epoch,
      at: ts,
    });
    this.auditLogs?.append({
      actorType: opts.actorId ? 'admin' : 'system',
      actorId: opts.actorId ?? 'system',
      action: 'license.transferred',
      resourceType: 'license',
      resourceId: id,
      productId: updated.productId,
      severity: 'high',
      metadata: {
        userId: updated.userId,
        policyId: updated.policyId,
        clearMachines: Boolean(opts.clearMachines),
        reason: opts.reason ?? null,
      },
    });
    return updated;
  }

  rotateKey(
    id: string,
    reason?: string,
    actorId?: string,
    nowMs: number = Date.now(),
  ): { license: LicenseRecord; newPlaintextKey: string } {
    const ts = nowIso(nowMs);
    const { license, oldKeyHash, newPlaintextKey } = runImmediateTransaction(this.db, () => {
      const row = this.getRowForTransition(id);
      if (row.status === 'revoked') {
        throw new CoreError('INVALID_STATE_TRANSITION', 'Cannot rotate key of a revoked license', 409);
      }
      const product = this.products.getById(row.product_id);
      if (!product) throw new CoreError('NOT_FOUND', `Product "${row.product_id}" not found`, 404);

      const generated = generateLicenseKey(product.keyPrefix, this.keyPepper);
      this.db
        .prepare(
          `UPDATE licenses
           SET key_prefix = ?, key_last4 = ?, key_hash = ?, refresh_seq = refresh_seq + 1, updated_at = ?
           WHERE id = ?`,
        )
        .run(generated.keyPrefix, generated.keyLast4, generated.keyHash, ts, id);

      this.db
        .prepare(
          `UPDATE leases SET status = 'revoked', revoked_at = ?, revoke_reason = 'License key rotated'
           WHERE license_id = ? AND status IN ('active', 'dead', 'expired')`,
        )
        .run(ts, id);

      this.recordHistoryInTx(
        id,
        'rotated',
        { keyPrefix: row.key_prefix, keyLast4: row.key_last4 },
        { keyPrefix: generated.keyPrefix, keyLast4: generated.keyLast4 },
        actorId,
        reason,
        ts,
      );

      return {
        license: this.getById(id)!,
        oldKeyHash: row.key_hash,
        newPlaintextKey: generated.canonicalKey,
      };
    });

    const epoch = this.epochs.bump(`license:${id}`, nowMs);
    this.hotCache.invalidateLicenseKeyHash(oldKeyHash);
    this.hotCache.invalidateLicense(id);
    this.bus?.emit({
      type: 'LICENSE_ROTATED',
      licenseId: id,
      productId: license.productId,
      reason,
      epoch,
      at: ts,
    });
    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'license.key_rotated',
      resourceType: 'license',
      resourceId: id,
      productId: license.productId,
      severity: 'high',
      metadata: { reason: reason ?? null },
    });

    return { license, newPlaintextKey };
  }

  bulkAction(
    ids: readonly string[],
    action: 'suspend' | 'extend' | 'revoke' | 'freeze',
    opts: { addSeconds?: number; reason?: string; actorId?: string } = {},
  ): Array<{ id: string; ok: boolean; error?: string }> {
    if (ids.length > 1000) {
      throw new CoreError('VALIDATION_ERROR', 'bulkAction supports at most 1000 license IDs', 400);
    }
    return ids.map((id) => {
      try {
        if (action === 'suspend') this.suspend(id, opts.reason, opts.actorId);
        else if (action === 'revoke') this.revoke(id, opts.reason, opts.actorId);
        else if (action === 'freeze') this.freeze(id, opts.reason, opts.actorId);
        else if (action === 'extend') {
          this.extend(id, {
            addSeconds: opts.addSeconds,
            reason: opts.reason,
            actorId: opts.actorId,
          });
        }
        return { id, ok: true };
      } catch (err) {
        return { id, ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    });
  }

  /**
   * Executes lazy expiration updates inside an existing SQLite transaction without emitting
   * pub/sub events prematurely. Callers MUST commit the transaction before syncing RAM cache
   * and emitting `LICENSE_UPDATED`.
   */
  applyLazyExpiryInTx(
    licenseId: string,
    trigger: ExpirationBasis,
    nowMs: number = Date.now(),
  ): { license: LicenseRecord; mutated: boolean; epoch?: number } {
    const ts = nowIso(nowMs);
    let mutated = false;
    const row = this.getRowForTransition(licenseId);
    const policy = this.policies.getById(row.policy_id);
    if (!policy) return { license: mapLicenseRow(row), mutated: false };

    if (trigger === 'FROM_FIRST_VALIDATION' && !row.first_validated_at) {
      this.db
        .prepare(
          'UPDATE licenses SET first_validated_at = ?, updated_at = ? WHERE id = ? AND first_validated_at IS NULL',
        )
        .run(ts, ts, licenseId);
      mutated = true;
    }

    if (trigger === 'FROM_FIRST_ACTIVATION' && !row.first_activated_at) {
      this.db
        .prepare(
          'UPDATE licenses SET first_activated_at = ?, updated_at = ? WHERE id = ? AND first_activated_at IS NULL',
        )
        .run(ts, ts, licenseId);
      mutated = true;
    }

    const shouldActivateStatus =
      row.status === 'inactive' &&
      !(trigger === 'FROM_FIRST_VALIDATION' && policy.expirationBasis === 'FROM_FIRST_ACTIVATION');
    if (shouldActivateStatus) {
      this.db
        .prepare(
          "UPDATE licenses SET status = 'active', updated_at = ? WHERE id = ? AND status = 'inactive'",
        )
        .run(ts, licenseId);
      mutated = true;
    }

    if (
      row.expires_at === null &&
      policy.durationSeconds !== null &&
      policy.expirationBasis === trigger
    ) {
      const computedExpiry = addSecondsIso(nowMs, policy.durationSeconds);
      const info = this.db
        .prepare(
          'UPDATE licenses SET expires_at = ?, updated_at = ? WHERE id = ? AND expires_at IS NULL',
        )
        .run(computedExpiry, ts, licenseId);
      if (info.changes > 0) {
        mutated = true;
      }
    }

    const epoch = mutated ? this.epochs.bumpInTx(`license:${licenseId}`, nowMs) : undefined;
    return { license: this.getById(licenseId)!, mutated, epoch };
  }

  /**
   * Atomically applies lazy expiration for any of the 5 `expiration_basis` modes,
   * guarded by `WHERE expires_at IS NULL` so concurrent first calls never clobber each other.
   */
  applyLazyExpiry(
    licenseId: string,
    trigger: ExpirationBasis,
    nowMs: number = Date.now(),
  ): LicenseRecord {
    const ts = nowIso(nowMs);
    const outcome = runImmediateTransaction(this.db, () =>
      this.applyLazyExpiryInTx(licenseId, trigger, nowMs),
    );

    if (outcome.mutated && outcome.epoch !== undefined) {
      if (!this.db.inTransaction) {
        this.epochs.syncCache(`license:${licenseId}`, outcome.epoch);
      }
      this.hotCache.invalidateLicense(licenseId);
      this.bus?.emit({
        type: 'LICENSE_UPDATED',
        licenseId,
        productId: outcome.license.productId,
        epoch: outcome.epoch,
        at: ts,
      });
    }

    return outcome.license;
  }

  /**
   * Atomic usage metering (increment/decrement/reset) with 0-deduct overflow guard.
   */
  adjustUsage(
    licenseId: string,
    opts: {
      action: 'increment' | 'decrement' | 'reset';
      amount?: number;
      actorId?: string;
      nowMs?: number;
    },
  ): {
    ok: boolean;
    code: 'VALID' | 'QUOTA_EXCEEDED';
    uses: number;
    maxUses: number | null;
    remaining: number | null;
  } {
    const nowMs = opts.nowMs ?? Date.now();
    const ts = nowIso(nowMs);
    const amount = opts.amount ?? 1;
    if (opts.action !== 'reset' && (!Number.isSafeInteger(amount) || amount < 1)) {
      throw new CoreError('VALIDATION_ERROR', 'Usage amount must be a positive integer', 400);
    }

    const res = runImmediateTransaction(this.db, () => {
      const row = this.getRowForTransition(licenseId);
      const policy = this.policies.getById(row.policy_id);
      if (!policy) throw new CoreError('NOT_FOUND', `Policy "${row.policy_id}" not found`, 404);
      const maxUses = row.max_uses_override ?? policy.maxUses;

      if (opts.action === 'increment') {
        const updatedRow = this.db
          .prepare(
            `UPDATE licenses
             SET uses = uses + ?, updated_at = ?
             WHERE id = ? AND (? IS NULL OR uses + ? <= ?)
             RETURNING uses`,
          )
          .get(amount, ts, licenseId, maxUses, amount, maxUses) as { uses: number } | undefined;

        if (!updatedRow) {
          return {
            productId: row.product_id,
            policyId: row.policy_id,
            result: {
              ok: false,
              code: 'QUOTA_EXCEEDED' as const,
              uses: row.uses,
              maxUses,
              remaining: maxUses === null ? null : Math.max(0, maxUses - row.uses),
            },
          };
        }

        // Trigger FROM_FIRST_USE lazy expiry in the same transaction
        if (
          row.expires_at === null &&
          policy.durationSeconds !== null &&
          policy.expirationBasis === 'FROM_FIRST_USE'
        ) {
          const computedExpiry = addSecondsIso(nowMs, policy.durationSeconds);
          this.db
            .prepare(
              'UPDATE licenses SET expires_at = ?, updated_at = ? WHERE id = ? AND expires_at IS NULL',
            )
            .run(computedExpiry, ts, licenseId);
        }

        return {
          productId: row.product_id,
          policyId: row.policy_id,
          result: {
            ok: true,
            code: 'VALID' as const,
            uses: updatedRow.uses,
            maxUses,
            remaining: maxUses === null ? null : Math.max(0, maxUses - updatedRow.uses),
          },
        };
      }

      if (opts.action === 'decrement') {
        const updatedRow = this.db
          .prepare(
            `UPDATE licenses
             SET uses = MAX(0, uses - ?), updated_at = ?
             WHERE id = ?
             RETURNING uses`,
          )
          .get(amount, ts, licenseId) as { uses: number };
        return {
          productId: row.product_id,
          policyId: row.policy_id,
          result: {
            ok: true,
            code: 'VALID' as const,
            uses: updatedRow.uses,
            maxUses,
            remaining: maxUses === null ? null : Math.max(0, maxUses - updatedRow.uses),
          },
        };
      }

      // reset
      const updatedRow = this.db
        .prepare('UPDATE licenses SET uses = 0, updated_at = ? WHERE id = ? RETURNING uses')
        .get(ts, licenseId) as { uses: number };
      return {
        productId: row.product_id,
        policyId: row.policy_id,
        result: {
          ok: true,
          code: 'VALID' as const,
          uses: updatedRow.uses,
          maxUses,
          remaining: maxUses,
        },
      };
    });

    if (res.result.ok) {
      const epoch = this.epochs.bump(`license:${licenseId}`, nowMs);
      this.hotCache.invalidateLicense(licenseId);
      this.bus?.emit({
        type: 'LICENSE_UPDATED',
        licenseId,
        productId: res.productId,
        epoch,
        at: ts,
      });
    } else if (res.result.code === 'QUOTA_EXCEEDED') {
      this.webhooks?.enqueueEvent(
        'quota.exceeded',
        {
          licenseId,
          productId: res.productId,
          policyId: res.policyId,
          uses: res.result.uses,
          maxUses: res.result.maxUses,
          requestedDelta: amount,
          featureSlug: null,
        },
        res.productId,
        nowMs,
      );
    }
    return res.result;
  }

  /**
   * Atomically consumes per-feature entitlement usage quotas.
   * All requested features are validated BEFORE any increment occurs -> 0 deducted on partial failure.
   */
  consumeFeatureUsage(
    licenseId: string,
    deltas: Record<string, number>,
    nowMs: number = Date.now(),
  ): { ok: boolean; code: 'VALID' | 'ENTITLEMENT_MISSING' | 'QUOTA_EXCEEDED'; failedSlug?: string } {
    const entries = Object.entries(deltas);
    if (entries.length === 0) return { ok: true, code: 'VALID' };

    for (const [slug, delta] of entries) {
      if (!Number.isSafeInteger(delta) || delta < 1) {
        throw new CoreError('VALIDATION_ERROR', `Invalid feature usage delta for "${slug}"`, 400);
      }
    }

    const ts = nowIso(nowMs);
    const res = runImmediateTransaction(this.db, () => {
      const row = this.getRowForTransition(licenseId);
      const effective = this.getEffectiveEntitlements(licenseId, row.policy_id, nowMs);
      const bySlug = new Map(effective.map((e) => [e.slug, e]));

      for (const [slug, delta] of entries) {
        const ent = bySlug.get(slug);
        if (!ent || (ent.expiresAt !== null && parseIsoMs(ent.expiresAt) <= nowMs)) {
          return {
            productId: row.product_id,
            result: { ok: false, code: 'ENTITLEMENT_MISSING' as const, failedSlug: slug },
          };
        }
        if (ent.maxUses !== null && ent.uses + delta > ent.maxUses) {
          return {
            productId: row.product_id,
            result: { ok: false, code: 'QUOTA_EXCEEDED' as const, failedSlug: slug },
          };
        }
      }

      const upsertStmt = this.db.prepare(
        `INSERT INTO license_entitlements (license_id, entitlement_id, expires_at, max_uses, uses)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(license_id, entitlement_id) DO UPDATE SET uses = uses + excluded.uses`,
      );

      for (const [slug, delta] of entries) {
        const ent = bySlug.get(slug)!;
        upsertStmt.run(licenseId, ent.entitlementId, ent.expiresAt, ent.maxUses, delta);
      }

      return {
        productId: row.product_id,
        result: { ok: true, code: 'VALID' as const },
      };
    });

    if (res.result.ok) {
      const epoch = this.epochs.bump(`license:${licenseId}`, nowMs);
      this.hotCache.invalidateLicense(licenseId);
      this.bus?.emit({
        type: 'LICENSE_UPDATED',
        licenseId,
        productId: res.productId,
        epoch,
        at: ts,
      });
    }
    return res.result;
  }

  /**
   * Executes ALL validation Step 29 mutations (lazy expiry, license usage increment, and
   * per-feature entitlement usage consumption) inside ONE single BEGIN IMMEDIATE transaction.
   * Any quota or entitlement failure rolls back EVERY mutation cleanly with 0 side effects;
   * epoch bumps & HotCache invalidations run ONLY after SQLite commits.
   */
  commitValidationSideEffects(
    licenseId: string,
    opts: {
      applyLazyExpiryTrigger?: ExpirationBasis;
      incrementUsage?: number;
      featureUsage?: Record<string, number>;
      nowMs?: number;
    },
  ):
    | {
        ok: true;
        code: 'VALID';
        license: LicenseRecord;
        entitlements: EffectiveEntitlement[];
      }
    | {
        ok: false;
        code:
          | 'QUOTA_EXCEEDED'
          | 'ENTITLEMENT_MISSING'
          | 'REVOKED'
          | 'BANNED'
          | 'SUSPENDED'
          | 'FROZEN'
          | 'EXPIRED';
        failedSlug?: string;
        license: LicenseRecord;
        entitlements: EffectiveEntitlement[];
      } {
    const nowMs = opts.nowMs ?? Date.now();
    const ts = nowIso(nowMs);
    const featureEntries = opts.featureUsage ? Object.entries(opts.featureUsage) : [];

    for (const [slug, delta] of featureEntries) {
      if (!Number.isSafeInteger(delta) || delta < 1) {
        throw new CoreError('VALIDATION_ERROR', `Invalid feature usage delta for "${slug}"`, 400);
      }
    }
    if (
      opts.incrementUsage !== undefined &&
      (!Number.isSafeInteger(opts.incrementUsage) || opts.incrementUsage < 1)
    ) {
      throw new CoreError('VALIDATION_ERROR', 'Usage amount must be a positive integer', 400);
    }

    type RollbackCode =
      | 'QUOTA_EXCEEDED'
      | 'ENTITLEMENT_MISSING'
      | 'REVOKED'
      | 'BANNED'
      | 'SUSPENDED'
      | 'FROZEN'
      | 'EXPIRED';

    class AtomicValidationRollback {
      constructor(
        readonly code: RollbackCode,
        readonly failedSlug?: string,
      ) {}
    }

    let mutated = false;
    try {
      const committed = runImmediateTransaction(this.db, () => {
        const row = this.getRowForTransition(licenseId);
        const policy = this.policies.getById(row.policy_id);
        if (!policy) {
          throw new CoreError('NOT_FOUND', `Policy "${row.policy_id}" not found`, 404);
        }

        // Defensively guard against concurrent cross-process revocations/suspensions/expiry
        if (
          row.status === 'revoked' ||
          row.status === 'banned' ||
          row.status === 'suspended' ||
          row.status === 'frozen' ||
          row.status === 'expired'
        ) {
          const statusToCode = {
            revoked: 'REVOKED',
            banned: 'BANNED',
            suspended: 'SUSPENDED',
            frozen: 'FROZEN',
            expired: 'EXPIRED',
          } as const;
          throw new AtomicValidationRollback(statusToCode[row.status]);
        }
        if (row.starts_at && parseIsoMs(row.starts_at) > nowMs) {
          throw new AtomicValidationRollback('EXPIRED');
        }
        if (
          row.expires_at !== null &&
          parseIsoMs(row.expires_at) + policy.gracePeriodSeconds * 1000 <= nowMs
        ) {
          throw new AtomicValidationRollback('EXPIRED');
        }

        // 1. Atomic license usage increment with overflow check
        if (opts.incrementUsage !== undefined) {
          const maxUses = row.max_uses_override ?? policy.maxUses;
          const updatedRow = this.db
            .prepare(
              `UPDATE licenses
               SET uses = uses + ?, updated_at = ?
               WHERE id = ? AND status IN ('inactive', 'active') AND (? IS NULL OR uses + ? <= ?)
               RETURNING uses`,
            )
            .get(
              opts.incrementUsage,
              ts,
              licenseId,
              maxUses,
              opts.incrementUsage,
              maxUses,
            ) as { uses: number } | undefined;

          if (!updatedRow) {
            throw new AtomicValidationRollback('QUOTA_EXCEEDED');
          }
          mutated = true;

          if (
            row.expires_at === null &&
            policy.durationSeconds !== null &&
            policy.expirationBasis === 'FROM_FIRST_USE'
          ) {
            const computedExpiry = addSecondsIso(nowMs, policy.durationSeconds);
            this.db
              .prepare(
                'UPDATE licenses SET expires_at = ?, updated_at = ? WHERE id = ? AND expires_at IS NULL',
              )
              .run(computedExpiry, ts, licenseId);
          }
        }

        // 2. Atomic per-feature entitlement consumption (validate all before updating any)
        if (featureEntries.length > 0) {
          const effective = this.getEffectiveEntitlements(licenseId, row.policy_id, nowMs);
          const bySlug = new Map(effective.map((e) => [e.slug, e]));
          for (const [slug, delta] of featureEntries) {
            const ent = bySlug.get(slug);
            if (!ent || (ent.expiresAt !== null && parseIsoMs(ent.expiresAt) <= nowMs)) {
              throw new AtomicValidationRollback('ENTITLEMENT_MISSING', slug);
            }
            if (ent.maxUses !== null && ent.uses + delta > ent.maxUses) {
              throw new AtomicValidationRollback('QUOTA_EXCEEDED', slug);
            }
          }

          const upsertStmt = this.db.prepare(
            `INSERT INTO license_entitlements (license_id, entitlement_id, expires_at, max_uses, uses)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(license_id, entitlement_id) DO UPDATE SET uses = uses + excluded.uses`,
          );
          for (const [slug, delta] of featureEntries) {
            const ent = bySlug.get(slug)!;
            upsertStmt.run(licenseId, ent.entitlementId, ent.expiresAt, ent.maxUses, delta);
          }
          mutated = true;
        }

        // 3. Lazy expiry & first_validated_at / status activation inside the same transaction
        if (opts.applyLazyExpiryTrigger) {
          const trigger = opts.applyLazyExpiryTrigger;
          if (trigger === 'FROM_FIRST_VALIDATION' && !row.first_validated_at) {
            this.db
              .prepare(
                'UPDATE licenses SET first_validated_at = ?, updated_at = ? WHERE id = ? AND first_validated_at IS NULL',
              )
              .run(ts, ts, licenseId);
            mutated = true;
          }
          if (trigger === 'FROM_FIRST_ACTIVATION' && !row.first_activated_at) {
            this.db
              .prepare(
                'UPDATE licenses SET first_activated_at = ?, updated_at = ? WHERE id = ? AND first_activated_at IS NULL',
              )
              .run(ts, ts, licenseId);
            mutated = true;
          }
          const shouldActivateStatus =
            row.status === 'inactive' &&
            !(
              trigger === 'FROM_FIRST_VALIDATION' &&
              policy.expirationBasis === 'FROM_FIRST_ACTIVATION'
            );
          if (shouldActivateStatus) {
            this.db
              .prepare(
                "UPDATE licenses SET status = 'active', updated_at = ? WHERE id = ? AND status = 'inactive'",
              )
              .run(ts, licenseId);
            mutated = true;
          }
          if (
            row.expires_at === null &&
            policy.durationSeconds !== null &&
            policy.expirationBasis === trigger
          ) {
            const computedExpiry = addSecondsIso(nowMs, policy.durationSeconds);
            const info = this.db
              .prepare(
                'UPDATE licenses SET expires_at = ?, updated_at = ? WHERE id = ? AND expires_at IS NULL',
              )
              .run(computedExpiry, ts, licenseId);
            if (info.changes > 0) {
              mutated = true;
            }
          }
        }

        const freshLicense = this.getById(licenseId)!;
        const freshEntitlements = this.getEffectiveEntitlements(
          licenseId,
          freshLicense.policyId,
          nowMs,
        );
        return {
          ok: true as const,
          code: 'VALID' as const,
          license: freshLicense,
          entitlements: freshEntitlements,
        };
      });

      if (mutated) {
        const epoch = this.epochs.bump(`license:${licenseId}`, nowMs);
        this.hotCache.invalidateLicense(licenseId);
        this.bus?.emit({
          type: 'LICENSE_UPDATED',
          licenseId,
          productId: committed.license.productId,
          epoch,
          at: ts,
        });
      }
      return committed;
    } catch (err) {
      if (err instanceof AtomicValidationRollback) {
        const freshLicense = this.getById(licenseId)!;
        const freshEntitlements = this.getEffectiveEntitlements(
          licenseId,
          freshLicense.policyId,
          nowMs,
        );
        return {
          ok: false,
          code: err.code,
          failedSlug: err.failedSlug,
          license: freshLicense,
          entitlements: freshEntitlements,
        };
      }
      throw err;
    }
  }

  setLicenseEntitlement(
    licenseId: string,
    entitlementId: string,
    opts: { expiresAt?: string | null; maxUses?: number | null } = {},
  ): void {
    const lic = this.getById(licenseId);
    if (!lic) throw new CoreError('NOT_FOUND', `License "${licenseId}" not found`, 404);

    const ent = this.db
      .prepare('SELECT id, product_id FROM entitlements WHERE id = ?')
      .get(entitlementId) as { id: string; product_id: string } | undefined;
    if (!ent || ent.product_id !== lic.productId) {
      throw new CoreError('VALIDATION_ERROR', 'Entitlement does not belong to license product', 400);
    }

    this.db
      .prepare(
        `INSERT INTO license_entitlements (license_id, entitlement_id, expires_at, max_uses, uses)
         VALUES (?, ?, ?, ?, 0)
         ON CONFLICT(license_id, entitlement_id) DO UPDATE SET
           expires_at = excluded.expires_at,
           max_uses = excluded.max_uses`,
      )
      .run(licenseId, entitlementId, opts.expiresAt ?? null, opts.maxUses ?? null);

    const epoch = this.epochs.bump(`license:${licenseId}`);
    this.hotCache.invalidateLicense(licenseId);
    this.bus?.emit({
      type: 'LICENSE_UPDATED',
      licenseId,
      productId: lic.productId,
      epoch,
      at: nowIso(),
    });
  }

  removeLicenseEntitlement(licenseId: string, entitlementId: string): void {
    const lic = this.getById(licenseId);
    this.db
      .prepare('DELETE FROM license_entitlements WHERE license_id = ? AND entitlement_id = ?')
      .run(licenseId, entitlementId);
    const epoch = this.epochs.bump(`license:${licenseId}`);
    this.hotCache.invalidateLicense(licenseId);
    if (lic) {
      this.bus?.emit({
        type: 'LICENSE_UPDATED',
        licenseId,
        productId: lic.productId,
        epoch,
        at: nowIso(),
      });
    }
  }

  getHistory(
    licenseId: string,
    filters: { sort?: string; order?: string } & PaginationParams = {},
  ): PaginatedResult<LicenseHistoryRecord> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      LICENSE_HISTORY_SORT_COLUMNS,
      filters.sort,
      filters.order,
      'createdAt',
      'DESC',
    );

    const totalRow = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM license_history WHERE license_id = ?')
      .get(licenseId) as { cnt: number };

    const rows = this.db
      .prepare(
        `SELECT * FROM license_history WHERE license_id = ? ORDER BY ${orderBySql} LIMIT ? OFFSET ?`,
      )
      .all(licenseId, limit, offset) as Array<{
      id: string;
      license_id: string;
      action: string;
      old_state_json: string | null;
      new_state_json: string | null;
      actor_user_id: string | null;
      reason: string | null;
      created_at: string;
    }>;

    return {
      items: rows.map((r) => ({
        id: r.id,
        licenseId: r.license_id,
        action: r.action,
        oldState: r.old_state_json
          ? (JSON.parse(r.old_state_json) as Record<string, unknown>)
          : null,
        newState: r.new_state_json
          ? (JSON.parse(r.new_state_json) as Record<string, unknown>)
          : null,
        actorUserId: r.actor_user_id,
        reason: r.reason,
        createdAt: r.created_at,
      })),
      meta: {
        page,
        limit,
        total: totalRow.cnt,
        totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
      },
    };
  }

  buildProductCrl(
    productIdOrSlug: string,
    validitySeconds = 3600,
    nowMs: number = Date.now(),
  ): SignedCrlDocument {
    const product = this.products.getByIdOrSlug(productIdOrSlug);
    if (!product) {
      throw new CoreError('NOT_FOUND', `Product "${productIdOrSlug}" not found`, 404);
    }

    const revokedRows = this.db
      .prepare(
        `SELECT id FROM licenses
         WHERE product_id = ? AND status IN ('revoked', 'banned')
         ORDER BY id ASC`,
      )
      .all(product.id) as Array<{ id: string }>;

    const epoch = this.epochs.get(`product:${product.id}`);
    const generatedAt = nowIso(nowMs);
    const nextUpdate = addSecondsIso(nowMs, validitySeconds);
    const revokedLicenseIds = revokedRows.map((r) => r.id);

    const signingKey = this.signingKeys.getActiveSigningKey(product.signingKid);
    const payloadToSign = {
      productId: product.id,
      epoch,
      generatedAt,
      nextUpdate,
      revokedLicenseIds,
      kid: signingKey.kid,
    };
    const canonical = Buffer.from(canonicalizeJson(payloadToSign), 'utf8');
    const { kid, signatureB64 } = this.signingKeys.signBuffer(canonical, signingKey.kid);

    return {
      ...payloadToSign,
      kid,
      signature: signatureB64,
    };
  }

  generateOfflineCert(
    licenseId: string,
    opts: {
      domain: OfflineCertDomain;
      alg: OfflineCertAlg;
      canonicalLicenseKey?: string;
      fingerprint?: string | null;
      variables?: Record<string, unknown>;
      ttlSeconds?: number;
      consumableUntilMs?: number | null;
      triggerLazyExpiry?: boolean;
      nowMs?: number;
    },
  ): { pem: string; payload: OfflineCertPayload; kid: string } {
    const nowMs = opts.nowMs ?? Date.now();
    const ts = nowIso(nowMs);

    const buildAndSign = (): {
      pem: string;
      payload: OfflineCertPayload;
      kid: string;
      productId: string;
      mutatedEpoch?: number;
    } => {
      const license = this.getById(licenseId);
      if (!license) throw new CoreError('NOT_FOUND', `License "${licenseId}" not found`, 404);

      const policy = this.policies.getById(license.policyId);
      const product = this.products.getById(license.productId);
      if (!policy || !product) {
        throw new CoreError('NOT_FOUND', 'Policy or product not found for license', 404);
      }

      if (product.killSwitchEnabled) {
        throw new CoreError(
          'KILL_SWITCH_ACTIVE',
          product.killSwitchMessage || 'Product kill-switch is active',
          503,
        );
      }

      if (['revoked', 'banned', 'suspended', 'frozen', 'expired'].includes(license.status)) {
        throw new CoreError(
          'FORBIDDEN',
          `Cannot issue offline certificate for license in status "${license.status}"`,
          403,
        );
      }

      if (license.startsAt && parseIsoMs(license.startsAt) > nowMs) {
        throw new CoreError(
          'FORBIDDEN',
          'License validity window has not started yet',
          403,
        );
      }

      if (
        license.expiresAt !== null &&
        parseIsoMs(license.expiresAt) + policy.gracePeriodSeconds * 1000 <= nowMs
      ) {
        throw new CoreError('FORBIDDEN', 'License has expired', 403);
      }

      if (license.userId) {
        const owner = this.db
          .prepare('SELECT status, ban_reason FROM users WHERE id = ?')
          .get(license.userId) as { status: string; ban_reason: string | null } | undefined;
        if (!owner || owner.status !== 'active') {
          throw new CoreError(
            'FORBIDDEN',
            owner?.ban_reason ?? 'License owner account is not active',
            403,
          );
        }
      }

      if (!policy.allowOffline && opts.domain !== 'borrow') {
        throw new CoreError('FORBIDDEN', 'Offline certificates are disabled by this policy', 403);
      }
      if (opts.domain === 'borrow' && !policy.allowBorrow) {
        throw new CoreError('FORBIDDEN', 'Offline floating borrow is disabled by this policy', 403);
      }

      let verifiedCanonicalKey: string | undefined;
      if (opts.canonicalLicenseKey !== undefined) {
        const parsed = parseAndValidateLicenseKey(opts.canonicalLicenseKey);
        if (
          !parsed.valid ||
          !parsed.canonicalKey ||
          !safeEqual(hashLicenseKey(parsed.canonicalKey, this.keyPepper), license.keyHash)
        ) {
          throw new CoreError('FORBIDDEN', 'License key does not match license', 403);
        }
        verifiedCanonicalKey = parsed.canonicalKey;
      }

      // Atomically start lazy-expiry clock when requested (e.g. customer portal self-service
      // offline cert issuance on finite-duration FROM_FIRST_ACTIVATION / FROM_FIRST_VALIDATION trials)
      // so offline certificates can never grant indefinite usage without starting expiry.
      let effectiveLicense = license;
      let mutatedEpoch: number | undefined;
      if (
        opts.triggerLazyExpiry &&
        policy.durationSeconds !== null &&
        effectiveLicense.expiresAt === null &&
        (policy.expirationBasis === 'FROM_FIRST_ACTIVATION' ||
          policy.expirationBasis === 'FROM_FIRST_VALIDATION')
      ) {
        const lazyRes = this.applyLazyExpiryInTx(
          effectiveLicense.id,
          policy.expirationBasis,
          nowMs,
        );
        effectiveLicense = lazyRes.license;
        if (lazyRes.epoch !== undefined) {
          mutatedEpoch = lazyRes.epoch;
        }
      }

      let refreshSeq = effectiveLicense.refreshSeq;
      if (opts.domain === 'refresh') {
        const updated = this.db
          .prepare(
            'UPDATE licenses SET refresh_seq = refresh_seq + 1, updated_at = ? WHERE id = ? RETURNING refresh_seq',
          )
          .get(ts, licenseId) as { refresh_seq: number };
        refreshSeq = updated.refresh_seq;
        mutatedEpoch = this.epochs.bumpInTx(`license:${effectiveLicense.id}`, nowMs);
      }

      const activeEntitlements = this.getEffectiveEntitlements(
        effectiveLicense.id,
        policy.id,
        nowMs,
      )
        .filter((e) => e.active)
        .map((e) => e.slug);

      const ttlSec = opts.ttlSeconds ?? policy.offlineCertTtlSeconds;
      const certTtlExpiresAt = ttlSec > 0 ? nowMs + ttlSec * 1000 : null;
      const licExpiresAt = effectiveLicense.expiresAt
        ? parseIsoMs(effectiveLicense.expiresAt)
        : null;

      const licenseEpoch = mutatedEpoch ?? this.epochs.get(`license:${effectiveLicense.id}`);

      const effectiveExpiresAt =
        opts.domain === 'borrow'
          ? licExpiresAt !== null && certTtlExpiresAt !== null
            ? Math.min(licExpiresAt, certTtlExpiresAt)
            : (certTtlExpiresAt ?? licExpiresAt)
          : licExpiresAt;

      const payload: OfflineCertPayload = {
        schema: 1,
        type: opts.domain,
        issued_at: nowMs,
        expires_at: effectiveExpiresAt !== null ? nowIso(effectiveExpiresAt) : null,
        cert_ttl_expires_at: certTtlExpiresAt,
        ...(opts.consumableUntilMs !== undefined
          ? { consumable_until: opts.consumableUntilMs }
          : {}),
        ...(opts.domain === 'refresh' ? { refresh_seq: refreshSeq } : {}),
        revocation_epoch: Math.max(
          this.epochs.get('system'),
          this.epochs.get(`product:${product.id}`),
          licenseEpoch,
        ),
        license_id: effectiveLicense.id,
        product_id: product.id,
        policy_id: policy.id,
        license_type: policy.model,
        entitlements: activeEntitlements,
        variables: opts.variables ?? {},
        machine_fingerprint: opts.fingerprint ?? null,
        max_uses: effectiveLicense.maxUsesOverride ?? policy.maxUses,
        nonce: randomBase64Url(16),
      };

      const signingKey = this.signingKeys.getActiveSigningKey(product.signingKid);
      const pem = createOfflineCert(payload, signingKey, {
        alg: opts.alg,
        canonicalLicenseKey: verifiedCanonicalKey,
      });

      return { pem, payload, kid: signingKey.kid, productId: product.id, mutatedEpoch };
    };

    const needsTx = opts.domain === 'refresh' || opts.triggerLazyExpiry === true;
    const result = needsTx ? runImmediateTransaction(this.db, buildAndSign) : buildAndSign();

    if (result.mutatedEpoch !== undefined) {
      if (!this.db.inTransaction) {
        this.epochs.syncCache(`license:${licenseId}`, result.mutatedEpoch);
      }
      this.hotCache.invalidateLicense(licenseId);
      this.bus?.emit({
        type: 'LICENSE_UPDATED',
        licenseId,
        productId: result.productId,
        epoch: result.mutatedEpoch,
        at: ts,
      });
    }

    return { pem: result.pem, payload: result.payload, kid: result.kid };
  }
}
