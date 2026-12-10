import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import type { HotCache } from '../cache/hot-cache.js';
import { safeEqual } from '../crypto/hmac.js';
import { runImmediateTransaction } from '../db/connection.js';
import {
  buildAllowlistedUpdate,
  normalizePagination,
  type PaginationParams,
  PRODUCT_SORT_COLUMNS,
  PRODUCT_UPDATE_COLUMNS,
  resolveOrderBy,
} from '../db/sql-allowlist.js';
import { CoreError } from '../errors.js';
import type { RevocationBus } from '../events/revocation-bus.js';
import { compareSemVer, isValidSemVer, nowIso } from '../time.js';
import type {
  EnumerationProtection,
  PaginatedResult,
  ProductRecord,
  ProductStatus,
} from '../types/domain.js';
import type { AuditLogService } from './audit-log.service.js';
import type { EpochService } from './epoch.service.js';

interface ProductRow {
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

export interface CreateProductInput {
  slug: string;
  name: string;
  description?: string | null;
  keyPrefix: string;
  signingKid?: string | null;
  minClientVersion?: string | null;
  latestClientVersion?: string | null;
  blockedVersions?: string[];
  updateUrl?: string | null;
  allowedBinaryHashes?: string[];
  enforceBinaryHash?: boolean;
  killSwitchEnabled?: boolean;
  killSwitchMessage?: string | null;
  enumerationProtection?: EnumerationProtection;
  actorId?: string;
}

export interface UpdateProductInput {
  name?: string;
  description?: string | null;
  signingKid?: string | null;
  minClientVersion?: string | null;
  latestClientVersion?: string | null;
  blockedVersions?: string[];
  updateUrl?: string | null;
  allowedBinaryHashes?: string[];
  enforceBinaryHash?: boolean;
  killSwitchEnabled?: boolean;
  killSwitchMessage?: string | null;
  enumerationProtection?: EnumerationProtection;
  status?: ProductStatus;
}

const SLUG_REGEX = /^[a-z0-9][a-z0-9_-]{1,63}$/;
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const KEY_PREFIX_REGEX = /^[A-Z0-9]{2,6}$/;
const SHA256_HEX_REGEX = /^[0-9a-fA-F]{64}$/;

function mapProductRow(row: ProductRow): ProductRecord {
  return {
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
  };
}

export function checkClientVersionGate(
  product: ProductRecord,
  clientVersion?: string | null,
): { ok: boolean; reason?: string } {
  if (clientVersion && product.blockedVersions.includes(clientVersion)) {
    return { ok: false, reason: `Client version "${clientVersion}" is blocked` };
  }
  if (product.minClientVersion) {
    if (!clientVersion || !isValidSemVer(clientVersion)) {
      return {
        ok: false,
        reason: `Valid SemVer clientVersion >= ${product.minClientVersion} is required`,
      };
    }
    if (compareSemVer(clientVersion, product.minClientVersion) < 0) {
      return {
        ok: false,
        reason: `Client version ${clientVersion} is older than minimum required ${product.minClientVersion}`,
      };
    }
  }
  return { ok: true };
}

export function checkBinaryHashGate(
  product: ProductRecord,
  binarySha256?: string | null,
): { ok: boolean; reason?: string } {
  if (!product.enforceBinaryHash) {
    return { ok: true };
  }
  if (!binarySha256 || !SHA256_HEX_REGEX.test(binarySha256)) {
    return { ok: false, reason: 'Valid 64-hex binarySha256 is required for this product' };
  }
  const normalized = binarySha256.toLowerCase();
  let matched = false;
  for (const allowed of product.allowedBinaryHashes) {
    if (safeEqual(normalized, allowed.toLowerCase())) {
      matched = true;
    }
  }
  return matched
    ? { ok: true }
    : { ok: false, reason: 'Client binary SHA-256 checksum is not in allowed whitelist' };
}

export class ProductService {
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

  create(input: CreateProductInput): ProductRecord {
    const slug = input.slug.trim().toLowerCase();
    if (!SLUG_REGEX.test(slug)) {
      throw new CoreError('VALIDATION_ERROR', `Invalid product slug "${input.slug}"`, 400);
    }
    const keyPrefix = input.keyPrefix.trim().toUpperCase();
    if (!KEY_PREFIX_REGEX.test(keyPrefix)) {
      throw new CoreError(
        'VALIDATION_ERROR',
        `Product keyPrefix "${input.keyPrefix}" must be 2-6 uppercase alphanumeric chars`,
        400,
      );
    }
    if (input.minClientVersion && !isValidSemVer(input.minClientVersion)) {
      throw new CoreError('VALIDATION_ERROR', 'minClientVersion must be valid SemVer 2.0.0', 400);
    }
    if (input.latestClientVersion && !isValidSemVer(input.latestClientVersion)) {
      throw new CoreError(
        'VALIDATION_ERROR',
        'latestClientVersion must be valid SemVer 2.0.0',
        400,
      );
    }

    const id = crypto.randomUUID();
    const ts = nowIso();
    const blockedVersionsJson = input.blockedVersions
      ? JSON.stringify(input.blockedVersions)
      : null;
    const allowedBinaryHashesJson = input.allowedBinaryHashes
      ? JSON.stringify(input.allowedBinaryHashes.map((h) => h.toLowerCase()))
      : null;

    try {
      this.db
        .prepare(
          `INSERT INTO products (
            id, slug, name, description, key_prefix, signing_kid,
            min_client_version, latest_client_version, blocked_versions_json,
            update_url, allowed_binary_hashes_json, enforce_binary_hash,
            kill_switch_enabled, kill_switch_message, enumeration_protection,
            status, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
        )
        .run(
          id,
          slug,
          input.name.trim(),
          input.description ?? null,
          keyPrefix,
          input.signingKid ?? null,
          input.minClientVersion ?? null,
          input.latestClientVersion ?? null,
          blockedVersionsJson,
          input.updateUrl ?? null,
          allowedBinaryHashesJson,
          input.enforceBinaryHash ? 1 : 0,
          input.killSwitchEnabled ? 1 : 0,
          input.killSwitchMessage ?? null,
          input.enumerationProtection ?? 'STANDARD',
          ts,
          ts,
        );
    } catch (err) {
      if (err instanceof Error && err.message.includes('UNIQUE constraint failed')) {
        throw new CoreError('CONFLICT', `Product slug "${slug}" already exists`, 409);
      }
      throw err;
    }

    const created = this.getById(id)!;
    if (!this.db.inTransaction) {
      this.hotCache.setProduct(created, undefined, this.epochs);
    }
    this.auditLogs?.append({
      actorType: input.actorId ? 'admin' : 'system',
      actorId: input.actorId ?? 'system',
      action: 'product.created',
      resourceType: 'product',
      resourceId: id,
      productId: id,
      severity: 'low',
      metadata: { slug, name: created.name, keyPrefix },
    });
    return created;
  }

  getById(id: string): ProductRecord | null {
    if (!this.db.inTransaction) {
      const cached = this.hotCache.getProductById(id, undefined, this.epochs);
      if (cached) return cached;
    }
    const row = this.db.prepare('SELECT * FROM products WHERE id = ?').get(id) as
      | ProductRow
      | undefined;
    if (!row) return null;
    const record = mapProductRow(row);
    if (!this.db.inTransaction) {
      this.hotCache.setProduct(record, undefined, this.epochs);
    }
    return record;
  }

  getBySlug(slug: string): ProductRecord | null {
    const norm = slug.trim().toLowerCase();
    if (!this.db.inTransaction) {
      const cached = this.hotCache.getProductBySlug(norm, undefined, this.epochs);
      if (cached) return cached;
    }
    const row = this.db.prepare('SELECT * FROM products WHERE slug = ?').get(norm) as
      | ProductRow
      | undefined;
    if (!row) return null;
    const record = mapProductRow(row);
    if (!this.db.inTransaction) {
      this.hotCache.setProduct(record, undefined, this.epochs);
    }
    return record;
  }

  getByIdOrSlug(idOrSlug: string): ProductRecord | null {
    const trimmed = idOrSlug.trim();
    const norm = trimmed.toLowerCase();
    if (!this.db.inTransaction) {
      const cachedById = this.hotCache.getProductById(idOrSlug, undefined, this.epochs);
      if (cachedById) return cachedById;
      const cachedBySlug = this.hotCache.getProductBySlug(norm, undefined, this.epochs);
      if (cachedBySlug) {
        if (!UUID_REGEX.test(trimmed)) {
          return cachedBySlug;
        }
        const idRow = this.db.prepare('SELECT * FROM products WHERE id = ?').get(idOrSlug) as
          | ProductRow
          | undefined;
        if (idRow) {
          const idRecord = mapProductRow(idRow);
          this.hotCache.setProduct(idRecord, undefined, this.epochs);
          return idRecord;
        }
        return cachedBySlug;
      }
    }

    const row = this.db
      .prepare(
        'SELECT * FROM products WHERE id = ? OR slug = ? ORDER BY CASE WHEN id = ? THEN 0 ELSE 1 END LIMIT 1',
      )
      .get(idOrSlug, norm, idOrSlug) as ProductRow | undefined;
    if (!row) return null;
    const record = mapProductRow(row);
    if (!this.db.inTransaction) {
      this.hotCache.setProduct(record, undefined, this.epochs);
    }
    return record;
  }

  list(
    filters: { status?: ProductStatus; search?: string; sort?: string; order?: string } & PaginationParams = {},
  ): PaginatedResult<ProductRecord> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      PRODUCT_SORT_COLUMNS,
      filters.sort,
      filters.order,
      'createdAt',
      'DESC',
    );

    const where: string[] = [];
    const params: unknown[] = [];
    if (filters.status) {
      where.push('status = ?');
      params.push(filters.status);
    }
    if (filters.search) {
      where.push('(name LIKE ? OR slug LIKE ?)');
      const pat = `%${filters.search}%`;
      params.push(pat, pat);
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM products ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(`SELECT * FROM products ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`)
      .all(...params, limit, offset) as ProductRow[];

    return {
      items: rows.map(mapProductRow),
      meta: {
        page,
        limit,
        total: totalRow.cnt,
        totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
      },
    };
  }

  update(id: string, patch: UpdateProductInput, actorId?: string): ProductRecord {
    const existing = this.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Product "${id}" not found`, 404);
    }

    if (patch.minClientVersion && !isValidSemVer(patch.minClientVersion)) {
      throw new CoreError('VALIDATION_ERROR', 'minClientVersion must be valid SemVer 2.0.0', 400);
    }
    if (patch.latestClientVersion && !isValidSemVer(patch.latestClientVersion)) {
      throw new CoreError(
        'VALIDATION_ERROR',
        'latestClientVersion must be valid SemVer 2.0.0',
        400,
      );
    }

    const dbPatch: Record<string, unknown> = {};
    if (patch.name !== undefined) dbPatch.name = patch.name.trim();
    if (patch.description !== undefined) dbPatch.description = patch.description;
    if (patch.signingKid !== undefined) dbPatch.signingKid = patch.signingKid;
    if (patch.minClientVersion !== undefined) dbPatch.minClientVersion = patch.minClientVersion;
    if (patch.latestClientVersion !== undefined) {
      dbPatch.latestClientVersion = patch.latestClientVersion;
    }
    if (patch.blockedVersions !== undefined) {
      dbPatch.blockedVersionsJson = JSON.stringify(patch.blockedVersions);
    }
    if (patch.updateUrl !== undefined) dbPatch.updateUrl = patch.updateUrl;
    if (patch.allowedBinaryHashes !== undefined) {
      dbPatch.allowedBinaryHashesJson = JSON.stringify(
        patch.allowedBinaryHashes.map((h) => h.toLowerCase()),
      );
    }
    if (patch.enforceBinaryHash !== undefined) {
      dbPatch.enforceBinaryHash = patch.enforceBinaryHash ? 1 : 0;
    }
    if (patch.killSwitchEnabled !== undefined) {
      dbPatch.killSwitchEnabled = patch.killSwitchEnabled ? 1 : 0;
    }
    if (patch.killSwitchMessage !== undefined) {
      dbPatch.killSwitchMessage = patch.killSwitchMessage;
    }
    if (patch.enumerationProtection !== undefined) {
      dbPatch.enumerationProtection = patch.enumerationProtection;
    }
    if (patch.status !== undefined) dbPatch.status = patch.status;

    const { setClauses, values } = buildAllowlistedUpdate(PRODUCT_UPDATE_COLUMNS, dbPatch);
    if (setClauses.length === 0) {
      return existing;
    }

    const ts = nowIso();
    setClauses.push('updated_at = ?');
    values.push(ts, id);

    const enablingKillSwitch = patch.killSwitchEnabled === true;
    const killSwitchToggled =
      enablingKillSwitch || (patch.killSwitchEnabled === false && existing.killSwitchEnabled);
    const effectiveKillSwitchMsg =
      patch.killSwitchMessage !== undefined
        ? patch.killSwitchMessage
        : existing.killSwitchMessage;

    const epoch = runImmediateTransaction(this.db, () => {
      this.db.prepare(`UPDATE products SET ${setClauses.join(', ')} WHERE id = ?`).run(...values);

      if (enablingKillSwitch) {
        this.db
          .prepare(
            `UPDATE leases
             SET status = 'revoked', revoked_at = ?, revoke_reason = ?
             WHERE product_id = ? AND status IN ('active', 'dead', 'expired')`,
          )
          .run(ts, effectiveKillSwitchMsg ?? 'Product kill switch enabled', id);
      }

      return this.epochs.bumpInTx(`product:${id}`);
    });

    if (!this.db.inTransaction) {
      this.epochs.syncCache(`product:${id}`, epoch);
    }
    this.hotCache.invalidateProduct(id);

    const updated = this.getById(id)!;
    if (killSwitchToggled) {
      this.bus?.emit({
        type: 'PRODUCT_KILL_SWITCH',
        productId: id,
        enabled: updated.killSwitchEnabled,
        message: updated.killSwitchMessage,
        epoch,
        at: ts,
      });
    } else {
      this.bus?.emit({
        type: 'PRODUCT_UPDATED',
        productId: id,
        epoch,
        at: ts,
      });
    }

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: enablingKillSwitch ? 'product.kill_switch.enabled' : 'product.updated',
      resourceType: 'product',
      resourceId: id,
      productId: id,
      severity: enablingKillSwitch ? 'critical' : 'medium',
      metadata: { updatedFields: Object.keys(dbPatch) },
    });

    return updated;
  }

  toggleKillSwitch(
    productId: string,
    enabled: boolean,
    message?: string | null,
    actorId?: string,
  ): ProductRecord {
    const existing = this.getById(productId);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Product "${productId}" not found`, 404);
    }

    const ts = nowIso();
    const finalMessage =
      message !== undefined ? message : enabled ? existing.killSwitchMessage : null;

    const epoch = runImmediateTransaction(this.db, () => {
      this.db
        .prepare(
          `UPDATE products
           SET kill_switch_enabled = ?, kill_switch_message = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(enabled ? 1 : 0, finalMessage, ts, productId);

      if (enabled) {
        this.db
          .prepare(
            `UPDATE leases
             SET status = 'revoked', revoked_at = ?, revoke_reason = ?
             WHERE product_id = ? AND status IN ('active', 'dead', 'expired')`,
          )
          .run(ts, finalMessage ?? 'Product kill switch enabled', productId);
      }

      return this.epochs.bumpInTx(`product:${productId}`);
    });

    if (!this.db.inTransaction) {
      this.epochs.syncCache(`product:${productId}`, epoch);
    }
    this.hotCache.invalidateProduct(productId);

    this.bus?.emit({
      type: 'PRODUCT_KILL_SWITCH',
      productId,
      enabled,
      message: finalMessage,
      epoch,
      at: ts,
    });

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: enabled ? 'product.kill_switch.enabled' : 'product.kill_switch.disabled',
      resourceType: 'product',
      resourceId: productId,
      productId,
      severity: enabled ? 'critical' : 'high',
      metadata: { enabled, message: finalMessage },
    });

    return this.getById(productId)!;
  }

  delete(id: string, actorId?: string): void {
    const ts = nowIso();
    const { existing, epoch } = runImmediateTransaction(this.db, () => {
      const existingRow = this.db.prepare('SELECT * FROM products WHERE id = ?').get(id) as
        | ProductRow
        | undefined;
      if (!existingRow) {
        throw new CoreError('NOT_FOUND', `Product "${id}" not found`, 404);
      }

      const licCount = this.db
        .prepare('SELECT COUNT(*) AS cnt FROM licenses WHERE product_id = ?')
        .get(id) as { cnt: number };
      if (licCount.cnt > 0) {
        throw new CoreError(
          'CONFLICT',
          `Cannot delete product "${id}" while ${licCount.cnt} licenses exist; archive it instead`,
          409,
        );
      }

      this.db.prepare('DELETE FROM products WHERE id = ?').run(id);
      return {
        existing: mapProductRow(existingRow),
        epoch: this.epochs.bumpInTx(`product:${id}`),
      };
    });
    if (!this.db.inTransaction) {
      this.epochs.syncCache(`product:${id}`, epoch);
    }
    this.hotCache.invalidateProduct(id);
    this.bus?.emit({
      type: 'PRODUCT_UPDATED',
      productId: id,
      epoch,
      at: ts,
    });

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'product.deleted',
      resourceType: 'product',
      resourceId: id,
      productId: id,
      severity: 'high',
      metadata: { slug: existing.slug },
    });
  }

  checkClientVersion(product: ProductRecord, clientVersion?: string | null) {
    return checkClientVersionGate(product, clientVersion);
  }

  checkBinaryHash(product: ProductRecord, binarySha256?: string | null) {
    return checkBinaryHashGate(product, binarySha256);
  }
}
