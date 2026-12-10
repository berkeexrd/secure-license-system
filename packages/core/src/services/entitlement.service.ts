import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import type { HotCache } from '../cache/hot-cache.js';
import { CoreError } from '../errors.js';
import type { RevocationBus } from '../events/revocation-bus.js';
import { nowIso } from '../time.js';
import type { EntitlementRecord } from '../types/domain.js';
import type { AuditLogService } from './audit-log.service.js';
import type { EpochService } from './epoch.service.js';

interface EntitlementRow {
  id: string;
  product_id: string;
  slug: string;
  name: string;
  description: string | null;
  created_at: string;
}

const ENTITLEMENT_SLUG_REGEX = /^[a-z0-9][a-z0-9._:-]{0,99}$/;

function mapEntitlementRow(row: EntitlementRow): EntitlementRecord {
  return {
    id: row.id,
    productId: row.product_id,
    slug: row.slug,
    name: row.name,
    description: row.description,
    createdAt: row.created_at,
  };
}

export class EntitlementService {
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

  create(
    productId: string,
    input: { slug: string; name: string; description?: string | null; actorId?: string },
  ): EntitlementRecord {
    const slug = input.slug.trim().toLowerCase();
    if (!ENTITLEMENT_SLUG_REGEX.test(slug)) {
      throw new CoreError('VALIDATION_ERROR', `Invalid entitlement slug "${input.slug}"`, 400);
    }

    const id = crypto.randomUUID();
    const ts = nowIso();
    try {
      this.db
        .prepare(
          `INSERT INTO entitlements (id, product_id, slug, name, description, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run(id, productId, slug, input.name.trim(), input.description ?? null, ts);
    } catch (err) {
      if (err instanceof Error && err.message.includes('UNIQUE constraint failed')) {
        throw new CoreError(
          'CONFLICT',
          `Entitlement "${slug}" already exists for product "${productId}"`,
          409,
        );
      }
      if (err instanceof Error && err.message.includes('FOREIGN KEY constraint failed')) {
        throw new CoreError('NOT_FOUND', `Product "${productId}" not found`, 404);
      }
      throw err;
    }

    const epoch = this.epochs.bump(`product:${productId}`);
    this.hotCache.invalidateProduct(productId);
    this.bus?.emit({
      type: 'PRODUCT_UPDATED',
      productId,
      epoch,
      at: ts,
    });

    this.auditLogs?.append({
      actorType: input.actorId ? 'admin' : 'system',
      actorId: input.actorId ?? 'system',
      action: 'entitlement.created',
      resourceType: 'entitlement',
      resourceId: id,
      productId,
      severity: 'low',
      metadata: { slug, name: input.name.trim() },
    });

    return this.getById(id)!;
  }

  getById(id: string): EntitlementRecord | null {
    const row = this.db.prepare('SELECT * FROM entitlements WHERE id = ?').get(id) as
      | EntitlementRow
      | undefined;
    return row ? mapEntitlementRow(row) : null;
  }

  getBySlug(productId: string, slug: string): EntitlementRecord | null {
    const row = this.db
      .prepare('SELECT * FROM entitlements WHERE product_id = ? AND slug = ?')
      .get(productId, slug.trim().toLowerCase()) as EntitlementRow | undefined;
    return row ? mapEntitlementRow(row) : null;
  }

  listByProduct(productId: string): EntitlementRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM entitlements WHERE product_id = ? ORDER BY slug ASC')
      .all(productId) as EntitlementRow[];
    return rows.map(mapEntitlementRow);
  }

  delete(id: string, actorId?: string): void {
    const existing = this.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Entitlement "${id}" not found`, 404);
    }
    this.db.prepare('DELETE FROM entitlements WHERE id = ?').run(id);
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
      action: 'entitlement.deleted',
      resourceType: 'entitlement',
      resourceId: id,
      productId: existing.productId,
      severity: 'medium',
      metadata: { slug: existing.slug },
    });
  }
}
