import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import { hmacSha256Hex, sha256Hex } from '../crypto/hmac.js';
import { resolveNullableUserId } from '../db/connection.js';
import {
  ipMatchesCidr,
  normalizeIp,
  parseCidr,
  type ParsedCidr,
} from '../net/ip-cidr.js';
import {
  BLACKLIST_SORT_COLUMNS,
  normalizePagination,
  type PaginationParams,
  resolveOrderBy,
} from '../db/sql-allowlist.js';
import { CoreError } from '../errors.js';
import type { RevocationBus } from '../events/revocation-bus.js';
import { nowIso, parseIsoMs } from '../time.js';
import type {
  BlacklistRecord,
  BlacklistType,
  PaginatedResult,
} from '../types/domain.js';
import type { AuditLogService } from './audit-log.service.js';
import type { EpochService } from './epoch.service.js';

interface BlacklistRow {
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

export interface AddBlacklistInput {
  productId?: string | null;
  type: BlacklistType;
  value: string;
  reason?: string | null;
  expiresAt?: string | null;
  actorId?: string;
}

export interface BlacklistCheckContext {
  productId?: string | null;
  ip?: string | null;
  asn?: string | null;
  hwid?: string | null;
  hwids?: readonly string[];
  componentHashes?: readonly string[];
  userId?: string | null;
  emailHash?: string | null;
  keyPrefix?: string | null;
  username?: string | null;
  nowMs?: number;
}

export interface BlacklistCheckResult {
  blocked: boolean;
  matchedType?: BlacklistType;
  matchedEntryId?: string;
  reason?: string | null;
}

interface CompiledScope {
  exactByType: Map<BlacklistType, Map<string, { id: string; reason: string | null }>>;
  cidrs: Array<{ id: string; cidr: ParsedCidr; reason: string | null }>;
}

interface CompiledSnapshot {
  epoch: number;
  minExpiresAtMs: number;
  global: CompiledScope;
  byProduct: Map<string, CompiledScope>;
}

function emptyScope(): CompiledScope {
  return {
    exactByType: new Map(),
    cidrs: [],
  };
}

function mapBlacklistRow(row: BlacklistRow): BlacklistRecord {
  return {
    id: row.id,
    productId: row.product_id,
    type: row.type,
    value: row.value,
    valueHash: row.value_hash,
    reason: row.reason,
    expiresAt: row.expires_at,
    createdBy: row.created_by,
    createdAt: row.created_at,
  };
}

function normalizeBlacklistValue(type: BlacklistType, rawValue: string): string {
  const trimmed = rawValue.trim();
  if (!trimmed) {
    throw new CoreError('VALIDATION_ERROR', 'Blacklist value cannot be empty', 400);
  }
  if (type === 'ip') {
    const parsed = normalizeIp(trimmed);
    if (!parsed) {
      throw new CoreError('VALIDATION_ERROR', `Invalid IP address "${trimmed}"`, 400);
    }
    return parsed.canonical;
  }
  if (type === 'cidr') {
    const parsed = parseCidr(trimmed);
    if (!parsed) {
      throw new CoreError('VALIDATION_ERROR', `Invalid CIDR notation "${trimmed}"`, 400);
    }
    return parsed.canonical;
  }
  if (type === 'username' || type === 'email_hash' || type === 'component_hash') {
    return trimmed.toLowerCase();
  }
  if (type === 'key_prefix' || type === 'asn') {
    return trimmed.toUpperCase();
  }
  return trimmed;
}

export class BlacklistService {
  private readonly db: Database.Database;
  private readonly epochs: EpochService;
  private readonly bus?: RevocationBus;
  private readonly auditLogs?: AuditLogService;
  private readonly keyPepper?: Buffer;
  private snapshot: CompiledSnapshot | null = null;

  constructor(deps: {
    db: Database.Database;
    epochs: EpochService;
    bus?: RevocationBus;
    auditLogs?: AuditLogService;
    keyPepper?: Buffer;
  }) {
    this.db = deps.db;
    this.epochs = deps.epochs;
    this.bus = deps.bus;
    this.auditLogs = deps.auditLogs;
    this.keyPepper = deps.keyPepper;
  }

  private getCompiled(nowMs: number): CompiledSnapshot {
    const currentEpoch = this.epochs.get('blacklist');
    if (
      this.snapshot &&
      this.snapshot.epoch === currentEpoch &&
      nowMs < this.snapshot.minExpiresAtMs
    ) {
      return this.snapshot;
    }

    const now = nowIso(nowMs);
    const rows = this.db
      .prepare(
        `SELECT * FROM blacklists
         WHERE expires_at IS NULL OR expires_at > ?`,
      )
      .all(now) as BlacklistRow[];

    const globalScope = emptyScope();
    const byProduct = new Map<string, CompiledScope>();
    let minExpiresAtMs = Number.POSITIVE_INFINITY;

    for (const row of rows) {
      if (row.expires_at) {
        const expMs = parseIsoMs(row.expires_at);
        if (expMs < minExpiresAtMs) minExpiresAtMs = expMs;
      }

      let scope: CompiledScope;
      if (row.product_id === null) {
        scope = globalScope;
      } else {
        let existing = byProduct.get(row.product_id);
        if (!existing) {
          existing = emptyScope();
          byProduct.set(row.product_id, existing);
        }
        scope = existing;
      }

      if (row.type === 'cidr') {
        const parsedCidr = parseCidr(row.value);
        if (parsedCidr) {
          scope.cidrs.push({ id: row.id, cidr: parsedCidr, reason: row.reason });
        }
      } else {
        let map = scope.exactByType.get(row.type);
        if (!map) {
          map = new Map();
          scope.exactByType.set(row.type, map);
        }
        map.set(row.value_hash, { id: row.id, reason: row.reason });
        if (row.type === 'hwid' && this.keyPepper) {
          const pepperedHwid = hmacSha256Hex(this.keyPepper, `hwid:${row.value}`);
          const pepperedHash = sha256Hex(`hwid:${pepperedHwid}`);
          if (!map.has(pepperedHash)) {
            map.set(pepperedHash, { id: row.id, reason: row.reason });
          }
        }
      }
    }

    this.snapshot = {
      epoch: currentEpoch,
      minExpiresAtMs,
      global: globalScope,
      byProduct,
    };
    return this.snapshot;
  }

  invalidateCache(): void {
    this.snapshot = null;
  }

  add(input: AddBlacklistInput): BlacklistRecord {
    const normalized = normalizeBlacklistValue(input.type, input.value);
    const valueHash = sha256Hex(`${input.type}:${normalized}`);
    const id = crypto.randomUUID();
    const ts = nowIso();

    this.db
      .prepare(
        `INSERT INTO blacklists (
          id, product_id, type, value, value_hash, reason, expires_at, created_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.productId ?? null,
        input.type,
        normalized,
        valueHash,
        input.reason ?? null,
        input.expiresAt ?? null,
        resolveNullableUserId(this.db, input.actorId),
        ts,
      );

    const epoch = this.epochs.bump('blacklist');
    this.snapshot = null;

    this.bus?.emit({
      type: 'BLACKLIST_UPDATED',
      productId: input.productId ?? null,
      blacklistType: input.type,
      epoch,
      at: ts,
    });

    this.auditLogs?.append({
      actorType: input.actorId ? 'admin' : 'system',
      actorId: input.actorId ?? 'system',
      action: 'blacklist.added',
      resourceType: 'blacklist',
      resourceId: id,
      productId: input.productId ?? null,
      severity: 'high',
      metadata: { type: input.type, value: normalized, reason: input.reason ?? null },
    });

    return this.getById(id)!;
  }

  remove(id: string, actorId?: string): void {
    const existing = this.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Blacklist entry "${id}" not found`, 404);
    }

    this.db.prepare('DELETE FROM blacklists WHERE id = ?').run(id);
    const epoch = this.epochs.bump('blacklist');
    this.snapshot = null;
    const ts = nowIso();

    this.bus?.emit({
      type: 'BLACKLIST_UPDATED',
      productId: existing.productId,
      blacklistType: existing.type,
      epoch,
      at: ts,
    });

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'blacklist.removed',
      resourceType: 'blacklist',
      resourceId: id,
      productId: existing.productId,
      severity: 'medium',
      metadata: { type: existing.type, value: existing.value },
    });
  }

  getById(id: string): BlacklistRecord | null {
    const row = this.db.prepare('SELECT * FROM blacklists WHERE id = ?').get(id) as
      | BlacklistRow
      | undefined;
    return row ? mapBlacklistRow(row) : null;
  }

  list(
    filters: {
      productId?: string | null;
      type?: BlacklistType;
      includeExpired?: boolean;
      sort?: string;
      order?: string;
    } & PaginationParams = {},
  ): PaginatedResult<BlacklistRecord> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      BLACKLIST_SORT_COLUMNS,
      filters.sort,
      filters.order,
      'createdAt',
      'DESC',
    );

    const where: string[] = [];
    const params: unknown[] = [];
    if (filters.productId !== undefined) {
      if (filters.productId === null) {
        where.push('product_id IS NULL');
      } else {
        where.push('product_id = ?');
        params.push(filters.productId);
      }
    }
    if (filters.type) {
      where.push('type = ?');
      params.push(filters.type);
    }
    if (!filters.includeExpired) {
      where.push('(expires_at IS NULL OR expires_at > ?)');
      params.push(nowIso());
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM blacklists ${whereClause}`)
      .get(...params) as { cnt: number };
    const rows = this.db
      .prepare(`SELECT * FROM blacklists ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`)
      .all(...params, limit, offset) as BlacklistRow[];

    return {
      items: rows.map(mapBlacklistRow),
      meta: {
        page,
        limit,
        total: totalRow.cnt,
        totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
      },
    };
  }

  private checkScope(scope: CompiledScope, ctx: BlacklistCheckContext): BlacklistCheckResult {
    const checkExact = (
      type: BlacklistType,
      rawVal: string | null | undefined,
    ): BlacklistCheckResult | null => {
      if (!rawVal) return null;
      const map = scope.exactByType.get(type);
      if (!map || map.size === 0) return null;
      let norm: string;
      try {
        norm = normalizeBlacklistValue(type, rawVal);
      } catch {
        return null;
      }
      const hit = map.get(sha256Hex(`${type}:${norm}`));
      if (hit) {
        return {
          blocked: true,
          matchedType: type,
          matchedEntryId: hit.id,
          reason: hit.reason,
        };
      }
      return null;
    };

    const checks: Array<[BlacklistType, string | null | undefined]> = [
      ['ip', ctx.ip],
      ['asn', ctx.asn],
      ['hwid', ctx.hwid],
      ['user_id', ctx.userId],
      ['email_hash', ctx.emailHash],
      ['username', ctx.username],
    ];
    for (const [t, v] of checks) {
      const hit = checkExact(t, v);
      if (hit) return hit;
    }

    if (ctx.keyPrefix) {
      const exactKeyPrefixHit = checkExact('key_prefix', ctx.keyPrefix);
      if (exactKeyPrefixHit) return exactKeyPrefixHit;
      const dashIdx = ctx.keyPrefix.indexOf('-');
      if (dashIdx > 0) {
        const productPrefixHit = checkExact('key_prefix', ctx.keyPrefix.slice(0, dashIdx));
        if (productPrefixHit) return productPrefixHit;
      }
    }

    if (ctx.hwids && ctx.hwids.length > 0) {
      for (const hw of ctx.hwids) {
        const hit = checkExact('hwid', hw);
        if (hit) return hit;
      }
    }

    if (ctx.componentHashes && ctx.componentHashes.length > 0) {
      for (const ch of ctx.componentHashes) {
        const hit = checkExact('component_hash', ch);
        if (hit) return hit;
      }
    }

    if (ctx.ip && scope.cidrs.length > 0) {
      for (const entry of scope.cidrs) {
        if (ipMatchesCidr(ctx.ip, entry.cidr)) {
          return {
            blocked: true,
            matchedType: 'cidr',
            matchedEntryId: entry.id,
            reason: entry.reason,
          };
        }
      }
    }

    return { blocked: false };
  }

  check(ctx: BlacklistCheckContext): BlacklistCheckResult {
    const nowMs = ctx.nowMs ?? Date.now();
    const compiled = this.getCompiled(nowMs);

    const globalHit = this.checkScope(compiled.global, ctx);
    if (globalHit.blocked) return globalHit;

    if (ctx.productId) {
      const productScope = compiled.byProduct.get(ctx.productId);
      if (productScope) {
        const prodHit = this.checkScope(productScope, ctx);
        if (prodHit.blocked) return prodHit;
      }
    }

    return { blocked: false };
  }
}
