import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import {
  type ApiKeyEnv,
  generateApiKey,
  parseApiKey,
  verifyApiKeyHash,
} from '../crypto/api-key.js';
import { resolveNullableUserId, runImmediateTransaction } from '../db/connection.js';
import {
  API_KEY_SORT_COLUMNS,
  API_KEY_UPDATE_COLUMNS,
  buildAllowlistedUpdate,
  normalizePagination,
  type PaginationParams,
  resolveOrderBy,
} from '../db/sql-allowlist.js';
import { CoreError } from '../errors.js';
import { ipMatchesAny } from '../net/ip-cidr.js';
import { nowIso, parseIsoMs } from '../time.js';
import type { ApiKeyPublicDto, PaginatedResult } from '../types/domain.js';
import type { AuditLogService } from './audit-log.service.js';

interface ApiKeyRow {
  id: string;
  public_id: string;
  key_hash: string;
  environment: ApiKeyEnv;
  name: string;
  scopes_json: string;
  product_ids_json: string | null;
  allowed_ips_json: string | null;
  created_by: string | null;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface CreateApiKeyInput {
  environment?: ApiKeyEnv;
  name: string;
  scopes: string[];
  productIds?: string[] | null;
  allowedIps?: string[] | null;
  expiresAt?: string | null;
  actorId?: string | null;
}

export interface VerifyApiKeyResult {
  valid: boolean;
  apiKey?: ApiKeyPublicDto;
  reason?:
    | 'INVALID_FORMAT'
    | 'NOT_FOUND'
    | 'REVOKED'
    | 'EXPIRED'
    | 'HASH_MISMATCH'
    | 'IP_NOT_ALLOWED'
    | 'SCOPE_DENIED'
    | 'PRODUCT_DENIED';
}

function mapApiKeyPublic(row: ApiKeyRow): ApiKeyPublicDto {
  return {
    id: row.id,
    publicId: row.public_id,
    environment: row.environment,
    name: row.name,
    scopes: JSON.parse(row.scopes_json) as string[],
    productIds: row.product_ids_json ? (JSON.parse(row.product_ids_json) as string[]) : null,
    allowedIps: row.allowed_ips_json ? (JSON.parse(row.allowed_ips_json) as string[]) : null,
    createdBy: row.created_by,
    expiresAt: row.expires_at,
    lastUsedAt: row.last_used_at,
    revokedAt: row.revoked_at,
    createdAt: row.created_at,
  };
}

export class ApiKeyService {
  private readonly db: Database.Database;
  private readonly tokenPepper: Buffer;
  private readonly auditLogs?: AuditLogService;

  constructor(deps: {
    db: Database.Database;
    tokenPepper: Buffer;
    auditLogs?: AuditLogService;
  }) {
    this.db = deps.db;
    this.tokenPepper = deps.tokenPepper;
    this.auditLogs = deps.auditLogs;
  }

  create(input: CreateApiKeyInput): { apiKey: ApiKeyPublicDto; rawKey: string } {
    if (!input.name.trim()) {
      throw new CoreError('VALIDATION_ERROR', 'API key name is required', 400);
    }
    if (!Array.isArray(input.scopes) || input.scopes.length === 0) {
      throw new CoreError('VALIDATION_ERROR', 'At least one API key scope is required', 400);
    }

    const env: ApiKeyEnv = input.environment ?? 'live';
    const generated = generateApiKey(env, this.tokenPepper);
    const id = crypto.randomUUID();
    const ts = nowIso();

    this.db
      .prepare(
        `INSERT INTO api_keys (
          id, public_id, key_hash, environment, name, scopes_json,
          product_ids_json, allowed_ips_json, created_by, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        generated.publicId,
        generated.keyHash,
        env,
        input.name.trim(),
        JSON.stringify(input.scopes),
        input.productIds ? JSON.stringify(input.productIds) : null,
        input.allowedIps ? JSON.stringify(input.allowedIps) : null,
        resolveNullableUserId(this.db, input.actorId),
        input.expiresAt ?? null,
        ts,
      );

    this.auditLogs?.append({
      actorType: input.actorId ? 'admin' : 'system',
      actorId: input.actorId ?? 'system',
      action: 'api_key.created',
      resourceType: 'api_key',
      resourceId: id,
      severity: 'high',
      metadata: { publicId: generated.publicId, environment: env, scopes: input.scopes },
    });

    return { apiKey: this.getById(id)!, rawKey: generated.fullKey };
  }

  getById(id: string): ApiKeyPublicDto | null {
    const row = this.db.prepare('SELECT * FROM api_keys WHERE id = ?').get(id) as
      | ApiKeyRow
      | undefined;
    return row ? mapApiKeyPublic(row) : null;
  }

  verify(
    rawKey: string,
    opts: {
      clientIp?: string | null;
      requiredScope?: string;
      productId?: string;
      nowMs?: number;
    } = {},
  ): VerifyApiKeyResult {
    const parsed = parseApiKey(rawKey);
    if (!parsed) {
      return { valid: false, reason: 'INVALID_FORMAT' };
    }

    const row = this.db
      .prepare('SELECT * FROM api_keys WHERE public_id = ?')
      .get(parsed.publicId) as ApiKeyRow | undefined;

    if (!row || row.environment !== parsed.environment) {
      return { valid: false, reason: 'NOT_FOUND' };
    }

    // Constant-time HMAC verification BEFORE checking status
    if (!verifyApiKeyHash(rawKey, row.key_hash, this.tokenPepper)) {
      return { valid: false, reason: 'HASH_MISMATCH' };
    }

    const nowMs = opts.nowMs ?? Date.now();
    if (row.revoked_at !== null) {
      return { valid: false, reason: 'REVOKED' };
    }
    if (row.expires_at !== null && parseIsoMs(row.expires_at) <= nowMs) {
      return { valid: false, reason: 'EXPIRED' };
    }

    const dto = mapApiKeyPublic(row);

    if (dto.allowedIps && dto.allowedIps.length > 0) {
      if (!opts.clientIp || !ipMatchesAny(opts.clientIp, dto.allowedIps)) {
        return { valid: false, apiKey: dto, reason: 'IP_NOT_ALLOWED' };
      }
    }

    if (opts.requiredScope) {
      const hasScope =
        dto.scopes.includes('admin:full') ||
        dto.scopes.includes('*') ||
        dto.scopes.includes(opts.requiredScope);
      if (!hasScope) {
        return { valid: false, apiKey: dto, reason: 'SCOPE_DENIED' };
      }
    }

    if (opts.productId && dto.productIds && dto.productIds.length > 0) {
      if (!dto.productIds.includes(opts.productId)) {
        return { valid: false, apiKey: dto, reason: 'PRODUCT_DENIED' };
      }
    }

    this.db
      .prepare('UPDATE api_keys SET last_used_at = ? WHERE id = ?')
      .run(nowIso(nowMs), row.id);

    return { valid: true, apiKey: dto };
  }

  rotate(id: string, actorId?: string): { apiKey: ApiKeyPublicDto; rawKey: string } {
    const ts = nowIso();
    const newId = crypto.randomUUID();

    const rotated = runImmediateTransaction(this.db, () => {
      const existing = this.getById(id);
      if (!existing) throw new CoreError('NOT_FOUND', `API key "${id}" not found`, 404);
      if (existing.revokedAt) {
        throw new CoreError(
          'INVALID_STATE_TRANSITION',
          'API key is already revoked or rotated',
          409,
        );
      }

      const info = this.db
        .prepare('UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL')
        .run(ts, id);
      if (info.changes !== 1) {
        throw new CoreError(
          'INVALID_STATE_TRANSITION',
          'API key is already revoked or rotated',
          409,
        );
      }

      const generated = generateApiKey(existing.environment, this.tokenPepper);
      this.db
        .prepare(
          `INSERT INTO api_keys (
            id, public_id, key_hash, environment, name, scopes_json,
            product_ids_json, allowed_ips_json, created_by, expires_at, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          newId,
          generated.publicId,
          generated.keyHash,
          existing.environment,
          existing.name,
          JSON.stringify(existing.scopes),
          existing.productIds ? JSON.stringify(existing.productIds) : null,
          existing.allowedIps ? JSON.stringify(existing.allowedIps) : null,
          resolveNullableUserId(this.db, actorId ?? existing.createdBy),
          existing.expiresAt,
          ts,
        );

      return {
        apiKey: this.getById(newId)!,
        generated,
      };
    });

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'api_key.rotated',
      resourceType: 'api_key',
      resourceId: newId,
      severity: 'high',
      metadata: { oldId: id, newPublicId: rotated.generated.publicId },
    });

    return { apiKey: rotated.apiKey, rawKey: rotated.generated.fullKey };
  }

  revoke(id: string, actorId?: string): void {
    const existing = this.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `API key "${id}" not found`, 404);

    this.db.prepare('UPDATE api_keys SET revoked_at = ? WHERE id = ?').run(nowIso(), id);

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'api_key.revoked',
      resourceType: 'api_key',
      resourceId: id,
      severity: 'high',
      metadata: { publicId: existing.publicId },
    });
  }

  update(
    id: string,
    patch: {
      name?: string;
      scopes?: string[];
      productIds?: string[] | null;
      allowedIps?: string[] | null;
      expiresAt?: string | null;
    },
  ): ApiKeyPublicDto {
    const existing = this.getById(id);
    if (!existing) throw new CoreError('NOT_FOUND', `API key "${id}" not found`, 404);

    const dbPatch: Record<string, unknown> = {};
    if (patch.name !== undefined) dbPatch.name = patch.name.trim();
    if (patch.scopes !== undefined) dbPatch.scopesJson = JSON.stringify(patch.scopes);
    if (patch.productIds !== undefined) {
      dbPatch.productIdsJson = patch.productIds ? JSON.stringify(patch.productIds) : null;
    }
    if (patch.allowedIps !== undefined) {
      dbPatch.allowedIpsJson = patch.allowedIps ? JSON.stringify(patch.allowedIps) : null;
    }
    if (patch.expiresAt !== undefined) dbPatch.expiresAt = patch.expiresAt;

    const { setClauses, values } = buildAllowlistedUpdate(API_KEY_UPDATE_COLUMNS, dbPatch);
    if (setClauses.length === 0) return existing;

    values.push(id);
    this.db.prepare(`UPDATE api_keys SET ${setClauses.join(', ')} WHERE id = ?`).run(...values);
    return this.getById(id)!;
  }

  list(
    filters: {
      includeRevoked?: boolean;
      environment?: ApiKeyEnv;
      sort?: string;
      order?: string;
    } & PaginationParams = {},
  ): PaginatedResult<ApiKeyPublicDto> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      API_KEY_SORT_COLUMNS,
      filters.sort,
      filters.order,
      'createdAt',
      'DESC',
    );

    const where: string[] = [];
    const params: unknown[] = [];
    if (!filters.includeRevoked) {
      where.push('revoked_at IS NULL');
    }
    if (filters.environment) {
      where.push('environment = ?');
      params.push(filters.environment);
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM api_keys ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(`SELECT * FROM api_keys ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`)
      .all(...params, limit, offset) as ApiKeyRow[];

    return {
      items: rows.map(mapApiKeyPublic),
      meta: {
        page,
        limit,
        total: totalRow.cnt,
        totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
      },
    };
  }
}
