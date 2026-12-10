import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import { deriveMasterSubkey, openEnvelope, sealEnvelope } from '../crypto/aead.js';
import { resolveNullableUserId } from '../db/connection.js';
import {
  normalizePagination,
  type PaginationParams,
  resolveOrderBy,
  VARIABLE_SORT_COLUMNS,
} from '../db/sql-allowlist.js';
import { CoreError } from '../errors.js';
import { nowIso } from '../time.js';
import type {
  PaginatedResult,
  RuntimeVariableDto,
  VariableScope,
} from '../types/domain.js';
import type { AuditLogService } from './audit-log.service.js';

interface VariableRow {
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

export interface UpsertVariableInput {
  productId: string;
  scope: VariableScope;
  scopeId: string;
  varKey: string;
  value: string;
  isSecret?: boolean;
  requiredEntitlement?: string | null;
  actorId?: string;
}

export interface ResolveVariablesInput {
  productId: string;
  policyId: string;
  licenseId: string;
  userId?: string | null;
  activeEntitlementSlugs: readonly string[];
  keys?: readonly string[];
  includeSecrets?: boolean;
}

const VAR_KEY_REGEX = /^[a-zA-Z0-9._:-]{1,128}$/;
const SECRET_MASK = '••••••••';

export class VariableService {
  private readonly db: Database.Database;
  private readonly masterKek: Buffer;
  private readonly auditLogs?: AuditLogService;

  constructor(deps: {
    db: Database.Database;
    masterKek: Buffer;
    auditLogs?: AuditLogService;
  }) {
    this.db = deps.db;
    this.masterKek = deps.masterKek;
    this.auditLogs = deps.auditLogs;
  }

  private buildAad(
    productId: string,
    scope: VariableScope,
    scopeId: string,
    varKey: string,
  ): string {
    return `var:${productId}:${scope}:${scopeId}:${varKey}`;
  }

  private encryptSecret(
    value: string,
    productId: string,
    scope: VariableScope,
    scopeId: string,
    varKey: string,
  ): string {
    const subkey = deriveMasterSubkey(this.masterKek, 'variable');
    try {
      return sealEnvelope(value, subkey, this.buildAad(productId, scope, scopeId, varKey));
    } finally {
      subkey.fill(0);
    }
  }

  private decryptSecret(row: VariableRow): string {
    const subkey = deriveMasterSubkey(this.masterKek, 'variable');
    try {
      return openEnvelope(
        row.var_value_enc,
        subkey,
        this.buildAad(row.product_id, row.scope, row.scope_id, row.var_key),
      ).toString('utf8');
    } finally {
      subkey.fill(0);
    }
  }

  private mapDto(row: VariableRow, maskSecrets: boolean): RuntimeVariableDto {
    const isSecret = row.is_secret === 1;
    const value = isSecret
      ? maskSecrets
        ? SECRET_MASK
        : this.decryptSecret(row)
      : row.var_value_enc;

    return {
      id: row.id,
      productId: row.product_id,
      scope: row.scope,
      scopeId: row.scope_id,
      varKey: row.var_key,
      value,
      isSecret,
      requiredEntitlement: row.required_entitlement,
      updatedBy: row.updated_by,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  upsert(input: UpsertVariableInput): RuntimeVariableDto {
    const varKey = input.varKey.trim();
    if (!VAR_KEY_REGEX.test(varKey)) {
      throw new CoreError('VALIDATION_ERROR', `Invalid variable key "${input.varKey}"`, 400);
    }

    const isSecret = Boolean(input.isSecret);
    const storedVal = isSecret
      ? this.encryptSecret(input.value, input.productId, input.scope, input.scopeId, varKey)
      : input.value;
    const ts = nowIso();

    const existing = this.db
      .prepare(
        `SELECT id FROM runtime_variables
         WHERE product_id = ? AND scope = ? AND scope_id = ? AND var_key = ?`,
      )
      .get(input.productId, input.scope, input.scopeId, varKey) as { id: string } | undefined;

    const updatedByFk = resolveNullableUserId(this.db, input.actorId);
    let id: string;
    if (existing) {
      id = existing.id;
      this.db
        .prepare(
          `UPDATE runtime_variables
           SET var_value_enc = ?, is_secret = ?, required_entitlement = ?, updated_by = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(
          storedVal,
          isSecret ? 1 : 0,
          input.requiredEntitlement ?? null,
          updatedByFk,
          ts,
          id,
        );
    } else {
      id = crypto.randomUUID();
      this.db
        .prepare(
          `INSERT INTO runtime_variables (
            id, product_id, scope, scope_id, var_key, var_value_enc,
            is_secret, required_entitlement, updated_by, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          id,
          input.productId,
          input.scope,
          input.scopeId,
          varKey,
          storedVal,
          isSecret ? 1 : 0,
          input.requiredEntitlement ?? null,
          updatedByFk,
          ts,
          ts,
        );
    }

    this.auditLogs?.append({
      actorType: input.actorId ? 'admin' : 'system',
      actorId: input.actorId ?? 'system',
      action: existing ? 'variable.updated' : 'variable.created',
      resourceType: 'runtime_variable',
      resourceId: id,
      productId: input.productId,
      severity: isSecret ? 'high' : 'low',
      metadata: { scope: input.scope, scopeId: input.scopeId, varKey, isSecret },
    });

    return this.getById(id)!;
  }

  getById(id: string): RuntimeVariableDto | null {
    const row = this.db
      .prepare('SELECT * FROM runtime_variables WHERE id = ?')
      .get(id) as VariableRow | undefined;
    return row ? this.mapDto(row, true) : null;
  }

  list(
    filters: {
      productId?: string;
      scope?: VariableScope;
      scopeId?: string;
      sort?: string;
      order?: string;
    } & PaginationParams = {},
  ): PaginatedResult<RuntimeVariableDto> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      VARIABLE_SORT_COLUMNS,
      filters.sort,
      filters.order,
      'varKey',
      'ASC',
    );

    const where: string[] = [];
    const params: unknown[] = [];
    if (filters.productId) {
      where.push('product_id = ?');
      params.push(filters.productId);
    }
    if (filters.scope) {
      where.push('scope = ?');
      params.push(filters.scope);
    }
    if (filters.scopeId) {
      where.push('scope_id = ?');
      params.push(filters.scopeId);
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM runtime_variables ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(
        `SELECT * FROM runtime_variables ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`,
      )
      .all(...params, limit, offset) as VariableRow[];

    return {
      items: rows.map((r) => this.mapDto(r, true)),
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
    patch: { value?: string; isSecret?: boolean; requiredEntitlement?: string | null },
    actorId?: string,
  ): RuntimeVariableDto {
    const row = this.db
      .prepare('SELECT * FROM runtime_variables WHERE id = ?')
      .get(id) as VariableRow | undefined;
    if (!row) {
      throw new CoreError('NOT_FOUND', `Runtime variable "${id}" not found`, 404);
    }

    const nextIsSecret = patch.isSecret !== undefined ? patch.isSecret : row.is_secret === 1;
    let plaintextValue: string;
    if (patch.value !== undefined) {
      plaintextValue = patch.value;
    } else {
      plaintextValue = row.is_secret === 1 ? this.decryptSecret(row) : row.var_value_enc;
    }

    const storedVal = nextIsSecret
      ? this.encryptSecret(
          plaintextValue,
          row.product_id,
          row.scope,
          row.scope_id,
          row.var_key,
        )
      : plaintextValue;

    const nextEnt =
      patch.requiredEntitlement !== undefined
        ? patch.requiredEntitlement
        : row.required_entitlement;

    this.db
      .prepare(
        `UPDATE runtime_variables
         SET var_value_enc = ?, is_secret = ?, required_entitlement = ?, updated_by = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(
        storedVal,
        nextIsSecret ? 1 : 0,
        nextEnt,
        resolveNullableUserId(this.db, actorId),
        nowIso(),
        id,
      );

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'variable.updated',
      resourceType: 'runtime_variable',
      resourceId: id,
      productId: row.product_id,
      severity: nextIsSecret ? 'high' : 'low',
      metadata: { varKey: row.var_key, isSecret: nextIsSecret },
    });

    return this.getById(id)!;
  }

  delete(id: string, actorId?: string): void {
    const row = this.db
      .prepare('SELECT * FROM runtime_variables WHERE id = ?')
      .get(id) as VariableRow | undefined;
    if (!row) {
      throw new CoreError('NOT_FOUND', `Runtime variable "${id}" not found`, 404);
    }

    this.db.prepare('DELETE FROM runtime_variables WHERE id = ?').run(id);

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'variable.deleted',
      resourceType: 'runtime_variable',
      resourceId: id,
      productId: row.product_id,
      severity: 'medium',
      metadata: { varKey: row.var_key, scope: row.scope },
    });
  }

  /**
   * Decrypts a secret variable for an authorized admin and writes a synchronous audit entry.
   */
  reveal(id: string, actorId: string): { id: string; varKey: string; value: string; isSecret: boolean } {
    const row = this.db
      .prepare('SELECT * FROM runtime_variables WHERE id = ?')
      .get(id) as VariableRow | undefined;
    if (!row) {
      throw new CoreError('NOT_FOUND', `Runtime variable "${id}" not found`, 404);
    }

    const dto = this.mapDto(row, false);
    this.auditLogs?.append({
      actorType: 'admin',
      actorId,
      action: 'variable.revealed',
      resourceType: 'runtime_variable',
      resourceId: id,
      productId: row.product_id,
      severity: 'high',
      metadata: { varKey: row.var_key, scope: row.scope, scopeId: row.scope_id },
    });

    return {
      id: dto.id,
      varKey: dto.varKey,
      value: dto.value,
      isSecret: dto.isSecret,
    };
  }

  /**
   * Resolves runtime variables for an active authenticated lease and reports which resolved
   * keys came from `is_secret = 1` entries (without logging or exposing secret values in metadata).
   * Precedence: product < policy < license < user (last wins).
   * When `includeSecrets === false`, secret variables are strictly excluded (and shadow lower-scope keys).
   */
  resolveForLeaseDetailed(input: ResolveVariablesInput): {
    variables: Record<string, string>;
    secretKeys: string[];
  } {
    const entSet = new Set(input.activeEntitlementSlugs);
    const keyFilter = input.keys && input.keys.length > 0 ? new Set(input.keys) : null;
    const includeSecrets = input.includeSecrets !== false;

    const scopes: Array<[VariableScope, string]> = [
      ['product', input.productId],
      ['policy', input.policyId],
      ['license', input.licenseId],
    ];
    if (input.userId) {
      scopes.push(['user', input.userId]);
    }

    const stmt = this.db.prepare(
      `SELECT * FROM runtime_variables
       WHERE product_id = ? AND scope = ? AND scope_id = ?`,
    );

    const resolved: Record<string, string> = {};
    const resolvedSecretKeys = new Set<string>();
    for (const [scope, scopeId] of scopes) {
      const rows = stmt.all(input.productId, scope, scopeId) as VariableRow[];
      for (const row of rows) {
        if (keyFilter && !keyFilter.has(row.var_key)) continue;
        if (row.required_entitlement && !entSet.has(row.required_entitlement)) {
          continue;
        }
        if (row.is_secret === 1) {
          if (!includeSecrets) {
            delete resolved[row.var_key];
            resolvedSecretKeys.delete(row.var_key);
            continue;
          }
          resolved[row.var_key] = this.decryptSecret(row);
          resolvedSecretKeys.add(row.var_key);
        } else {
          resolved[row.var_key] = row.var_value_enc;
          resolvedSecretKeys.delete(row.var_key);
        }
      }
    }

    return {
      variables: resolved,
      secretKeys: [...resolvedSecretKeys].sort(),
    };
  }

  /**
   * Resolves runtime variables for an active authenticated lease.
   * Precedence: product < policy < license < user (last wins).
   * Filters by required_entitlement and decrypts secrets ONLY when `includeSecrets !== false`.
   */
  resolveForLease(input: ResolveVariablesInput): Record<string, string> {
    return this.resolveForLeaseDetailed(input).variables;
  }
}
