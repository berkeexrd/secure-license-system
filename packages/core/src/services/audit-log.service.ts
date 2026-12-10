import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import { canonicalizeJson, stripUndefined } from '../crypto/canonical-json.js';
import type { JwksDocument } from '../crypto/ed25519.js';
import { sha256Hex } from '../crypto/hmac.js';
import { runImmediateTransaction } from '../db/connection.js';
import {
  AUDIT_LOG_SORT_COLUMNS,
  normalizePagination,
  type PaginationParams,
  resolveOrderBy,
} from '../db/sql-allowlist.js';
import type { RevocationBus } from '../events/revocation-bus.js';
import { nowIso } from '../time.js';
import type {
  AuditActorType,
  AuditCheckpointRecord,
  AuditLogRecord,
  PaginatedResult,
  Severity,
} from '../types/domain.js';

export const AUDIT_GENESIS_HASH = '0'.repeat(64);

export interface AuditHashInput {
  id: string;
  sequence: number;
  timestamp: string;
  actorType: string;
  actorId: string;
  action: string;
  resourceType: string;
  resourceId: string;
  productId: string | null;
  severity: string;
  clientIp: string | null;
  userAgent: string | null;
  metadataCanonical: string;
  prevHash: string;
}

export function computeAuditEntryHash(entry: AuditHashInput): string {
  const payload = canonicalizeJson([
    entry.id,
    entry.sequence,
    entry.timestamp,
    entry.actorType,
    entry.actorId,
    entry.action,
    entry.resourceType,
    entry.resourceId,
    entry.productId ?? '',
    entry.severity,
    entry.clientIp ?? '',
    entry.userAgent ?? '',
    entry.metadataCanonical,
    entry.prevHash,
  ]);
  return sha256Hex(payload);
}

export interface AppendAuditInput {
  actorType: AuditActorType;
  actorId: string;
  action: string;
  resourceType: string;
  resourceId: string;
  productId?: string | null;
  severity?: Severity;
  clientIp?: string | null;
  userAgent?: string | null;
  metadata?: Record<string, unknown> | null;
  timestamp?: string;
}

export interface AuditChainVerifyResult {
  valid: boolean;
  checkedCount: number;
  headSequence: number;
  headHash: string;
  firstBrokenSequence: number | null;
  reason?: string;
  expectedHash?: string;
  actualHash?: string;
  checkpointsVerified: number;
}

export interface AuditSignerDelegate {
  signBuffer(data: Buffer, preferredKid?: string | null): {
    kid: string;
    signature: Buffer;
    signatureB64: string;
  };
  verifyBuffer(
    kid: string,
    data: Buffer,
    signature: Buffer,
    opts?: { allowExpiredRetiring?: boolean; nowMs?: number },
  ): boolean;
  getJwks(): JwksDocument;
  getActiveSigningKey?(preferredKid?: string | null): { kid: string };
}

interface AuditRow {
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

interface CheckpointRow {
  id: string;
  up_to_sequence: number;
  head_hash: string;
  kid: string;
  signature: string;
  created_at: string;
}

function mapAuditRow(row: AuditRow): AuditLogRecord {
  return {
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
    metadata: row.metadata_json ? (JSON.parse(row.metadata_json) as Record<string, unknown>) : null,
    prevHash: row.prev_hash,
    entryHash: row.entry_hash,
  };
}

function mapCheckpointRow(row: CheckpointRow): AuditCheckpointRecord {
  return {
    id: row.id,
    upToSequence: row.up_to_sequence,
    headHash: row.head_hash,
    kid: row.kid,
    signature: row.signature,
    createdAt: row.created_at,
  };
}

function buildCheckpointSigningBytes(upToSequence: number, headHash: string): Buffer {
  return Buffer.from(
    canonicalizeJson({
      up_to_sequence: upToSequence,
      head_hash: headHash,
    }),
    'utf8',
  );
}

function buildLegacyCheckpointSigningBytes(
  upToSequence: number,
  headHash: string,
  kid: string,
  createdAt: string,
): Buffer {
  return Buffer.from(
    canonicalizeJson({
      up_to_sequence: upToSequence,
      head_hash: headHash,
      kid,
      created_at: createdAt,
    }),
    'utf8',
  );
}

export class AuditLogService {
  private readonly db: Database.Database;
  private readonly bus?: RevocationBus;
  private signer: AuditSignerDelegate | null = null;

  constructor(db: Database.Database, options?: { bus?: RevocationBus; signer?: AuditSignerDelegate }) {
    this.db = db;
    this.bus = options?.bus;
    this.signer = options?.signer ?? null;
  }

  setSigner(signer: AuditSignerDelegate): void {
    this.signer = signer;
  }

  append(input: AppendAuditInput): AuditLogRecord {
    const records = this.appendBatch([input]);
    return records[0];
  }

  appendBatch(inputs: readonly AppendAuditInput[]): AuditLogRecord[] {
    if (inputs.length === 0) return [];

    const inserted = runImmediateTransaction(this.db, () => {
      const head = this.db
        .prepare('SELECT sequence, entry_hash FROM audit_logs ORDER BY sequence DESC LIMIT 1')
        .get() as { sequence: number; entry_hash: string } | undefined;

      let seq = head ? head.sequence : 0;
      let prevHash = head ? head.entry_hash : AUDIT_GENESIS_HASH;

      const insertStmt = this.db.prepare(
        `INSERT INTO audit_logs (
          id, sequence, timestamp, actor_type, actor_id, action,
          resource_type, resource_id, product_id, severity,
          client_ip, user_agent, metadata_json, prev_hash, entry_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );

      const results: AuditLogRecord[] = [];
      for (const item of inputs) {
        seq += 1;
        const id = crypto.randomUUID();
        const timestamp = item.timestamp ?? nowIso();
        const severity: Severity = item.severity ?? 'low';
        const productId = item.productId ?? null;
        const clientIp = item.clientIp ?? null;
        const userAgent = item.userAgent ?? null;
        const metadataCanonical =
          item.metadata !== undefined && item.metadata !== null
            ? canonicalizeJson(stripUndefined(item.metadata))
            : 'null';
        const metadataJson =
          item.metadata !== undefined && item.metadata !== null ? metadataCanonical : null;

        const entryHash = computeAuditEntryHash({
          id,
          sequence: seq,
          timestamp,
          actorType: item.actorType,
          actorId: item.actorId,
          action: item.action,
          resourceType: item.resourceType,
          resourceId: item.resourceId,
          productId,
          severity,
          clientIp,
          userAgent,
          metadataCanonical,
          prevHash,
        });

        insertStmt.run(
          id,
          seq,
          timestamp,
          item.actorType,
          item.actorId,
          item.action,
          item.resourceType,
          item.resourceId,
          productId,
          severity,
          clientIp,
          userAgent,
          metadataJson,
          prevHash,
          entryHash,
        );

        results.push({
          id,
          sequence: seq,
          timestamp,
          actorType: item.actorType,
          actorId: item.actorId,
          action: item.action,
          resourceType: item.resourceType,
          resourceId: item.resourceId,
          productId,
          severity,
          clientIp,
          userAgent,
          metadata: metadataJson ? (JSON.parse(metadataJson) as Record<string, unknown>) : null,
          prevHash,
          entryHash,
        });

        prevHash = entryHash;
      }

      return results;
    });

    if (this.bus) {
      for (const rec of inserted) {
        this.bus.emit({
          type: 'AUDIT_EVENT',
          summary: {
            sequence: rec.sequence,
            action: rec.action,
            actorType: rec.actorType,
            actorId: rec.actorId,
            resourceType: rec.resourceType,
            resourceId: rec.resourceId,
            severity: rec.severity,
          },
          at: rec.timestamp,
        });
      }
    }

    return inserted;
  }

  createCheckpoint(nowMs: number = Date.now()): AuditCheckpointRecord | null {
    if (!this.signer) {
      throw new Error('AuditLogService requires SigningKeyService to create checkpoints');
    }
    const signer = this.signer;

    return runImmediateTransaction(this.db, () => {
      const head = this.db
        .prepare('SELECT sequence, entry_hash FROM audit_logs ORDER BY sequence DESC LIMIT 1')
        .get() as { sequence: number; entry_hash: string } | undefined;

      if (!head) return null;

      const existing = this.db
        .prepare('SELECT * FROM audit_checkpoints WHERE up_to_sequence = ?')
        .get(head.sequence) as CheckpointRow | undefined;
      if (existing) {
        return mapCheckpointRow(existing);
      }

      const id = crypto.randomUUID();
      const createdAt = nowIso(nowMs);
      const preferredKid = signer.getActiveSigningKey
        ? signer.getActiveSigningKey().kid
        : (signer.getJwks().keys[0]?.kid ?? '');
      const signingBytes = buildCheckpointSigningBytes(head.sequence, head.entry_hash);
      const { kid, signatureB64 } = signer.signBuffer(signingBytes, preferredKid || undefined);

      this.db
        .prepare(
          `INSERT INTO audit_checkpoints (id, up_to_sequence, head_hash, kid, signature, created_at)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run(id, head.sequence, head.entry_hash, kid, signatureB64, createdAt);

      return {
        id,
        upToSequence: head.sequence,
        headHash: head.entry_hash,
        kid,
        signature: signatureB64,
        createdAt,
      };
    });
  }

  listCheckpoints(): AuditCheckpointRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM audit_checkpoints ORDER BY up_to_sequence DESC')
      .all() as CheckpointRow[];
    return rows.map(mapCheckpointRow);
  }

  /**
   * Streams audit rows in sequence ASC order (O(1) RAM) verifying:
   * 1. Monotonic sequence continuity
   * 2. Previous hash linkage
   * 3. Canonical SHA-256 entry hash recomputation
   * 4. All Ed25519-signed checkpoints within range
   */
  verifyChain(opts?: { fromSequence?: number; toSequence?: number }): AuditChainVerifyResult {
    const fromSeq = opts?.fromSequence ?? 1;
    const toSeq = opts?.toSequence;

    // Anchor prevHash for partial range starting > 1
    let expectedPrevHash = AUDIT_GENESIS_HASH;
    if (fromSeq > 1) {
      const anchor = this.db
        .prepare('SELECT entry_hash FROM audit_logs WHERE sequence = ?')
        .get(fromSeq - 1) as { entry_hash: string } | undefined;
      if (!anchor) {
        return {
          valid: false,
          checkedCount: 0,
          headSequence: 0,
          headHash: AUDIT_GENESIS_HASH,
          firstBrokenSequence: fromSeq - 1,
          reason: 'MISSING_ANCHOR_SEQUENCE',
          checkpointsVerified: 0,
        };
      }
      expectedPrevHash = anchor.entry_hash;
    }

    // Load checkpoints in range keyed by up_to_sequence
    const cpRows = (
      toSeq !== undefined
        ? this.db
            .prepare(
              'SELECT * FROM audit_checkpoints WHERE up_to_sequence >= ? AND up_to_sequence <= ? ORDER BY up_to_sequence ASC',
            )
            .all(fromSeq, toSeq)
        : this.db
            .prepare(
              'SELECT * FROM audit_checkpoints WHERE up_to_sequence >= ? ORDER BY up_to_sequence ASC',
            )
            .all(fromSeq)
    ) as CheckpointRow[];
    const checkpointBySeq = new Map<number, CheckpointRow>(
      cpRows.map((c) => [c.up_to_sequence, c]),
    );

    const stmt =
      toSeq !== undefined
        ? this.db.prepare(
            'SELECT * FROM audit_logs WHERE sequence >= ? AND sequence <= ? ORDER BY sequence ASC',
          )
        : this.db.prepare(
            'SELECT * FROM audit_logs WHERE sequence >= ? ORDER BY sequence ASC',
          );

    const iterator = (
      toSeq !== undefined ? stmt.iterate(fromSeq, toSeq) : stmt.iterate(fromSeq)
    ) as IterableIterator<AuditRow>;

    let expectedSeq = fromSeq;
    let checkedCount = 0;
    let headSequence = fromSeq - 1;
    let headHash = expectedPrevHash;
    let checkpointsVerified = 0;

    for (const row of iterator) {
      if (row.sequence !== expectedSeq) {
        return {
          valid: false,
          checkedCount,
          headSequence,
          headHash,
          firstBrokenSequence: expectedSeq,
          reason: `SEQUENCE_GAP: expected ${expectedSeq}, found ${row.sequence}`,
          checkpointsVerified,
        };
      }

      if (row.prev_hash !== expectedPrevHash) {
        return {
          valid: false,
          checkedCount,
          headSequence,
          headHash,
          firstBrokenSequence: row.sequence,
          reason: 'PREV_HASH_MISMATCH',
          expectedHash: expectedPrevHash,
          actualHash: row.prev_hash,
          checkpointsVerified,
        };
      }

      const metadataCanonical = row.metadata_json ?? 'null';
      const recomputed = computeAuditEntryHash({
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
        metadataCanonical,
        prevHash: row.prev_hash,
      });

      if (recomputed !== row.entry_hash) {
        return {
          valid: false,
          checkedCount,
          headSequence,
          headHash,
          firstBrokenSequence: row.sequence,
          reason: 'ENTRY_HASH_MISMATCH',
          expectedHash: recomputed,
          actualHash: row.entry_hash,
          checkpointsVerified,
        };
      }

      const cp = checkpointBySeq.get(row.sequence);
      if (cp) {
        if (cp.head_hash !== row.entry_hash) {
          return {
            valid: false,
            checkedCount,
            headSequence: row.sequence,
            headHash: row.entry_hash,
            firstBrokenSequence: row.sequence,
            reason: 'CHECKPOINT_HASH_MISMATCH',
            expectedHash: cp.head_hash,
            actualHash: row.entry_hash,
            checkpointsVerified,
          };
        }
        if (this.signer) {
          const signingBytes = buildCheckpointSigningBytes(cp.up_to_sequence, cp.head_hash);
          const sigBuf = Buffer.from(cp.signature, 'base64');
          let sigOk = this.signer.verifyBuffer(cp.kid, signingBytes, sigBuf, {
            allowExpiredRetiring: true,
          });
          if (!sigOk) {
            const legacyBytes = buildLegacyCheckpointSigningBytes(
              cp.up_to_sequence,
              cp.head_hash,
              cp.kid,
              cp.created_at,
            );
            sigOk = this.signer.verifyBuffer(cp.kid, legacyBytes, sigBuf, {
              allowExpiredRetiring: true,
            });
          }
          if (!sigOk) {
            return {
              valid: false,
              checkedCount,
              headSequence: row.sequence,
              headHash: row.entry_hash,
              firstBrokenSequence: row.sequence,
              reason: 'CHECKPOINT_SIGNATURE_INVALID',
              checkpointsVerified,
            };
          }
        }
        checkpointsVerified++;
        checkpointBySeq.delete(row.sequence);
      }

      checkedCount++;
      headSequence = row.sequence;
      headHash = row.entry_hash;
      expectedPrevHash = row.entry_hash;
      expectedSeq++;
    }

    // Any remaining checkpoints refer to sequences missing from audit_logs (truncation tampering)
    if (checkpointBySeq.size > 0) {
      const missingSeq = Math.min(...checkpointBySeq.keys());
      return {
        valid: false,
        checkedCount,
        headSequence,
        headHash,
        firstBrokenSequence: missingSeq,
        reason: 'CHECKPOINT_SEQUENCE_MISSING',
        checkpointsVerified,
      };
    }

    return {
      valid: true,
      checkedCount,
      headSequence: checkedCount === 0 ? 0 : headSequence,
      headHash,
      firstBrokenSequence: null,
      checkpointsVerified,
    };
  }

  list(
    filters: {
      action?: string;
      severity?: Severity;
      actorType?: AuditActorType;
      actorId?: string;
      resourceType?: string;
      resourceId?: string;
      productId?: string;
      from?: string;
      to?: string;
      sort?: string;
      order?: string;
    } & PaginationParams = {},
  ): PaginatedResult<AuditLogRecord> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      AUDIT_LOG_SORT_COLUMNS,
      filters.sort,
      filters.order,
      'sequence',
      'DESC',
    );

    const where: string[] = [];
    const params: unknown[] = [];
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
    if (filters.productId) {
      where.push('product_id = ?');
      params.push(filters.productId);
    }
    if (filters.from) {
      where.push('timestamp >= ?');
      params.push(filters.from);
    }
    if (filters.to) {
      where.push('timestamp <= ?');
      params.push(filters.to);
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM audit_logs ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(`SELECT * FROM audit_logs ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`)
      .all(...params, limit, offset) as AuditRow[];

    return {
      items: rows.map(mapAuditRow),
      meta: {
        page,
        limit,
        total: totalRow.cnt,
        totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
      },
    };
  }

  exportJsonlProof(opts?: {
    fromSequence?: number;
    toSequence?: number;
    includeHeader?: boolean;
    snakeCaseAliases?: boolean;
  }): string {
    const fromSeq = opts?.fromSequence ?? 1;
    const toSeq = opts?.toSequence;
    const includeHeader = opts?.includeHeader ?? true;
    const snakeCaseAliases = opts?.snakeCaseAliases ?? false;

    const lines: string[] = [];

    if (includeHeader) {
      const latestCp = this.db
        .prepare('SELECT * FROM audit_checkpoints ORDER BY up_to_sequence DESC LIMIT 1')
        .get() as CheckpointRow | undefined;

      const header = {
        type: 'proof_header',
        version: 1,
        exportedAt: nowIso(),
        jwks: this.signer ? this.signer.getJwks() : { keys: [] },
        latestCheckpoint: latestCp ? mapCheckpointRow(latestCp) : null,
      };
      lines.push(JSON.stringify(header));
    }

    const stmt =
      toSeq !== undefined
        ? this.db.prepare(
            'SELECT * FROM audit_logs WHERE sequence >= ? AND sequence <= ? ORDER BY sequence ASC',
          )
        : this.db.prepare(
            'SELECT * FROM audit_logs WHERE sequence >= ? ORDER BY sequence ASC',
          );

    const rows = (
      toSeq !== undefined ? stmt.all(fromSeq, toSeq) : stmt.all(fromSeq)
    ) as AuditRow[];

    for (const row of rows) {
      const mapped = mapAuditRow(row);
      if (snakeCaseAliases) {
        lines.push(
          JSON.stringify({
            ...mapped,
            actor_type: mapped.actorType,
            actor_id: mapped.actorId,
            resource_type: mapped.resourceType,
            resource_id: mapped.resourceId,
            product_id: mapped.productId,
            client_ip: mapped.clientIp,
            user_agent: mapped.userAgent,
            prev_hash: mapped.prevHash,
            entry_hash: mapped.entryHash,
          }),
        );
      } else {
        lines.push(JSON.stringify(mapped));
      }
    }

    return lines.length > 0 ? `${lines.join('\n')}\n` : '';
  }
}
