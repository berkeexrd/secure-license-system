import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import { deriveMasterSubkey, openEnvelope, sealEnvelope } from '../crypto/aead.js';
import { CryptoError } from '../crypto/errors.js';
import { randomHex } from '../crypto/hmac.js';
import { decodeWebhookSecret, generateWebhookSecret } from '../crypto/webhooks.js';
import { resolveNullableUserId, runImmediateTransaction } from '../db/connection.js';
import {
  buildAllowlistedUpdate,
  normalizePagination,
  type PaginationParams,
  resolveOrderBy,
  WEBHOOK_DELIVERY_SORT_COLUMNS,
  WEBHOOK_SORT_COLUMNS,
  WEBHOOK_UPDATE_COLUMNS,
} from '../db/sql-allowlist.js';
import { CoreError } from '../errors.js';
import { assertSafeWebhookUrlSyntax, SsrfError } from '../security/ssrf.js';
import { addSecondsIso, nowIso, parseIsoMs } from '../time.js';
import type {
  PaginatedResult,
  WebhookDeliveryRecord,
  WebhookDeliveryStatus,
  WebhookMode,
  WebhookPublicDto,
} from '../types/domain.js';
import type { AuditLogService } from './audit-log.service.js';

const WEBHOOK_EVENT_ALIASES: ReadonlyMap<string, readonly string[]> = new Map<
  string,
  readonly string[]
>([
  ['machine.activated', ['license.activated']],
  ['license.activated', ['machine.activated']],
  ['machine.deactivated', ['license.deactivated']],
  ['license.deactivated', ['machine.deactivated']],
]);

export function parseWebhookEventsJson(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

interface WebhookRow {
  id: string;
  product_id: string | null;
  name: string;
  mode: WebhookMode;
  url: string;
  secret_enc: string;
  prev_secret_enc: string | null;
  secret_rotate_until: string | null;
  events_json: string;
  headers_enc: string | null;
  is_active: number;
  failure_count: number;
  last_status_code: number | null;
  last_triggered_at: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
}

interface WebhookDeliveryRow {
  id: string;
  message_id: string;
  webhook_id: string;
  event_type: string;
  payload_json: string;
  status: WebhookDeliveryStatus;
  http_status: number | null;
  latency_ms: number | null;
  attempt: number;
  max_attempts: number;
  next_retry_at: string | null;
  error_message: string | null;
  response_snippet: string | null;
  created_at: string;
  updated_at: string;
}

export interface CreateWebhookInput {
  productId?: string | null;
  name: string;
  mode?: WebhookMode;
  url: string;
  secret?: string;
  events?: string[];
  headers?: Record<string, string>;
  isActive?: boolean;
  actorId?: string;
}

export interface UpdateWebhookInput {
  name?: string;
  url?: string;
  events?: string[];
  headers?: Record<string, string> | null;
  isActive?: boolean;
}

export interface DeliveryOutcomeInput {
  success: boolean;
  httpStatus?: number | null;
  latencyMs?: number | null;
  errorMessage?: string | null;
  responseSnippet?: string | null;
  terminal?: boolean;
  skipFailureCount?: boolean;
  nowMs?: number;
}

const RETRY_BACKOFF_SECONDS = [
  10, 30, 120, 600, 1800, 3600, 10800, 21600, 43200, 86400,
] as const;

function mapWebhookPublic(row: WebhookRow): WebhookPublicDto {
  return {
    id: row.id,
    productId: row.product_id,
    name: row.name,
    mode: row.mode,
    url: row.url,
    hasPreviousSecret: row.prev_secret_enc !== null,
    secretRotateUntil: row.secret_rotate_until,
    events: parseWebhookEventsJson(row.events_json),
    isActive: row.is_active === 1,
    failureCount: row.failure_count,
    lastStatusCode: row.last_status_code,
    lastTriggeredAt: row.last_triggered_at,
    createdBy: row.created_by,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapDeliveryRow(row: WebhookDeliveryRow): WebhookDeliveryRecord {
  return {
    id: row.id,
    messageId: row.message_id,
    webhookId: row.webhook_id,
    eventType: row.event_type,
    payloadJson: row.payload_json,
    status: row.status,
    httpStatus: row.http_status,
    latencyMs: row.latency_ms,
    attempt: row.attempt,
    maxAttempts: row.max_attempts,
    nextRetryAt: row.next_retry_at,
    errorMessage: row.error_message,
    responseSnippet: row.response_snippet,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class WebhookService {
  private readonly db: Database.Database;
  private readonly masterKek: Buffer;
  private readonly nodeEnv: string;
  private readonly webhookTestAllowPort?: number;
  private readonly auditLogs?: AuditLogService;

  constructor(deps: {
    db: Database.Database;
    masterKek: Buffer;
    nodeEnv?: string;
    webhookTestAllowPort?: number;
    auditLogs?: AuditLogService;
  }) {
    this.db = deps.db;
    this.masterKek = deps.masterKek;
    this.nodeEnv = deps.nodeEnv ?? process.env.NODE_ENV ?? 'development';
    this.webhookTestAllowPort = deps.webhookTestAllowPort;
    this.auditLogs = deps.auditLogs;
  }

  private encryptField(webhookId: string, field: string, value: string): string {
    const subkey = deriveMasterSubkey(this.masterKek, 'webhook');
    try {
      return sealEnvelope(value, subkey, `webhook:${webhookId}:${field}`);
    } finally {
      subkey.fill(0);
    }
  }

  private decryptField(webhookId: string, field: string, enc: string): string {
    const subkey = deriveMasterSubkey(this.masterKek, 'webhook');
    try {
      return openEnvelope(enc, subkey, `webhook:${webhookId}:${field}`).toString('utf8');
    } finally {
      subkey.fill(0);
    }
  }

  private validateUrlOrThrow(url: string): void {
    try {
      assertSafeWebhookUrlSyntax(url, {
        nodeEnv: this.nodeEnv,
        allowTestLoopbackPort: this.webhookTestAllowPort,
      });
    } catch (err) {
      if (err instanceof SsrfError) {
        throw new CoreError('SSRF_BLOCKED', err.message, 400, { ssrfCode: err.code });
      }
      throw err;
    }
  }

  create(input: CreateWebhookInput): { webhook: WebhookPublicDto; plaintextSecret: string } {
    this.validateUrlOrThrow(input.url);

    const mode: WebhookMode = input.mode ?? 'outbound_event';
    const events = input.events ?? [];
    if (mode === 'outbound_event' && events.length === 0) {
      throw new CoreError(
        'VALIDATION_ERROR',
        'Outbound event webhooks require at least one subscribed event',
        400,
      );
    }

    const id = crypto.randomUUID();
    const ts = nowIso();
    let plaintextSecret: string;
    if (input.secret !== undefined) {
      try {
        decodeWebhookSecret(input.secret);
      } catch (err) {
        if (err instanceof CryptoError) {
          throw new CoreError('VALIDATION_ERROR', err.message, 400);
        }
        throw err;
      }
      plaintextSecret = input.secret;
    } else {
      plaintextSecret = generateWebhookSecret();
    }
    const secretEnc = this.encryptField(id, 'secret', plaintextSecret);
    const headersEnc =
      input.headers && Object.keys(input.headers).length > 0
        ? this.encryptField(id, 'headers', JSON.stringify(input.headers))
        : null;

    this.db
      .prepare(
        `INSERT INTO webhooks (
          id, product_id, name, mode, url, secret_enc, events_json, headers_enc,
          is_active, failure_count, created_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
      )
      .run(
        id,
        input.productId ?? null,
        input.name.trim(),
        mode,
        input.url.trim(),
        secretEnc,
        JSON.stringify(events),
        headersEnc,
        input.isActive === false ? 0 : 1,
        resolveNullableUserId(this.db, input.actorId),
        ts,
        ts,
      );

    this.auditLogs?.append({
      actorType: input.actorId ? 'admin' : 'system',
      actorId: input.actorId ?? 'system',
      action: 'webhook.created',
      resourceType: 'webhook',
      resourceId: id,
      productId: input.productId ?? null,
      severity: 'medium',
      metadata: { name: input.name.trim(), mode, url: input.url },
    });

    return { webhook: this.getById(id)!, plaintextSecret };
  }

  getById(id: string): WebhookPublicDto | null {
    const row = this.db.prepare('SELECT * FROM webhooks WHERE id = ?').get(id) as
      | WebhookRow
      | undefined;
    return row ? mapWebhookPublic(row) : null;
  }

  list(
    filters: {
      productId?: string;
      mode?: WebhookMode;
      isActive?: boolean;
      sort?: string;
      order?: string;
    } & PaginationParams = {},
  ): PaginatedResult<WebhookPublicDto> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      WEBHOOK_SORT_COLUMNS,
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
    if (filters.mode) {
      where.push('mode = ?');
      params.push(filters.mode);
    }
    if (filters.isActive !== undefined) {
      where.push('is_active = ?');
      params.push(filters.isActive ? 1 : 0);
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM webhooks ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(`SELECT * FROM webhooks ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`)
      .all(...params, limit, offset) as WebhookRow[];

    return {
      items: rows.map(mapWebhookPublic),
      meta: {
        page,
        limit,
        total: totalRow.cnt,
        totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
      },
    };
  }

  update(id: string, patch: UpdateWebhookInput, actorId?: string): WebhookPublicDto {
    const existing = this.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Webhook "${id}" not found`, 404);
    }

    const dbPatch: Record<string, unknown> = {};
    if (patch.name !== undefined) dbPatch.name = patch.name.trim();
    if (patch.url !== undefined) {
      this.validateUrlOrThrow(patch.url);
      dbPatch.url = patch.url.trim();
    }
    if (patch.events !== undefined) {
      if (existing.mode === 'outbound_event' && patch.events.length === 0) {
        throw new CoreError(
          'VALIDATION_ERROR',
          'Outbound event webhooks require at least one subscribed event',
          400,
        );
      }
      dbPatch.eventsJson = JSON.stringify(patch.events);
    }
    if (patch.headers !== undefined) {
      dbPatch.headersEnc =
        patch.headers && Object.keys(patch.headers).length > 0
          ? this.encryptField(id, 'headers', JSON.stringify(patch.headers))
          : null;
    }
    if (patch.isActive !== undefined) dbPatch.isActive = patch.isActive ? 1 : 0;

    const { setClauses, values } = buildAllowlistedUpdate(WEBHOOK_UPDATE_COLUMNS, dbPatch);
    if (setClauses.length === 0) return existing;

    setClauses.push('updated_at = ?');
    values.push(nowIso(), id);

    this.db.prepare(`UPDATE webhooks SET ${setClauses.join(', ')} WHERE id = ?`).run(...values);

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'webhook.updated',
      resourceType: 'webhook',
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
      throw new CoreError('NOT_FOUND', `Webhook "${id}" not found`, 404);
    }
    this.db.prepare('DELETE FROM webhooks WHERE id = ?').run(id);
    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'webhook.deleted',
      resourceType: 'webhook',
      resourceId: id,
      productId: existing.productId,
      severity: 'medium',
      metadata: { name: existing.name },
    });
  }

  rotateSecret(
    id: string,
    overlapSeconds = 86400,
    actorId?: string,
    nowMs: number = Date.now(),
  ): { webhook: WebhookPublicDto; plaintextSecret: string; rotateUntil: string } {
    const row = this.db.prepare('SELECT * FROM webhooks WHERE id = ?').get(id) as
      | WebhookRow
      | undefined;
    if (!row) {
      throw new CoreError('NOT_FOUND', `Webhook "${id}" not found`, 404);
    }

    const currentPlain = this.decryptField(id, 'secret', row.secret_enc);
    const prevEnc = this.encryptField(id, 'prev_secret', currentPlain);
    const nextPlain = generateWebhookSecret();
    const nextEnc = this.encryptField(id, 'secret', nextPlain);
    const rotateUntil = addSecondsIso(nowMs, overlapSeconds);
    const ts = nowIso(nowMs);

    this.db
      .prepare(
        `UPDATE webhooks
         SET secret_enc = ?, prev_secret_enc = ?, secret_rotate_until = ?, updated_at = ?
         WHERE id = ?`,
      )
      .run(nextEnc, prevEnc, rotateUntil, ts, id);

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'webhook.secret_rotated',
      resourceType: 'webhook',
      resourceId: id,
      productId: row.product_id,
      severity: 'high',
      metadata: { overlapSeconds, rotateUntil },
    });

    return {
      webhook: this.getById(id)!,
      plaintextSecret: nextPlain,
      rotateUntil,
    };
  }

  getDecryptedSigningSecrets(
    webhookId: string,
    nowMs: number = Date.now(),
  ): { current: string; previous?: string } {
    const row = this.db.prepare('SELECT * FROM webhooks WHERE id = ?').get(webhookId) as
      | WebhookRow
      | undefined;
    if (!row) {
      throw new CoreError('NOT_FOUND', `Webhook "${webhookId}" not found`, 404);
    }
    const current = this.decryptField(webhookId, 'secret', row.secret_enc);
    let previous: string | undefined;
    if (
      row.prev_secret_enc &&
      row.secret_rotate_until &&
      nowMs < parseIsoMs(row.secret_rotate_until)
    ) {
      previous = this.decryptField(webhookId, 'prev_secret', row.prev_secret_enc);
    }
    return { current, previous };
  }

  getDecryptedHeaders(webhookId: string): Record<string, string> {
    const row = this.db
      .prepare('SELECT headers_enc FROM webhooks WHERE id = ?')
      .get(webhookId) as { headers_enc: string | null } | undefined;
    if (!row?.headers_enc) return {};
    return JSON.parse(this.decryptField(webhookId, 'headers', row.headers_enc)) as Record<
      string,
      string
    >;
  }

  enqueueEvent(
    eventType: string,
    payload: Record<string, unknown>,
    productId?: string | null,
    nowMs: number = Date.now(),
  ): WebhookDeliveryRecord[] {
    const ts = nowIso(nowMs);
    const hooks = this.db
      .prepare(
        `SELECT * FROM webhooks
         WHERE is_active = 1 AND mode = 'outbound_event'
           AND (product_id IS NULL OR product_id = ?)`,
      )
      .all(productId ?? null) as WebhookRow[];

    const aliases = WEBHOOK_EVENT_ALIASES.get(eventType) ?? [];
    const matching: Array<{ hook: WebhookRow; resolvedEventType: string }> = [];
    for (const h of hooks) {
      const events = parseWebhookEventsJson(h.events_json);
      if (events.includes('*') || events.includes(eventType)) {
        matching.push({ hook: h, resolvedEventType: eventType });
        continue;
      }
      const matchedAlias = aliases.find((a) => events.includes(a));
      if (matchedAlias !== undefined) {
        matching.push({ hook: h, resolvedEventType: matchedAlias });
      }
    }
    if (matching.length === 0) return [];

    const payloadByEvent = new Map<string, string>();
    const getPayloadStr = (resolvedType: string): string => {
      let cached = payloadByEvent.get(resolvedType);
      if (cached === undefined) {
        cached = JSON.stringify({
          type: resolvedType,
          timestamp: ts,
          data: payload,
        });
        payloadByEvent.set(resolvedType, cached);
      }
      return cached;
    };

    return runImmediateTransaction(this.db, () => {
      const stmt = this.db.prepare(
        `INSERT INTO webhook_deliveries (
          id, message_id, webhook_id, event_type, payload_json,
          status, attempt, max_attempts, next_retry_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'pending', 0, 10, ?, ?, ?)`,
      );
      const inserted: WebhookDeliveryRecord[] = [];
      for (const { hook, resolvedEventType } of matching) {
        const id = crypto.randomUUID();
        const messageId = `msg_${randomHex(12)}`;
        const payloadStr = getPayloadStr(resolvedEventType);
        stmt.run(id, messageId, hook.id, resolvedEventType, payloadStr, ts, ts, ts);
        inserted.push({
          id,
          messageId,
          webhookId: hook.id,
          eventType: resolvedEventType,
          payloadJson: payloadStr,
          status: 'pending',
          httpStatus: null,
          latencyMs: null,
          attempt: 0,
          maxAttempts: 10,
          nextRetryAt: ts,
          errorMessage: null,
          responseSnippet: null,
          createdAt: ts,
          updatedAt: ts,
        });
      }
      return inserted;
    });
  }

  enqueueForWebhook(
    webhookId: string,
    eventType: string,
    payload: Record<string, unknown>,
    nowMs: number = Date.now(),
  ): WebhookDeliveryRecord {
    const hook = this.getById(webhookId);
    if (!hook) throw new CoreError('NOT_FOUND', `Webhook "${webhookId}" not found`, 404);

    const id = crypto.randomUUID();
    const messageId = `msg_${randomHex(12)}`;
    const ts = nowIso(nowMs);
    const payloadStr = JSON.stringify({
      type: eventType,
      timestamp: ts,
      data: payload,
    });

    this.db
      .prepare(
        `INSERT INTO webhook_deliveries (
          id, message_id, webhook_id, event_type, payload_json,
          status, attempt, max_attempts, next_retry_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 'pending', 0, 10, ?, ?, ?)`,
      )
      .run(id, messageId, webhookId, eventType, payloadStr, ts, ts, ts);

    return this.getDeliveryById(id)!;
  }

  claimDueDeliveries(batchSize = 20, nowMs: number = Date.now()): WebhookDeliveryRecord[] {
    const now = nowIso(nowMs);
    const inFlightHold = addSecondsIso(nowMs, 60);

    return runImmediateTransaction(this.db, () => {
      const due = this.db
        .prepare(
          `SELECT * FROM webhook_deliveries
           WHERE status IN ('pending', 'retrying') AND next_retry_at <= ?
           ORDER BY next_retry_at ASC
           LIMIT ?`,
        )
        .all(now, batchSize) as WebhookDeliveryRow[];

      const updateStmt = this.db.prepare(
        `UPDATE webhook_deliveries
         SET attempt = attempt + 1, next_retry_at = ?, updated_at = ?
         WHERE id = ?`,
      );

      return due.map((row) => {
        updateStmt.run(inFlightHold, now, row.id);
        return mapDeliveryRow({
          ...row,
          attempt: row.attempt + 1,
          next_retry_at: inFlightHold,
          updated_at: now,
        });
      });
    });
  }

  recordDeliveryOutcome(
    deliveryId: string,
    outcome: DeliveryOutcomeInput,
  ): WebhookDeliveryRecord {
    const nowMs = outcome.nowMs ?? Date.now();
    const ts = nowIso(nowMs);
    const snippet =
      outcome.responseSnippet !== undefined && outcome.responseSnippet !== null
        ? outcome.responseSnippet.slice(0, 1024)
        : null;

    return runImmediateTransaction(this.db, () => {
      const row = this.db
        .prepare('SELECT * FROM webhook_deliveries WHERE id = ?')
        .get(deliveryId) as WebhookDeliveryRow | undefined;
      if (!row) {
        throw new CoreError('NOT_FOUND', `Webhook delivery "${deliveryId}" not found`, 404);
      }

      if (outcome.success) {
        this.db
          .prepare(
            `UPDATE webhook_deliveries
             SET status = 'delivered', http_status = ?, latency_ms = ?,
                 error_message = NULL, response_snippet = ?, next_retry_at = NULL, updated_at = ?
             WHERE id = ?`,
          )
          .run(outcome.httpStatus ?? 200, outcome.latencyMs ?? null, snippet, ts, deliveryId);

        this.db
          .prepare(
            `UPDATE webhooks
             SET failure_count = 0, last_status_code = ?, last_triggered_at = ?, updated_at = ?
             WHERE id = ?`,
          )
          .run(outcome.httpStatus ?? 200, ts, ts, row.webhook_id);
      } else {
        const isTerminal = outcome.terminal === true;
        const isDeadLetter = !isTerminal && row.attempt >= row.max_attempts;
        const nextStatus: WebhookDeliveryStatus = isTerminal
          ? 'failed'
          : isDeadLetter
            ? 'dead_letter'
            : 'retrying';
        let nextRetryAt: string | null = null;
        if (!isTerminal && !isDeadLetter) {
          const baseIdx = Math.min(
            Math.max(0, row.attempt - 1),
            RETRY_BACKOFF_SECONDS.length - 1,
          );
          const baseDelay = RETRY_BACKOFF_SECONDS[baseIdx];
          // Deterministic-bounded ±15% jitter using CSPRNG byte
          const jitterByte = crypto.randomBytes(1)[0]; // 0..255
          const jitterFactor = 0.85 + (jitterByte / 255) * 0.3;
          nextRetryAt = addSecondsIso(nowMs, Math.max(1, Math.round(baseDelay * jitterFactor)));
        }

        this.db
          .prepare(
            `UPDATE webhook_deliveries
             SET status = ?, http_status = ?, latency_ms = ?,
                 error_message = ?, response_snippet = ?, next_retry_at = ?, updated_at = ?
             WHERE id = ?`,
          )
          .run(
            nextStatus,
            outcome.httpStatus ?? null,
            outcome.latencyMs ?? null,
            outcome.errorMessage ?? 'Delivery failed',
            snippet,
            nextRetryAt,
            ts,
            deliveryId,
          );

        if (!outcome.skipFailureCount) {
          this.db
            .prepare(
              `UPDATE webhooks
               SET failure_count = failure_count + 1, last_status_code = ?, last_triggered_at = ?, updated_at = ?
               WHERE id = ?`,
            )
            .run(outcome.httpStatus ?? null, ts, ts, row.webhook_id);
        }
      }

      return this.getDeliveryById(deliveryId)!;
    });
  }

  replayDelivery(deliveryId: string, actorId?: string): WebhookDeliveryRecord {
    const existing = this.getDeliveryById(deliveryId);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Webhook delivery "${deliveryId}" not found`, 404);
    }

    const ts = nowIso();
    this.db
      .prepare(
        `UPDATE webhook_deliveries
         SET status = 'pending', attempt = 0, next_retry_at = ?, error_message = NULL, updated_at = ?
         WHERE id = ?`,
      )
      .run(ts, ts, deliveryId);

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'webhook.delivery_replayed',
      resourceType: 'webhook_delivery',
      resourceId: deliveryId,
      severity: 'low',
      metadata: { webhookId: existing.webhookId, messageId: existing.messageId },
    });

    return this.getDeliveryById(deliveryId)!;
  }

  getDeliveryById(deliveryId: string): WebhookDeliveryRecord | null {
    const row = this.db
      .prepare('SELECT * FROM webhook_deliveries WHERE id = ?')
      .get(deliveryId) as WebhookDeliveryRow | undefined;
    return row ? mapDeliveryRow(row) : null;
  }

  listDeliveries(
    webhookId: string,
    filters: { status?: WebhookDeliveryStatus; sort?: string; order?: string } & PaginationParams = {},
  ): PaginatedResult<WebhookDeliveryRecord> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      WEBHOOK_DELIVERY_SORT_COLUMNS,
      filters.sort,
      filters.order,
      'createdAt',
      'DESC',
    );

    const where = ['webhook_id = ?'];
    const params: unknown[] = [webhookId];
    if (filters.status) {
      where.push('status = ?');
      params.push(filters.status);
    }
    const whereClause = `WHERE ${where.join(' AND ')}`;

    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM webhook_deliveries ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(
        `SELECT * FROM webhook_deliveries ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`,
      )
      .all(...params, limit, offset) as WebhookDeliveryRow[];

    return {
      items: rows.map(mapDeliveryRow),
      meta: {
        page,
        limit,
        total: totalRow.cnt,
        totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
      },
    };
  }
}
