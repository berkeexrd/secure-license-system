import crypto from 'node:crypto';
import type { OutgoingHttpHeaders } from 'node:http';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { parseIsoMs, type RevocationEvent, type UserRole } from '@sls/core';
import { HttpServerError } from '../middleware/error-handler.js';
import type { AdminPrincipal, ServerContext } from '../types.js';

export interface SseHubOptions {
  maxClientsPerActor?: number;
  maxTotalClients?: number;
  heartbeatIntervalMs?: number;
}

export interface SseClientMetadata {
  role: UserRole | null;
  scopes: ReadonlySet<string> | null;
  expiresAtMs: number | null;
}

interface SseClient {
  readonly id: string;
  readonly actorId: string;
  readonly authType: 'session' | 'api_key';
  readonly userId: string | null;
  sessionId: string | null;
  readonly apiKeyId: string | null;
  role: UserRole | null;
  readonly scopes: ReadonlySet<string> | null;
  readonly allowedProductIds: ReadonlySet<string> | null;
  expiresAtMs: number | null;
  readonly request: FastifyRequest;
  readonly reply: FastifyReply;
  onCleanup: (() => void) | null;
  closed: boolean;
}

const MAX_WRITABLE_BUFFER_BYTES = 262_144; // 256 KiB slow-reader backpressure cap

function resolveSseEventName(event: RevocationEvent): string {
  switch (event.type) {
    case 'AUDIT_EVENT':
      return 'audit';
    case 'VALIDATION_EVENT':
      return 'validation';
    case 'ANOMALY_DETECTED':
      return 'anomaly';
    case 'PRODUCT_KILL_SWITCH':
      return 'kill_switch';
    case 'BLACKLIST_UPDATED':
      return 'blacklist';
    case 'LEASE_REVOKED':
    case 'SESSION_KICKED':
    case 'USER_SESSIONS_KICKED':
      return 'session';
    case 'SIGNING_KEY_ROTATED':
    case 'SIGNING_KEY_REVOKED':
      return 'signing_key';
    default:
      return 'revocation';
  }
}

function extractEventProductId(event: RevocationEvent): string | null {
  if ('productId' in event) {
    return typeof event.productId === 'string' && event.productId.length > 0
      ? event.productId
      : null;
  }
  if (event.type === 'AUDIT_EVENT' || event.type === 'VALIDATION_EVENT') {
    const pid = event.summary.productId;
    return typeof pid === 'string' && pid.length > 0 ? pid : null;
  }
  return null;
}

function hasAnyScope(scopes: ReadonlySet<string> | null, required: readonly string[]): boolean {
  if (!scopes) return false;
  for (const s of required) {
    if (scopes.has(s)) return true;
  }
  return false;
}

function canClientReceiveEvent(client: SseClient, event: RevocationEvent): boolean {
  const { role, scopes } = client;

  switch (event.type) {
    case 'AUDIT_EVENT':
      if (role !== null) {
        return role === 'super_admin' || role === 'admin' || role === 'auditor';
      }
      return hasAnyScope(scopes, ['audit:read', 'admin:full', '*']);

    case 'SIGNING_KEY_ROTATED':
    case 'SIGNING_KEY_REVOKED':
      if (role !== null) {
        return role === 'super_admin' || role === 'admin' || role === 'auditor';
      }
      return hasAnyScope(scopes, ['admin:full', '*']);

    case 'ANOMALY_DETECTED':
      if (role !== null) {
        return role === 'super_admin' || role === 'admin' || role === 'support' || role === 'auditor';
      }
      return hasAnyScope(scopes, ['anomalies:read', 'admin:full', '*']);

    case 'BLACKLIST_UPDATED':
      if (role !== null) {
        return role === 'super_admin' || role === 'admin' || role === 'support' || role === 'auditor';
      }
      return hasAnyScope(scopes, ['blacklists:read', 'admin:full', '*']);

    case 'USER_BANNED':
    case 'USER_SESSIONS_KICKED':
    case 'USER_PASSWORD_RESET':
    case 'USER_UPDATED':
      if (role !== null) {
        return role === 'super_admin' || role === 'admin' || role === 'support' || role === 'auditor';
      }
      return hasAnyScope(scopes, ['admin:full', '*']);

    case 'PRODUCT_KILL_SWITCH':
    case 'PRODUCT_UPDATED':
    case 'LICENSE_REVOKED':
    case 'LICENSE_SUSPENDED':
    case 'LICENSE_BANNED':
    case 'LICENSE_FROZEN':
    case 'LICENSE_UPDATED':
    case 'LICENSE_ROTATED':
    case 'MACHINE_DEACTIVATED':
    case 'HWID_RESET':
    case 'LEASE_REVOKED':
    case 'SESSION_KICKED':
    case 'VALIDATION_EVENT':
      if (role !== null) {
        return role !== 'user';
      }
      return hasAnyScope(scopes, ['realtime:read', 'admin:full', '*']);
  }
}

function parseOptionalIsoMs(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const ms = parseIsoMs(iso);
  return Number.isFinite(ms) ? ms : null;
}

/**
 * Shared Server-Sent Events (SSE) hub for authenticated admin realtime streams.
 * Maintains a single `core.bus.onAny(...)` subscription, enforces global & per-actor
 * stream caps, per-event RBAC & API-key scope filtering, product-scoped isolation
 * (including own-product audit logs), session/key expiration & DB revocation checks,
 * slow-reader backpressure caps, and immediate stream termination on security actions.
 */
export class AdminSseHub {
  private readonly ctx: ServerContext;
  private readonly maxClientsPerActor: number;
  private readonly maxTotalClients: number;
  private readonly heartbeatIntervalMs: number;
  private readonly clients = new Map<string, SseClient>();
  private readonly preservedSessionIds = new Map<string, number>();
  private unsubscribeBus: (() => void) | null = null;
  private heartbeatTimer: NodeJS.Timeout | null = null;
  private eventSeq = 0;
  private closed = false;

  constructor(ctx: ServerContext, options: SseHubOptions = {}) {
    this.ctx = ctx;
    this.maxClientsPerActor = options.maxClientsPerActor ?? 5;
    this.maxTotalClients = options.maxTotalClients ?? 100;
    this.heartbeatIntervalMs = options.heartbeatIntervalMs ?? 20_000;

    this.unsubscribeBus = this.ctx.core.bus.onAny((event) => {
      this.handleBusEvent(event);
    });

    if (this.heartbeatIntervalMs > 0) {
      this.heartbeatTimer = setInterval(() => {
        this.sendHeartbeats();
      }, this.heartbeatIntervalMs);
      this.heartbeatTimer.unref();
    }
  }

  get clientCount(): number {
    return this.clients.size;
  }

  countForActor(actorId: string): number {
    let count = 0;
    for (const c of this.clients.values()) {
      if (!c.closed && c.actorId === actorId) {
        count++;
      }
    }
    return count;
  }

  /**
   * Must be called BEFORE `reply.hijack()` so capacity violations return standard
   * JSON `429 TOO_MANY_STREAMS` envelopes through Fastify's error handler.
   */
  assertCapacity(actorId: string): void {
    if (this.closed) {
      throw new HttpServerError('SERVICE_UNAVAILABLE', 'Realtime stream hub is shutting down', 503);
    }
    if (this.clients.size >= this.maxTotalClients) {
      throw new HttpServerError(
        'TOO_MANY_STREAMS',
        'Server realtime stream capacity reached; try again later',
        429,
      );
    }
    if (this.countForActor(actorId) >= this.maxClientsPerActor) {
      throw new HttpServerError(
        'TOO_MANY_STREAMS',
        `Maximum concurrent realtime streams (${this.maxClientsPerActor}) reached for this account`,
        429,
      );
    }
  }

  attachClient(
    request: FastifyRequest,
    reply: FastifyReply,
    principal: AdminPrincipal,
    meta?: SseClientMetadata,
  ): void {
    this.assertCapacity(principal.actorId);

    const existingHeaders = reply.getHeaders();
    const outHeaders: OutgoingHttpHeaders = {};
    for (const [k, v] of Object.entries(existingHeaders)) {
      if (v === undefined) continue;
      if (k.toLowerCase() === 'content-length' || k.toLowerCase() === 'content-encoding') {
        continue;
      }
      outHeaders[k] = Array.isArray(v) ? [...v] : v;
    }
    outHeaders['content-type'] = 'text/event-stream; charset=utf-8';
    outHeaders['cache-control'] = 'no-cache, no-transform';
    outHeaders['connection'] = 'keep-alive';
    outHeaders['x-accel-buffering'] = 'no';

    const allowedProductIds =
      principal.authType === 'api_key' &&
      principal.apiKey?.productIds &&
      principal.apiKey.productIds.length > 0
        ? new Set(principal.apiKey.productIds)
        : null;

    const derivedRole: UserRole | null =
      meta !== undefined ? meta.role : (principal.user?.role ?? null);
    const derivedScopes: ReadonlySet<string> | null =
      meta !== undefined
        ? meta.scopes
        : principal.apiKey
          ? new Set(principal.apiKey.scopes)
          : null;
    const derivedExpiresAtMs: number | null =
      meta !== undefined
        ? meta.expiresAtMs
        : parseOptionalIsoMs(
            principal.authType === 'session'
              ? principal.session?.expiresAt
              : principal.apiKey?.expiresAt,
          );

    const client: SseClient = {
      id: crypto.randomUUID(),
      actorId: principal.actorId,
      authType: principal.authType,
      userId: principal.user?.id ?? null,
      sessionId: principal.session?.id ?? null,
      apiKeyId: principal.apiKey?.id ?? null,
      role: derivedRole,
      scopes: derivedScopes,
      allowedProductIds,
      expiresAtMs: derivedExpiresAtMs,
      request,
      reply,
      onCleanup: null,
      closed: false,
    };

    reply.hijack();
    request.socket?.setNoDelay?.(true);
    reply.raw.writeHead(200, outHeaders);
    reply.raw.flushHeaders?.();

    this.clients.set(client.id, client);

    const onCleanup = (): void => {
      this.removeClient(client);
    };
    client.onCleanup = onCleanup;

    reply.raw.once('close', onCleanup);
    reply.raw.once('error', onCleanup);
    request.socket?.once('close', onCleanup);

    const seq = ++this.eventSeq;
    const connectedPayload = JSON.stringify({
      connected: true,
      serverTime: Date.now(),
      actorId: principal.actorId,
      authType: principal.authType,
    });
    this.writeRaw(client, `id: ${seq}\nevent: connected\ndata: ${connectedPayload}\n\n`);
  }

  /**
   * Temporarily exempts `sessionId` from automatic disconnection when `USER_PASSWORD_RESET`
   * fires during `POST /auth/change-password` with `keepCurrentSession: true`.
   */
  async withPreservedSession<T>(sessionId: string, fn: () => Promise<T>): Promise<T> {
    this.preservedSessionIds.set(sessionId, (this.preservedSessionIds.get(sessionId) ?? 0) + 1);
    try {
      return await fn();
    } finally {
      const remaining = (this.preservedSessionIds.get(sessionId) ?? 1) - 1;
      if (remaining <= 0) {
        this.preservedSessionIds.delete(sessionId);
      } else {
        this.preservedSessionIds.set(sessionId, remaining);
      }
    }
  }

  /**
   * Re-binds any active SSE stream attached to `oldSessionId` onto `newSessionId`
   * after session regeneration (e.g. `change-password` with `keepCurrentSession: true`).
   */
  migrateSession(
    oldSessionId: string,
    newSessionId: string,
    newExpiresAtMs: number | null,
  ): number {
    let migrated = 0;
    for (const client of this.clients.values()) {
      if (!client.closed && client.sessionId === oldSessionId) {
        client.sessionId = newSessionId;
        if (newExpiresAtMs !== null && Number.isFinite(newExpiresAtMs)) {
          client.expiresAtMs = newExpiresAtMs;
        }
        migrated++;
      }
    }
    return migrated;
  }

  disconnectSession(sessionId: string, reason = 'Session revoked'): number {
    let disconnected = 0;
    for (const client of [...this.clients.values()]) {
      if (client.sessionId === sessionId) {
        this.closeClientWithReason(client, reason);
        disconnected++;
      }
    }
    return disconnected;
  }

  disconnectUser(userId: string, reason = 'User access revoked', exceptSessionId?: string): number {
    let disconnected = 0;
    for (const client of [...this.clients.values()]) {
      if (client.userId === userId && (!exceptSessionId || client.sessionId !== exceptSessionId)) {
        this.closeClientWithReason(client, reason);
        disconnected++;
      }
    }
    return disconnected;
  }

  disconnectApiKey(apiKeyId: string, reason = 'API key revoked'): number {
    let disconnected = 0;
    for (const client of [...this.clients.values()]) {
      if (client.apiKeyId === apiKeyId) {
        this.closeClientWithReason(client, reason);
        disconnected++;
      }
    }
    return disconnected;
  }

  closeAll(): void {
    this.closed = true;
    if (this.unsubscribeBus) {
      this.unsubscribeBus();
      this.unsubscribeBus = null;
    }
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
    for (const client of [...this.clients.values()]) {
      this.closeClientWithReason(client, 'Server shutting down');
    }
    this.clients.clear();
    this.preservedSessionIds.clear();
  }

  private validateClientCredential(
    client: SseClient,
    nowMs: number,
  ): { valid: boolean; reason?: string } {
    if (client.expiresAtMs !== null && nowMs >= client.expiresAtMs) {
      return {
        valid: false,
        reason: client.authType === 'api_key' ? 'API key expired' : 'Session expired',
      };
    }

    if (client.authType === 'session' && client.sessionId) {
      try {
        const row = this.ctx.core.db
          .prepare(
            `SELECT s.revoked_at, s.expires_at, s.token_version AS sess_tv,
                    u.status AS user_status, u.role AS user_role, u.token_version AS user_tv
             FROM admin_sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.id = ?`,
          )
          .get(client.sessionId) as
          | {
              revoked_at: string | null;
              expires_at: string;
              sess_tv: number;
              user_status: string;
              user_role: UserRole;
              user_tv: number;
            }
          | undefined;
        if (!row) {
          return { valid: false, reason: 'Session revoked' };
        }
        if (
          row.revoked_at !== null ||
          row.user_status !== 'active' ||
          row.user_role === 'user' ||
          row.sess_tv !== row.user_tv
        ) {
          return { valid: false, reason: 'Session revoked' };
        }
        const dbExpMs = parseOptionalIsoMs(row.expires_at);
        if (dbExpMs !== null) {
          client.expiresAtMs = dbExpMs;
          if (nowMs >= dbExpMs) {
            return { valid: false, reason: 'Session expired' };
          }
        }
        client.role = row.user_role;
      } catch {
        return { valid: false, reason: 'Session verification failed' };
      }
    } else if (client.authType === 'api_key' && client.apiKeyId) {
      try {
        const row = this.ctx.core.db
          .prepare('SELECT revoked_at, expires_at FROM api_keys WHERE id = ?')
          .get(client.apiKeyId) as
          | { revoked_at: string | null; expires_at: string | null }
          | undefined;
        if (!row || row.revoked_at !== null) {
          return { valid: false, reason: 'API key revoked' };
        }
        const dbExpMs = parseOptionalIsoMs(row.expires_at);
        if (dbExpMs !== null) {
          client.expiresAtMs = dbExpMs;
          if (nowMs >= dbExpMs) {
            return { valid: false, reason: 'API key expired' };
          }
        }
      } catch {
        return { valid: false, reason: 'API key verification failed' };
      }
    }

    return { valid: true };
  }

  private handleBusEvent(event: RevocationEvent): void {
    if (this.closed) return;

    // Immediately terminate SSE streams whose owning admin account was revoked/banned/demoted
    if (event.type === 'USER_PASSWORD_RESET') {
      for (const client of [...this.clients.values()]) {
        if (
          client.userId === event.userId &&
          (client.sessionId === null || (this.preservedSessionIds.get(client.sessionId) ?? 0) <= 0)
        ) {
          this.closeClientWithReason(client, event.reason ?? event.type);
        }
      }
    } else if (event.type === 'USER_BANNED' || event.type === 'USER_SESSIONS_KICKED') {
      this.disconnectUser(event.userId, event.reason ?? event.type);
    } else if (event.type === 'USER_UPDATED') {
      try {
        const user = this.ctx.core.users.getById(event.userId);
        if (!user || user.status !== 'active' || user.role === 'user') {
          this.disconnectUser(event.userId, 'Account permissions changed');
        } else {
          for (const client of this.clients.values()) {
            if (!client.closed && client.userId === event.userId) {
              client.role = user.role;
            }
          }
        }
      } catch {
        // Ignore transient lookup errors
      }
    }

    if (this.clients.size === 0) return;

    const nowMs = Date.now();
    const eventName = resolveSseEventName(event);
    let eventProductId = extractEventProductId(event);

    // Resolve own-product product_id for AUDIT_EVENT (AuditLogService summary omits productId)
    if (
      event.type === 'AUDIT_EVENT' &&
      eventProductId === null &&
      typeof event.summary.sequence === 'number'
    ) {
      let needsAuditProductLookup = false;
      for (const client of this.clients.values()) {
        if (
          !client.closed &&
          client.allowedProductIds !== null &&
          canClientReceiveEvent(client, event)
        ) {
          needsAuditProductLookup = true;
          break;
        }
      }
      if (needsAuditProductLookup) {
        try {
          const row = this.ctx.core.db
            .prepare('SELECT product_id FROM audit_logs WHERE sequence = ?')
            .get(event.summary.sequence) as { product_id: string | null } | undefined;
          if (row && typeof row.product_id === 'string' && row.product_id.length > 0) {
            eventProductId = row.product_id;
          }
        } catch {
          // Fail closed: leave eventProductId as null
        }
      }
    }

    const seq = ++this.eventSeq;
    const dataJson = JSON.stringify(event);
    const frame = `id: ${seq}\nevent: ${eventName}\ndata: ${dataJson}\n\n`;

    for (const client of [...this.clients.values()]) {
      if (client.closed) continue;

      const cred = this.validateClientCredential(client, nowMs);
      if (!cred.valid) {
        this.closeClientWithReason(client, cred.reason ?? 'Session expired');
        continue;
      }

      if (!canClientReceiveEvent(client, event)) {
        continue;
      }

      if (client.allowedProductIds !== null) {
        if (!eventProductId || !client.allowedProductIds.has(eventProductId)) {
          continue;
        }
      }

      this.writeRaw(client, frame);
    }
  }

  private sendHeartbeats(): void {
    if (this.closed || this.clients.size === 0) return;
    const nowMs = Date.now();
    const frame = `: heartbeat ${nowMs}\n\n`;
    for (const client of [...this.clients.values()]) {
      if (client.closed) continue;
      const cred = this.validateClientCredential(client, nowMs);
      if (!cred.valid) {
        this.closeClientWithReason(client, cred.reason ?? 'Session expired');
        continue;
      }
      this.writeRaw(client, frame);
    }
  }

  private writeRaw(client: SseClient, frame: string): void {
    if (client.closed || client.reply.raw.destroyed || client.reply.raw.writableEnded) {
      this.removeClient(client);
      return;
    }
    if (client.reply.raw.writableLength > MAX_WRITABLE_BUFFER_BYTES) {
      this.removeClient(client);
      try {
        client.reply.raw.destroy();
      } catch {
        // ignore
      }
      return;
    }
    try {
      client.reply.raw.write(frame);
      if (client.reply.raw.writableLength > MAX_WRITABLE_BUFFER_BYTES) {
        this.removeClient(client);
        try {
          client.reply.raw.destroy();
        } catch {
          // ignore
        }
      }
    } catch {
      this.removeClient(client);
      try {
        client.reply.raw.destroy();
      } catch {
        // ignore
      }
    }
  }

  private closeClientWithReason(client: SseClient, reason: string): void {
    if (client.closed) return;
    this.removeClient(client);
    try {
      if (!client.reply.raw.destroyed && !client.reply.raw.writableEnded) {
        const payload = JSON.stringify({ disconnected: true, reason, serverTime: Date.now() });
        client.reply.raw.write(`event: disconnected\ndata: ${payload}\n\n`);
        client.reply.raw.end();
      }
    } catch {
      try {
        client.reply.raw.destroy();
      } catch {
        // ignore
      }
    }
  }

  private removeClient(client: SseClient): void {
    client.closed = true;
    this.clients.delete(client.id);
    if (client.onCleanup) {
      const fn = client.onCleanup;
      client.onCleanup = null;
      client.reply.raw.off('close', fn);
      client.reply.raw.off('error', fn);
      client.request.socket?.off('close', fn);
    }
  }
}
