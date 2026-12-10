import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import { hashOpaqueToken, randomBase64Url, safeEqual } from '../crypto/hmac.js';
import { runImmediateTransaction } from '../db/connection.js';
import { CoreError } from '../errors.js';
import { addSecondsIso, nowIso, parseIsoMs } from '../time.js';
import type { AdminSessionRecord, UserPublicDto, UserRole, UserStatus } from '../types/domain.js';

interface AdminSessionRow {
  id: string;
  token_hash: string;
  csrf_token_hash: string;
  user_id: string;
  token_version: number;
  client_ip: string | null;
  user_agent: string | null;
  totp_verified: number;
  issued_at: string;
  expires_at: string;
  last_activity_at: string;
  revoked_at: string | null;
}

interface JoinedSessionRow extends AdminSessionRow {
  u_username: string;
  u_email: string;
  u_role: UserRole;
  u_status: UserStatus;
  u_ban_reason: string | null;
  u_totp_enabled: number;
  u_token_version: number;
  u_login_attempts: number;
  u_locked_until: string | null;
  u_last_login_at: string | null;
  u_created_at: string;
  u_updated_at: string;
}

export interface CreatedAdminSession {
  session: AdminSessionRecord;
  sessionToken: string;
  csrfToken: string;
}

export interface VerifiedAdminSession {
  valid: boolean;
  session?: AdminSessionRecord;
  user?: UserPublicDto;
  csrfTokenHash?: string;
  reason?: 'NOT_FOUND' | 'REVOKED' | 'EXPIRED' | 'USER_INACTIVE' | 'TOKEN_VERSION_MISMATCH';
}

function mapSessionRow(row: AdminSessionRow): AdminSessionRecord {
  return {
    id: row.id,
    userId: row.user_id,
    tokenVersion: row.token_version,
    clientIp: row.client_ip,
    userAgent: row.user_agent,
    totpVerified: row.totp_verified === 1,
    issuedAt: row.issued_at,
    expiresAt: row.expires_at,
    lastActivityAt: row.last_activity_at,
    revokedAt: row.revoked_at,
  };
}

export class AdminSessionService {
  private readonly db: Database.Database;
  private readonly tokenPepper: Buffer;

  constructor(deps: { db: Database.Database; tokenPepper: Buffer }) {
    this.db = deps.db;
    this.tokenPepper = deps.tokenPepper;
  }

  private hashSessionToken(token: string): string {
    return hashOpaqueToken(token, this.tokenPepper, 'session');
  }

  private hashCsrfToken(token: string): string {
    return hashOpaqueToken(token, this.tokenPepper, 'csrf');
  }

  createSession(input: {
    userId: string;
    tokenVersion: number;
    clientIp?: string | null;
    userAgent?: string | null;
    totpVerified?: boolean;
    ttlSeconds?: number;
    maxConcurrent?: number;
    nowMs?: number;
  }): CreatedAdminSession {
    const nowMs = input.nowMs ?? Date.now();
    const now = nowIso(nowMs);
    const expiresAt = addSecondsIso(nowMs, input.ttlSeconds ?? 8 * 3600);
    const sessionId = crypto.randomUUID();
    const sessionToken = randomBase64Url(32);
    const csrfToken = randomBase64Url(32);
    const tokenHash = this.hashSessionToken(sessionToken);
    const csrfTokenHash = this.hashCsrfToken(csrfToken);

    const session = runImmediateTransaction(this.db, () => {
      if (input.maxConcurrent && input.maxConcurrent > 0) {
        const activeRows = this.db
          .prepare(
            `SELECT id FROM admin_sessions
             WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
             ORDER BY issued_at DESC`,
          )
          .all(input.userId, now) as Array<{ id: string }>;

        if (activeRows.length >= input.maxConcurrent) {
          const toRevoke = activeRows.slice(input.maxConcurrent - 1);
          const revStmt = this.db.prepare('UPDATE admin_sessions SET revoked_at = ? WHERE id = ?');
          for (const r of toRevoke) {
            revStmt.run(now, r.id);
          }
        }
      }

      this.db
        .prepare(
          `INSERT INTO admin_sessions (
            id, token_hash, csrf_token_hash, user_id, token_version,
            client_ip, user_agent, totp_verified, issued_at, expires_at, last_activity_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          sessionId,
          tokenHash,
          csrfTokenHash,
          input.userId,
          input.tokenVersion,
          input.clientIp ?? null,
          input.userAgent ?? null,
          input.totpVerified ? 1 : 0,
          now,
          expiresAt,
          now,
        );

      return mapSessionRow(
        this.db.prepare('SELECT * FROM admin_sessions WHERE id = ?').get(sessionId) as AdminSessionRow,
      );
    });

    return { session, sessionToken, csrfToken };
  }

  /**
   * Atomically revokes old session and mints fresh session + CSRF tokens (defeats session fixation S18).
   */
  regenerateSession(
    oldSessionToken: string,
    opts?: { totpVerified?: boolean; ttlSeconds?: number; nowMs?: number },
  ): CreatedAdminSession {
    const nowMs = opts?.nowMs ?? Date.now();
    const now = nowIso(nowMs);
    const oldHash = this.hashSessionToken(oldSessionToken);

    return runImmediateTransaction(this.db, () => {
      const oldRow = this.db
        .prepare('SELECT * FROM admin_sessions WHERE token_hash = ?')
        .get(oldHash) as AdminSessionRow | undefined;

      if (!oldRow || oldRow.revoked_at !== null || parseIsoMs(oldRow.expires_at) <= nowMs) {
        throw new CoreError('UNAUTHORIZED', 'Session is invalid or expired', 401);
      }

      const userRow = this.db
        .prepare('SELECT token_version, status FROM users WHERE id = ?')
        .get(oldRow.user_id) as { token_version: number; status: UserStatus } | undefined;
      if (!userRow || userRow.status !== 'active' || userRow.token_version !== oldRow.token_version) {
        throw new CoreError('UNAUTHORIZED', 'User account or session token version invalid', 401);
      }

      this.db
        .prepare('UPDATE admin_sessions SET revoked_at = ? WHERE id = ?')
        .run(now, oldRow.id);

      const newId = crypto.randomUUID();
      const newToken = randomBase64Url(32);
      const newCsrf = randomBase64Url(32);
      const expiresAt = addSecondsIso(nowMs, opts?.ttlSeconds ?? 8 * 3600);
      const totpVerified =
        opts?.totpVerified !== undefined ? (opts.totpVerified ? 1 : 0) : oldRow.totp_verified;

      this.db
        .prepare(
          `INSERT INTO admin_sessions (
            id, token_hash, csrf_token_hash, user_id, token_version,
            client_ip, user_agent, totp_verified, issued_at, expires_at, last_activity_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          newId,
          this.hashSessionToken(newToken),
          this.hashCsrfToken(newCsrf),
          oldRow.user_id,
          userRow.token_version,
          oldRow.client_ip,
          oldRow.user_agent,
          totpVerified,
          now,
          expiresAt,
          now,
        );

      const created = mapSessionRow(
        this.db.prepare('SELECT * FROM admin_sessions WHERE id = ?').get(newId) as AdminSessionRow,
      );
      return { session: created, sessionToken: newToken, csrfToken: newCsrf };
    });
  }

  verifySession(
    rawSessionToken: string,
    opts?: { touchActivity?: boolean; nowMs?: number },
  ): VerifiedAdminSession {
    if (!rawSessionToken || rawSessionToken.length < 16) {
      return { valid: false, reason: 'NOT_FOUND' };
    }
    const nowMs = opts?.nowMs ?? Date.now();
    const tokenHash = this.hashSessionToken(rawSessionToken);

    const row = this.db
      .prepare(
        `SELECT s.*,
                u.username AS u_username, u.email AS u_email, u.role AS u_role,
                u.status AS u_status, u.ban_reason AS u_ban_reason,
                u.totp_enabled AS u_totp_enabled, u.token_version AS u_token_version,
                u.login_attempts AS u_login_attempts, u.locked_until AS u_locked_until,
                u.last_login_at AS u_last_login_at, u.created_at AS u_created_at,
                u.updated_at AS u_updated_at
         FROM admin_sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ?`,
      )
      .get(tokenHash) as JoinedSessionRow | undefined;

    if (!row) return { valid: false, reason: 'NOT_FOUND' };
    if (row.revoked_at !== null) return { valid: false, reason: 'REVOKED' };
    if (parseIsoMs(row.expires_at) <= nowMs) return { valid: false, reason: 'EXPIRED' };
    if (row.u_status !== 'active') return { valid: false, reason: 'USER_INACTIVE' };
    if (row.token_version !== row.u_token_version) {
      return { valid: false, reason: 'TOKEN_VERSION_MISMATCH' };
    }

    if (opts?.touchActivity !== false) {
      this.db
        .prepare('UPDATE admin_sessions SET last_activity_at = ? WHERE id = ?')
        .run(nowIso(nowMs), row.id);
    }

    return {
      valid: true,
      session: mapSessionRow(row),
      csrfTokenHash: row.csrf_token_hash,
      user: {
        id: row.user_id,
        username: row.u_username,
        email: row.u_email,
        role: row.u_role,
        status: row.u_status,
        banReason: row.u_ban_reason,
        totpEnabled: row.u_totp_enabled === 1,
        tokenVersion: row.u_token_version,
        loginAttempts: row.u_login_attempts,
        lockedUntil: row.u_locked_until,
        lastLoginAt: row.u_last_login_at,
        createdAt: row.u_created_at,
        updatedAt: row.u_updated_at,
      },
    };
  }

  verifyCsrf(csrfHeaderValue: string | undefined | null, expectedCsrfTokenHash: string): boolean {
    if (!csrfHeaderValue || !expectedCsrfTokenHash) return false;
    const computed = this.hashCsrfToken(csrfHeaderValue);
    return safeEqual(computed, expectedCsrfTokenHash);
  }

  revokeSession(sessionIdOrToken: string, byToken = false): boolean {
    const now = nowIso();
    const info = byToken
      ? this.db
          .prepare('UPDATE admin_sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL')
          .run(now, this.hashSessionToken(sessionIdOrToken))
      : this.db
          .prepare('UPDATE admin_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL')
          .run(now, sessionIdOrToken);
    return info.changes > 0;
  }

  revokeAllUserSessions(userId: string): number {
    const info = this.db
      .prepare('UPDATE admin_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL')
      .run(nowIso(), userId);
    return info.changes;
  }

  listActiveSessions(userId?: string, nowMs: number = Date.now()): AdminSessionRecord[] {
    const now = nowIso(nowMs);
    const rows = (
      userId
        ? this.db
            .prepare(
              `SELECT * FROM admin_sessions
               WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
               ORDER BY last_activity_at DESC`,
            )
            .all(userId, now)
        : this.db
            .prepare(
              `SELECT * FROM admin_sessions
               WHERE revoked_at IS NULL AND expires_at > ?
               ORDER BY last_activity_at DESC`,
            )
            .all(now)
    ) as AdminSessionRow[];
    return rows.map(mapSessionRow);
  }
}
