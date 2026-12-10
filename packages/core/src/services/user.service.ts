import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import type { HotCache } from '../cache/hot-cache.js';
import { deriveMasterSubkey, openEnvelope, sealEnvelope } from '../crypto/aead.js';
import {
  hashPassword,
  type HashPasswordOptions,
  validatePasswordStrength,
  verifyPassword,
  verifyPasswordOrDummy,
} from '../crypto/password.js';
import {
  type BackupCodeRecord,
  buildOtpauthUri,
  generateBackupCodes,
  generateTotpSecret,
  verifyBackupCode,
  verifyTotp,
} from '../crypto/totp.js';
import { runImmediateTransaction } from '../db/connection.js';
import {
  buildAllowlistedUpdate,
  normalizePagination,
  type PaginationParams,
  resolveOrderBy,
  USER_SORT_COLUMNS,
  USER_UPDATE_COLUMNS,
} from '../db/sql-allowlist.js';
import { CoreError } from '../errors.js';
import type { RevocationBus } from '../events/revocation-bus.js';
import type { NonceStore } from '../rate-limit/nonce-store.js';
import { addSecondsIso, nowIso, parseIsoMs } from '../time.js';
import type {
  PaginatedResult,
  UserPublicDto,
  UserRole,
  UserStatus,
} from '../types/domain.js';
import type { AuditLogService } from './audit-log.service.js';
import type { EpochService } from './epoch.service.js';

interface UserRow {
  id: string;
  username: string;
  email: string;
  password_hash: string;
  role: UserRole;
  status: UserStatus;
  ban_reason: string | null;
  totp_secret_enc: string | null;
  totp_enabled: number;
  backup_codes_json: string | null;
  token_version: number;
  login_attempts: number;
  locked_until: string | null;
  last_login_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface CreateUserInput {
  username: string;
  email: string;
  password: string;
  role?: UserRole;
  status?: UserStatus;
  skipPasswordPolicy?: boolean;
  actorId?: string;
}

export interface AuthenticateResult {
  ok: boolean;
  user?: UserPublicDto;
  internalReason?:
    | 'NOT_FOUND'
    | 'BAD_PASSWORD'
    | 'LOCKED'
    | 'BANNED'
    | 'SUSPENDED'
    | 'ROLE_DENIED';
}

export interface UserStatsOverview {
  totalUsers: number;
  activeUsers: number;
  suspendedUsers: number;
  bannedUsers: number;
  totpEnabledUsers: number;
  expiringLicenses30d: number;
}

const USERNAME_REGEX = /^[a-zA-Z0-9._-]{3,64}$/;
const EMAIL_REGEX = /^[^\s@]+@(?:localhost|[^\s@]+\.[^\s@]+)$/i;

function mapUserPublic(row: UserRow): UserPublicDto {
  return {
    id: row.id,
    username: row.username,
    email: row.email,
    role: row.role,
    status: row.status,
    banReason: row.ban_reason,
    totpEnabled: row.totp_enabled === 1,
    tokenVersion: row.token_version,
    loginAttempts: row.login_attempts,
    lockedUntil: row.locked_until,
    lastLoginAt: row.last_login_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class UserService {
  private readonly db: Database.Database;
  private readonly masterKek: Buffer;
  private readonly tokenPepper: Buffer;
  private readonly argon2Opts: HashPasswordOptions;
  private readonly epochs: EpochService;
  private readonly hotCache: HotCache;
  private readonly nonceStore: NonceStore;
  private readonly bus?: RevocationBus;
  private readonly auditLogs?: AuditLogService;

  constructor(deps: {
    db: Database.Database;
    masterKek: Buffer;
    tokenPepper: Buffer;
    argon2Opts?: HashPasswordOptions;
    epochs: EpochService;
    hotCache: HotCache;
    nonceStore: NonceStore;
    bus?: RevocationBus;
    auditLogs?: AuditLogService;
  }) {
    this.db = deps.db;
    this.masterKek = deps.masterKek;
    this.tokenPepper = deps.tokenPepper;
    this.argon2Opts = deps.argon2Opts ?? {};
    this.epochs = deps.epochs;
    this.hotCache = deps.hotCache;
    this.nonceStore = deps.nonceStore;
    this.bus = deps.bus;
    this.auditLogs = deps.auditLogs;
  }

  private encryptTotpSecret(userId: string, secretBase32: string): string {
    const subkey = deriveMasterSubkey(this.masterKek, 'totp');
    try {
      return sealEnvelope(secretBase32, subkey, `totp:${userId}`);
    } finally {
      subkey.fill(0);
    }
  }

  private decryptTotpSecret(userId: string, enc: string): string {
    const subkey = deriveMasterSubkey(this.masterKek, 'totp');
    try {
      return openEnvelope(enc, subkey, `totp:${userId}`).toString('utf8');
    } finally {
      subkey.fill(0);
    }
  }

  async create(input: CreateUserInput): Promise<UserPublicDto> {
    const username = input.username.trim();
    const email = input.email.trim().toLowerCase();
    if (!USERNAME_REGEX.test(username)) {
      throw new CoreError('VALIDATION_ERROR', `Invalid username "${username}"`, 400);
    }
    if (!EMAIL_REGEX.test(email)) {
      throw new CoreError('VALIDATION_ERROR', `Invalid email "${email}"`, 400);
    }
    if (!input.skipPasswordPolicy) {
      const policy = validatePasswordStrength(input.password);
      if (!policy.valid) {
        throw new CoreError(
          'VALIDATION_ERROR',
          `Weak password: ${policy.errors.join('; ')}`,
          400,
          { errors: policy.errors },
        );
      }
    }

    // Hash password OUTSIDE SQLite transaction
    const passwordHash = await hashPassword(input.password, this.argon2Opts);
    const id = crypto.randomUUID();
    const ts = nowIso();

    try {
      this.db
        .prepare(
          `INSERT INTO users (
            id, username, email, password_hash, role, status,
            token_version, login_attempts, created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?, ?)`,
        )
        .run(id, username, email, passwordHash, input.role ?? 'user', input.status ?? 'active', ts, ts);
    } catch (err) {
      if (err instanceof Error && err.message.includes('UNIQUE constraint failed')) {
        throw new CoreError('CONFLICT', 'Username or email already exists', 409);
      }
      throw err;
    }

    this.auditLogs?.append({
      actorType: input.actorId ? 'admin' : 'system',
      actorId: input.actorId ?? 'system',
      action: 'user.created',
      resourceType: 'user',
      resourceId: id,
      severity: 'low',
      metadata: { username, role: input.role ?? 'user' },
    });

    return this.getById(id)!;
  }

  getById(id: string): UserPublicDto | null {
    const row = this.db.prepare('SELECT * FROM users WHERE id = ?').get(id) as UserRow | undefined;
    return row ? mapUserPublic(row) : null;
  }

  getByUsernameOrEmail(identifier: string): UserPublicDto | null {
    const trimmed = identifier.trim();
    const row = this.db
      .prepare('SELECT * FROM users WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE LIMIT 1')
      .get(trimmed, trimmed) as UserRow | undefined;
    return row ? mapUserPublic(row) : null;
  }

  list(
    filters: {
      role?: UserRole;
      status?: UserStatus;
      search?: string;
      sort?: string;
      order?: string;
    } & PaginationParams = {},
  ): PaginatedResult<UserPublicDto> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      USER_SORT_COLUMNS,
      filters.sort,
      filters.order,
      'createdAt',
      'DESC',
    );

    const where: string[] = [];
    const params: unknown[] = [];
    if (filters.role) {
      where.push('role = ?');
      params.push(filters.role);
    }
    if (filters.status) {
      where.push('status = ?');
      params.push(filters.status);
    }
    if (filters.search) {
      where.push('(username LIKE ? OR email LIKE ?)');
      const pat = `%${filters.search}%`;
      params.push(pat, pat);
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM users ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(`SELECT * FROM users ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`)
      .all(...params, limit, offset) as UserRow[];

    return {
      items: rows.map(mapUserPublic),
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
    patch: { username?: string; email?: string; role?: UserRole; status?: UserStatus; banReason?: string | null },
    actorId?: string,
  ): UserPublicDto {
    const existing = this.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `User "${id}" not found`, 404);
    }

    const dbPatch: Record<string, unknown> = {};
    if (patch.username !== undefined) {
      if (!USERNAME_REGEX.test(patch.username.trim())) {
        throw new CoreError('VALIDATION_ERROR', 'Invalid username format', 400);
      }
      dbPatch.username = patch.username.trim();
    }
    if (patch.email !== undefined) {
      if (!EMAIL_REGEX.test(patch.email.trim())) {
        throw new CoreError('VALIDATION_ERROR', 'Invalid email format', 400);
      }
      dbPatch.email = patch.email.trim().toLowerCase();
    }
    if (patch.role !== undefined) dbPatch.role = patch.role;
    if (patch.status !== undefined) dbPatch.status = patch.status;
    if (patch.banReason !== undefined) dbPatch.banReason = patch.banReason;

    const { setClauses, values } = buildAllowlistedUpdate(USER_UPDATE_COLUMNS, dbPatch);
    if (setClauses.length === 0) return existing;

    const statusRestricted =
      patch.status === 'banned' || patch.status === 'suspended';
    const roleChanged = patch.role !== undefined && patch.role !== existing.role;
    const mustKick = statusRestricted || roleChanged;
    const ts = nowIso();

    if (mustKick) {
      setClauses.push('token_version = token_version + 1');
    }
    setClauses.push('updated_at = ?');
    values.push(ts, id);

    try {
      runImmediateTransaction(this.db, () => {
        this.db
          .prepare(`UPDATE users SET ${setClauses.join(', ')} WHERE id = ?`)
          .run(...values);

        if (mustKick) {
          const revokeReason =
            patch.status === 'banned'
              ? (patch.banReason ?? 'User banned')
              : patch.status === 'suspended'
                ? (patch.banReason ?? 'User suspended')
                : 'User role changed';

          this.db
            .prepare(
              'UPDATE admin_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL',
            )
            .run(ts, id);

          this.db
            .prepare(
              `UPDATE leases
               SET status = 'revoked', revoked_at = ?, revoke_reason = ?
               WHERE (user_id = ? OR license_id IN (SELECT id FROM licenses WHERE user_id = ?))
                 AND status IN ('active', 'dead', 'expired')`,
            )
            .run(ts, revokeReason, id, id);
        }
      });
    } catch (err) {
      if (err instanceof Error && err.message.includes('UNIQUE constraint failed')) {
        throw new CoreError('CONFLICT', 'Username or email already in use', 409);
      }
      throw err;
    }

    if (mustKick) {
      const epoch = this.epochs.bump('system');
      this.hotCache.invalidateAll();
      if (patch.status === 'banned') {
        this.bus?.emit({
          type: 'USER_BANNED',
          userId: id,
          reason: patch.banReason ?? 'User banned',
          epoch,
          at: ts,
        });
      } else {
        this.bus?.emit({
          type: 'USER_SESSIONS_KICKED',
          userId: id,
          reason:
            patch.status === 'suspended'
              ? (patch.banReason ?? 'User suspended')
              : 'User role changed',
          epoch,
          at: ts,
        });
      }
    } else {
      const epoch = this.epochs.bump('system');
      this.hotCache.invalidateAll();
      this.bus?.emit({
        type: 'USER_UPDATED',
        userId: id,
        epoch,
        at: ts,
      });
    }

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'user.updated',
      resourceType: 'user',
      resourceId: id,
      severity: mustKick ? 'high' : 'medium',
      metadata: { updatedFields: Object.keys(dbPatch), kickedSessions: mustKick },
    });

    return this.getById(id)!;
  }

  delete(id: string, actorId?: string, nowMs: number = Date.now()): void {
    const ts = nowIso(nowMs);
    const { epoch } = runImmediateTransaction(this.db, () => {
      const existing = this.db
        .prepare('SELECT id, username FROM users WHERE id = ?')
        .get(id) as { id: string; username: string } | undefined;
      if (!existing) {
        throw new CoreError('NOT_FOUND', `User "${id}" not found`, 404);
      }

      const leaseRes = this.db
        .prepare(
          `UPDATE leases
           SET status = 'revoked', revoked_at = ?, revoke_reason = 'User deleted'
           WHERE (user_id = ? OR license_id IN (SELECT id FROM licenses WHERE user_id = ?))
             AND status IN ('active', 'dead', 'expired')`,
        )
        .run(ts, id, id);

      this.db.prepare('DELETE FROM users WHERE id = ?').run(id);

      const nextEpoch = this.epochs.bumpInTx('system', nowMs);

      this.auditLogs?.append({
        actorType: actorId ? 'admin' : 'system',
        actorId: actorId ?? 'system',
        action: 'user.deleted',
        resourceType: 'user',
        resourceId: id,
        severity: 'high',
        metadata: { username: existing.username, revokedLeases: leaseRes.changes },
        timestamp: ts,
      });

      return { epoch: nextEpoch };
    });

    if (!this.db.inTransaction) {
      this.epochs.syncCache('system', epoch);
    }
    this.hotCache.invalidateAll();
    this.bus?.emit({
      type: 'USER_SESSIONS_KICKED',
      userId: id,
      reason: 'User deleted',
      epoch,
      at: ts,
    });
  }

  /**
   * Constant-time authentication:
   * Always runs Argon2id verify (against real hash or DUMMY_PASSWORD_HASH) BEFORE
   * inspecting status, role, or lockout to prevent timing/enumeration leaks.
   * Increments login_attempts atomically via SQL RETURNING to defeat lockout TOCTOU.
   */
  async authenticate(
    usernameOrEmail: string,
    password: string,
    opts: {
      requireRoles?: readonly UserRole[];
      maxAttempts?: number;
      lockoutSec?: number;
      nowMs?: number;
    } = {},
  ): Promise<AuthenticateResult> {
    const maxAttempts = opts.maxAttempts ?? 5;
    const lockoutSec = opts.lockoutSec ?? 900;

    const identifier = usernameOrEmail.trim();
    const initialRow = this.db
      .prepare(
        'SELECT id, password_hash FROM users WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE LIMIT 1',
      )
      .get(identifier, identifier) as { id: string; password_hash: string } | undefined;

    // ALWAYS burn full Argon2id verification time OUTSIDE SQLite transaction regardless of user state
    const passwordOk = await verifyPasswordOrDummy(password, initialRow?.password_hash ?? null);

    if (!initialRow) {
      return { ok: false, internalReason: 'NOT_FOUND' };
    }

    const postAuthNowMs = opts.nowMs ?? Date.now();

    // Atomically re-read fresh row AFTER Argon2id completes to eliminate mid-hash ban/lockout TOCTOU
    return runImmediateTransaction(this.db, (): AuthenticateResult => {
      const freshRow = this.db
        .prepare('SELECT * FROM users WHERE id = ?')
        .get(initialRow.id) as UserRow | undefined;
      if (!freshRow) {
        return { ok: false, internalReason: 'NOT_FOUND' };
      }

      if (freshRow.locked_until && parseIsoMs(freshRow.locked_until) > postAuthNowMs) {
        return { ok: false, internalReason: 'LOCKED' };
      }

      if (freshRow.status === 'banned') {
        return { ok: false, internalReason: 'BANNED' };
      }
      if (freshRow.status === 'suspended') {
        return { ok: false, internalReason: 'SUSPENDED' };
      }

      // If password hash changed mid-Argon2id (e.g. concurrent resetPassword), reject stale verification
      const effectivePasswordOk =
        passwordOk && freshRow.password_hash === initialRow.password_hash;

      if (!effectivePasswordOk) {
        const ts = nowIso(postAuthNowMs);
        const lockoutExpired =
          freshRow.locked_until !== null && parseIsoMs(freshRow.locked_until) <= postAuthNowMs;
        const baseAttempts = lockoutExpired ? 0 : freshRow.login_attempts;
        const nextAttempts = baseAttempts + 1;
        const reachedLockout = nextAttempts >= maxAttempts;
        const nextLockedUntil = reachedLockout
          ? addSecondsIso(postAuthNowMs, lockoutSec)
          : null;

        this.db
          .prepare(
            `UPDATE users
             SET login_attempts = ?,
                 locked_until = ?,
                 updated_at = ?
             WHERE id = ?`,
          )
          .run(nextAttempts, nextLockedUntil, ts, freshRow.id);

        return { ok: false, internalReason: reachedLockout ? 'LOCKED' : 'BAD_PASSWORD' };
      }

      if (opts.requireRoles && !opts.requireRoles.includes(freshRow.role)) {
        return { ok: false, internalReason: 'ROLE_DENIED' };
      }

      const ts = nowIso(postAuthNowMs);
      this.db
        .prepare(
          `UPDATE users
           SET login_attempts = 0, locked_until = NULL, last_login_at = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(ts, ts, freshRow.id);

      const updated = this.db
        .prepare('SELECT * FROM users WHERE id = ?')
        .get(freshRow.id) as UserRow;
      return { ok: true, user: mapUserPublic(updated) };
    });
  }

  private recordTotpStepMonotonicInTx(
    userId: string,
    matchedStep: number,
    nowMs: number,
  ): boolean {
    const freshStep = this.nonceStore.recordPersistentOnce(
      `${userId}:${matchedStep}`,
      'totp_step',
      90,
      nowMs,
    );
    if (!freshStep) {
      return false;
    }
    // RFC 6238 §5.2 monotonic step progression: once step T is accepted, also block older
    // steps T-1 and T-2 across the ±1 drift window so unused older steps cannot be accepted later.
    for (const olderStep of [matchedStep - 1, matchedStep - 2]) {
      if (olderStep >= 0) {
        this.nonceStore.recordPersistentOnce(
          `${userId}:${olderStep}`,
          'totp_step',
          90,
          nowMs,
        );
      }
    }
    return true;
  }

  setupTotp(userId: string, issuer = 'SecureLicenseSystem'): {
    secretBase32: string;
    otpauthUri: string;
  } {
    const secretBase32 = generateTotpSecret(20);
    const enc = this.encryptTotpSecret(userId, secretBase32);

    const accountName = runImmediateTransaction(this.db, () => {
      const row = this.db.prepare('SELECT * FROM users WHERE id = ?').get(userId) as
        | UserRow
        | undefined;
      if (!row) throw new CoreError('NOT_FOUND', `User "${userId}" not found`, 404);
      if (row.status !== 'active') {
        throw new CoreError('FORBIDDEN', 'Account is not active', 403);
      }
      if (row.totp_enabled === 1) {
        throw new CoreError(
          'CONFLICT',
          'TOTP 2FA is already enabled; disable it first before re-enrolling',
          409,
        );
      }

      const info = this.db
        .prepare(
          "UPDATE users SET totp_secret_enc = ?, updated_at = ? WHERE id = ? AND status = 'active' AND totp_enabled = 0",
        )
        .run(enc, nowIso(), userId);
      if (info.changes === 0) {
        throw new CoreError(
          'CONFLICT',
          'TOTP 2FA is already enabled; disable it first before re-enrolling',
          409,
        );
      }
      return row.email || row.username;
    });

    const otpauthUri = buildOtpauthUri({
      issuer,
      accountName,
      secret: secretBase32,
    });

    return { secretBase32, otpauthUri };
  }

  enableTotp(
    userId: string,
    code: string,
    nowMs: number = Date.now(),
  ): { backupCodes: string[] } {
    const plaintextCodes = runImmediateTransaction(this.db, () => {
      const fresh = this.db.prepare('SELECT * FROM users WHERE id = ?').get(userId) as
        | UserRow
        | undefined;
      if (!fresh) throw new CoreError('NOT_FOUND', `User "${userId}" not found`, 404);
      if (fresh.status !== 'active') {
        throw new CoreError('FORBIDDEN', 'Account is not active', 403);
      }
      if (fresh.totp_enabled === 1) {
        throw new CoreError('CONFLICT', 'TOTP 2FA is already enabled', 409);
      }
      if (!fresh.totp_secret_enc) {
        throw new CoreError('VALIDATION_ERROR', 'TOTP setup has not been initiated', 400);
      }

      const secretBase32 = this.decryptTotpSecret(userId, fresh.totp_secret_enc);
      const check = verifyTotp({ secret: secretBase32, code, timestampMs: nowMs, window: 1 });
      if (!check.valid || check.matchedStep === null) {
        throw new CoreError('UNAUTHORIZED', 'Invalid TOTP verification code', 401);
      }

      const freshStep = this.recordTotpStepMonotonicInTx(userId, check.matchedStep, nowMs);
      if (!freshStep) {
        throw new CoreError('UNAUTHORIZED', 'TOTP code has already been used', 401);
      }

      const { plaintextCodes: codes, records } = generateBackupCodes(userId, this.tokenPepper, 10);
      const info = this.db
        .prepare(
          `UPDATE users
           SET totp_enabled = 1, backup_codes_json = ?, updated_at = ?
           WHERE id = ? AND status = 'active' AND totp_enabled = 0 AND totp_secret_enc IS NOT NULL`,
        )
        .run(JSON.stringify(records), nowIso(nowMs), userId);
      if (info.changes !== 1) {
        throw new CoreError('CONFLICT', 'TOTP 2FA is already enabled', 409);
      }

      return codes;
    });

    this.auditLogs?.append({
      actorType: 'admin',
      actorId: userId,
      action: 'user.totp.enabled',
      resourceType: 'user',
      resourceId: userId,
      severity: 'high',
    });

    return { backupCodes: plaintextCodes };
  }

  verifyTotpOrBackup(
    userId: string,
    code: string,
    nowMs: number = Date.now(),
  ): { valid: boolean; method?: 'totp' | 'backup_code'; reason?: string } {
    const row = this.db.prepare('SELECT * FROM users WHERE id = ?').get(userId) as
      | UserRow
      | undefined;
    if (!row) {
      return { valid: false, reason: 'TOTP_NOT_ENABLED' };
    }
    if (row.status !== 'active') {
      return { valid: false, reason: 'USER_INACTIVE' };
    }
    if (row.totp_enabled !== 1 || !row.totp_secret_enc) {
      return { valid: false, reason: 'TOTP_NOT_ENABLED' };
    }

    const secretBase32 = this.decryptTotpSecret(userId, row.totp_secret_enc);
    const totpResult = verifyTotp({
      secret: secretBase32,
      code,
      timestampMs: nowMs,
      window: 1,
    });

    if (totpResult.valid && totpResult.matchedStep !== null) {
      return runImmediateTransaction(this.db, () => {
        const latest = this.db
          .prepare('SELECT status, totp_enabled, totp_secret_enc FROM users WHERE id = ?')
          .get(userId) as
          | { status: UserStatus; totp_enabled: number; totp_secret_enc: string | null }
          | undefined;
        if (!latest) {
          return { valid: false, reason: 'TOTP_NOT_ENABLED' };
        }
        if (latest.status !== 'active') {
          return { valid: false, reason: 'USER_INACTIVE' };
        }
        if (
          latest.totp_enabled !== 1 ||
          !latest.totp_secret_enc ||
          latest.totp_secret_enc !== row.totp_secret_enc
        ) {
          return { valid: false, reason: 'TOTP_NOT_ENABLED' };
        }
        const accepted = this.recordTotpStepMonotonicInTx(userId, totpResult.matchedStep!, nowMs);
        if (!accepted) {
          return { valid: false, reason: 'REPLAYED_STEP' };
        }
        return { valid: true, method: 'totp' as const };
      });
    }

    // Attempt atomic single-use backup code consumption
    return runImmediateTransaction(this.db, () => {
      const latest = this.db
        .prepare('SELECT status, totp_enabled, backup_codes_json FROM users WHERE id = ?')
        .get(userId) as
        | { status: UserStatus; totp_enabled: number; backup_codes_json: string | null }
        | undefined;
      if (!latest) {
        return { valid: false, reason: 'TOTP_NOT_ENABLED' };
      }
      if (latest.status !== 'active') {
        return { valid: false, reason: 'USER_INACTIVE' };
      }
      if (latest.totp_enabled !== 1) {
        return { valid: false, reason: 'TOTP_NOT_ENABLED' };
      }
      if (!latest.backup_codes_json) {
        return { valid: false, reason: 'INVALID_CODE' };
      }
      const records = JSON.parse(latest.backup_codes_json) as BackupCodeRecord[];
      const match = verifyBackupCode(code, userId, this.tokenPepper, records);
      if (!match.valid || match.matchedIndex === -1) {
        return { valid: false, reason: 'INVALID_CODE' };
      }
      records[match.matchedIndex].usedAt = nowIso(nowMs);
      const upd = this.db
        .prepare(
          "UPDATE users SET backup_codes_json = ?, updated_at = ? WHERE id = ? AND status = 'active' AND totp_enabled = 1",
        )
        .run(JSON.stringify(records), nowIso(nowMs), userId);
      if (upd.changes !== 1) {
        return { valid: false, reason: 'USER_INACTIVE' };
      }
      return { valid: true, method: 'backup_code' as const };
    });
  }

  async disableTotp(
    userId: string,
    currentPassword: string,
    code: string,
    nowMs: number = Date.now(),
  ): Promise<void> {
    const row = this.db.prepare('SELECT * FROM users WHERE id = ?').get(userId) as
      | UserRow
      | undefined;
    if (!row) throw new CoreError('NOT_FOUND', `User "${userId}" not found`, 404);
    if (row.status !== 'active') {
      throw new CoreError('FORBIDDEN', 'Account is not active', 403);
    }
    if (row.totp_enabled !== 1 || !row.totp_secret_enc) {
      throw new CoreError('VALIDATION_ERROR', 'TOTP 2FA is not enabled', 400);
    }

    const pwOk = await verifyPassword(currentPassword, row.password_hash);
    if (!pwOk) {
      throw new CoreError('UNAUTHORIZED', 'Invalid current password', 401);
    }

    // Re-read authoritative state + verify TOTP/backup code + disable atomically inside ONE
    // immediate transaction to defeat mid-Argon2id ban/resetPassword/changePassword/kickAllSessions TOCTOU.
    runImmediateTransaction(this.db, () => {
      const fresh = this.db.prepare('SELECT * FROM users WHERE id = ?').get(userId) as
        | UserRow
        | undefined;
      if (!fresh) {
        throw new CoreError('NOT_FOUND', `User "${userId}" not found`, 404);
      }
      if (fresh.status !== 'active') {
        throw new CoreError('FORBIDDEN', 'Account is not active', 403);
      }
      if (fresh.password_hash !== row.password_hash) {
        throw new CoreError(
          'UNAUTHORIZED',
          'Password was modified concurrently; please re-authenticate',
          401,
        );
      }
      if (fresh.token_version !== row.token_version) {
        throw new CoreError(
          'UNAUTHORIZED',
          'Account sessions were invalidated concurrently; please re-authenticate',
          401,
        );
      }
      if (fresh.totp_enabled !== 1 || !fresh.totp_secret_enc) {
        throw new CoreError('CONFLICT', 'TOTP 2FA is no longer enabled', 409);
      }

      const secretBase32 = this.decryptTotpSecret(userId, fresh.totp_secret_enc);
      const totpResult = verifyTotp({
        secret: secretBase32,
        code,
        timestampMs: nowMs,
        window: 1,
      });

      let codeVerified = false;
      if (totpResult.valid && totpResult.matchedStep !== null) {
        const accepted = this.recordTotpStepMonotonicInTx(userId, totpResult.matchedStep, nowMs);
        if (!accepted) {
          throw new CoreError('UNAUTHORIZED', 'TOTP code has already been used', 401);
        }
        codeVerified = true;
      } else if (fresh.backup_codes_json) {
        const records = JSON.parse(fresh.backup_codes_json) as BackupCodeRecord[];
        const match = verifyBackupCode(code, userId, this.tokenPepper, records);
        if (match.valid && match.matchedIndex !== -1) {
          codeVerified = true;
        }
      }

      if (!codeVerified) {
        throw new CoreError('UNAUTHORIZED', 'Invalid TOTP or backup recovery code', 401);
      }

      const info = this.db
        .prepare(
          `UPDATE users
           SET totp_enabled = 0, totp_secret_enc = NULL, backup_codes_json = NULL, updated_at = ?
           WHERE id = ? AND status = 'active' AND password_hash = ? AND token_version = ? AND totp_enabled = 1`,
        )
        .run(nowIso(nowMs), userId, row.password_hash, row.token_version);
      if (info.changes !== 1) {
        throw new CoreError('CONFLICT', 'Account state changed concurrently', 409);
      }
    });

    this.auditLogs?.append({
      actorType: 'admin',
      actorId: userId,
      action: 'user.totp.disabled',
      resourceType: 'user',
      resourceId: userId,
      severity: 'high',
    });
  }

  ban(userId: string, reason: string, actorId?: string): UserPublicDto {
    const ts = nowIso();
    runImmediateTransaction(this.db, () => {
      const existing = this.db.prepare('SELECT id FROM users WHERE id = ?').get(userId);
      if (!existing) throw new CoreError('NOT_FOUND', `User "${userId}" not found`, 404);

      this.db
        .prepare(
          `UPDATE users
           SET status = 'banned', ban_reason = ?, token_version = token_version + 1, updated_at = ?
           WHERE id = ?`,
        )
        .run(reason, ts, userId);

      this.db
        .prepare(
          'UPDATE admin_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL',
        )
        .run(ts, userId);

      this.db
        .prepare(
          `UPDATE leases
           SET status = 'revoked', revoked_at = ?, revoke_reason = ?
           WHERE (user_id = ? OR license_id IN (SELECT id FROM licenses WHERE user_id = ?))
             AND status IN ('active', 'dead', 'expired')`,
        )
        .run(ts, reason, userId, userId);
    });

    const epoch = this.epochs.bump('system');
    this.hotCache.invalidateAll();
    this.bus?.emit({
      type: 'USER_BANNED',
      userId,
      reason,
      epoch,
      at: ts,
    });

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'user.banned',
      resourceType: 'user',
      resourceId: userId,
      severity: 'critical',
      metadata: { reason },
    });

    return this.getById(userId)!;
  }

  unban(userId: string, actorId?: string): UserPublicDto {
    const existing = this.getById(userId);
    if (!existing) throw new CoreError('NOT_FOUND', `User "${userId}" not found`, 404);

    const ts = nowIso();
    this.db
      .prepare(
        `UPDATE users
         SET status = 'active', ban_reason = NULL, login_attempts = 0, locked_until = NULL, updated_at = ?
         WHERE id = ?`,
      )
      .run(ts, userId);

    const epoch = this.epochs.bump('system');
    this.hotCache.invalidateAll();
    this.bus?.emit({
      type: 'USER_UPDATED',
      userId,
      epoch,
      at: ts,
    });

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'user.unbanned',
      resourceType: 'user',
      resourceId: userId,
      severity: 'medium',
    });

    return this.getById(userId)!;
  }

  async resetPassword(userId: string, newPassword: string, actorId?: string): Promise<void> {
    const policy = validatePasswordStrength(newPassword);
    if (!policy.valid) {
      throw new CoreError(
        'VALIDATION_ERROR',
        `Weak password: ${policy.errors.join('; ')}`,
        400,
        { errors: policy.errors },
      );
    }

    const newHash = await hashPassword(newPassword, this.argon2Opts);
    const ts = nowIso();

    runImmediateTransaction(this.db, () => {
      const existing = this.db.prepare('SELECT id FROM users WHERE id = ?').get(userId);
      if (!existing) throw new CoreError('NOT_FOUND', `User "${userId}" not found`, 404);

      this.db
        .prepare(
          `UPDATE users
           SET password_hash = ?, token_version = token_version + 1,
               login_attempts = 0, locked_until = NULL, updated_at = ?
           WHERE id = ?`,
        )
        .run(newHash, ts, userId);

      this.db
        .prepare(
          'UPDATE admin_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL',
        )
        .run(ts, userId);

      this.db
        .prepare(
          `UPDATE leases
           SET status = 'revoked', revoked_at = ?, revoke_reason = 'Password reset'
           WHERE (user_id = ? OR license_id IN (SELECT id FROM licenses WHERE user_id = ?))
             AND status IN ('active', 'dead', 'expired')`,
        )
        .run(ts, userId, userId);
    });

    const epoch = this.epochs.bump('system');
    this.hotCache.invalidateAll();
    this.bus?.emit({
      type: 'USER_PASSWORD_RESET',
      userId,
      reason: 'Password reset',
      epoch,
      at: ts,
    });

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'user.password_reset',
      resourceType: 'user',
      resourceId: userId,
      severity: 'high',
    });
  }

  async changePassword(
    userId: string,
    currentPassword: string,
    newPassword: string,
    opts?: { preserveSessionId?: string },
  ): Promise<void> {
    const row = this.db.prepare('SELECT * FROM users WHERE id = ?').get(userId) as
      | UserRow
      | undefined;
    if (!row) throw new CoreError('NOT_FOUND', `User "${userId}" not found`, 404);
    if (row.status !== 'active') {
      throw new CoreError('FORBIDDEN', 'Account is not active', 403);
    }

    const pwOk = await verifyPassword(currentPassword, row.password_hash);
    if (!pwOk) {
      throw new CoreError('UNAUTHORIZED', 'Current password is incorrect', 401);
    }

    const policy = validatePasswordStrength(newPassword);
    if (!policy.valid) {
      throw new CoreError(
        'VALIDATION_ERROR',
        `Weak password: ${policy.errors.join('; ')}`,
        400,
        { errors: policy.errors },
      );
    }

    const newHash = await hashPassword(newPassword, this.argon2Opts);
    const ts = nowIso();

    runImmediateTransaction(this.db, () => {
      // Re-read authoritative state AFTER slow async Argon2id calls to defeat
      // mid-Argon2id ban/suspend/admin-resetPassword TOCTOU and token_version rollbacks
      const fresh = this.db
        .prepare('SELECT status, password_hash, token_version FROM users WHERE id = ?')
        .get(userId) as
        | { status: UserStatus; password_hash: string; token_version: number }
        | undefined;
      if (!fresh) {
        throw new CoreError('NOT_FOUND', `User "${userId}" not found`, 404);
      }
      if (fresh.status !== 'active') {
        throw new CoreError('FORBIDDEN', 'Account is no longer active', 403);
      }
      if (fresh.password_hash !== row.password_hash) {
        throw new CoreError(
          'UNAUTHORIZED',
          'Password was modified concurrently; please re-authenticate',
          401,
        );
      }
      if (fresh.token_version !== row.token_version) {
        throw new CoreError(
          'UNAUTHORIZED',
          'Account sessions were invalidated concurrently; please re-authenticate',
          401,
        );
      }

      const nextTokenVersion = fresh.token_version + 1;
      const upd = this.db
        .prepare(
          `UPDATE users
           SET password_hash = ?, token_version = ?, updated_at = ?
           WHERE id = ? AND status = 'active' AND password_hash = ? AND token_version = ?`,
        )
        .run(newHash, nextTokenVersion, ts, userId, row.password_hash, row.token_version);
      if (upd.changes !== 1) {
        throw new CoreError(
          'UNAUTHORIZED',
          'Account state changed concurrently; please re-authenticate',
          401,
        );
      }

      if (opts?.preserveSessionId) {
        this.db
          .prepare(
            'UPDATE admin_sessions SET token_version = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL',
          )
          .run(nextTokenVersion, opts.preserveSessionId, userId);
        this.db
          .prepare(
            'UPDATE admin_sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL',
          )
          .run(ts, userId, opts.preserveSessionId);
      } else {
        this.db
          .prepare(
            'UPDATE admin_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL',
          )
          .run(ts, userId);
      }

      this.db
        .prepare(
          `UPDATE leases
           SET status = 'revoked', revoked_at = ?, revoke_reason = 'Password changed'
           WHERE (user_id = ? OR license_id IN (SELECT id FROM licenses WHERE user_id = ?))
             AND status IN ('active', 'dead', 'expired')`,
        )
        .run(ts, userId, userId);
    });

    const epoch = this.epochs.bump('system');
    this.hotCache.invalidateAll();
    this.bus?.emit({
      type: 'USER_PASSWORD_RESET',
      userId,
      reason: 'Password changed',
      epoch,
      at: ts,
    });

    this.auditLogs?.append({
      actorType: 'admin',
      actorId: userId,
      action: 'user.password_changed',
      resourceType: 'user',
      resourceId: userId,
      severity: 'high',
    });
  }

  kickAllSessions(userId: string, reason = 'Admin kicked user sessions', actorId?: string): {
    revokedAdminSessions: number;
    revokedLeases: number;
  } {
    const ts = nowIso();
    const counts = runImmediateTransaction(this.db, () => {
      const existing = this.db.prepare('SELECT id FROM users WHERE id = ?').get(userId);
      if (!existing) throw new CoreError('NOT_FOUND', `User "${userId}" not found`, 404);

      this.db
        .prepare('UPDATE users SET token_version = token_version + 1, updated_at = ? WHERE id = ?')
        .run(ts, userId);

      const adminRes = this.db
        .prepare(
          'UPDATE admin_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL',
        )
        .run(ts, userId);

      const leaseRes = this.db
        .prepare(
          `UPDATE leases
           SET status = 'revoked', revoked_at = ?, revoke_reason = ?
           WHERE (user_id = ? OR license_id IN (SELECT id FROM licenses WHERE user_id = ?))
             AND status IN ('active', 'dead', 'expired')`,
        )
        .run(ts, reason, userId, userId);

      return {
        revokedAdminSessions: adminRes.changes,
        revokedLeases: leaseRes.changes,
      };
    });

    const epoch = this.epochs.bump('system');
    this.hotCache.invalidateAll();
    this.bus?.emit({
      type: 'USER_SESSIONS_KICKED',
      userId,
      reason,
      epoch,
      at: ts,
    });

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'user.sessions_kicked',
      resourceType: 'user',
      resourceId: userId,
      severity: 'high',
      metadata: { reason, ...counts },
    });

    return counts;
  }

  getStatsOverview(nowMs: number = Date.now()): UserStatsOverview {
    const now = nowIso(nowMs);
    const in30Days = addSecondsIso(nowMs, 30 * 86400);

    const userAgg = this.db
      .prepare(
        `SELECT
          COUNT(*) AS total,
          SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_cnt,
          SUM(CASE WHEN status = 'suspended' THEN 1 ELSE 0 END) AS suspended_cnt,
          SUM(CASE WHEN status = 'banned' THEN 1 ELSE 0 END) AS banned_cnt,
          SUM(CASE WHEN totp_enabled = 1 THEN 1 ELSE 0 END) AS totp_cnt
         FROM users`,
      )
      .get() as {
      total: number;
      active_cnt: number | null;
      suspended_cnt: number | null;
      banned_cnt: number | null;
      totp_cnt: number | null;
    };

    // Fixes legacy B26: strictly expiring in the future (expires_at > now AND expires_at <= now + 30d)
    const expRow = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM licenses
         WHERE status IN ('active', 'inactive')
           AND expires_at IS NOT NULL
           AND expires_at > ?
           AND expires_at <= ?`,
      )
      .get(now, in30Days) as { cnt: number };

    return {
      totalUsers: userAgg.total,
      activeUsers: userAgg.active_cnt ?? 0,
      suspendedUsers: userAgg.suspended_cnt ?? 0,
      bannedUsers: userAgg.banned_cnt ?? 0,
      totpEnabledUsers: userAgg.totp_cnt ?? 0,
      expiringLicenses30d: expRow.cnt,
    };
  }
}
