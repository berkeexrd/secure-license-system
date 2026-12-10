import type { FastifyReply, FastifyRequest } from 'fastify';
import {
  type CoreContext,
  CoreError,
  hashOpaqueToken,
  hmacSha256Base64Url,
  type LeaseRecord,
  type LicenseRecord,
  nowIso,
  runImmediateTransaction,
  type Severity,
  type UserRole,
} from '@sls/core';
import { z } from 'zod';
import { assertApiKeyProductScope } from '../../middleware/auth.js';
import { HttpServerError } from '../../middleware/error-handler.js';
import type { AdminPrincipal, ServerContext } from '../../types.js';

export const ALL_STAFF: readonly UserRole[] = [
  'super_admin',
  'admin',
  'reseller',
  'support',
  'auditor',
];

export const SUPER_ADMIN_ONLY: readonly UserRole[] = ['super_admin'];
export const ADMINS: readonly UserRole[] = ['super_admin', 'admin'];
export const ADMINS_AND_AUDITOR: readonly UserRole[] = ['super_admin', 'admin', 'auditor'];
export const ADMIN_AND_RESELLER: readonly UserRole[] = ['super_admin', 'admin', 'reseller'];
export const ADMIN_AND_SUPPORT: readonly UserRole[] = ['super_admin', 'admin', 'support'];
export const ADMIN_RESELLER_SUPPORT: readonly UserRole[] = [
  'super_admin',
  'admin',
  'reseller',
  'support',
];
export const ADMIN_SUPPORT_AUDITOR: readonly UserRole[] = [
  'super_admin',
  'admin',
  'support',
  'auditor',
];

export const USER_ROLES_TUPLE = [
  'super_admin',
  'admin',
  'reseller',
  'support',
  'auditor',
  'user',
] as const;

export type SanitizedLicense = Omit<LicenseRecord, 'keyHash' | 'pepperVersion'> & {
  keyMasked: string;
};

export type SanitizedLease = Omit<LeaseRecord, 'tokenHash'>;

export function sanitizeLicense(lic: LicenseRecord): SanitizedLicense {
  const { keyHash: _keyHash, pepperVersion: _pepperVersion, ...rest } = lic;
  return {
    ...rest,
    keyMasked: `${lic.keyPrefix}-••••-••••-••••-••${lic.keyLast4}`,
  };
}

export function sanitizeLease(lease: LeaseRecord): SanitizedLease {
  const { tokenHash: _tokenHash, ...rest } = lease;
  return rest;
}

export function isSuperAdminSession(principal: AdminPrincipal): boolean {
  return (
    principal.authType === 'session' &&
    principal.user !== undefined &&
    SUPER_ADMIN_ONLY.includes(principal.user.role)
  );
}

export function hasApiKeyAdminFull(principal: AdminPrincipal): boolean {
  return (
    principal.authType === 'api_key' &&
    principal.apiKey !== undefined &&
    (principal.apiKey.scopes.includes('admin:full') || principal.apiKey.scopes.includes('*'))
  );
}

export function getApiKeyProductRestriction(principal: AdminPrincipal): readonly string[] | null {
  if (
    principal.authType === 'api_key' &&
    principal.apiKey?.productIds &&
    principal.apiKey.productIds.length > 0
  ) {
    return principal.apiKey.productIds;
  }
  return null;
}

export function assertApiKeyProductAccess(
  principal: AdminPrincipal,
  productId: string | null,
): void {
  const allowed = getApiKeyProductRestriction(principal);
  if (!allowed || !principal.apiKey) return;
  if (productId === null) {
    throw new HttpServerError(
      'PRODUCT_DENIED',
      'Product-scoped API key cannot access global resources',
      403,
    );
  }
  assertApiKeyProductScope(principal.apiKey, productId);
}

export function resolveScopedProductFilter(
  principal: AdminPrincipal,
  requestedProductId?: string,
): { productId?: string; allowedProductIds: readonly string[] | null } {
  const restriction = getApiKeyProductRestriction(principal);
  if (requestedProductId !== undefined) {
    assertApiKeyProductAccess(principal, requestedProductId);
    return { productId: requestedProductId, allowedProductIds: null };
  }
  if (!restriction) {
    return { productId: undefined, allowedProductIds: null };
  }
  if (restriction.length === 1) {
    return { productId: restriction[0], allowedProductIds: null };
  }
  return { productId: undefined, allowedProductIds: restriction };
}

export function deriveSessionCsrfToken(tokenPepperBuf: Buffer, sessionToken: string): string {
  return hmacSha256Base64Url(tokenPepperBuf, `csrf-derive:${sessionToken}`);
}

export function bindDerivedCsrfToken(
  core: CoreContext,
  sessionId: string,
  sessionToken: string,
): string {
  const derived = deriveSessionCsrfToken(core.config.tokenPepperBuf, sessionToken);
  const csrfHash = hashOpaqueToken(derived, core.config.tokenPepperBuf, 'csrf');
  core.db
    .prepare('UPDATE admin_sessions SET csrf_token_hash = ? WHERE id = ?')
    .run(csrfHash, sessionId);
  return derived;
}

/**
 * Atomically revokes one or more admin web sessions inside a single `BEGIN IMMEDIATE`
 * transaction, increments `users.token_version` so any in-flight Argon2id-backed security
 * mutations (`changePassword`, `disableTotp`) started on the revoked session abort with `401`,
 * and synchronizes `token_version` across all remaining active unrevoked sibling sessions so
 * legitimate sibling admin sessions remain uninterrupted.
 */
export function revokeAdminSessionsAtomic(
  ctx: ServerContext,
  opts: {
    userId: string;
    sessionId?: string;
    excludeSessionId?: string;
    alwaysBumpTokenVersion?: boolean;
  },
): { revokedCount: number; tokenVersion: number | null } {
  const ts = nowIso();
  return runImmediateTransaction(ctx.core.db, () => {
    let revokedCount = 0;

    if (opts.sessionId !== undefined) {
      const info = ctx.core.db
        .prepare(
          'UPDATE admin_sessions SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL',
        )
        .run(ts, opts.sessionId, opts.userId);
      revokedCount = info.changes;
    } else if (opts.excludeSessionId !== undefined) {
      const info = ctx.core.db
        .prepare(
          'UPDATE admin_sessions SET revoked_at = ? WHERE user_id = ? AND id != ? AND revoked_at IS NULL',
        )
        .run(ts, opts.userId, opts.excludeSessionId);
      revokedCount = info.changes;
    }

    if (revokedCount > 0 || opts.alwaysBumpTokenVersion) {
      const upd = ctx.core.db
        .prepare('UPDATE users SET token_version = token_version + 1, updated_at = ? WHERE id = ?')
        .run(ts, opts.userId);
      if (upd.changes === 1) {
        const userRow = ctx.core.db
          .prepare('SELECT token_version FROM users WHERE id = ?')
          .get(opts.userId) as { token_version: number } | undefined;
        if (userRow) {
          ctx.core.db
            .prepare(
              'UPDATE admin_sessions SET token_version = ? WHERE user_id = ? AND revoked_at IS NULL',
            )
            .run(userRow.token_version, opts.userId);
          return { revokedCount, tokenVersion: userRow.token_version };
        }
      }
    }

    return { revokedCount, tokenVersion: null };
  });
}

/**
 * Atomically revokes all unverified pending-TOTP sessions (`totp_verified = 0`) for `userId`
 * inside a single `BEGIN IMMEDIATE` transaction. When any pending sessions are revoked,
 * increments `users.token_version` and synchronizes `token_version` across all remaining active
 * unrevoked (2FA-verified) sessions so legitimate sibling sessions remain uninterrupted while
 * preventing silent promotion of unverified sessions when TOTP 2FA is disabled (M3-D01).
 */
export function revokePendingTotpSessionsAtomic(
  ctx: ServerContext,
  userId: string,
): { revokedIds: string[]; revokedCount: number; tokenVersion: number | null } {
  const ts = nowIso();
  return runImmediateTransaction(ctx.core.db, () => {
    const pendingRows = ctx.core.db
      .prepare(
        'SELECT id FROM admin_sessions WHERE user_id = ? AND totp_verified = 0 AND revoked_at IS NULL',
      )
      .all(userId) as Array<{ id: string }>;

    if (pendingRows.length === 0) {
      return { revokedIds: [], revokedCount: 0, tokenVersion: null };
    }

    const revokedIds = pendingRows.map((r) => r.id);
    const info = ctx.core.db
      .prepare(
        'UPDATE admin_sessions SET revoked_at = ? WHERE user_id = ? AND totp_verified = 0 AND revoked_at IS NULL',
      )
      .run(ts, userId);

    if (info.changes > 0) {
      const upd = ctx.core.db
        .prepare('UPDATE users SET token_version = token_version + 1, updated_at = ? WHERE id = ?')
        .run(ts, userId);
      if (upd.changes === 1) {
        const userRow = ctx.core.db
          .prepare('SELECT token_version FROM users WHERE id = ?')
          .get(userId) as { token_version: number } | undefined;
        if (userRow) {
          ctx.core.db
            .prepare(
              'UPDATE admin_sessions SET token_version = ? WHERE user_id = ? AND revoked_at IS NULL',
            )
            .run(userRow.token_version, userId);
          return { revokedIds, revokedCount: info.changes, tokenVersion: userRow.token_version };
        }
      }
    }

    return { revokedIds, revokedCount: info.changes, tokenVersion: null };
  });
}

/**
 * Atomically enforces `max_concurrent_admin_sessions` inside a single `BEGIN IMMEDIATE`
 * transaction (or nested savepoint). Preserves `keepSessionId` (when supplied) plus up to
 * `maxConcurrent - 1` newest active unexpired sibling sessions, revokes excess oldest sessions,
 * increments `users.token_version` whenever any session is evicted so in-flight Argon2id
 * mutations started on an evicted session abort with `401`, and synchronizes `token_version`
 * across all remaining active unrevoked sessions (M3-D02).
 */
export function evictExcessAdminSessionsAtomic(
  ctx: ServerContext,
  userId: string,
  maxConcurrent: number,
  keepSessionId?: string,
): { evictedIds: string[]; revokedCount: number; tokenVersion: number | null } {
  if (!Number.isFinite(maxConcurrent) || maxConcurrent <= 0) {
    return { evictedIds: [], revokedCount: 0, tokenVersion: null };
  }

  const limit = Math.floor(maxConcurrent);
  const ts = nowIso();
  return runImmediateTransaction(ctx.core.db, () => {
    const activeRows = ctx.core.db
      .prepare(
        `SELECT id FROM admin_sessions
         WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
         ORDER BY issued_at DESC, rowid DESC`,
      )
      .all(userId, ts) as Array<{ id: string }>;

    const otherRows =
      keepSessionId !== undefined
        ? activeRows.filter((r) => r.id !== keepSessionId)
        : activeRows;
    const toEvict = otherRows.slice(Math.max(0, limit - 1));

    if (toEvict.length === 0) {
      return { evictedIds: [], revokedCount: 0, tokenVersion: null };
    }

    const revStmt = ctx.core.db.prepare(
      'UPDATE admin_sessions SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL',
    );
    const evictedIds: string[] = [];
    for (const row of toEvict) {
      const info = revStmt.run(ts, row.id, userId);
      if (info.changes > 0) {
        evictedIds.push(row.id);
      }
    }

    if (evictedIds.length > 0) {
      const upd = ctx.core.db
        .prepare('UPDATE users SET token_version = token_version + 1, updated_at = ? WHERE id = ?')
        .run(ts, userId);
      if (upd.changes === 1) {
        const userRow = ctx.core.db
          .prepare('SELECT token_version FROM users WHERE id = ?')
          .get(userId) as { token_version: number } | undefined;
        if (userRow) {
          ctx.core.db
            .prepare(
              'UPDATE admin_sessions SET token_version = ? WHERE user_id = ? AND revoked_at IS NULL',
            )
            .run(userRow.token_version, userId);
          return {
            evictedIds,
            revokedCount: evictedIds.length,
            tokenVersion: userRow.token_version,
          };
        }
      }
    }

    return { evictedIds, revokedCount: evictedIds.length, tokenVersion: null };
  });
}

export function setNoStoreHeaders(reply: FastifyReply): void {
  reply.header('Cache-Control', 'no-store');
  reply.header('Pragma', 'no-cache');
}

export function extractUserAgent(request: FastifyRequest): string | null {
  const raw = request.headers['user-agent'];
  const val = Array.isArray(raw) ? raw[0] : raw;
  if (typeof val !== 'string' || val.trim().length === 0) return null;
  return val.slice(0, 512);
}

export function appendAdminAudit(
  ctx: ServerContext,
  request: FastifyRequest,
  principal: AdminPrincipal,
  input: {
    action: string;
    resourceType: string;
    resourceId: string;
    productId?: string | null;
    severity?: Severity;
    metadata?: Record<string, unknown> | null;
  },
): void {
  ctx.core.auditLogs.append({
    actorType: principal.authType === 'api_key' ? 'api_key' : 'admin',
    actorId: principal.actorId,
    action: input.action,
    resourceType: input.resourceType,
    resourceId: input.resourceId,
    productId: input.productId ?? null,
    severity: input.severity ?? 'medium',
    clientIp: request.slsClientIp,
    userAgent: extractUserAgent(request),
    metadata: input.metadata ?? null,
  });
}

const strictPositiveIntFromQuery = (min: number, max: number) =>
  z.preprocess(
    (v) => {
      if (v === undefined || v === '') return undefined;
      if (typeof v === 'number') return v;
      if (typeof v === 'string' && /^\d+$/.test(v.trim())) {
        return Number(v.trim());
      }
      return v;
    },
    z.number().int().min(min).max(max).optional(),
  );

export const strictPaginationQuerySchema = z.object({
  page: strictPositiveIntFromQuery(1, 1_000_000),
  limit: strictPositiveIntFromQuery(1, 200),
  sort: z.string().min(1).max(128).optional(),
  order: z.string().min(1).max(32).optional(),
});

export const optionalBoolQuerySchema = z.preprocess(
  (v) => {
    if (v === undefined || v === '') return undefined;
    if (typeof v === 'boolean') return v;
    if (typeof v === 'string') {
      const lower = v.trim().toLowerCase();
      if (lower === 'true' || lower === '1') return true;
      if (lower === 'false' || lower === '0') return false;
    }
    return v;
  },
  z.boolean().optional(),
);

const ISO_DATETIME_REGEX =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|([+-])(\d{2}):(\d{2}))$/;

function isValidStrictIsoDateTime(val: string): boolean {
  const match = ISO_DATETIME_REGEX.exec(val);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);

  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  if (hour > 23 || minute > 59 || second > 59) return false;

  if (match[7] !== undefined) {
    const offsetHour = Number(match[8]);
    const offsetMinute = Number(match[9]);
    if (offsetHour > 23 || offsetMinute > 59) return false;
  }

  // Verify calendar date did not silently roll over (e.g., 2026-02-30 -> 2026-03-02)
  const utcDate = new Date(Date.UTC(year, month - 1, day));
  if (
    utcDate.getUTCFullYear() !== year ||
    utcDate.getUTCMonth() !== month - 1 ||
    utcDate.getUTCDate() !== day
  ) {
    return false;
  }

  return Number.isFinite(Date.parse(val));
}

export const isoDateTimeSchema = z
  .string()
  .trim()
  .refine(isValidStrictIsoDateTime, 'Must be a valid ISO-8601 UTC/offset datetime string');

export const idParamSchema = z.object({
  id: z.string().trim().min(1).max(128),
});

export function assertNonEmptyPatch(obj: Record<string, unknown>): void {
  const definedKeys = Object.entries(obj).filter(([, v]) => v !== undefined);
  if (definedKeys.length === 0) {
    throw new CoreError('VALIDATION_ERROR', 'At least one updatable field is required', 400);
  }
}

export function readAuthPolicySettings(ctx: ServerContext): {
  maxAttempts: number;
  lockoutSec: number;
  maxConcurrent: number;
  sessionTtlSec: number;
} {
  const clamp = (val: unknown, fallback: number, min: number, max: number): number => {
    const n = typeof val === 'number' && Number.isFinite(val) ? Math.floor(val) : fallback;
    return Math.min(max, Math.max(min, n));
  };

  return {
    maxAttempts: clamp(
      ctx.core.telemetryAndSettings.getTypedSetting<number>('max_login_attempts', 5),
      5,
      1,
      100,
    ),
    lockoutSec: clamp(
      ctx.core.telemetryAndSettings.getTypedSetting<number>('lockout_duration_seconds', 900),
      900,
      10,
      86_400,
    ),
    maxConcurrent: clamp(
      ctx.core.telemetryAndSettings.getTypedSetting<number>('max_concurrent_admin_sessions', 10),
      10,
      1,
      100,
    ),
    sessionTtlSec: clamp(
      ctx.core.telemetryAndSettings.getTypedSetting<number>('admin_session_ttl_seconds', 28_800),
      28_800,
      300,
      86_400 * 30,
    ),
  };
}
