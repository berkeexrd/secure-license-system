import type { FastifyReply, FastifyRequest } from 'fastify';
import {
  type ApiKeyPublicDto,
  type CoreContext,
  CoreError,
  type EffectiveEntitlement,
  hashOpaqueToken,
  type LeaseRecord,
  type LicenseRecord,
  mapLeaseRow,
  parseIsoMs,
  type PolicyRecord,
  type ProductRecord,
  safeEqual,
  sha256Hex,
  type UserPublicDto,
  type UserRole,
} from '@sls/core';
import type { ServerConfig } from '../config.js';
import type { AdminAuthHelpers, AdminPrincipal, ServerContext } from '../types.js';
import { HttpServerError } from './error-handler.js';

export const SESSION_COOKIE_NAME = 'sls_session';
export const SESSION_HINT_COOKIE_NAME = 'sls_session_hint';
const METRICS_ALLOWED_ROLES: ReadonlySet<UserRole> = new Set(['super_admin', 'admin', 'auditor']);
const DEFAULT_STAFF_ROLES: ReadonlySet<UserRole> = new Set([
  'super_admin',
  'admin',
  'reseller',
  'support',
  'auditor',
]);
const MUTATING_HTTP_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export function extractBearerToken(request: FastifyRequest): string | null {
  const raw = request.headers.authorization;
  if (typeof raw !== 'string') return null;
  const match = /^Bearer\s+(\S+)$/i.exec(raw.trim());
  return match ? match[1] : null;
}

export function createAdminAuthHelpers(
  core: CoreContext,
  config: ServerConfig,
): AdminAuthHelpers {
  const authenticateAdminSession: AdminAuthHelpers['authenticateAdminSession'] = (
    request,
    opts,
  ) => {
    const cookieToken = request.cookies?.[SESSION_COOKIE_NAME];
    if (!cookieToken || typeof cookieToken !== 'string') return null;

    const verified = core.adminSessions.verifySession(cookieToken, {
      touchActivity: opts?.touchActivity ?? true,
    });
    if (!verified.valid || !verified.user || !verified.session) return null;

    if (verified.user.totpEnabled && !verified.session.totpVerified && !opts?.allowPendingTotp) {
      return null;
    }

    return {
      authType: 'session',
      actorId: verified.user.id,
      user: verified.user,
      session: verified.session,
      csrfTokenHash: verified.csrfTokenHash,
    };
  };

  return {
    sessionCookieName: SESSION_COOKIE_NAME,

    setSessionCookie(
      reply: FastifyReply,
      sessionToken: string,
      maxAgeSec = 8 * 3600,
      opts?: { pendingTotp?: boolean },
    ): void {
      reply.setCookie(SESSION_COOKIE_NAME, sessionToken, {
        httpOnly: true,
        sameSite: 'strict',
        secure: config.cookieSecure,
        path: '/',
        maxAge: maxAgeSec,
      });
      reply.setCookie(SESSION_HINT_COOKIE_NAME, opts?.pendingTotp ? 'pending' : 'active', {
        httpOnly: false,
        sameSite: 'strict',
        secure: config.cookieSecure,
        path: '/',
        maxAge: maxAgeSec,
      });
    },

    clearSessionCookie(reply: FastifyReply): void {
      reply.clearCookie(SESSION_COOKIE_NAME, {
        httpOnly: true,
        sameSite: 'strict',
        secure: config.cookieSecure,
        path: '/',
      });
      reply.clearCookie(SESSION_HINT_COOKIE_NAME, {
        httpOnly: false,
        sameSite: 'strict',
        secure: config.cookieSecure,
        path: '/',
      });
    },

    extractBearerToken,
    authenticateAdminSession,

    authenticateAdminRequest(request, opts = {}): AdminPrincipal {
      const bearer = extractBearerToken(request);
      if (bearer && bearer.startsWith('slsk_')) {
        if (opts.allowApiKey === false) {
          throw new CoreError(
            'FORBIDDEN',
            'API keys are not permitted for this endpoint; admin session required',
            403,
          );
        }
        // Fail closed: ALWAYS require at least `admin:full` when no explicit scope is provided!
        const res = core.apiKeys.verify(bearer, {
          clientIp: request.slsClientIp,
          requiredScope: opts.requiredScope?.trim() || 'admin:full',
        });
        if (!res.valid || !res.apiKey) {
          if (
            res.reason === 'SCOPE_DENIED' ||
            res.reason === 'IP_NOT_ALLOWED' ||
            res.reason === 'PRODUCT_DENIED'
          ) {
            throw new CoreError('FORBIDDEN', `API key denied: ${res.reason}`, 403);
          }
          throw new CoreError('UNAUTHORIZED', 'Invalid or expired API key', 401);
        }
        return {
          authType: 'api_key',
          actorId: res.apiKey.id,
          apiKey: res.apiKey,
        };
      }

      const cookieToken = request.cookies?.[SESSION_COOKIE_NAME];
      if (!cookieToken) {
        throw new CoreError('UNAUTHORIZED', 'Authentication required', 401);
      }

      const verified = core.adminSessions.verifySession(cookieToken, {
        touchActivity: opts.touchActivity ?? true,
      });
      if (!verified.valid || !verified.user || !verified.session) {
        throw new CoreError('UNAUTHORIZED', 'Session is invalid or expired', 401);
      }

      if (verified.user.totpEnabled && !verified.session.totpVerified && !opts.allowPendingTotp) {
        throw new HttpServerError('TOTP_REQUIRED', 'Two-factor authentication verification required', 403);
      }

      if (opts.requiredRoles) {
        if (!opts.requiredRoles.includes(verified.user.role)) {
          throw new CoreError('FORBIDDEN', 'Insufficient role permissions', 403);
        }
      } else if (!DEFAULT_STAFF_ROLES.has(verified.user.role)) {
        throw new CoreError('FORBIDDEN', 'Insufficient role permissions', 403);
      }

      const enforceCsrf =
        opts.requireCsrf !== undefined
          ? opts.requireCsrf
          : MUTATING_HTTP_METHODS.has(request.method.toUpperCase());

      if (enforceCsrf) {
        const rawCsrf = request.headers['x-csrf-token'];
        const csrfVal = Array.isArray(rawCsrf) ? rawCsrf[0] : rawCsrf;
        if (
          !verified.csrfTokenHash ||
          !core.adminSessions.verifyCsrf(csrfVal, verified.csrfTokenHash)
        ) {
          throw new HttpServerError('CSRF_INVALID', 'Invalid or missing CSRF token', 403);
        }
      }

      return {
        authType: 'session',
        actorId: verified.user.id,
        user: verified.user,
        session: verified.session,
        csrfTokenHash: verified.csrfTokenHash,
      };
    },
  };
}

/**
 * 3-way authentication gate for `GET /metrics`:
 * 1) `Authorization: Bearer <METRICS_TOKEN>` via constant-time `safeEqual`
 * 2) `Authorization: Bearer slsk_...` API key with `admin:full` scope (and IP allowlist)
 * 3) Valid `sls_session` admin cookie enforcing TOTP verification & admin/auditor role
 */
export function authorizeMetricsRequest(request: FastifyRequest, ctx: ServerContext): void {
  const bearer = extractBearerToken(request);

  if (bearer) {
    if (ctx.config.metricsToken && safeEqual(bearer, ctx.config.metricsToken)) {
      return;
    }

    if (bearer.startsWith('slsk_')) {
      const apiRes = ctx.core.apiKeys.verify(bearer, {
        clientIp: request.slsClientIp,
        requiredScope: 'admin:full',
      });
      if (apiRes.valid) {
        if (apiRes.apiKey?.productIds && apiRes.apiKey.productIds.length > 0) {
          throw new HttpServerError(
            'PRODUCT_DENIED',
            'Product-scoped API key cannot access global metrics',
            403,
          );
        }
        return;
      }
      if (
        apiRes.reason === 'SCOPE_DENIED' ||
        apiRes.reason === 'IP_NOT_ALLOWED' ||
        apiRes.reason === 'PRODUCT_DENIED'
      ) {
        throw new CoreError('FORBIDDEN', 'API key lacks permission to read metrics', 403);
      }
      throw new CoreError('UNAUTHORIZED', 'Invalid API key', 401);
    }

    throw new CoreError('UNAUTHORIZED', 'Invalid metrics bearer token', 401);
  }

  const cookieToken = request.cookies?.[SESSION_COOKIE_NAME];
  if (cookieToken && typeof cookieToken === 'string') {
    const verified = ctx.core.adminSessions.verifySession(cookieToken, { touchActivity: false });
    if (!verified.valid || !verified.user || !verified.session) {
      throw new CoreError('UNAUTHORIZED', 'Invalid or expired admin session', 401);
    }
    if (verified.user.totpEnabled && !verified.session.totpVerified) {
      throw new HttpServerError('TOTP_REQUIRED', 'Two-factor authentication verification required', 403);
    }
    if (!METRICS_ALLOWED_ROLES.has(verified.user.role)) {
      throw new CoreError('FORBIDDEN', 'Role is not authorized to view metrics', 403);
    }
    return;
  }

  throw new CoreError('UNAUTHORIZED', 'Metrics endpoint requires authentication', 401);
}

export function verifyServerRpcApiKey(
  request: FastifyRequest,
  ctx: ServerContext,
  allowedScopes: readonly string[],
): ApiKeyPublicDto {
  const bearer = extractBearerToken(request);
  if (!bearer || !bearer.startsWith('slsk_')) {
    throw new CoreError('UNAUTHORIZED', 'Valid Bearer slsk_... API key is required', 401);
  }

  const verified = ctx.core.apiKeys.verify(bearer, {
    clientIp: request.slsClientIp,
  });
  if (!verified.valid || !verified.apiKey) {
    if (verified.reason === 'IP_NOT_ALLOWED') {
      throw new CoreError('FORBIDDEN', 'Client IP is not allowed for this API key', 403);
    }
    throw new CoreError('UNAUTHORIZED', 'Invalid, revoked, or expired API key', 401);
  }

  const scopes = verified.apiKey.scopes;
  const hasScope =
    scopes.includes('admin:full') ||
    scopes.includes('*') ||
    allowedScopes.some((s) => scopes.includes(s));

  if (!hasScope) {
    throw new CoreError(
      'FORBIDDEN',
      `API key lacks required scope (${allowedScopes.join(' or ')})`,
      403,
    );
  }

  return verified.apiKey;
}

export function assertApiKeyProductScope(apiKey: ApiKeyPublicDto, productId: string): void {
  if (apiKey.productIds && apiKey.productIds.length > 0) {
    if (!apiKey.productIds.includes(productId)) {
      throw new HttpServerError('PRODUCT_DENIED', 'API key is not authorized for this product', 403);
    }
  }
}

export interface VerifiedClientLeaseContext {
  lease: LeaseRecord;
  license: LicenseRecord;
  product: ProductRecord;
  policy: PolicyRecord;
  ownerUser: UserPublicDto | null;
  leaseUser: UserPublicDto | null;
  entitlements: EffectiveEntitlement[];
  activeEntitlementSlugs: string[];
  machineFingerprintHash: string | null;
}

function assertLicenseAndUsersAndBlacklistActive(
  core: CoreContext,
  opts: {
    license: LicenseRecord;
    product: ProductRecord;
    policy: PolicyRecord;
    lease: LeaseRecord;
    clientIp?: string | null;
    nowMs: number;
    extraHwids?: readonly string[];
  },
): {
  ownerUser: UserPublicDto | null;
  leaseUser: UserPublicDto | null;
  machineFingerprintHash: string | null;
} {
  const { license, product, policy, lease, clientIp, nowMs } = opts;

  if (product.killSwitchEnabled) {
    throw new CoreError(
      'KILL_SWITCH_ACTIVE',
      product.killSwitchMessage ?? 'Product kill switch is currently active',
      503,
    );
  }

  if (license.status === 'banned') {
    throw new HttpServerError('BANNED', license.revokeReason ?? 'License is banned', 403);
  }
  if (license.status === 'revoked') {
    throw new HttpServerError('REVOKED', license.revokeReason ?? 'License has been revoked', 403);
  }
  if (license.status === 'suspended') {
    throw new HttpServerError('SUSPENDED', 'License is suspended', 403);
  }
  if (license.status === 'frozen') {
    throw new HttpServerError('FROZEN', 'License is frozen', 403);
  }
  if (license.startsAt && parseIsoMs(license.startsAt) > nowMs) {
    throw new HttpServerError('EXPIRED', 'License validity window has not started yet', 403);
  }
  if (
    license.status === 'expired' ||
    (license.expiresAt !== null &&
      parseIsoMs(license.expiresAt) + policy.gracePeriodSeconds * 1000 <= nowMs)
  ) {
    throw new HttpServerError('EXPIRED', 'License has expired', 403);
  }

  let machineFingerprintHash: string | null = null;
  let componentHashes: string[] = [];
  if (lease.machineId) {
    const mRow = core.db
      .prepare('SELECT status, fingerprint_hash FROM machines WHERE id = ?')
      .get(lease.machineId) as { status: string; fingerprint_hash: string } | undefined;
    if (!mRow || mRow.status !== 'active') {
      throw new HttpServerError(
        mRow?.status === 'dead' ? 'HEARTBEAT_DEAD' : 'REVOKED',
        mRow?.status === 'dead'
          ? 'Associated machine heartbeat is dead'
          : 'Associated machine is not active',
        403,
      );
    }
    machineFingerprintHash = mRow.fingerprint_hash;
    const compRows = core.db
      .prepare('SELECT component_hash FROM machine_components WHERE machine_id = ?')
      .all(lease.machineId) as Array<{ component_hash: string }>;
    componentHashes = compRows.map((c) => c.component_hash);
  }

  const ownerUser = license.userId ? core.users.getById(license.userId) : null;
  if (license.userId && (!ownerUser || ownerUser.status !== 'active')) {
    throw new HttpServerError(
      ownerUser?.status === 'suspended' ? 'SUSPENDED' : 'BANNED',
      ownerUser?.banReason ?? 'License owner account is not active',
      403,
    );
  }

  let leaseUser: UserPublicDto | null = null;
  if (lease.userId) {
    leaseUser =
      lease.userId === license.userId ? ownerUser : core.users.getById(lease.userId);
    if (!leaseUser || leaseUser.status !== 'active') {
      throw new HttpServerError(
        leaseUser?.status === 'suspended' ? 'SUSPENDED' : 'BANNED',
        leaseUser?.banReason ?? 'Lease user account is not active',
        403,
      );
    }
  }

  const hwidCandidates: string[] = [];
  if (machineFingerprintHash) hwidCandidates.push(machineFingerprintHash);
  if (opts.extraHwids) {
    for (const raw of opts.extraHwids) {
      const trimmed = raw.trim();
      if (trimmed.length > 0 && !hwidCandidates.includes(trimmed)) {
        hwidCandidates.push(trimmed);
      }
    }
  }

  const primaryUser = ownerUser ?? leaseUser;
  const bl = core.blacklists.check({
    productId: product.id,
    ip: clientIp ?? lease.clientIp,
    hwids: hwidCandidates,
    componentHashes,
    userId: primaryUser?.id ?? null,
    username: primaryUser?.username ?? null,
    emailHash: primaryUser ? sha256Hex(primaryUser.email.trim().toLowerCase()) : null,
    keyPrefix: license.keyPrefix,
    nowMs,
  });
  if (bl.blocked) {
    throw new CoreError('BLACKLISTED', bl.reason ?? 'Blocked by blacklist rule', 403);
  }

  if (ownerUser && leaseUser && ownerUser.id !== leaseUser.id) {
    const bl2 = core.blacklists.check({
      productId: product.id,
      userId: leaseUser.id,
      username: leaseUser.username,
      emailHash: sha256Hex(leaseUser.email.trim().toLowerCase()),
      nowMs,
    });
    if (bl2.blocked) {
      throw new CoreError('BLACKLISTED', bl2.reason ?? 'Blocked by blacklist rule', 403);
    }
  }

  return { ownerUser, leaseUser, machineFingerprintHash };
}

/**
 * Multi-dimensional blacklist check for lease-authenticated mutating paths
 * (`/client/deactivate` leaseToken branch, `/client/leases/release`, TLS `DEACTIVATE`).
 * Checks global + `lease.productId` blacklists across IP/CIDR, machine HWID & component hashes,
 * license `keyPrefix`, and both `ownerUser` and `leaseUser` (`userId`, `username`, `emailHash`).
 * Intentionally does NOT reject already-deactivated machines or expired leases so legitimate
 * non-blacklisted idempotent cleanup continues to work cleanly.
 */
export function assertLeaseNotBlacklisted(
  core: CoreContext,
  lease: LeaseRecord,
  clientIp?: string | null,
  nowMs: number = Date.now(),
  extraHwids?: readonly string[],
): void {
  const license = core.licenses.getById(lease.licenseId);

  let machineFingerprintHash: string | null = null;
  let componentHashes: string[] = [];
  if (lease.machineId) {
    const mRow = core.db
      .prepare('SELECT fingerprint_hash FROM machines WHERE id = ?')
      .get(lease.machineId) as { fingerprint_hash: string } | undefined;
    machineFingerprintHash = mRow?.fingerprint_hash ?? null;
    const compRows = core.db
      .prepare('SELECT component_hash FROM machine_components WHERE machine_id = ?')
      .all(lease.machineId) as Array<{ component_hash: string }>;
    componentHashes = compRows.map((c) => c.component_hash);
  }

  const hwidCandidates: string[] = [];
  if (machineFingerprintHash) hwidCandidates.push(machineFingerprintHash);
  if (extraHwids) {
    for (const raw of extraHwids) {
      const trimmed = raw.trim();
      if (trimmed.length > 0 && !hwidCandidates.includes(trimmed)) {
        hwidCandidates.push(trimmed);
      }
    }
  }

  const ownerUserId = license?.userId ?? null;
  const leaseUserId = lease.userId ?? null;
  const ownerUser = ownerUserId ? core.users.getById(ownerUserId) : null;
  const leaseUser =
    leaseUserId && leaseUserId !== ownerUserId
      ? core.users.getById(leaseUserId)
      : ownerUser;
  const primaryUser = ownerUser ?? leaseUser;
  const primaryUserId = primaryUser?.id ?? ownerUserId ?? leaseUserId;

  const bl = core.blacklists.check({
    productId: lease.productId,
    ip: clientIp ?? lease.clientIp,
    hwids: hwidCandidates,
    componentHashes,
    userId: primaryUserId,
    username: primaryUser?.username ?? null,
    emailHash: primaryUser ? sha256Hex(primaryUser.email.trim().toLowerCase()) : null,
    keyPrefix: license?.keyPrefix ?? null,
    nowMs,
  });
  if (bl.blocked) {
    throw new HttpServerError('BLACKLISTED', bl.reason ?? 'Blocked by blacklist rule', 403);
  }

  if (ownerUserId && leaseUserId && ownerUserId !== leaseUserId) {
    const bl2 = core.blacklists.check({
      productId: lease.productId,
      userId: leaseUser?.id ?? leaseUserId,
      username: leaseUser?.username ?? null,
      emailHash: leaseUser ? sha256Hex(leaseUser.email.trim().toLowerCase()) : null,
      nowMs,
    });
    if (bl2.blocked) {
      throw new HttpServerError('BLACKLISTED', bl2.reason ?? 'Blocked by blacklist rule', 403);
    }
  }
}

export interface ActiveLeaseMachineCheckResult {
  ok: boolean;
  code?: 'REVOKED' | 'HEARTBEAT_DEAD';
  message?: string;
}

/**
 * Rejects non-active (`revoked`, `deactivated`, `dead`, or missing) machines strictly
 * when the associated client lease is still `active` and unexpired.
 *
 * Intentionally allows `dead`/`expired` leases to fall through to
 * `MachineAndLeaseService.heartbeat()` so legitimate policy resurrection windows
 * (`1_MINUTE_REVIVE`..`ALWAYS_REVIVE`) remain 100% preserved.
 */
export function checkActiveLeaseMachineStatus(
  core: CoreContext,
  lease: LeaseRecord,
  nowMs: number = Date.now(),
): ActiveLeaseMachineCheckResult {
  if (
    lease.sessionType === 'portal' ||
    lease.status !== 'active' ||
    parseIsoMs(lease.expiresAt) <= nowMs ||
    !lease.machineId
  ) {
    return { ok: true };
  }

  const mRow = core.db
    .prepare('SELECT status FROM machines WHERE id = ?')
    .get(lease.machineId) as { status: string } | undefined;

  if (!mRow || mRow.status !== 'active') {
    const isDead = mRow?.status === 'dead';
    return {
      ok: false,
      code: isDead ? 'HEARTBEAT_DEAD' : 'REVOKED',
      message: isDead
        ? 'Associated machine heartbeat is dead'
        : 'Associated machine is not active',
    };
  }

  return { ok: true };
}

/**
 * Resolves and pins `request.slsPreferredKid` up front from a non-portal lease token's
 * associated product so error responses sign with the product-pinned Ed25519 key.
 */
export function setPreferredKidFromLeaseToken(
  core: CoreContext,
  request: FastifyRequest,
  leaseToken: string | undefined,
): void {
  if (typeof leaseToken !== 'string' || leaseToken.trim().length < 16) return;
  const lease = core.machinesAndLeases.getLeaseByToken(leaseToken.trim());
  if (!lease || lease.sessionType === 'portal') return;
  const prod = core.products.getById(lease.productId);
  request.slsPreferredKid = prod?.signingKid ?? null;
}

/**
 * Full live verification of an active client lease token (`client_http`, `client_tls`, `borrow`).
 * Rejects portal tokens, expired/revoked/dead leases, kill-switched products, non-active licenses/users,
 * revoked machines, and blacklisted IPs/HWIDs/users/key-prefixes.
 */
export function verifyActiveClientLease(
  core: CoreContext,
  leaseToken: string,
  clientIp?: string | null,
  nowMs: number = Date.now(),
  extraHwids?: readonly string[],
): VerifiedClientLeaseContext {
  if (typeof leaseToken !== 'string' || leaseToken.trim().length < 16) {
    throw new CoreError('UNAUTHORIZED', 'Valid leaseToken is required', 401);
  }

  const lease = core.machinesAndLeases.getLeaseByToken(leaseToken.trim());
  if (!lease) {
    throw new CoreError('UNAUTHORIZED', 'Unknown or invalid lease token', 401);
  }
  if (lease.sessionType === 'portal') {
    throw new CoreError('UNAUTHORIZED', 'Portal tokens cannot be used as client leases', 401);
  }
  if (lease.status !== 'active' || parseIsoMs(lease.expiresAt) <= nowMs) {
    throw new CoreError('UNAUTHORIZED', 'Lease is expired or no longer active', 401);
  }

  const license = core.licenses.getById(lease.licenseId);
  if (!license) {
    throw new CoreError('NOT_FOUND', 'Associated license not found', 404);
  }
  const product = core.products.getById(license.productId);
  const policy = core.policies.getById(license.policyId);
  if (!product || !policy) {
    throw new CoreError('NOT_FOUND', 'Associated product or policy not found', 404);
  }

  const { ownerUser, leaseUser, machineFingerprintHash } = assertLicenseAndUsersAndBlacklistActive(
    core,
    { license, product, policy, lease, clientIp, nowMs, extraHwids },
  );

  const entitlements = core.licenses.getEffectiveEntitlements(license.id, policy.id, nowMs);
  const activeEntitlementSlugs = entitlements.filter((e) => e.active).map((e) => e.slug);

  return {
    lease,
    license,
    product,
    policy,
    ownerUser,
    leaseUser,
    entitlements,
    activeEntitlementSlugs,
    machineFingerprintHash,
  };
}

/**
 * Verifies a domain-separated customer portal session token (`session_type='portal'`).
 */
export function verifyPortalToken(
  core: CoreContext,
  rawPortalToken: string,
  clientIp?: string | null,
  nowMs: number = Date.now(),
): VerifiedClientLeaseContext {
  if (typeof rawPortalToken !== 'string' || rawPortalToken.trim().length < 16) {
    throw new CoreError('UNAUTHORIZED', 'Valid portal token is required', 401);
  }

  const tokenHash = hashOpaqueToken(rawPortalToken.trim(), core.config.tokenPepperBuf, 'portal');
  const row = core.db
    .prepare("SELECT * FROM leases WHERE token_hash = ? AND session_type = 'portal'")
    .get(tokenHash) as Parameters<typeof mapLeaseRow>[0] | undefined;

  if (!row) {
    throw new CoreError('UNAUTHORIZED', 'Invalid or expired portal session token', 401);
  }

  const lease = mapLeaseRow(row);
  if (lease.status !== 'active' || parseIsoMs(lease.expiresAt) <= nowMs) {
    throw new CoreError('UNAUTHORIZED', 'Portal session has expired or been revoked', 401);
  }

  const license = core.licenses.getById(lease.licenseId);
  if (!license) {
    throw new CoreError('NOT_FOUND', 'Associated license not found', 404);
  }
  const product = core.products.getById(license.productId);
  const policy = core.policies.getById(license.policyId);
  if (!product || !policy) {
    throw new CoreError('NOT_FOUND', 'Associated product or policy not found', 404);
  }

  const { ownerUser, leaseUser, machineFingerprintHash } = assertLicenseAndUsersAndBlacklistActive(
    core,
    { license, product, policy, lease, clientIp, nowMs },
  );

  const entitlements = core.licenses.getEffectiveEntitlements(license.id, policy.id, nowMs);
  const activeEntitlementSlugs = entitlements.filter((e) => e.active).map((e) => e.slug);

  return {
    lease,
    license,
    product,
    policy,
    ownerUser,
    leaseUser,
    entitlements,
    activeEntitlementSlugs,
    machineFingerprintHash,
  };
}
