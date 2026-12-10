import type { FastifyInstance } from 'fastify';
import { CoreError, parseIsoMs, runImmediateTransaction, type UserRole } from '@sls/core';
import { z } from 'zod';
import { okEnvelope } from '../../middleware/envelope.js';
import { HttpServerError } from '../../middleware/error-handler.js';
import { applyRateLimitHeaders } from '../../middleware/rate-limit.js';
import type { AdminSseHub } from '../../realtime/sse-hub.js';
import type { ServerContext } from '../../types.js';
import { adminOkEnvelope, normalizeAdminInput } from './compat.js';
import {
  ALL_STAFF,
  appendAdminAudit,
  bindDerivedCsrfToken,
  deriveSessionCsrfToken,
  evictExcessAdminSessionsAtomic,
  extractUserAgent,
  readAuthPolicySettings,
  revokeAdminSessionsAtomic,
  revokePendingTotpSessionsAtomic,
  setNoStoreHeaders,
} from './helpers.js';

const loginBodySchema = z
  .object({
    username: z.string().trim().min(1).max(254).optional(),
    email: z.string().trim().min(1).max(254).optional(),
    identifier: z.string().trim().min(1).max(254).optional(),
    password: z.string().min(1).max(256),
  })
  .refine((b) => Boolean(b.identifier || b.username || b.email), {
    message: 'username, email, or identifier is required',
  });

const verifyTotpBodySchema = z.object({
  code: z.string().trim().min(4).max(32),
});

const enableTotpBodySchema = z.object({
  code: z.string().trim().min(6).max(16),
});

const disableTotpBodySchema = z.object({
  currentPassword: z.string().min(1).max(256),
  code: z.string().trim().min(4).max(32),
});

const changePasswordBodySchema = z.object({
  currentPassword: z.string().min(1).max(256),
  newPassword: z.string().min(1).max(256),
  keepCurrentSession: z.boolean().optional(),
});

const PENDING_TOTP_TTL_SECONDS = 300;
const MAX_TOTP_FAILURES_PER_SESSION = 5;
const MAX_TOTP_TRACKED_SESSIONS = 10_000;

export async function registerAdminAuthRoutes(
  app: FastifyInstance,
  ctx: ServerContext,
  sseHub: AdminSseHub,
): Promise<void> {
  const totpFailuresBySession = new Map<string, { count: number; expiresAtMs: number }>();

  const sweepExpiredTotpFailures = (nowMs: number): void => {
    for (const [sessId, entry] of totpFailuresBySession.entries()) {
      if (entry.expiresAtMs <= nowMs) {
        totpFailuresBySession.delete(sessId);
      }
    }
    while (totpFailuresBySession.size >= MAX_TOTP_TRACKED_SESSIONS) {
      const oldestKey = totpFailuresBySession.keys().next().value as string | undefined;
      if (oldestKey === undefined) break;
      totpFailuresBySession.delete(oldestKey);
    }
  };

  app.post('/api/v1/admin/auth/login', async (request, reply) => {
    setNoStoreHeaders(reply);

    const rl = ctx.rateLimiters.consumeAuthIp(request.slsClientIp);
    applyRateLimitHeaders(reply, rl);
    if (!rl.allowed) {
      throw new HttpServerError('RATE_LIMITED', 'Too many authentication attempts; try again later', 429);
    }

    const body = loginBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const identifier = (body.identifier ?? body.username ?? body.email ?? '').trim();
    const policy = readAuthPolicySettings(ctx);

    const auth = await ctx.core.users.authenticate(identifier, body.password, {
      requireRoles: ALL_STAFF,
      maxAttempts: policy.maxAttempts,
      lockoutSec: policy.lockoutSec,
    });

    if (!auth.ok || !auth.user) {
      ctx.core.auditLogs.append({
        actorType: 'admin',
        actorId: 'anonymous',
        action: 'admin.login_failed',
        resourceType: 'admin_auth',
        resourceId: 'login',
        severity: 'medium',
        clientIp: request.slsClientIp,
        userAgent: extractUserAgent(request),
        metadata: { reason: auth.internalReason ?? 'INVALID_CREDENTIALS' },
      });
      throw new HttpServerError('UNAUTHORIZED', 'Invalid credentials', 401);
    }

    const user = auth.user;
    const freshPolicy = readAuthPolicySettings(ctx);

    // Atomically re-read fresh user state after async Argon2id, create session without silent
    // core eviction, enforce max_concurrent_admin_sessions with token_version bump & sibling
    // sync, and bind derived CSRF token inside ONE BEGIN IMMEDIATE transaction (M3-D02).
    const loginTx = runImmediateTransaction(ctx.core.db, () => {
      const freshUser = ctx.core.db
        .prepare('SELECT status, role, totp_enabled, token_version FROM users WHERE id = ?')
        .get(user.id) as
        | { status: string; role: UserRole; totp_enabled: number; token_version: number }
        | undefined;

      if (!freshUser || freshUser.status !== 'active' || !ALL_STAFF.includes(freshUser.role)) {
        throw new HttpServerError('UNAUTHORIZED', 'Invalid credentials', 401);
      }

      const effectiveTotpEnabled = freshUser.totp_enabled === 1;
      if (user.totpEnabled && !effectiveTotpEnabled) {
        throw new HttpServerError(
          'UNAUTHORIZED',
          'Authentication state changed concurrently; please sign in again',
          401,
        );
      }

      const ttlSeconds = effectiveTotpEnabled
        ? PENDING_TOTP_TTL_SECONDS
        : freshPolicy.sessionTtlSec;
      const created = ctx.core.adminSessions.createSession({
        userId: user.id,
        tokenVersion: freshUser.token_version,
        clientIp: request.slsClientIp,
        userAgent: extractUserAgent(request),
        totpVerified: !effectiveTotpEnabled,
        ttlSeconds,
      });

      const eviction = evictExcessAdminSessionsAtomic(
        ctx,
        user.id,
        freshPolicy.maxConcurrent,
        created.session.id,
      );
      const csrfToken = bindDerivedCsrfToken(ctx.core, created.session.id, created.sessionToken);

      return {
        effectiveTotpEnabled,
        ttlSeconds,
        created,
        eviction,
        csrfToken,
        finalTokenVersion: eviction.tokenVersion ?? freshUser.token_version,
      };
    });

    for (const evictedId of loginTx.eviction.evictedIds) {
      totpFailuresBySession.delete(evictedId);
      sseHub.disconnectSession(evictedId, 'Session evicted due to concurrent session limit');
    }

    ctx.auth.setSessionCookie(reply, loginTx.created.sessionToken, loginTx.ttlSeconds, {
      pendingTotp: loginTx.effectiveTotpEnabled,
    });
    const responseUser = {
      ...user,
      totpEnabled: loginTx.effectiveTotpEnabled,
      tokenVersion: loginTx.finalTokenVersion,
    };

    if (loginTx.effectiveTotpEnabled) {
      ctx.core.auditLogs.append({
        actorType: 'admin',
        actorId: user.id,
        action: 'admin.login_totp_required',
        resourceType: 'admin_session',
        resourceId: loginTx.created.session.id,
        severity: 'low',
        clientIp: request.slsClientIp,
        userAgent: extractUserAgent(request),
      });

      return reply.code(200).send(
        adminOkEnvelope({
          requiresTotp: true,
          user: responseUser,
          csrfToken: loginTx.csrfToken,
        }),
      );
    }

    ctx.core.auditLogs.append({
      actorType: 'admin',
      actorId: user.id,
      action: 'admin.login_succeeded',
      resourceType: 'admin_session',
      resourceId: loginTx.created.session.id,
      severity: 'low',
      clientIp: request.slsClientIp,
      userAgent: extractUserAgent(request),
      metadata: { method: 'password' },
    });

    return reply.code(200).send(
      adminOkEnvelope({
        requiresTotp: false,
        user: responseUser,
        csrfToken: loginTx.csrfToken,
      }),
    );
  });

  app.post('/api/v1/admin/auth/verify-totp', async (request, reply) => {
    setNoStoreHeaders(reply);

    const rl = ctx.rateLimiters.consumeAuthIp(request.slsClientIp);
    applyRateLimitHeaders(reply, rl);
    if (!rl.allowed) {
      throw new HttpServerError('RATE_LIMITED', 'Too many verification attempts; try again later', 429);
    }

    const principal = ctx.auth.authenticateAdminRequest(request, {
      allowApiKey: false,
      allowPendingTotp: true,
      requireCsrf: true,
    });
    const user = principal.user!;
    const session = principal.session!;

    if (!user.totpEnabled || session.totpVerified) {
      throw new CoreError(
        'VALIDATION_ERROR',
        'No pending two-factor authentication challenge for this session',
        400,
      );
    }

    const userRl = ctx.rateLimiters.consumeScoped(`totp:user:${user.id}`, 10, 300_000);
    applyRateLimitHeaders(reply, userRl);
    if (!userRl.allowed) {
      throw new HttpServerError(
        'RATE_LIMITED',
        'Too many verification attempts for this account; try again later',
        429,
      );
    }

    const body = verifyTotpBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const nowMs = Date.now();
    sweepExpiredTotpFailures(nowMs);

    const verified = ctx.core.users.verifyTotpOrBackup(user.id, body.code);
    if (!verified.valid) {
      const prev = totpFailuresBySession.get(session.id);
      const nextCount = (prev && prev.expiresAtMs > nowMs ? prev.count : 0) + 1;
      const sessionExpMs = parseIsoMs(session.expiresAt);

      if (nextCount >= MAX_TOTP_FAILURES_PER_SESSION) {
        totpFailuresBySession.delete(session.id);
        revokeAdminSessionsAtomic(ctx, { userId: user.id, sessionId: session.id });
        ctx.auth.clearSessionCookie(reply);
        sseHub.disconnectSession(session.id, 'TOTP verification locked');

        appendAdminAudit(ctx, request, principal, {
          action: 'admin.totp_locked',
          resourceType: 'admin_session',
          resourceId: session.id,
          severity: 'high',
          metadata: {
            userId: user.id,
            failedAttempts: nextCount,
            reason: verified.reason ?? 'INVALID_CODE',
          },
        });
        throw new HttpServerError(
          'UNAUTHORIZED',
          'Too many failed verification attempts; please sign in again',
          401,
        );
      }

      totpFailuresBySession.set(session.id, {
        count: nextCount,
        expiresAtMs: Number.isFinite(sessionExpMs)
          ? sessionExpMs
          : nowMs + PENDING_TOTP_TTL_SECONDS * 1000,
      });

      appendAdminAudit(ctx, request, principal, {
        action: 'admin.totp_failed',
        resourceType: 'admin_auth',
        resourceId: user.id,
        severity: 'medium',
        metadata: {
          reason: verified.reason ?? 'INVALID_CODE',
          failedAttempts: nextCount,
          remainingAttempts: MAX_TOTP_FAILURES_PER_SESSION - nextCount,
        },
      });
      throw new HttpServerError('UNAUTHORIZED', 'Invalid verification code', 401);
    }

    totpFailuresBySession.delete(session.id);

    const rawCookie = request.cookies?.[ctx.auth.sessionCookieName];
    if (!rawCookie) {
      throw new HttpServerError('UNAUTHORIZED', 'Session cookie missing', 401);
    }

    const policy = readAuthPolicySettings(ctx);
    const regenerated = ctx.core.adminSessions.regenerateSession(rawCookie, {
      totpVerified: true,
      ttlSeconds: policy.sessionTtlSec,
    });
    const csrfToken = bindDerivedCsrfToken(
      ctx.core,
      regenerated.session.id,
      regenerated.sessionToken,
    );
    ctx.auth.setSessionCookie(reply, regenerated.sessionToken, policy.sessionTtlSec);

    appendAdminAudit(ctx, request, principal, {
      action: 'admin.login_succeeded',
      resourceType: 'admin_session',
      resourceId: regenerated.session.id,
      severity: 'low',
      metadata: { method: verified.method ?? 'totp' },
    });

    return reply.code(200).send(
      adminOkEnvelope({
        verified: true,
        method: verified.method ?? 'totp',
        user,
        csrfToken,
      }),
    );
  });

  app.post('/api/v1/admin/auth/logout', async (request, reply) => {
    setNoStoreHeaders(reply);

    const principal = ctx.auth.authenticateAdminRequest(request, {
      allowApiKey: false,
      allowPendingTotp: true,
      requireCsrf: true,
    });

    const sessionId = principal.session!.id;
    totpFailuresBySession.delete(sessionId);
    revokeAdminSessionsAtomic(ctx, { userId: principal.user!.id, sessionId });
    ctx.auth.clearSessionCookie(reply);
    sseHub.disconnectSession(sessionId, 'Admin logged out');

    appendAdminAudit(ctx, request, principal, {
      action: 'admin.logout',
      resourceType: 'admin_session',
      resourceId: sessionId,
      severity: 'low',
    });

    return reply.code(200).send(okEnvelope({ loggedOut: true }));
  });

  app.get('/api/v1/admin/auth/session', async (request, reply) => {
    setNoStoreHeaders(reply);

    const principal = ctx.auth.authenticateAdminRequest(request, {
      allowApiKey: false,
      requireCsrf: false,
    });

    const user = principal.user!;
    const session = principal.session!;
    const rawCookie = request.cookies?.[ctx.auth.sessionCookieName];
    if (!rawCookie) {
      throw new HttpServerError('UNAUTHORIZED', 'Session cookie missing', 401);
    }

    const derivedCsrf = deriveSessionCsrfToken(ctx.core.config.tokenPepperBuf, rawCookie);
    if (
      !principal.csrfTokenHash ||
      !ctx.core.adminSessions.verifyCsrf(derivedCsrf, principal.csrfTokenHash)
    ) {
      bindDerivedCsrfToken(ctx.core, session.id, rawCookie);
    }

    return reply.code(200).send(
      adminOkEnvelope({
        authenticated: true,
        requiresTotp: false,
        user,
        csrfToken: derivedCsrf,
        session: {
          id: session.id,
          issuedAt: session.issuedAt,
          expiresAt: session.expiresAt,
          lastActivityAt: session.lastActivityAt,
          totpVerified: session.totpVerified,
        },
      }),
    );
  });

  app.post('/api/v1/admin/auth/change-password', async (request, reply) => {
    setNoStoreHeaders(reply);

    const rl = ctx.rateLimiters.consumeAuthIp(request.slsClientIp);
    applyRateLimitHeaders(reply, rl);
    if (!rl.allowed) {
      throw new HttpServerError('RATE_LIMITED', 'Too many password change attempts', 429);
    }

    const principal = ctx.auth.authenticateAdminRequest(request, {
      allowApiKey: false,
      requireCsrf: true,
    });
    const user = principal.user!;
    const session = principal.session!;
    const body = changePasswordBodySchema.parse(normalizeAdminInput(request.body ?? {}));

    if (body.keepCurrentSession) {
      const rawCookie = request.cookies?.[ctx.auth.sessionCookieName];
      if (!rawCookie) {
        throw new HttpServerError('UNAUTHORIZED', 'Session cookie missing', 401);
      }
      await sseHub.withPreservedSession(session.id, async () => {
        await ctx.core.users.changePassword(user.id, body.currentPassword, body.newPassword, {
          preserveSessionId: session.id,
        });
      });

      const policy = readAuthPolicySettings(ctx);
      const regenerated = ctx.core.adminSessions.regenerateSession(rawCookie, {
        totpVerified: session.totpVerified,
        ttlSeconds: policy.sessionTtlSec,
      });
      const csrfToken = bindDerivedCsrfToken(
        ctx.core,
        regenerated.session.id,
        regenerated.sessionToken,
      );
      ctx.auth.setSessionCookie(reply, regenerated.sessionToken, policy.sessionTtlSec);
      sseHub.migrateSession(
        session.id,
        regenerated.session.id,
        parseIsoMs(regenerated.session.expiresAt),
      );
      sseHub.disconnectUser(user.id, 'Password changed', regenerated.session.id);

      return reply.code(200).send(
        okEnvelope({
          passwordChanged: true,
          sessionRegenerated: true,
          csrfToken,
        }),
      );
    }

    await ctx.core.users.changePassword(user.id, body.currentPassword, body.newPassword);

    ctx.auth.clearSessionCookie(reply);
    sseHub.disconnectUser(user.id, 'Password changed');
    return reply.code(200).send(
      okEnvelope({
        passwordChanged: true,
        reauthRequired: true,
      }),
    );
  });

  app.post('/api/v1/admin/auth/totp/setup', async (request, reply) => {
    setNoStoreHeaders(reply);

    const principal = ctx.auth.authenticateAdminRequest(request, {
      allowApiKey: false,
      requireCsrf: true,
    });
    const user = principal.user!;

    const setup = ctx.core.users.setupTotp(user.id);

    appendAdminAudit(ctx, request, principal, {
      action: 'admin.totp_setup_initiated',
      resourceType: 'user',
      resourceId: user.id,
      severity: 'medium',
    });

    return reply.code(200).send(adminOkEnvelope(setup));
  });

  app.post('/api/v1/admin/auth/totp/enable', async (request, reply) => {
    setNoStoreHeaders(reply);

    const rl = ctx.rateLimiters.consumeAuthIp(request.slsClientIp);
    applyRateLimitHeaders(reply, rl);
    if (!rl.allowed) {
      throw new HttpServerError('RATE_LIMITED', 'Too many TOTP attempts', 429);
    }

    const principal = ctx.auth.authenticateAdminRequest(request, {
      allowApiKey: false,
      requireCsrf: true,
    });
    const user = principal.user!;
    const body = enableTotpBodySchema.parse(normalizeAdminInput(request.body ?? {}));

    const { backupCodes } = ctx.core.users.enableTotp(user.id, body.code);

    const rawCookie = request.cookies?.[ctx.auth.sessionCookieName];
    if (!rawCookie) {
      throw new HttpServerError('UNAUTHORIZED', 'Session cookie missing', 401);
    }

    // Regenerate session with totpVerified=true so the current admin is NOT locked out by TOTP_REQUIRED
    const policy = readAuthPolicySettings(ctx);
    const regenerated = ctx.core.adminSessions.regenerateSession(rawCookie, {
      totpVerified: true,
      ttlSeconds: policy.sessionTtlSec,
    });
    // Revoke all other pre-2FA concurrent sessions, bump token_version for in-flight safety,
    // and disconnect pre-2FA SSE streams (M3-B05, M3-C01)
    revokeAdminSessionsAtomic(ctx, {
      userId: user.id,
      excludeSessionId: regenerated.session.id,
      alwaysBumpTokenVersion: true,
    });
    sseHub.disconnectUser(user.id, 'Two-factor authentication enabled', regenerated.session.id);

    const csrfToken = bindDerivedCsrfToken(
      ctx.core,
      regenerated.session.id,
      regenerated.sessionToken,
    );
    ctx.auth.setSessionCookie(reply, regenerated.sessionToken, policy.sessionTtlSec);

    return reply.code(200).send(
      adminOkEnvelope({
        enabled: true,
        backupCodes,
        csrfToken,
      }),
    );
  });

  app.post('/api/v1/admin/auth/totp/disable', async (request, reply) => {
    setNoStoreHeaders(reply);

    const rl = ctx.rateLimiters.consumeAuthIp(request.slsClientIp);
    applyRateLimitHeaders(reply, rl);
    if (!rl.allowed) {
      throw new HttpServerError('RATE_LIMITED', 'Too many TOTP attempts', 429);
    }

    const principal = ctx.auth.authenticateAdminRequest(request, {
      allowApiKey: false,
      requireCsrf: true,
    });
    const user = principal.user!;
    const body = disableTotpBodySchema.parse(
      normalizeAdminInput(request.body ?? {}, { aliases: { password: 'currentPassword' } }),
    );

    await ctx.core.users.disableTotp(user.id, body.currentPassword, body.code);

    // Synchronously revoke all pre-existing unverified pending-TOTP sessions (totp_verified = 0)
    // so disabling 2FA can never silently promote a password-only pending cookie (M3-D01).
    const { revokedIds } = revokePendingTotpSessionsAtomic(ctx, user.id);
    for (const id of revokedIds) {
      totpFailuresBySession.delete(id);
      sseHub.disconnectSession(id, 'Pending TOTP session invalidated');
    }

    return reply.code(200).send(okEnvelope({ enabled: false }));
  });
}
