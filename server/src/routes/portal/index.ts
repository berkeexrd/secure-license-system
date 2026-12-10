import crypto from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  addSecondsIso,
  CoreError,
  hashOpaqueToken,
  isValidFingerprintInput,
  nowIso,
  parseAndValidateLicenseKey,
  parseIsoMs,
  randomBase64Url,
  runImmediateTransaction,
  sha256Hex,
} from '@sls/core';
import { z } from 'zod';
import { extractBearerToken, verifyPortalToken } from '../../middleware/auth.js';
import { okEnvelope } from '../../middleware/envelope.js';
import { HttpServerError } from '../../middleware/error-handler.js';
import { applyRateLimitHeaders } from '../../middleware/rate-limit.js';
import type { ServerContext } from '../../types.js';
import { sanitizeLicenseForClient, sanitizeMachineForClient } from '../client/helpers.js';

const portalSessionBodySchema = z.object({
  product: z.string().trim().min(1).max(128),
  licenseKey: z.string().trim().min(1).max(128),
});

const portalDeactivateParamsSchema = z.object({
  machineId: z.string().uuid(),
});

const portalDeactivateBodySchema = z
  .object({
    reason: z.string().max(256).optional(),
  })
  .optional();

const portalOfflineCertBodySchema = z.object({
  domain: z.enum(['license', 'machine', 'refresh']).default('license'),
  alg: z.enum(['aes-256-gcm+ed25519', 'base64+ed25519']).optional(),
  licenseKey: z.string().trim().min(1).max(128).optional(),
  fingerprint: z.string().trim().min(8).max(512).optional().nullable(),
  ttlSeconds: z.number().int().min(60).max(31_536_000).optional(),
});

function extractPortalToken(request: FastifyRequest): string {
  const bearer = extractBearerToken(request);
  if (bearer) return bearer;
  const headerTok = request.headers['x-portal-token'];
  if (typeof headerTok === 'string' && headerTok.trim().length > 0) {
    return headerTok.trim();
  }
  throw new CoreError('UNAUTHORIZED', 'Portal Bearer token is required', 401);
}

export function registerPortalRoutes(app: FastifyInstance, ctx: ServerContext): void {
  // 1. POST /api/v1/portal/session — exchange valid licenseKey + product for domain-separated portalToken
  app.post('/api/v1/portal/session', async (request: FastifyRequest, reply: FastifyReply) => {
    const nowMs = Date.now();
    const authRl = ctx.rateLimiters.consumeAuthIp(request.slsClientIp, nowMs);
    applyRateLimitHeaders(reply, authRl);
    if (!authRl.allowed) {
      throw new CoreError('RATE_LIMITED', 'Portal session rate limit exceeded', 429, {
        retryAfterMs: authRl.retryAfterMs,
      });
    }

    const body = portalSessionBodySchema.parse(request.body ?? {});
    const product = ctx.core.products.getByIdOrSlug(body.product);

    if (product?.killSwitchEnabled) {
      throw new CoreError(
        'KILL_SWITCH_ACTIVE',
        product.killSwitchMessage ?? 'Product kill switch is currently active',
        503,
      );
    }

    const isStrict = product?.enumerationProtection === 'STRICT';
    const failAuth = (code: string, message: string, status: number): never => {
      if (isStrict) {
        throw new HttpServerError('INVALID_LICENSE', 'License is invalid or unavailable', 404);
      }
      throw new HttpServerError(code, message, status);
    };

    const lookup = ctx.core.licenses.lookupByKey(body.licenseKey, nowMs);
    if (!lookup.formatValid) {
      failAuth('KEY_FORMAT_INVALID', 'License key format or check digits are invalid', 400);
    }
    if (!product || !lookup.bundle) {
      failAuth('NOT_FOUND', 'License or product not found', 404);
    }

    const { license, policy } = lookup.bundle!;
    if (license.productId !== product!.id) {
      failAuth('PRODUCT_SCOPE_MISMATCH', 'License does not belong to requested product', 403);
    }

    const ownerUser = license.userId ? ctx.core.users.getById(license.userId) : null;
    const bl = ctx.core.blacklists.check({
      productId: product!.id,
      ip: request.slsClientIp,
      userId: license.userId,
      username: ownerUser?.username ?? null,
      emailHash: ownerUser ? sha256Hex(ownerUser.email.trim().toLowerCase()) : null,
      keyPrefix: license.keyPrefix,
      nowMs,
    });
    if (bl.blocked) {
      failAuth('BLACKLISTED', bl.reason ?? 'Blocked by blacklist', 403);
    }

    if (license.status === 'banned' || ownerUser?.status === 'banned') {
      failAuth('BANNED', license.revokeReason ?? ownerUser?.banReason ?? 'Banned', 403);
    }
    if (license.status === 'revoked') {
      failAuth('REVOKED', license.revokeReason ?? 'License has been revoked', 403);
    }
    if (license.status === 'suspended' || ownerUser?.status === 'suspended') {
      failAuth('SUSPENDED', 'License or account is suspended', 403);
    }
    if (license.status === 'frozen') {
      failAuth('FROZEN', 'License is frozen', 403);
    }
    if (license.startsAt && parseIsoMs(license.startsAt) > nowMs) {
      failAuth('EXPIRED', 'License validity window has not started yet', 403);
    }
    if (
      license.status === 'expired' ||
      (license.expiresAt !== null &&
        parseIsoMs(license.expiresAt) + policy.gracePeriodSeconds * 1000 <= nowMs)
    ) {
      failAuth('EXPIRED', 'License has expired', 403);
    }

    // Issue domain-separated `'portal'` token (`session_type='portal'`, `machine_id=NULL`)
    // Revoking prior portal leases for this license avoids inflating concurrent lease counts!
    const portalToken = randomBase64Url(32);
    const tokenHash = hashOpaqueToken(portalToken, ctx.core.config.tokenPepperBuf, 'portal');
    const ttlSeconds = ctx.config.portalTokenTtlSeconds;
    const now = nowIso(nowMs);
    const expiresAt = addSecondsIso(nowMs, ttlSeconds);
    const leaseId = crypto.randomUUID();
    const epoch = ctx.core.epochs.get(`license:${license.id}`);

    runImmediateTransaction(ctx.core.db, () => {
      ctx.core.db
        .prepare(
          `UPDATE leases
           SET status = 'revoked', revoked_at = ?, revoke_reason = 'Superseded by new portal session'
           WHERE license_id = ? AND session_type = 'portal' AND status = 'active'`,
        )
        .run(now, license.id);

      ctx.core.db
        .prepare(
          `INSERT INTO leases (
            id, token_hash, license_id, machine_id, product_id, user_id, instance_id,
            session_type, client_ip, client_version, last_seq, epoch_at_issue,
            is_borrowed, status, issued_at, expires_at, last_heartbeat_at
          ) VALUES (?, ?, ?, NULL, ?, ?, NULL, 'portal', ?, NULL, 0, ?, 0, 'active', ?, ?, ?)`,
        )
        .run(
          leaseId,
          tokenHash,
          license.id,
          product!.id,
          license.userId,
          request.slsClientIp,
          epoch,
          now,
          expiresAt,
          now,
        );
    });

    return reply.code(200).send(
      okEnvelope({
        portalToken,
        expiresAt,
        ttlSeconds,
        license: sanitizeLicenseForClient(license, policy),
      }),
    );
  });

  // 2. GET /api/v1/portal/license — redacted license summary, HWID reset quota, active machines
  app.get('/api/v1/portal/license', async (request: FastifyRequest, reply: FastifyReply) => {
    const nowMs = Date.now();
    const token = extractPortalToken(request);
    const verified = verifyPortalToken(ctx.core, token, request.slsClientIp, nowMs);

    const machinesPage = ctx.core.machinesAndLeases.listMachines({
      licenseId: verified.license.id,
      page: 1,
      limit: 100,
    });

    let nextHwidResetAt: string | null = null;
    if (verified.license.lastHwidResetAt && verified.policy.hwidResetCooldownHours > 0) {
      const nextMs =
        parseIsoMs(verified.license.lastHwidResetAt) +
        verified.policy.hwidResetCooldownHours * 3600_000;
      if (nextMs > nowMs) {
        nextHwidResetAt = nowIso(nextMs);
      }
    }

    const maxResets = verified.policy.maxHwidResets;
    const remainingResets =
      maxResets !== null ? Math.max(0, maxResets - verified.license.hwidResetsUsed) : null;

    return reply.code(200).send(
      okEnvelope({
        product: {
          id: verified.product.id,
          slug: verified.product.slug,
          name: verified.product.name,
        },
        license: sanitizeLicenseForClient(verified.license, verified.policy),
        allowOffline: verified.policy.allowOffline,
        hwidResetQuota: {
          used: verified.license.hwidResetsUsed,
          max: maxResets,
          remaining: remainingResets,
          cooldownHours: verified.policy.hwidResetCooldownHours,
          nextResetAt: nextHwidResetAt,
        },
        entitlements: verified.entitlements,
        machines: machinesPage.items.map(sanitizeMachineForClient),
      }),
    );
  });

  // 3. POST /api/v1/portal/machines/:machineId/deactivate — self-service machine deactivation
  app.post(
    '/api/v1/portal/machines/:machineId/deactivate',
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      const token = extractPortalToken(request);
      const verified = verifyPortalToken(ctx.core, token, request.slsClientIp, nowMs);

      const params = portalDeactivateParamsSchema.parse(request.params);
      const body = portalDeactivateBodySchema.parse(request.body ?? {});

      // Enforce target machine ownership strictly BEFORE hardware blacklist check so foreign
      // machine UUIDs cannot be probed for existence or blacklist state!
      const targetMachine = ctx.core.db
        .prepare('SELECT id, license_id, fingerprint_hash FROM machines WHERE id = ?')
        .get(params.machineId) as
        | { id: string; license_id: string; fingerprint_hash: string }
        | undefined;
      if (!targetMachine || targetMachine.license_id !== verified.license.id) {
        throw new CoreError('NOT_FOUND', 'Machine not found for this license', 404);
      }

      const compRows = ctx.core.db
        .prepare('SELECT component_hash FROM machine_components WHERE machine_id = ?')
        .all(targetMachine.id) as Array<{ component_hash: string }>;
      const hwBl = ctx.core.blacklists.check({
        productId: verified.product.id,
        hwid: targetMachine.fingerprint_hash,
        componentHashes: compRows.map((c) => c.component_hash),
        nowMs,
      });
      if (hwBl.blocked) {
        throw new HttpServerError(
          'BLACKLISTED',
          hwBl.reason ?? 'Hardware is blocked by blacklist rule',
          403,
        );
      }

      const res = ctx.core.machinesAndLeases.deactivate({
        licenseId: verified.license.id,
        machineId: params.machineId,
        clientIp: request.slsClientIp,
        isSelfService: true,
        isAdminOverride: false,
        reason: body?.reason ?? 'Customer portal self-deactivation',
        nowMs,
      });

      return reply.code(200).send(okEnvelope(res));
    },
  );

  // 4. POST /api/v1/portal/offline-cert — generate signed offline `.lic` certificate if allowed
  app.post('/api/v1/portal/offline-cert', async (request: FastifyRequest, reply: FastifyReply) => {
    const nowMs = Date.now();
    const token = extractPortalToken(request);
    const verified = verifyPortalToken(ctx.core, token, request.slsClientIp, nowMs);

    const body = portalOfflineCertBodySchema.parse(request.body ?? {});

    if (!verified.policy.allowOffline) {
      throw new CoreError('FORBIDDEN', 'Offline certificates are disabled for this policy', 403);
    }

    const trimmedFingerprint = body.fingerprint ? body.fingerprint.trim() : null;
    if (body.domain === 'machine' && !trimmedFingerprint) {
      throw new HttpServerError(
        'FINGERPRINT_SCOPE_REQUIRED',
        'An activated machine fingerprint is required for machine-domain offline certificates',
        400,
      );
    }
    if (trimmedFingerprint !== null && !isValidFingerprintInput(trimmedFingerprint)) {
      throw new HttpServerError(
        'FINGERPRINT_SCOPE_REQUIRED',
        'A valid non-placeholder hardware fingerprint is required',
        400,
      );
    }

    // Enforce raw & hashed HWID + component_hash blacklists AND active machine binding
    // across ALL domains ('machine', 'refresh', 'license') whenever a fingerprint is supplied!
    if (trimmedFingerprint) {
      const fpHash = ctx.core.machinesAndLeases.hashFingerprint(trimmedFingerprint);
      const activeMatch = ctx.core.machinesAndLeases.findMatchingMachine(
        verified.license.id,
        verified.policy.hwidMatchingStrategy,
        fpHash,
        [],
        ['active'],
      );

      const exactRow = ctx.core.db
        .prepare(
          'SELECT id, fingerprint_hash, status FROM machines WHERE license_id = ? AND fingerprint_hash = ?',
        )
        .get(verified.license.id, fpHash) as
        | { id: string; fingerprint_hash: string; status: string }
        | undefined;

      const matchedMachineId: string | null = activeMatch?.machine.id ?? exactRow?.id ?? null;
      const matchedFingerprintHash: string | null =
        activeMatch?.machine.fingerprintHash ?? exactRow?.fingerprint_hash ?? null;

      const hwidCandidates = [
        ...new Set(
          [trimmedFingerprint, fpHash, matchedFingerprintHash].filter(
            (v): v is string => typeof v === 'string' && v.length > 0,
          ),
        ),
      ];
      const componentHashes = matchedMachineId
        ? (
            ctx.core.db
              .prepare('SELECT component_hash FROM machine_components WHERE machine_id = ?')
              .all(matchedMachineId) as Array<{ component_hash: string }>
          ).map((c) => c.component_hash)
        : [];

      const hwBl = ctx.core.blacklists.check({
        productId: verified.product.id,
        hwids: hwidCandidates,
        componentHashes,
        nowMs,
      });
      if (hwBl.blocked) {
        throw new HttpServerError(
          'BLACKLISTED',
          hwBl.reason ?? 'Hardware is blocked by blacklist rule',
          403,
        );
      }

      if (!activeMatch || activeMatch.machine.status !== 'active') {
        if (exactRow && exactRow.status === 'revoked') {
          throw new HttpServerError(
            'REVOKED',
            'Machine has been revoked and cannot receive an offline certificate',
            403,
          );
        }
        throw new HttpServerError(
          'FINGERPRINT_MISMATCH',
          'Fingerprint does not match an active activated machine on this license',
          403,
        );
      }
    }

    let canonicalLicenseKey: string | undefined;
    if (body.licenseKey !== undefined) {
      const parsed = parseAndValidateLicenseKey(body.licenseKey);
      if (!parsed.valid || !parsed.canonicalKey) {
        throw new HttpServerError(
          'KEY_FORMAT_INVALID',
          'License key format or check digits are invalid',
          400,
        );
      }
      canonicalLicenseKey = parsed.canonicalKey;
    }

    const alg = body.alg ?? (canonicalLicenseKey ? 'aes-256-gcm+ed25519' : 'base64+ed25519');
    if (alg === 'aes-256-gcm+ed25519' && !canonicalLicenseKey) {
      throw new CoreError(
        'VALIDATION_ERROR',
        'licenseKey is required when requesting aes-256-gcm+ed25519 encrypted offline certificate',
        400,
      );
    }

    const defaultCertTtl = ctx.core.telemetryAndSettings.getTypedSetting<number>(
      'default_offline_cert_ttl_seconds',
      259_200,
    );
    const policyCap =
      verified.policy.offlineCertTtlSeconds > 0
        ? verified.policy.offlineCertTtlSeconds
        : defaultCertTtl;
    const effectiveTtlSec = Math.min(body.ttlSeconds ?? policyCap, policyCap);

    // Strictly exclude `is_secret = 1` runtime variables from unencrypted `base64+ed25519` certs!
    const includeSecrets = alg === 'aes-256-gcm+ed25519';
    const resolvedVars = ctx.core.variables.resolveForLeaseDetailed({
      productId: verified.product.id,
      policyId: verified.policy.id,
      licenseId: verified.license.id,
      userId: verified.license.userId,
      activeEntitlementSlugs: verified.activeEntitlementSlugs,
      includeSecrets,
    });

    const cert = ctx.core.licenses.generateOfflineCert(verified.license.id, {
      domain: body.domain,
      alg,
      canonicalLicenseKey,
      fingerprint: trimmedFingerprint,
      variables: resolvedVars.variables,
      ttlSeconds: effectiveTtlSec,
      triggerLazyExpiry: true,
      nowMs,
    });

    if (includeSecrets && resolvedVars.secretKeys.length > 0) {
      reply.header('Cache-Control', 'no-store');
    }

    ctx.core.auditLogs.append({
      actorType: 'client',
      actorId: verified.license.id,
      action: 'offline_cert.issued',
      resourceType: 'license',
      resourceId: verified.license.id,
      productId: verified.product.id,
      severity: includeSecrets && resolvedVars.secretKeys.length > 0 ? 'high' : 'low',
      clientIp: request.slsClientIp,
      userAgent:
        typeof request.headers['user-agent'] === 'string'
          ? request.headers['user-agent'].slice(0, 256)
          : null,
      metadata: {
        via: 'portal',
        domain: body.domain,
        alg,
        kid: cert.kid,
        hasFingerprint: Boolean(trimmedFingerprint),
        includeSecrets,
        embeddedSecretCount: resolvedVars.secretKeys.length,
        secretVarKeys: resolvedVars.secretKeys,
        refreshSeq: cert.payload.refresh_seq ?? null,
      },
    });

    return reply.code(200).send(
      okEnvelope({
        certPem: cert.pem,
        certificate: cert.pem,
        pem: cert.pem,
        kid: cert.kid,
        domain: body.domain,
        alg,
        expiresAt: cert.payload.cert_ttl_expires_at
          ? nowIso(cert.payload.cert_ttl_expires_at)
          : null,
      }),
    );
  });
}
