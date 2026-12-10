import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  checkBinaryHashGate,
  checkClientVersionGate,
  CoreError,
  formatExternalValidationResponse,
  isValidFingerprintInput,
  type LicenseRecord,
  nowIso,
  parseIsoMs,
  type PolicyRecord,
  runImmediateTransaction,
  sha256Hex,
  validateHardwareComponents,
  VALIDATION_HTTP_STATUS,
  type ValidationCode,
} from '@sls/core';
import { z } from 'zod';
import {
  setPreferredKidFromLeaseToken,
  verifyActiveClientLease,
} from '../../middleware/auth.js';
import {
  clientEnvelope,
  extractRequestReplayMeta,
} from '../../middleware/envelope.js';
import { HttpServerError } from '../../middleware/error-handler.js';
import { applyRateLimitHeaders } from '../../middleware/rate-limit.js';
import type { ServerContext } from '../../types.js';
import {
  componentInputSchema,
  enforceOptionalReplayAndSkew,
  optionalTimestampSchema,
  precheckActivationReadOnly,
  precheckMachineActivationReadOnly,
  prepareX25519Wrap,
  sanitizeLicenseForClient,
  sanitizeMachineForClient,
  selectUserLoginCandidateLicense,
} from './helpers.js';

const registerBodySchema = z.object({
  product: z.string().trim().min(1).max(128),
  licenseKey: z.string().trim().min(1).max(128),
  username: z.string().trim().min(3).max(64),
  email: z.string().trim().email().max(255),
  password: z.string().min(8).max(128),
  fingerprint: z.string().trim().min(8).max(512).optional(),
  components: z.array(componentInputSchema).max(16).optional(),
  clientVersion: z.string().max(64).optional().nullable(),
  binarySha256: z.string().max(128).optional().nullable(),
  isVm: z.boolean().optional(),
  machineName: z.string().max(128).optional().nullable(),
  platform: z.string().max(64).optional().nullable(),
  osInfo: z.string().max(256).optional().nullable(),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

const loginBodySchema = z.object({
  product: z.string().trim().min(1).max(128),
  username: z.string().trim().min(1).max(255),
  password: z.string().min(1).max(128),
  fingerprint: z.string().trim().min(8).max(512),
  licenseId: z.string().uuid().optional(),
  components: z.array(componentInputSchema).max(16).optional(),
  clientVersion: z.string().max(64).optional().nullable(),
  binarySha256: z.string().max(128).optional().nullable(),
  isVm: z.boolean().optional(),
  machineName: z.string().max(128).optional().nullable(),
  platform: z.string().max(64).optional().nullable(),
  osInfo: z.string().max(256).optional().nullable(),
  cores: z.number().int().min(0).optional().nullable(),
  memoryBytes: z.number().int().min(0).optional().nullable(),
  diskBytes: z.number().int().min(0).optional().nullable(),
  instanceId: z.string().max(128).optional().nullable(),
  conditions: z.record(z.string(), z.unknown()).optional(),
  meta: z.record(z.string(), z.unknown()).optional(),
  clientX25519Pub: z.string().max(512).optional(),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

const upgradeBodySchema = z.object({
  product: z.string().trim().min(1).max(128),
  licenseKey: z.string().trim().min(1).max(128),
  leaseToken: z.string().min(16).max(256).optional(),
  username: z.string().trim().min(1).max(255).optional(),
  password: z.string().min(1).max(128).optional(),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

export function registerClientAccountRoutes(app: FastifyInstance, ctx: ServerContext): void {
  const routeOpts = { bodyLimit: 65_536, config: { compress: false as const } };

  // 9. POST /api/v1/client/register
  app.post(
    '/api/v1/client/register',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const allowReg = ctx.core.telemetryAndSettings.getTypedSetting<boolean>(
        'allow_registration',
        true,
      );
      if (!allowReg) {
        throw new HttpServerError('REGISTRATION_DISABLED', 'User registration is currently disabled', 403);
      }

      const authRl = ctx.rateLimiters.consumeAuthIp(request.slsClientIp, nowMs);
      applyRateLimitHeaders(reply, authRl);
      if (!authRl.allowed) {
        return reply.code(429).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: 'RATE_LIMITED',
            message: 'Registration rate limit exceeded',
            serverTime: nowMs,
            nonce: request.slsResponseNonce,
            data: null,
          }),
        );
      }

      const body = registerBodySchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;

      const pre = precheckActivationReadOnly(ctx, {
        productIdOrSlug: body.product,
        licenseKey: body.licenseKey,
        clientIp: request.slsClientIp,
        fingerprint: body.fingerprint ?? null,
        components: body.components,
        clientVersion: body.clientVersion ?? null,
        binarySha256: body.binarySha256 ?? null,
        actorUsername: body.username,
        actorEmailHash: sha256Hex(body.email.trim().toLowerCase()),
        nonce: replay.rawNonce,
        nonceInvalid: replay.nonceInvalid,
        timestampMs: replay.timestampMs,
        timestampInvalid: replay.timestampInvalid,
        skipRateLimit: true,
        replayScopePrefix: 'register',
        nowMs,
      });

      if (!pre.ok) {
        const pr = pre.pipelineResult;
        request.slsPreferredKid = pr.product?.signingKid ?? null;
        const ext = formatExternalValidationResponse(pr, {
          mode: 'public',
          enumerationProtection: pr.product?.enumerationProtection ?? 'STANDARD',
        });
        return reply.code(ext.httpStatus).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: ext.externalCode,
            message: ext.externalMessage,
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: null,
          }),
        );
      }

      request.slsPreferredKid = pre.product.signingKid;

      if (pre.license.userId !== null) {
        throw new CoreError('CONFLICT', 'License key has already been redeemed by another account', 409);
      }

      // Hash Argon2id & insert user OUTSIDE SQLite transaction
      const createdUser = await ctx.core.users.create({
        username: body.username,
        email: body.email,
        password: body.password,
        role: 'user',
      });

      const ts = nowIso(nowMs);
      let boundEpoch = 1;
      try {
        boundEpoch = runImmediateTransaction(ctx.core.db, () => {
          const info = ctx.core.db
            .prepare(
              `UPDATE licenses
               SET user_id = ?, updated_at = ?
               WHERE id = ? AND user_id IS NULL AND status IN ('inactive', 'active')`,
            )
            .run(createdUser.id, ts, pre.license.id);

          if (info.changes !== 1) {
            throw new CoreError('CONFLICT', 'License key was already redeemed concurrently', 409);
          }
          return ctx.core.epochs.bumpInTx(`license:${pre.license.id}`, nowMs);
        });
      } catch (err) {
        // Compensate on concurrent license redemption race so no orphan user remains
        try {
          ctx.core.users.delete(createdUser.id);
        } catch {
          // ignore cleanup failure
        }
        throw err;
      }

      ctx.core.epochs.syncCache(`license:${pre.license.id}`, boundEpoch);
      ctx.core.hotCache.invalidateLicense(pre.license.id);
      ctx.core.bus.emit({
        type: 'LICENSE_UPDATED',
        licenseId: pre.license.id,
        productId: pre.product.id,
        epoch: boundEpoch,
        at: ts,
      });
      ctx.core.auditLogs.append({
        actorType: 'client',
        actorId: createdUser.id,
        action: 'client.registered',
        resourceType: 'license',
        resourceId: pre.license.id,
        productId: pre.product.id,
        severity: 'low',
        clientIp: request.slsClientIp,
        metadata: { username: createdUser.username },
      });

      let activationData: Record<string, unknown> | undefined;
      if (body.fingerprint) {
        const act = ctx.core.machinesAndLeases.activate({
          licenseId: pre.license.id,
          fingerprint: body.fingerprint,
          components: body.components,
          machineName: body.machineName ?? null,
          platform: body.platform ?? null,
          osInfo: body.osInfo ?? null,
          clientIp: request.slsClientIp,
          clientVersion: body.clientVersion ?? null,
          isVm: body.isVm,
          sessionType: 'client_http',
          userId: createdUser.id,
          nowMs,
        });
        if (act.valid && act.lease && act.leaseToken && act.machine) {
          activationData = {
            leaseToken: act.leaseToken,
            leaseId: act.lease.id,
            expiresAt: act.lease.expiresAt,
            machine: sanitizeMachineForClient(act.machine),
          };
        }
      }

      const freshLic = ctx.core.licenses.getById(pre.license.id) ?? pre.license;

      return reply.code(201).send(
        clientEnvelope({
          success: true,
          valid: true,
          code: 'VALID',
          message: 'Account registered and license bound',
          serverTime: nowMs,
          nonce: replay.responseNonce,
          data: {
            user: {
              id: createdUser.id,
              username: createdUser.username,
              email: createdUser.email,
              role: createdUser.role,
            },
            license: sanitizeLicenseForClient(freshLic, pre.policy),
            ...(activationData ? { activation: activationData } : {}),
          },
        }),
      );
    },
  );

  // 10. POST /api/v1/client/login
  app.post(
    '/api/v1/client/login',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const startNs = process.hrtime.bigint();
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const authRl = ctx.rateLimiters.consumeAuthIp(request.slsClientIp, nowMs);
      applyRateLimitHeaders(reply, authRl);
      if (!authRl.allowed) {
        return reply.code(429).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: 'RATE_LIMITED',
            message: 'Login rate limit exceeded',
            serverTime: nowMs,
            nonce: request.slsResponseNonce,
            data: null,
          }),
        );
      }

      const body = loginBodySchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;

      const replayErr = enforceOptionalReplayAndSkew(
        ctx,
        `client:login:${body.product}`,
        replay,
        request.slsClientIp,
        nowMs,
      );
      if (replayErr) {
        return reply.code(replayErr.statusCode).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: replayErr.code,
            message: replayErr.message,
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: replayErr.data,
          }),
        );
      }

      const product = ctx.core.products.getByIdOrSlug(body.product);
      if (product) {
        request.slsPreferredKid = product.signingKid;
      }

      const compCheck = validateHardwareComponents(body.components);
      if (!compCheck.ok) {
        return reply.code(400).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: 'MALFORMED_REQUEST',
            message: compCheck.message,
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: null,
          }),
        );
      }

      // M2-E04 (C8-01): Validate & pre-derive X25519 wrap key strictly BEFORE Argon2id auth
      // or machinesAndLeases.activate() so malformed/low-order keys commit ZERO state!
      const x25519Wrapper = body.clientX25519Pub
        ? prepareX25519Wrap(body.clientX25519Pub)
        : null;

      try {
      if (!product) {
        throw new CoreError('NOT_FOUND', 'Product not found', 404);
      }

      if (product.killSwitchEnabled) {
        throw new CoreError(
          'KILL_SWITCH_ACTIVE',
          product.killSwitchMessage ?? 'Product kill switch is currently active',
          503,
        );
      }

      const maxAttempts = ctx.core.telemetryAndSettings.getTypedSetting<number>(
        'max_login_attempts',
        5,
      );
      const lockoutSec = ctx.core.telemetryAndSettings.getTypedSetting<number>(
        'lockout_duration_seconds',
        900,
      );

      // Argon2id constant-time authentication + dummy hash anti-timing/enumeration
      const auth = await ctx.core.users.authenticate(body.username, body.password, {
        maxAttempts,
        lockoutSec,
        nowMs,
      });
      if (!auth.ok || !auth.user) {
        ctx.core.anomalies.observe({
          productId: product.id,
          clientIp: request.slsClientIp,
          failedValidation: true,
          nowMs,
        });
        return reply.code(401).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: 'UNAUTHORIZED',
            message: 'Invalid username or password',
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: null,
          }),
        );
      }

      const trimmedFp = body.fingerprint.trim();
      const fpHash = isValidFingerprintInput(trimmedFp)
        ? ctx.core.machinesAndLeases.hashFingerprint(trimmedFp)
        : null;
      const incomingCompHashes: string[] = [];
      for (const c of compCheck.normalized) {
        incomingCompHashes.push(ctx.core.machinesAndLeases.hashComponent(c.type, c.value));
        incomingCompHashes.push(c.value);
      }
      const hwidCandidates: string[] = [];
      if (fpHash) hwidCandidates.push(fpHash);
      if (trimmedFp.length > 0) hwidCandidates.push(trimmedFp);

      const sendLoginValidationFailure = (
        code: ValidationCode,
        message: string,
        extra?: {
          license?: LicenseRecord;
          policy?: PolicyRecord;
          details?: Record<string, unknown>;
        },
      ) => {
        const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
        ctx.metrics.recordValidation(code, false, elapsedMs);
        ctx.telemetryBatcher.enqueueValidation({
          productId: product.id,
          licenseId: extra?.license?.id ?? null,
          keyPrefix: extra?.license?.keyPrefix ?? null,
          endpoint: '/api/v1/client/login',
          code,
          valid: false,
          clientIp: request.slsClientIp,
          fingerprintHash: fpHash,
          clientVersion: body.clientVersion ?? null,
          latencyMs: Math.round(elapsedMs * 100) / 100,
        });
        ctx.core.anomalies.observe({
          productId: product.id,
          licenseId: extra?.license?.id ?? null,
          clientIp: request.slsClientIp,
          fingerprintHash: fpHash,
          failedValidation: true,
          nowMs,
        });
        const ext = formatExternalValidationResponse(
          {
            valid: false,
            code,
            httpStatus: VALIDATION_HTTP_STATUS[code],
            message,
            product,
            policy: extra?.policy,
            license: extra?.license,
            details: extra?.details,
          },
          {
            mode: 'public',
            enumerationProtection: product.enumerationProtection,
          },
        );
        const isCollapsed = ext.externalCode === 'INVALID_LICENSE';
        return reply.code(ext.httpStatus).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: ext.externalCode,
            message: ext.externalMessage,
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: !isCollapsed && extra?.details ? extra.details : null,
          }),
        );
      };

      const selected = selectUserLoginCandidateLicense(
        ctx.core,
        product.id,
        auth.user.id,
        nowMs,
        body.licenseId,
      );

      // Steps 8..13 strictly BEFORE Steps 14..15 (VERSION_OUTDATED / CHECKSUM_MISMATCH) matching TLS AUTH_REQUEST!
      if (!selected) {
        const actorBl = ctx.core.blacklists.check({
          productId: product.id,
          ip: request.slsClientIp,
          hwids: hwidCandidates,
          componentHashes: incomingCompHashes,
          userId: auth.user.id,
          username: auth.user.username,
          emailHash: sha256Hex(auth.user.email.trim().toLowerCase()),
          nowMs,
        });
        if (actorBl.blocked) {
          return sendLoginValidationFailure(
            'BLACKLISTED',
            actorBl.reason ?? 'Request matched blacklist rule',
          );
        }
        return sendLoginValidationFailure(
          'NOT_FOUND',
          'No active license available for this account and product',
        );
      }

      const lic = ctx.core.licenses.getById(selected.id);
      const pol = ctx.core.policies.getById(selected.policyId);
      if (!lic || !pol) {
        return sendLoginValidationFailure(
          'NOT_FOUND',
          'No active license available for this account and product',
        );
      }

      // Step 8: Multi-dimensional blacklist (IP/CIDR, HWID, componentHashes, user_id, username, email_hash, key_prefix)
      const bl = ctx.core.blacklists.check({
        productId: product.id,
        ip: request.slsClientIp,
        hwids: hwidCandidates,
        componentHashes: incomingCompHashes,
        userId: auth.user.id,
        username: auth.user.username,
        emailHash: sha256Hex(auth.user.email.trim().toLowerCase()),
        keyPrefix: lic.keyPrefix,
        nowMs,
      });
      if (bl.blocked) {
        return sendLoginValidationFailure(
          'BLACKLISTED',
          bl.reason ?? 'Request matched blacklist rule',
          { license: lic, policy: pol },
        );
      }

      // Steps 9..13: License status & validity window checks
      if (lic.status === 'banned') {
        return sendLoginValidationFailure('BANNED', lic.revokeReason ?? 'License is banned', {
          license: lic,
          policy: pol,
        });
      }
      if (lic.status === 'revoked') {
        return sendLoginValidationFailure('REVOKED', lic.revokeReason ?? 'License has been revoked', {
          license: lic,
          policy: pol,
        });
      }
      if (lic.status === 'suspended') {
        return sendLoginValidationFailure('SUSPENDED', 'License is suspended', {
          license: lic,
          policy: pol,
        });
      }
      if (lic.status === 'frozen') {
        return sendLoginValidationFailure('FROZEN', 'License is currently frozen', {
          license: lic,
          policy: pol,
        });
      }
      if (lic.startsAt && parseIsoMs(lic.startsAt) > nowMs) {
        return sendLoginValidationFailure('EXPIRED', 'License validity window has not started yet', {
          license: lic,
          policy: pol,
        });
      }
      if (
        lic.status === 'expired' ||
        (lic.expiresAt !== null &&
          parseIsoMs(lic.expiresAt) + pol.gracePeriodSeconds * 1000 <= nowMs)
      ) {
        return sendLoginValidationFailure('EXPIRED', 'License has expired', {
          license: lic,
          policy: pol,
        });
      }

      // Steps 14..15: Version & binary checksum gates (strictly AFTER Steps 8..13!)
      const versionGate = checkClientVersionGate(product, body.clientVersion);
      if (!versionGate.ok) {
        return sendLoginValidationFailure(
          'VERSION_OUTDATED',
          versionGate.reason ?? 'Client version outdated',
          {
            license: lic,
            policy: pol,
            details: {
              minClientVersion: product.minClientVersion,
              latestClientVersion: product.latestClientVersion,
              updateUrl: product.updateUrl,
            },
          },
        );
      }
      const binGate = checkBinaryHashGate(product, body.binarySha256);
      if (!binGate.ok) {
        return sendLoginValidationFailure(
          'CHECKSUM_MISMATCH',
          binGate.reason ?? 'Binary checksum mismatch',
          { license: lic, policy: pol },
        );
      }

      // Steps 16..19: Read-only machine checks strictly BEFORE activate() (and Step 20/21 seat checks)
      const machPre = precheckMachineActivationReadOnly(ctx.core, {
        product,
        policy: pol,
        license: lic,
        fingerprint: body.fingerprint,
        components: body.components,
        isVm: body.isVm,
        conditions: body.conditions,
      });
      if (!machPre.ok) {
        return sendLoginValidationFailure(machPre.code, machPre.message, {
          license: lic,
          policy: pol,
        });
      }

      const act = ctx.core.machinesAndLeases.activate({
        licenseId: lic.id,
        fingerprint: body.fingerprint,
        components: body.components,
        machineName: body.machineName ?? null,
        platform: body.platform ?? null,
        osInfo: body.osInfo ?? null,
        clientIp: request.slsClientIp,
        clientVersion: body.clientVersion ?? null,
        cores: body.cores ?? null,
        memoryBytes: body.memoryBytes ?? null,
        diskBytes: body.diskBytes ?? null,
        isVm: body.isVm,
        instanceId: body.instanceId ?? null,
        sessionType: 'client_http',
        conditions: body.conditions,
        meta: body.meta,
        userId: auth.user.id,
        nowMs,
      });

      if (!act.valid || !act.lease || !act.leaseToken || !act.machine) {
        return sendLoginValidationFailure(act.code, act.message, {
          license: lic,
          policy: pol,
        });
      }

      const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
      ctx.metrics.recordValidation('VALID', true, elapsedMs);
      ctx.telemetryBatcher.enqueueValidation({
        productId: product.id,
        licenseId: lic.id,
        keyPrefix: lic.keyPrefix,
        endpoint: '/api/v1/client/login',
        code: 'VALID',
        valid: true,
        clientIp: request.slsClientIp,
        fingerprintHash: act.machine.fingerprintHash,
        clientVersion: body.clientVersion ?? null,
        latencyMs: Math.round(elapsedMs * 100) / 100,
      });
      ctx.core.anomalies.observe({
        productId: product.id,
        licenseId: lic.id,
        clientIp: request.slsClientIp,
        fingerprintHash: act.machine.fingerprintHash,
        maxMachines: lic.maxMachinesOverride ?? pol.maxMachines,
        failedValidation: false,
        nowMs,
      });

      const freshLic = ctx.core.licenses.getById(lic.id) ?? lic;
      const wrappedVars = x25519Wrapper
        ? x25519Wrapper.wrap(
            act.variables ?? {},
            `login:${product.id}:${freshLic.id}:${act.lease.id}`,
          )
        : undefined;

      return reply.code(200).send(
        clientEnvelope({
          success: true,
          valid: true,
          code: 'VALID',
          message: 'Login and activation succeeded',
          serverTime: nowMs,
          nonce: replay.responseNonce,
          data: {
            leaseToken: act.leaseToken,
            leaseId: act.lease.id,
            expiresAt: act.lease.expiresAt,
            heartbeatIntervalSeconds: pol.heartbeatIntervalSeconds,
            user: {
              id: auth.user.id,
              username: auth.user.username,
              email: auth.user.email,
              role: auth.user.role,
            },
            license: sanitizeLicenseForClient(freshLic, pol),
            machine: sanitizeMachineForClient(act.machine),
            entitlements: act.entitlements ?? [],
            ...(wrappedVars
              ? { encryptedVariables: wrappedVars }
              : { variables: act.variables ?? {} }),
            epoch: act.epoch ?? ctx.core.epochs.get(`license:${freshLic.id}`),
          },
        }),
      );
      } finally {
        x25519Wrapper?.dispose();
      }
    },
  );

  // 11. POST /api/v1/client/upgrade
  app.post(
    '/api/v1/client/upgrade',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const body = upgradeBodySchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;

      const replayErr = enforceOptionalReplayAndSkew(
        ctx,
        `upgrade:${body.product}`,
        replay,
        request.slsClientIp,
        nowMs,
      );
      if (replayErr) {
        return reply.code(replayErr.statusCode).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: replayErr.code,
            message: replayErr.message,
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: replayErr.data,
          }),
        );
      }

      let userId: string;
      if (body.leaseToken) {
        setPreferredKidFromLeaseToken(ctx.core, request, body.leaseToken);
        const verified = verifyActiveClientLease(
          ctx.core,
          body.leaseToken,
          request.slsClientIp,
          nowMs,
        );
        const ownerId = verified.license.userId ?? verified.lease.userId;
        if (!ownerId) {
          throw new CoreError('FORBIDDEN', 'Lease is not associated with a user account', 403);
        }
        userId = ownerId;
      } else if (body.username && body.password) {
        const authRl = ctx.rateLimiters.consumeAuthIp(request.slsClientIp, nowMs);
        applyRateLimitHeaders(reply, authRl);
        if (!authRl.allowed) {
          return reply.code(429).send(
            clientEnvelope({
              success: false,
              valid: false,
              code: 'RATE_LIMITED',
              message: 'Upgrade rate limit exceeded',
              serverTime: nowMs,
              nonce: replay.responseNonce,
              data: null,
            }),
          );
        }
        const maxAttempts = ctx.core.telemetryAndSettings.getTypedSetting<number>(
          'max_login_attempts',
          5,
        );
        const lockoutSec = ctx.core.telemetryAndSettings.getTypedSetting<number>(
          'lockout_duration_seconds',
          900,
        );
        const auth = await ctx.core.users.authenticate(body.username, body.password, {
          maxAttempts,
          lockoutSec,
          nowMs,
        });
        if (!auth.ok || !auth.user) {
          throw new CoreError('UNAUTHORIZED', 'Invalid username or password', 401);
        }
        userId = auth.user.id;
      } else {
        throw new HttpServerError(
          'MALFORMED_REQUEST',
          'Provide either leaseToken OR username + password to upgrade',
          400,
        );
      }

      const actorUser = ctx.core.users.getById(userId);
      if (!actorUser || actorUser.status !== 'active') {
        throw new CoreError('FORBIDDEN', actorUser?.banReason ?? 'Account is not active', 403);
      }

      const pre = precheckActivationReadOnly(ctx, {
        productIdOrSlug: body.product,
        licenseKey: body.licenseKey,
        clientIp: request.slsClientIp,
        actorUserId: actorUser.id,
        actorUsername: actorUser.username,
        actorEmailHash: sha256Hex(actorUser.email.trim().toLowerCase()),
        nonce: null,
        timestampMs: null,
        skipReplayCheck: true,
        skipClockSkewCheck: true,
        skipVersionAndBinaryGate: true,
        replayScopePrefix: 'upgrade',
        nowMs,
      });

      if (!pre.ok) {
        const pr = pre.pipelineResult;
        request.slsPreferredKid = pr.product?.signingKid ?? null;
        if (pre.retryAfterMs !== undefined) {
          reply.header('Retry-After', String(Math.max(1, Math.ceil(pre.retryAfterMs / 1000))));
        }
        const ext = formatExternalValidationResponse(pr, {
          mode: 'public',
          enumerationProtection: pr.product?.enumerationProtection ?? 'STANDARD',
        });
        return reply.code(ext.httpStatus).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: ext.externalCode,
            message: ext.externalMessage,
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: null,
          }),
        );
      }

      request.slsPreferredKid = pre.product.signingKid;

      const ts = nowIso(nowMs);
      const nextEpoch = runImmediateTransaction(ctx.core.db, () => {
        const info = ctx.core.db
          .prepare(
            `UPDATE licenses
             SET user_id = ?, updated_at = ?
             WHERE id = ? AND (user_id IS NULL OR user_id = ?) AND status IN ('inactive', 'active')`,
          )
          .run(userId, ts, pre.license.id, userId);

        if (info.changes !== 1) {
          throw new CoreError('CONFLICT', 'License key is already bound to a different user', 409);
        }
        return ctx.core.epochs.bumpInTx(`license:${pre.license.id}`, nowMs);
      });

      ctx.core.epochs.syncCache(`license:${pre.license.id}`, nextEpoch);
      ctx.core.hotCache.invalidateLicense(pre.license.id);
      ctx.core.bus.emit({
        type: 'LICENSE_UPDATED',
        licenseId: pre.license.id,
        productId: pre.product.id,
        epoch: nextEpoch,
        at: ts,
      });
      ctx.core.auditLogs.append({
        actorType: 'client',
        actorId: userId,
        action: 'client.license_upgraded',
        resourceType: 'license',
        resourceId: pre.license.id,
        productId: pre.product.id,
        severity: 'low',
        clientIp: request.slsClientIp,
      });

      const freshLic = ctx.core.licenses.getById(pre.license.id) ?? pre.license;

      return reply.code(200).send(
        clientEnvelope({
          success: true,
          valid: true,
          code: 'VALID',
          message: 'License applied to user account',
          serverTime: nowMs,
          nonce: replay.responseNonce,
          data: {
            license: sanitizeLicenseForClient(freshLic, pre.policy),
            entitlements: pre.entitlements,
            epoch: nextEpoch,
          },
        }),
      );
    },
  );
}
