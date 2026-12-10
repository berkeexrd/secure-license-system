import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  CoreError,
  formatExternalValidationResponse,
  hashOpaqueToken,
  isChallengeNonce,
  nowIso,
  parseAndValidateLicenseKey,
  VALIDATION_HTTP_STATUS,
} from '@sls/core';
import { z } from 'zod';
import {
  assertLeaseNotBlacklisted,
  checkActiveLeaseMachineStatus,
  verifyActiveClientLease,
} from '../../middleware/auth.js';
import {
  clientEnvelope,
  extractRequestReplayMeta,
  sanitizeResponseNonce,
} from '../../middleware/envelope.js';
import { HttpServerError } from '../../middleware/error-handler.js';
import { applyRateLimitHeaders } from '../../middleware/rate-limit.js';
import type { ServerContext } from '../../types.js';
import {
  componentInputSchema,
  enforceOptionalReplayAndSkew,
  optionalTimestampSchema,
  precheckActivationReadOnly,
  prepareX25519Wrap,
  sanitizeLicenseForClient,
  sanitizeMachineForClient,
} from './helpers.js';

const validateBodySchema = z.object({
  product: z.string().trim().min(1).max(128),
  licenseKey: z.string().trim().min(1).max(128),
  fingerprint: z.string().max(512).optional().nullable(),
  components: z.array(componentInputSchema).max(16).optional(),
  clientVersion: z.string().max(64).optional().nullable(),
  binarySha256: z.string().max(128).optional().nullable(),
  isVm: z.boolean().optional(),
  entitlements: z.array(z.string().min(1).max(128)).max(64).optional(),
  conditions: z.record(z.string(), z.unknown()).optional(),
  incrementUsage: z.number().int().min(0).optional(),
  featureUsage: z.record(z.string(), z.number().int().min(1)).optional(),
  cores: z.number().int().min(0).optional().nullable(),
  memoryBytes: z.number().int().min(0).optional().nullable(),
  diskBytes: z.number().int().min(0).optional().nullable(),
  instanceId: z.string().max(128).optional().nullable(),
  requireHeartbeatActive: z.boolean().optional(),
  challengeNonce: z.string().min(16).max(128).optional(),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

const activateBodySchema = z.object({
  product: z.string().trim().min(1).max(128),
  licenseKey: z.string().trim().min(1).max(128),
  fingerprint: z.string().max(512).optional().nullable(),
  components: z.array(componentInputSchema).max(16).optional(),
  clientVersion: z.string().max(64).optional().nullable(),
  binarySha256: z.string().max(128).optional().nullable(),
  isVm: z.boolean().optional(),
  entitlements: z.array(z.string().min(1).max(128)).max(64).optional(),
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
  challengeNonce: z.string().min(16).max(128).optional(),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

const deactivateBodySchema = z.object({
  leaseToken: z.string().min(16).max(256).optional(),
  product: z.string().trim().min(1).max(128).optional(),
  licenseKey: z.string().trim().min(1).max(128).optional(),
  fingerprint: z.string().trim().min(1).max(512).optional(),
  machineId: z.string().uuid().optional(),
  reason: z.string().max(256).optional(),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

const heartbeatBodySchema = z.object({
  leaseToken: z.string().min(16).max(256),
  rotateToken: z.boolean().optional(),
  clientVersion: z.string().max(64).optional().nullable(),
  seq: z.number().int().min(0).optional(),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

const borrowBodySchema = z.object({
  leaseToken: z.string().min(16).max(256),
  durationSeconds: z.number().int().min(60),
  alg: z.enum(['aes-256-gcm+ed25519', 'base64+ed25519']).optional(),
  licenseKey: z.string().trim().min(1).max(128).optional(),
  fingerprint: z.string().trim().min(1).max(512).optional(),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

const releaseLeaseBodySchema = z.object({
  leaseToken: z.string().min(16).max(256),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

const offlineReqInnerSchema = z.object({
  product: z.string().trim().min(1).max(128),
  licenseKey: z.string().trim().min(1).max(128),
  fingerprint: z.string().trim().min(8).max(512),
  nonce: z.string().trim().min(16).max(128).optional(),
  timestamp: optionalTimestampSchema,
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
  alg: z.enum(['aes-256-gcm+ed25519', 'base64+ed25519']).optional(),
  ttlSeconds: z.number().int().min(60).max(31_536_000).optional(),
  consumableHours: z.number().int().min(1).max(720).optional(),
});

function parseOfflineReqPayload(rawBody: unknown): z.infer<typeof offlineReqInnerSchema> {
  if (rawBody !== null && typeof rawBody === 'object' && !Array.isArray(rawBody)) {
    const rec = rawBody as Record<string, unknown>;
    if (typeof rec.req === 'string') {
      const trimmed = rec.req.trim();
      let decodedJson: string;
      if (trimmed.startsWith('{')) {
        decodedJson = trimmed;
      } else {
        decodedJson = Buffer.from(trimmed, 'base64').toString('utf8');
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(decodedJson);
      } catch {
        throw new HttpServerError('MALFORMED_REQUEST', 'Invalid base64/JSON offline .req payload', 400);
      }
      return offlineReqInnerSchema.parse(parsed);
    }
    if (rec.req && typeof rec.req === 'object') {
      return offlineReqInnerSchema.parse(rec.req);
    }
  }
  return offlineReqInnerSchema.parse(rawBody);
}

export function registerClientCoreRoutes(app: FastifyInstance, ctx: ServerContext): void {
  const routeOpts = { bodyLimit: 65_536, config: { compress: false as const } };

  // 1. POST /api/v1/client/challenge
  app.post(
    '/api/v1/client/challenge',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const rl = ctx.rateLimiters.consumeScoped(
        `challenge:ip:${request.slsClientIp}`,
        ctx.config.rateLimitValidateRpm,
        60_000,
        nowMs,
      );
      applyRateLimitHeaders(reply, rl);
      if (!rl.allowed) {
        return reply.code(429).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: 'RATE_LIMITED',
            message: 'Challenge rate limit exceeded',
            serverTime: nowMs,
            nonce: request.slsResponseNonce,
            data: null,
          }),
        );
      }

      const replay = extractRequestReplayMeta(
        request,
        request.body && typeof request.body === 'object'
          ? (request.body as Record<string, unknown>)
          : null,
      );
      const issued = ctx.core.nonceStore.issueChallenge('challenge', 30, nowMs);
      const responseNonce = replay.responseNonce !== 'none' ? replay.responseNonce : issued.nonce;
      request.slsResponseNonce = responseNonce;

      return reply.code(200).send(
        clientEnvelope({
          success: true,
          valid: true,
          code: 'VALID',
          message: 'Challenge issued',
          serverTime: nowMs,
          nonce: responseNonce,
          data: {
            challenge: issued.nonce,
            nonce: issued.nonce,
            expiresAt: issued.expiresAt,
            ttlSeconds: 30,
          },
        }),
      );
    },
  );

  // 2. POST /api/v1/client/validate
  app.post(
    '/api/v1/client/validate',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const startNs = process.hrtime.bigint();
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const body = validateBodySchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      const responseNonce =
        replay.nonceInvalid || (!replay.rawNonce && !body.challengeNonce)
          ? 'none'
          : replay.rawNonce !== null
            ? replay.responseNonce
            : sanitizeResponseNonce(body.challengeNonce);
      request.slsResponseNonce = responseNonce;

      if (replay.nonceInvalid || (!replay.rawNonce && !body.challengeNonce)) {
        return reply.code(400).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: 'MALFORMED_REQUEST',
            message: 'Request nonce must be 16..128 safe ASCII characters',
            serverTime: nowMs,
            nonce: 'none',
            data: null,
          }),
        );
      }

      if (replay.timestampInvalid) {
        return reply.code(400).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: 'MALFORMED_REQUEST',
            message: 'Invalid request timestamp',
            serverTime: nowMs,
            nonce: responseNonce,
            data: null,
          }),
        );
      }

      const res = ctx.core.validationPipeline.evaluate({
        productIdOrSlug: body.product,
        licenseKey: body.licenseKey,
        fingerprint: body.fingerprint ?? undefined,
        components: body.components,
        clientVersion: body.clientVersion ?? undefined,
        binarySha256: body.binarySha256 ?? undefined,
        isVm: body.isVm,
        requiredEntitlements: body.entitlements,
        conditions: body.conditions,
        incrementUsage: body.incrementUsage,
        featureUsage: body.featureUsage,
        cores: body.cores ?? undefined,
        memoryBytes: body.memoryBytes ?? undefined,
        diskBytes: body.diskBytes ?? undefined,
        instanceId: body.instanceId ?? undefined,
        requireHeartbeatActive: body.requireHeartbeatActive,
        clientIp: request.slsClientIp,
        nonce: replay.rawNonce,
        challengeNonce: body.challengeNonce ?? null,
        timestampMs: replay.timestampMs,
        nowMs,
      });

      request.slsPreferredKid = res.product?.signingKid ?? null;

      const enumMode = res.product?.enumerationProtection ?? 'STANDARD';
      const ext = formatExternalValidationResponse(res, {
        mode: 'public',
        enumerationProtection: enumMode,
      });
      const isCollapsed = ext.externalCode === 'INVALID_LICENSE';

      if (res.code === 'RATE_LIMITED' && typeof res.details?.retryAfterMs === 'number') {
        reply.header(
          'Retry-After',
          String(Math.max(1, Math.ceil(res.details.retryAfterMs / 1000))),
        );
      }

      const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
      ctx.metrics.recordValidation(res.code, res.valid, elapsedMs);

      // Enqueue internal granular code to async telemetry batcher (never blocks hot path!)
      ctx.telemetryBatcher.enqueueValidation({
        productId: res.product?.id ?? null,
        licenseId: res.license?.id ?? null,
        keyPrefix: res.license?.keyPrefix ?? null,
        endpoint: '/api/v1/client/validate',
        code: res.code,
        valid: res.valid,
        clientIp: request.slsClientIp,
        fingerprintHash: res.machine?.fingerprintHash ?? null,
        clientVersion: body.clientVersion ?? null,
        latencyMs: Math.round(elapsedMs * 100) / 100,
      });

      ctx.core.bus.emit({
        type: 'VALIDATION_EVENT',
        summary: {
          endpoint: '/api/v1/client/validate',
          productId: res.product?.id ?? null,
          licenseId: res.license?.id ?? null,
          code: res.code,
          valid: res.valid,
          clientIp: request.slsClientIp,
          latencyMs: Math.round(elapsedMs * 100) / 100,
        },
        at: nowIso(nowMs),
      });

      const observedProductId =
        res.product?.id ??
        (typeof body.product === 'string' && body.product.trim().length > 0
          ? (ctx.core.products.getByIdOrSlug(body.product)?.id ?? null)
          : null);

      ctx.core.anomalies.observe({
        productId: observedProductId,
        licenseId: res.license?.id ?? null,
        clientIp: request.slsClientIp,
        fingerprintHash:
          res.machine?.fingerprintHash ??
          (body.fingerprint ? ctx.core.machinesAndLeases.hashFingerprint(body.fingerprint) : null),
        maxMachines: res.license?.maxMachinesOverride ?? res.policy?.maxMachines ?? null,
        failedValidation: !res.valid,
        replayOrSkewError: res.code === 'REPLAY_DETECTED' || res.code === 'CLOCK_SKEW',
        nowMs,
      });

      let responseData: Record<string, unknown> | null = null;
      if (res.valid && res.license && res.policy && res.product) {
        responseData = {
          license: sanitizeLicenseForClient(res.license, res.policy),
          entitlements: res.entitlements ?? [],
          machine: res.machine ? sanitizeMachineForClient(res.machine) : null,
          driftDetected: Boolean(res.driftDetected),
          epoch: ctx.core.epochs.get(`license:${res.license.id}`),
        };
      } else if (!isCollapsed && res.details) {
        responseData = res.details;
      }

      return reply.code(ext.httpStatus).send(
        clientEnvelope({
          success: res.valid,
          valid: res.valid,
          code: ext.externalCode,
          message: ext.externalMessage,
          serverTime: nowMs,
          nonce: responseNonce,
          data: responseData,
        }),
      );
    },
  );

  // 3. POST /api/v1/client/activate
  app.post(
    '/api/v1/client/activate',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const startNs = process.hrtime.bigint();
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const body = activateBodySchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      const responseNonce = replay.nonceInvalid
        ? 'none'
        : replay.rawNonce !== null
          ? replay.responseNonce
          : body.challengeNonce
            ? sanitizeResponseNonce(body.challengeNonce)
            : 'none';
      request.slsResponseNonce = responseNonce;

      const requestedProd = ctx.core.products.getByIdOrSlug(body.product);
      if (requestedProd) {
        request.slsPreferredKid = requestedProd.signingKid;
      }

      if (replay.nonceInvalid) {
        return reply.code(400).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: 'MALFORMED_REQUEST',
            message: 'Request nonce must be 16..128 safe ASCII characters',
            serverTime: nowMs,
            nonce: responseNonce,
            data: null,
          }),
        );
      }

      // M2-E04 (C8-01): Validate & pre-derive X25519 wrap key strictly BEFORE challenge consumption,
      // precheckActivationReadOnly, or machinesAndLeases.activate() so malformed/low-order keys
      // commit ZERO machines, ZERO leases, and ZERO lazy-expiry mutations!
      const x25519Wrapper = body.clientX25519Pub
        ? prepareX25519Wrap(body.clientX25519Pub)
        : null;

      try {
      // Read-only pre-checks: NEVER mutates first_validated_at or status before seat checkout!
      const pre = precheckActivationReadOnly(ctx, {
        productIdOrSlug: body.product,
        licenseKey: body.licenseKey,
        clientIp: request.slsClientIp,
        fingerprint: body.fingerprint ?? null,
        clientVersion: body.clientVersion ?? null,
        binarySha256: body.binarySha256 ?? null,
        isVm: body.isVm,
        conditions: body.conditions,
        requiredEntitlements: body.entitlements,
        nonce: replay.rawNonce,
        challengeNonce: body.challengeNonce ?? null,
        nonceInvalid: replay.nonceInvalid,
        timestampMs: replay.timestampMs,
        timestampInvalid: replay.timestampInvalid,
        components: body.components,
        checkActivationMachineGates: true,
        nowMs,
      });

      if (!pre.ok) {
        const pr = pre.pipelineResult;
        request.slsPreferredKid = pr.product?.signingKid ?? null;
        const ext = formatExternalValidationResponse(pr, {
          mode: 'public',
          enumerationProtection: pr.product?.enumerationProtection ?? 'STANDARD',
        });
        if (pre.retryAfterMs !== undefined) {
          reply.header('Retry-After', String(Math.max(1, Math.ceil(pre.retryAfterMs / 1000))));
        }
        const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
        ctx.metrics.recordValidation(pr.code, false, elapsedMs);
        ctx.telemetryBatcher.enqueueValidation({
          productId: pr.product?.id ?? null,
          licenseId: pr.license?.id ?? null,
          keyPrefix: pr.license?.keyPrefix ?? null,
          endpoint: '/api/v1/client/activate',
          code: pr.code,
          valid: false,
          clientIp: request.slsClientIp,
          fingerprintHash: null,
          clientVersion: body.clientVersion ?? null,
          latencyMs: Math.round(elapsedMs * 100) / 100,
        });
        ctx.core.anomalies.observe({
          productId: pr.product?.id ?? requestedProd?.id ?? null,
          licenseId: pr.license?.id ?? null,
          clientIp: request.slsClientIp,
          failedValidation: true,
          replayOrSkewError: pr.code === 'REPLAY_DETECTED' || pr.code === 'CLOCK_SKEW',
          nowMs,
        });

        const isCollapsed = ext.externalCode === 'INVALID_LICENSE';
        return reply.code(ext.httpStatus).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: ext.externalCode,
            message: ext.externalMessage,
            serverTime: nowMs,
            nonce: responseNonce,
            data: !isCollapsed && pr.details ? pr.details : null,
          }),
        );
      }

      request.slsPreferredKid = pre.product.signingKid;
      const validFingerprint = body.fingerprint!.trim();

      // Atomic seat checkout under BEGIN IMMEDIATE
      const act = ctx.core.machinesAndLeases.activate({
        licenseId: pre.license.id,
        fingerprint: validFingerprint,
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
        userId: pre.license.userId,
        nowMs,
      });

      const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
      ctx.metrics.recordValidation(act.code, act.valid, elapsedMs);

      ctx.telemetryBatcher.enqueueValidation({
        productId: pre.product.id,
        licenseId: pre.license.id,
        keyPrefix: pre.license.keyPrefix,
        endpoint: '/api/v1/client/activate',
        code: act.code,
        valid: act.valid,
        clientIp: request.slsClientIp,
        fingerprintHash:
          act.machine?.fingerprintHash ?? ctx.core.machinesAndLeases.hashFingerprint(validFingerprint),
        clientVersion: body.clientVersion ?? null,
        latencyMs: Math.round(elapsedMs * 100) / 100,
      });

      ctx.core.anomalies.observe({
        productId: pre.product.id,
        licenseId: pre.license.id,
        clientIp: request.slsClientIp,
        fingerprintHash:
          act.machine?.fingerprintHash ?? ctx.core.machinesAndLeases.hashFingerprint(validFingerprint),
        maxMachines: pre.license.maxMachinesOverride ?? pre.policy.maxMachines,
        failedValidation: !act.valid,
        nowMs,
      });

      if (!act.valid || !act.lease || !act.leaseToken || !act.machine) {
        const ext = formatExternalValidationResponse(
          {
            valid: false,
            code: act.code,
            httpStatus: VALIDATION_HTTP_STATUS[act.code],
            message: act.message,
            product: pre.product,
            policy: pre.policy,
            license: pre.license,
          },
          {
            mode: 'public',
            enumerationProtection: pre.product.enumerationProtection,
          },
        );
        return reply.code(ext.httpStatus).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: ext.externalCode,
            message: ext.externalMessage,
            serverTime: nowMs,
            nonce: responseNonce,
            data: null,
          }),
        );
      }

      const freshLicense = ctx.core.licenses.getById(pre.license.id) ?? pre.license;
      const wrappedVars = x25519Wrapper
        ? x25519Wrapper.wrap(
            act.variables ?? {},
            `activate:${pre.product.id}:${pre.license.id}:${act.lease.id}`,
          )
        : undefined;

      return reply.code(200).send(
        clientEnvelope({
          success: true,
          valid: true,
          code: 'VALID',
          message: act.message,
          serverTime: nowMs,
          nonce: responseNonce,
          data: {
            leaseToken: act.leaseToken,
            leaseId: act.lease.id,
            expiresAt: act.lease.expiresAt,
            heartbeatIntervalSeconds: pre.policy.heartbeatIntervalSeconds,
            leaseTtlSeconds: pre.policy.leaseTtlSeconds,
            machine: sanitizeMachineForClient(act.machine),
            license: sanitizeLicenseForClient(freshLicense, pre.policy),
            entitlements: act.entitlements ?? [],
            ...(wrappedVars
              ? { encryptedVariables: wrappedVars }
              : { variables: act.variables ?? {} }),
            overage: Boolean(act.overage),
            driftDetected: Boolean(act.driftDetected),
            epoch: act.epoch ?? ctx.core.epochs.get(`license:${pre.license.id}`),
          },
        }),
      );
      } finally {
        x25519Wrapper?.dispose();
      }
    },
  );

  // 4. POST /api/v1/client/deactivate
  app.post(
    '/api/v1/client/deactivate',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const body = deactivateBodySchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;

      if (!body.leaseToken && !(body.product && body.licenseKey && body.fingerprint)) {
        throw new HttpServerError(
          'MALFORMED_REQUEST',
          'Provide either leaseToken OR product + licenseKey + fingerprint',
          400,
        );
      }

      if (body.leaseToken) {
        const replayErr = enforceOptionalReplayAndSkew(
          ctx,
          'client:deactivate',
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

        const existingLease = ctx.core.machinesAndLeases.getLeaseByToken(body.leaseToken);
        if (existingLease) {
          if (existingLease.sessionType === 'portal') {
            throw new CoreError('UNAUTHORIZED', 'Portal tokens cannot be used as client leases', 401);
          }
          const prod = ctx.core.products.getById(existingLease.productId);
          request.slsPreferredKid = prod?.signingKid ?? null;
          assertLeaseNotBlacklisted(ctx.core, existingLease, request.slsClientIp, nowMs);
        }

        const res = ctx.core.machinesAndLeases.deactivate({
          leaseToken: body.leaseToken,
          machineId: body.machineId,
          clientIp: request.slsClientIp,
          isSelfService: true,
          isAdminOverride: false,
          reason: body.reason,
          nowMs,
        });
        return reply.code(200).send(
          clientEnvelope({
            success: true,
            valid: true,
            code: 'VALID',
            message: res.deactivated ? 'Machine deactivated' : 'Machine was already deactivated',
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: res,
          }),
        );
      }

      const pre = precheckActivationReadOnly(ctx, {
        productIdOrSlug: body.product!,
        licenseKey: body.licenseKey!,
        clientIp: request.slsClientIp,
        fingerprint: body.fingerprint!,
        nonce: replay.rawNonce,
        nonceInvalid: replay.nonceInvalid,
        timestampMs: replay.timestampMs,
        timestampInvalid: replay.timestampInvalid,
        skipVersionAndBinaryGate: true,
        replayScopePrefix: 'deactivate',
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
      let res: ReturnType<typeof ctx.core.machinesAndLeases.deactivate>;
      try {
        res = ctx.core.machinesAndLeases.deactivate({
          licenseId: pre.license.id,
          fingerprint: body.fingerprint!,
          clientIp: request.slsClientIp,
          isSelfService: true,
          isAdminOverride: false,
          reason: body.reason,
          nowMs,
        });
      } catch (err) {
        if (
          pre.product.enumerationProtection === 'STRICT' &&
          err instanceof CoreError &&
          ((err.code === 'FORBIDDEN' && err.message === 'Cannot deactivate a revoked machine') ||
            err.code === 'NOT_FOUND')
        ) {
          return reply.code(404).send(
            clientEnvelope({
              success: false,
              valid: false,
              code: 'INVALID_LICENSE',
              message: 'License is invalid or unavailable',
              serverTime: nowMs,
              nonce: replay.responseNonce,
              data: null,
            }),
          );
        }
        throw err;
      }

      return reply.code(200).send(
        clientEnvelope({
          success: true,
          valid: true,
          code: 'VALID',
          message: res.deactivated ? 'Machine deactivated' : 'Machine was already deactivated',
          serverTime: nowMs,
          nonce: replay.responseNonce,
          data: res,
        }),
      );
    },
  );

  // 5. POST /api/v1/client/heartbeat
  app.post(
    '/api/v1/client/heartbeat',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const body = heartbeatBodySchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;

      const replayErr = enforceOptionalReplayAndSkew(
        ctx,
        'heartbeat',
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

      const existingLease = ctx.core.machinesAndLeases.getLeaseByToken(body.leaseToken);
      if (existingLease) {
        if (existingLease.sessionType === 'portal') {
          throw new CoreError('UNAUTHORIZED', 'Portal tokens cannot be used as client leases', 401);
        }
        const prod = ctx.core.products.getById(existingLease.productId);
        request.slsPreferredKid = prod?.signingKid ?? null;
        const machCheck = checkActiveLeaseMachineStatus(ctx.core, existingLease, nowMs);
        if (!machCheck.ok) {
          return reply.code(403).send(
            clientEnvelope({
              success: false,
              valid: false,
              code: machCheck.code!,
              message: machCheck.message!,
              serverTime: nowMs,
              nonce: replay.responseNonce,
              data: null,
            }),
          );
        }
      } else {
        const portalHash = hashOpaqueToken(
          body.leaseToken.trim(),
          ctx.core.config.tokenPepperBuf,
          'portal',
        );
        const portalRow = ctx.core.db
          .prepare("SELECT id FROM leases WHERE token_hash = ? AND session_type = 'portal'")
          .get(portalHash);
        if (portalRow) {
          throw new CoreError('UNAUTHORIZED', 'Portal tokens cannot be used as client leases', 401);
        }
      }

      const hb = ctx.core.machinesAndLeases.heartbeat({
        leaseToken: body.leaseToken,
        rotateToken: body.rotateToken,
        clientIp: request.slsClientIp,
        clientVersion: body.clientVersion ?? null,
        seq: body.seq,
        nowMs,
      });

      if (!hb.valid || !hb.lease) {
        const status = VALIDATION_HTTP_STATUS[hb.code] ?? 403;
        return reply.code(status).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: hb.code,
            message: hb.message,
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: null,
          }),
        );
      }

      const prod = ctx.core.products.getById(hb.lease.productId);
      request.slsPreferredKid = prod?.signingKid ?? null;

      return reply.code(200).send(
        clientEnvelope({
          success: true,
          valid: true,
          code: 'VALID',
          message: hb.message,
          serverTime: nowMs,
          nonce: replay.responseNonce,
          data: {
            leaseId: hb.lease.id,
            expiresAt: hb.expiresAt ?? hb.lease.expiresAt,
            ...(body.rotateToken && hb.leaseToken ? { leaseToken: hb.leaseToken } : {}),
            resurrected: Boolean(hb.resurrected),
            entitlements: hb.entitlements ?? [],
            variables: hb.variables ?? {},
            epoch: hb.epoch ?? ctx.core.epochs.get(`license:${hb.lease.licenseId}`),
          },
        }),
      );
    },
  );

  // 6. POST /api/v1/client/borrow
  app.post(
    '/api/v1/client/borrow',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const body = borrowBodySchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;

      const replayErr = enforceOptionalReplayAndSkew(
        ctx,
        'client:borrow',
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

      // Look up existing lease's product signingKid up front so even error responses sign with product key
      const existingLease = ctx.core.machinesAndLeases.getLeaseByToken(body.leaseToken);
      if (existingLease && existingLease.sessionType !== 'portal') {
        const existingProd = ctx.core.products.getById(existingLease.productId);
        request.slsPreferredKid = existingProd?.signingKid ?? null;
      }

      // Enforce live request-IP/CIDR & raw-HWID blacklists, active machine status, active user/license & portal rejection BEFORE borrow()
      const verified = verifyActiveClientLease(
        ctx.core,
        body.leaseToken,
        request.slsClientIp,
        nowMs,
        body.fingerprint ? [body.fingerprint] : undefined,
      );
      request.slsPreferredKid = verified.product.signingKid;

      // CRITICAL: normalize licenseKey via parseAndValidateLicenseKey() BEFORE calling borrow()!
      let canonicalLicenseKey: string | undefined;
      if (body.licenseKey !== undefined) {
        const parsed = parseAndValidateLicenseKey(body.licenseKey);
        if (!parsed.valid || !parsed.canonicalKey) {
          throw new HttpServerError('KEY_FORMAT_INVALID', 'License key format or check digits are invalid', 400);
        }
        canonicalLicenseKey = parsed.canonicalKey;
      }

      const borrowed = ctx.core.machinesAndLeases.borrow({
        leaseToken: body.leaseToken,
        durationSeconds: body.durationSeconds,
        alg: body.alg,
        canonicalLicenseKey,
        fingerprint: body.fingerprint,
        nowMs,
      });

      const prod = ctx.core.products.getById(borrowed.lease.productId);
      request.slsPreferredKid = prod?.signingKid ?? verified.product.signingKid;

      return reply.code(200).send(
        clientEnvelope({
          success: true,
          valid: true,
          code: 'VALID',
          message: 'Offline floating borrow lease issued',
          serverTime: nowMs,
          nonce: replay.responseNonce,
          data: {
            leaseId: borrowed.lease.id,
            expiresAt: borrowed.expiresAt,
            borrowCertPem: borrowed.borrowCertPem,
            certificate: borrowed.borrowCertPem,
            pem: borrowed.borrowCertPem,
          },
        }),
      );
    },
  );

  // 7. POST /api/v1/client/leases/release
  app.post(
    '/api/v1/client/leases/release',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const body = releaseLeaseBodySchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;

      const replayErr = enforceOptionalReplayAndSkew(
        ctx,
        'client:leases_release',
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

      const existingLease = ctx.core.machinesAndLeases.getLeaseByToken(body.leaseToken);
      if (existingLease) {
        if (existingLease.sessionType === 'portal') {
          throw new CoreError('UNAUTHORIZED', 'Portal tokens cannot be used as client leases', 401);
        }
        const prod = ctx.core.products.getById(existingLease.productId);
        request.slsPreferredKid = prod?.signingKid ?? null;
        assertLeaseNotBlacklisted(ctx.core, existingLease, request.slsClientIp, nowMs);
      } else {
        const portalHash = hashOpaqueToken(
          body.leaseToken.trim(),
          ctx.core.config.tokenPepperBuf,
          'portal',
        );
        const portalRow = ctx.core.db
          .prepare("SELECT id FROM leases WHERE token_hash = ? AND session_type = 'portal'")
          .get(portalHash);
        if (portalRow) {
          throw new CoreError('UNAUTHORIZED', 'Portal tokens cannot be used as client leases', 401);
        }
      }

      const res = ctx.core.machinesAndLeases.releaseLease({
        leaseToken: body.leaseToken,
        nowMs,
      });

      // Emit LEASE_REVOKED on bus so any live TLS socket bound to this lease drops immediately!
      if (res.released && res.lease) {
        const prod = ctx.core.products.getById(res.lease.productId);
        request.slsPreferredKid = prod?.signingKid ?? null;
        const epoch = ctx.core.epochs.get(`license:${res.lease.licenseId}`);
        ctx.core.bus.emit({
          type: 'LEASE_REVOKED',
          leaseId: res.lease.id,
          licenseId: res.lease.licenseId,
          productId: res.lease.productId,
          userId: res.lease.userId ?? undefined,
          reason: 'Lease released by client',
          epoch,
          at: nowIso(nowMs),
        });
      }

      return reply.code(200).send(
        clientEnvelope({
          success: true,
          valid: res.released,
          code: res.released ? 'VALID' : 'NOT_FOUND',
          message: res.released ? 'Lease released' : 'No active lease found for token',
          serverTime: nowMs,
          nonce: replay.responseNonce,
          data: {
            released: res.released,
            leaseId: res.lease?.id ?? null,
          },
        }),
      );
    },
  );

  // 8. POST /api/v1/client/offline/activate
  app.post(
    '/api/v1/client/offline/activate',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const reqData = parseOfflineReqPayload(request.body);
      const replay = extractRequestReplayMeta(request, reqData as unknown as Record<string, unknown>);
      const effectiveReqNonce = reqData.nonce ?? replay.rawNonce;
      request.slsResponseNonce = replay.nonceInvalid || !effectiveReqNonce ? 'none' : replay.responseNonce;

      if (replay.nonceInvalid || !effectiveReqNonce) {
        return reply.code(400).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: 'MALFORMED_REQUEST',
            message: 'Offline activation request requires a 16..128 character safe ASCII nonce',
            serverTime: nowMs,
            nonce: 'none',
            data: null,
          }),
        );
      }

      const requestedProd = ctx.core.products.getByIdOrSlug(reqData.product);
      if (requestedProd) {
        request.slsPreferredKid = requestedProd.signingKid;
      }

      const reqChallengeNonce = isChallengeNonce(effectiveReqNonce)
        ? effectiveReqNonce
        : replay.rawNonce !== null && isChallengeNonce(replay.rawNonce)
          ? replay.rawNonce
          : null;
      const secondaryChallengeNonce =
        reqChallengeNonce !== null &&
        replay.rawNonce !== null &&
        replay.rawNonce !== reqChallengeNonce &&
        isChallengeNonce(replay.rawNonce)
          ? replay.rawNonce
          : null;

      const pre = precheckActivationReadOnly(ctx, {
        productIdOrSlug: reqData.product,
        licenseKey: reqData.licenseKey,
        clientIp: request.slsClientIp,
        fingerprint: reqData.fingerprint,
        components: reqData.components,
        clientVersion: reqData.clientVersion ?? null,
        binarySha256: reqData.binarySha256 ?? null,
        isVm: reqData.isVm,
        nonce: secondaryChallengeNonce,
        challengeNonce: reqChallengeNonce,
        nonceInvalid: replay.nonceInvalid,
        timestampMs: replay.timestampMs,
        timestampInvalid: replay.timestampInvalid,
        skipReplayCheck: reqChallengeNonce === null,
        checkActivationMachineGates: true,
        nowMs,
      });

      if (!pre.ok) {
        const pr = pre.pipelineResult;
        request.slsPreferredKid = pr.product?.signingKid ?? requestedProd?.signingKid ?? null;
        if (pre.retryAfterMs !== undefined) {
          reply.header('Retry-After', String(Math.max(1, Math.ceil(pre.retryAfterMs / 1000))));
        }
        ctx.core.anomalies.observe({
          productId: pr.product?.id ?? requestedProd?.id ?? null,
          licenseId: pr.license?.id ?? null,
          clientIp: request.slsClientIp,
          failedValidation: true,
          replayOrSkewError: pr.code === 'REPLAY_DETECTED' || pr.code === 'CLOCK_SKEW',
          nowMs,
        });
        const ext = formatExternalValidationResponse(pr, {
          mode: 'public',
          enumerationProtection: pr.product?.enumerationProtection ?? 'STANDARD',
        });
        const isCollapsed = ext.externalCode === 'INVALID_LICENSE';
        return reply.code(ext.httpStatus).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: ext.externalCode,
            message: ext.externalMessage,
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: !isCollapsed && pr.details ? pr.details : null,
          }),
        );
      }

      request.slsPreferredKid = pre.product.signingKid;

      if (!pre.policy.allowOffline) {
        throw new CoreError('FORBIDDEN', 'Offline activation is disabled for this policy', 403);
      }

      const defaultCertTtl = ctx.core.telemetryAndSettings.getTypedSetting<number>(
        'default_offline_cert_ttl_seconds',
        259_200,
      );
      const policyCap =
        pre.policy.offlineCertTtlSeconds > 0 ? pre.policy.offlineCertTtlSeconds : defaultCertTtl;
      const effectiveTtlSec = Math.min(reqData.ttlSeconds ?? policyCap, policyCap);
      const policyResponseCapSec =
        pre.policy.offlineResponseTtlSeconds > 0
          ? pre.policy.offlineResponseTtlSeconds
          : 259_200;
      const requestedConsumableSec =
        reqData.consumableHours !== undefined
          ? reqData.consumableHours * 3600
          : policyResponseCapSec;
      const effectiveConsumableSec = Math.min(requestedConsumableSec, policyResponseCapSec);
      const consumableUntilMs = nowMs + effectiveConsumableSec * 1000;

      // Persistent replay guard for air-gapped `.req` nonce (runs strictly AFTER Steps 8-13 & allowOffline)
      const nonceRecorded = ctx.core.nonceStore.recordPersistentOnce(
        `${pre.license.id}:${effectiveReqNonce}`,
        'offline_req',
        Math.max(effectiveTtlSec, effectiveConsumableSec),
        nowMs,
      );
      if (!nonceRecorded) {
        ctx.core.anomalies.observe({
          productId: pre.product.id,
          licenseId: pre.license.id,
          clientIp: request.slsClientIp,
          failedValidation: true,
          replayOrSkewError: true,
          nowMs,
        });
        return reply.code(409).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: 'REPLAY_DETECTED',
            message: 'Offline activation request nonce has already been used',
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: null,
          }),
        );
      }

      // Bind machine seat atomically
      const act = ctx.core.machinesAndLeases.activate({
        licenseId: pre.license.id,
        fingerprint: reqData.fingerprint,
        components: reqData.components,
        machineName: reqData.machineName ?? null,
        platform: reqData.platform ?? null,
        osInfo: reqData.osInfo ?? null,
        clientIp: request.slsClientIp,
        clientVersion: reqData.clientVersion ?? null,
        cores: reqData.cores ?? null,
        memoryBytes: reqData.memoryBytes ?? null,
        diskBytes: reqData.diskBytes ?? null,
        isVm: reqData.isVm,
        sessionType: 'client_http',
        userId: pre.license.userId,
        nowMs,
      });

      if (!act.valid || !act.machine) {
        const ext = formatExternalValidationResponse(
          {
            valid: false,
            code: act.code,
            httpStatus: VALIDATION_HTTP_STATUS[act.code],
            message: act.message,
            product: pre.product,
            policy: pre.policy,
            license: pre.license,
          },
          {
            mode: 'public',
            enumerationProtection: pre.product.enumerationProtection,
          },
        );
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

      const alg = reqData.alg ?? 'aes-256-gcm+ed25519';
      // Strictly exclude `is_secret = 1` runtime variables from unencrypted `base64+ed25519` certs!
      const includeSecrets = alg === 'aes-256-gcm+ed25519';
      const activeEntitlementSlugs = ctx.core.licenses
        .getEffectiveEntitlements(pre.license.id, pre.policy.id, nowMs)
        .filter((e) => e.active)
        .map((e) => e.slug);
      const resolvedVars = ctx.core.variables.resolveForLeaseDetailed({
        productId: pre.product.id,
        policyId: pre.policy.id,
        licenseId: pre.license.id,
        userId: pre.license.userId,
        activeEntitlementSlugs,
        includeSecrets,
      });

      // CRITICAL: pass RAW trimmed fingerprint & canonicalKey so client HKDF matches!
      const cert = ctx.core.licenses.generateOfflineCert(pre.license.id, {
        domain: 'machine',
        alg,
        canonicalLicenseKey: pre.canonicalKey,
        fingerprint: reqData.fingerprint.trim(),
        variables: resolvedVars.variables,
        ttlSeconds: effectiveTtlSec,
        consumableUntilMs,
        nowMs,
      });

      if (includeSecrets && resolvedVars.secretKeys.length > 0) {
        reply.header('Cache-Control', 'no-store');
      }

      ctx.core.auditLogs.append({
        actorType: 'client',
        actorId: pre.license.id,
        action: 'offline_cert.issued',
        resourceType: 'license',
        resourceId: pre.license.id,
        productId: pre.product.id,
        severity: includeSecrets && resolvedVars.secretKeys.length > 0 ? 'high' : 'low',
        clientIp: request.slsClientIp,
        userAgent:
          typeof request.headers['user-agent'] === 'string'
            ? request.headers['user-agent'].slice(0, 256)
            : null,
        metadata: {
          via: 'client_offline_activate',
          domain: 'machine',
          alg,
          kid: cert.kid,
          hasFingerprint: true,
          includeSecrets,
          embeddedSecretCount: resolvedVars.secretKeys.length,
          secretVarKeys: resolvedVars.secretKeys,
          consumableUntil: nowIso(consumableUntilMs),
        },
      });

      return reply.code(200).send(
        clientEnvelope({
          success: true,
          valid: true,
          code: 'VALID',
          message: 'Offline machine certificate issued',
          serverTime: nowMs,
          nonce: replay.responseNonce,
          data: {
            certPem: cert.pem,
            certificate: cert.pem,
            pem: cert.pem,
            domain: 'machine',
            kid: cert.kid,
            consumableUntil: nowIso(consumableUntilMs),
            expiresAt: cert.payload.cert_ttl_expires_at
              ? nowIso(cert.payload.cert_ttl_expires_at)
              : null,
            machine: sanitizeMachineForClient(act.machine),
          },
        }),
      );
    },
  );
}
