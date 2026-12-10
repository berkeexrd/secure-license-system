import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  CoreError,
  formatExternalValidationResponse,
  nowIso,
  VALIDATION_HTTP_STATUS,
} from '@sls/core';
import { z } from 'zod';
import {
  assertApiKeyProductScope,
  checkActiveLeaseMachineStatus,
  verifyServerRpcApiKey,
} from '../../middleware/auth.js';
import {
  clientEnvelope,
  extractRequestReplayMeta,
} from '../../middleware/envelope.js';
import { HttpServerError } from '../../middleware/error-handler.js';
import type { ServerContext } from '../../types.js';
import {
  componentInputSchema,
  enforceOptionalReplayAndSkew,
  optionalTimestampSchema,
  precheckActivationReadOnly,
  sanitizeLicenseForClient,
  sanitizeMachineForClient,
} from '../client/helpers.js';

const rpcValidateSchema = z.object({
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
  clientIp: z.string().max(64).optional().nullable(),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

const rpcActivateSchema = z.object({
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
  clientIp: z.string().max(64).optional().nullable(),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

const rpcDeactivateSchema = z.object({
  leaseToken: z.string().min(16).max(256).optional(),
  product: z.string().trim().min(1).max(128).optional(),
  licenseKey: z.string().trim().min(1).max(128).optional(),
  fingerprint: z.string().trim().min(1).max(512).optional(),
  machineId: z.string().uuid().optional(),
  reason: z.string().max(256).optional(),
  isAdminOverride: z.boolean().optional(),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

const rpcHeartbeatSchema = z.object({
  leaseToken: z.string().min(16).max(256),
  rotateToken: z.boolean().optional(),
  clientVersion: z.string().max(64).optional().nullable(),
  clientIp: z.string().max(64).optional().nullable(),
  seq: z.number().int().min(0).optional(),
  nonce: z.string().max(256).optional(),
  timestamp: optionalTimestampSchema,
});

export function registerServerRpcLicenseRoutes(app: FastifyInstance, ctx: ServerContext): void {
  const routeOpts = { bodyLimit: 65_536, config: { compress: false as const } };

  // 1. POST /api/v1/licenses/validate (scope: licenses:verify)
  app.post(
    '/api/v1/licenses/validate',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const startNs = process.hrtime.bigint();
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const apiKey = verifyServerRpcApiKey(request, ctx, ['licenses:verify']);
      const body = rpcValidateSchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;

      if (replay.nonceInvalid) {
        throw new HttpServerError(
          'MALFORMED_REQUEST',
          'Request nonce must be 16..128 safe ASCII characters',
          400,
        );
      }
      if (replay.timestampInvalid) {
        throw new HttpServerError('MALFORMED_REQUEST', 'Invalid request timestamp', 400);
      }

      const requestedProduct = ctx.core.products.getByIdOrSlug(body.product);
      if (requestedProduct) {
        assertApiKeyProductScope(apiKey, requestedProduct.id);
        request.slsPreferredKid = requestedProduct.signingKid;
      } else if (apiKey.productIds && apiKey.productIds.length > 0) {
        // Product doesn't exist; if API key is scoped, still return 200 NOT_FOUND rather than leaking
        request.slsPreferredKid = null;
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
        clientIp: body.clientIp ?? request.slsClientIp,
        nonce: replay.rawNonce,
        timestampMs: replay.timestampMs,
        nowMs,
      });

      if (res.product) {
        assertApiKeyProductScope(apiKey, res.product.id);
        request.slsPreferredKid = res.product.signingKid;
      }

      const ext = formatExternalValidationResponse(res, {
        mode: 'server_rpc',
        enumerationProtection: 'STANDARD',
      });

      if (res.code === 'RATE_LIMITED' && typeof res.details?.retryAfterMs === 'number') {
        reply.header(
          'Retry-After',
          String(Math.max(1, Math.ceil(res.details.retryAfterMs / 1000))),
        );
      }

      const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
      ctx.metrics.recordValidation(res.code, res.valid, elapsedMs);
      ctx.telemetryBatcher.enqueueValidation({
        productId: res.product?.id ?? null,
        licenseId: res.license?.id ?? null,
        keyPrefix: res.license?.keyPrefix ?? null,
        endpoint: '/api/v1/licenses/validate',
        code: res.code,
        valid: res.valid,
        clientIp: body.clientIp ?? request.slsClientIp,
        fingerprintHash: res.machine?.fingerprintHash ?? null,
        clientVersion: body.clientVersion ?? null,
        latencyMs: Math.round(elapsedMs * 100) / 100,
      });

      return reply.code(ext.httpStatus).send(
        clientEnvelope({
          success: res.valid,
          valid: res.valid,
          code: ext.externalCode,
          message: ext.externalMessage,
          serverTime: nowMs,
          nonce: replay.responseNonce,
          data:
            res.valid && res.license && res.policy
              ? {
                  license: sanitizeLicenseForClient(res.license, res.policy),
                  entitlements: res.entitlements ?? [],
                  machine: res.machine ? sanitizeMachineForClient(res.machine) : null,
                  driftDetected: Boolean(res.driftDetected),
                  epoch: ctx.core.epochs.get(`license:${res.license.id}`),
                }
              : (res.details ?? null),
        }),
      );
    },
  );

  // 2. POST /api/v1/licenses/activate (scope: licenses:verify OR licenses:write)
  app.post(
    '/api/v1/licenses/activate',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const startNs = process.hrtime.bigint();
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const apiKey = verifyServerRpcApiKey(request, ctx, ['licenses:verify', 'licenses:write']);
      const body = rpcActivateSchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;

      const requestedProduct = ctx.core.products.getByIdOrSlug(body.product);
      if (requestedProduct) {
        assertApiKeyProductScope(apiKey, requestedProduct.id);
        request.slsPreferredKid = requestedProduct.signingKid;
      }

      const pre = precheckActivationReadOnly(ctx, {
        productIdOrSlug: body.product,
        licenseKey: body.licenseKey,
        clientIp: body.clientIp ?? request.slsClientIp,
        fingerprint: body.fingerprint ?? null,
        clientVersion: body.clientVersion ?? null,
        binarySha256: body.binarySha256 ?? null,
        isVm: body.isVm,
        conditions: body.conditions,
        requiredEntitlements: body.entitlements,
        nonce: replay.rawNonce,
        nonceInvalid: replay.nonceInvalid,
        timestampMs: replay.timestampMs,
        timestampInvalid: replay.timestampInvalid,
        components: body.components,
        checkActivationMachineGates: true,
        replayScopePrefix: 'rpc_activate',
        nowMs,
      });

      if (!pre.ok) {
        const pr = pre.pipelineResult;
        if (pr.product) assertApiKeyProductScope(apiKey, pr.product.id);
        const ext = formatExternalValidationResponse(pr, {
          mode: 'server_rpc',
          enumerationProtection: 'STANDARD',
        });
        if (pre.retryAfterMs !== undefined) {
          reply.header('Retry-After', String(Math.max(1, Math.ceil(pre.retryAfterMs / 1000))));
        }
        return reply.code(ext.httpStatus).send(
          clientEnvelope({
            success: false,
            valid: false,
            code: ext.externalCode,
            message: ext.externalMessage,
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: pr.details ?? null,
          }),
        );
      }

      assertApiKeyProductScope(apiKey, pre.product.id);
      request.slsPreferredKid = pre.product.signingKid;

      const act = ctx.core.machinesAndLeases.activate({
        licenseId: pre.license.id,
        fingerprint: body.fingerprint!.trim(),
        components: body.components,
        machineName: body.machineName ?? null,
        platform: body.platform ?? null,
        osInfo: body.osInfo ?? null,
        clientIp: body.clientIp ?? request.slsClientIp,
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
          { mode: 'server_rpc', enumerationProtection: 'STANDARD' },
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

      const freshLic = ctx.core.licenses.getById(pre.license.id) ?? pre.license;

      return reply.code(200).send(
        clientEnvelope({
          success: true,
          valid: true,
          code: 'VALID',
          message: act.message,
          serverTime: nowMs,
          nonce: replay.responseNonce,
          data: {
            leaseToken: act.leaseToken,
            leaseId: act.lease.id,
            expiresAt: act.lease.expiresAt,
            machine: sanitizeMachineForClient(act.machine),
            license: sanitizeLicenseForClient(freshLic, pre.policy),
            entitlements: act.entitlements ?? [],
            variables: act.variables ?? {},
            overage: Boolean(act.overage),
            driftDetected: Boolean(act.driftDetected),
            epoch: act.epoch ?? ctx.core.epochs.get(`license:${pre.license.id}`),
          },
        }),
      );
    },
  );

  // 3. POST /api/v1/licenses/deactivate (scope: licenses:verify OR licenses:write)
  app.post(
    '/api/v1/licenses/deactivate',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const apiKey = verifyServerRpcApiKey(request, ctx, ['licenses:verify', 'licenses:write']);
      const body = rpcDeactivateSchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;

      if (!body.leaseToken && !(body.product && body.licenseKey && (body.fingerprint || body.machineId))) {
        throw new HttpServerError(
          'MALFORMED_REQUEST',
          'Provide either leaseToken OR product + licenseKey + (fingerprint or machineId)',
          400,
        );
      }

      const canAdminOverride =
        Boolean(body.isAdminOverride) &&
        (apiKey.scopes.includes('admin:full') ||
          apiKey.scopes.includes('*') ||
          apiKey.scopes.includes('licenses:write'));

      if (body.leaseToken) {
        const replayErr = enforceOptionalReplayAndSkew(
          ctx,
          'rpc:deactivate',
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

        const lease = ctx.core.machinesAndLeases.getLeaseByToken(body.leaseToken);
        if (!lease) {
          return reply.code(200).send(
            clientEnvelope({
              success: false,
              valid: false,
              code: 'NOT_FOUND',
              message: 'Lease token not found',
              serverTime: nowMs,
              nonce: replay.responseNonce,
              data: null,
            }),
          );
        }
        assertApiKeyProductScope(apiKey, lease.productId);
        const prod = ctx.core.products.getById(lease.productId);
        request.slsPreferredKid = prod?.signingKid ?? null;

        try {
          const res = ctx.core.machinesAndLeases.deactivate({
            leaseToken: body.leaseToken,
            machineId: body.machineId,
            fingerprint: body.fingerprint,
            clientIp: request.slsClientIp,
            isSelfService: !canAdminOverride,
            isAdminOverride: canAdminOverride,
            reason: body.reason,
            actorId: apiKey.id,
            nowMs,
          });
          return reply.code(200).send(
            clientEnvelope({
              success: true,
              valid: true,
              code: 'VALID',
              message: res.deactivated ? 'Machine deactivated' : 'Machine already deactivated',
              serverTime: nowMs,
              nonce: replay.responseNonce,
              data: res,
            }),
          );
        } catch (err) {
          if (err instanceof CoreError) {
            return reply.code(200).send(
              clientEnvelope({
                success: false,
                valid: false,
                code: err.code,
                message: err.message,
                serverTime: nowMs,
                nonce: replay.responseNonce,
                data: err.details ?? null,
              }),
            );
          }
          throw err;
        }
      }

      const requestedProduct = ctx.core.products.getByIdOrSlug(body.product!);
      if (requestedProduct) {
        assertApiKeyProductScope(apiKey, requestedProduct.id);
        request.slsPreferredKid = requestedProduct.signingKid;
      }

      const pre = precheckActivationReadOnly(ctx, {
        productIdOrSlug: body.product!,
        licenseKey: body.licenseKey!,
        clientIp: request.slsClientIp,
        fingerprint: body.fingerprint ?? null,
        nonce: replay.rawNonce,
        nonceInvalid: replay.nonceInvalid,
        timestampMs: replay.timestampMs,
        timestampInvalid: replay.timestampInvalid,
        skipVersionAndBinaryGate: true,
        replayScopePrefix: 'rpc_deactivate',
        nowMs,
      });

      if (!pre.ok) {
        if (pre.retryAfterMs !== undefined) {
          reply.header('Retry-After', String(Math.max(1, Math.ceil(pre.retryAfterMs / 1000))));
        }
        const ext = formatExternalValidationResponse(pre.pipelineResult, {
          mode: 'server_rpc',
          enumerationProtection: 'STANDARD',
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

      assertApiKeyProductScope(apiKey, pre.product.id);
      request.slsPreferredKid = pre.product.signingKid;

      try {
        const res = ctx.core.machinesAndLeases.deactivate({
          licenseId: pre.license.id,
          machineId: body.machineId,
          fingerprint: body.fingerprint,
          clientIp: request.slsClientIp,
          isSelfService: !canAdminOverride,
          isAdminOverride: canAdminOverride,
          reason: body.reason,
          actorId: apiKey.id,
          nowMs,
        });
        return reply.code(200).send(
          clientEnvelope({
            success: true,
            valid: true,
            code: 'VALID',
            message: res.deactivated ? 'Machine deactivated' : 'Machine already deactivated',
            serverTime: nowMs,
            nonce: replay.responseNonce,
            data: res,
          }),
        );
      } catch (err) {
        if (err instanceof CoreError) {
          return reply.code(200).send(
            clientEnvelope({
              success: false,
              valid: false,
              code: err.code,
              message: err.message,
              serverTime: nowMs,
              nonce: replay.responseNonce,
              data: err.details ?? null,
            }),
          );
        }
        throw err;
      }
    },
  );

  // 4. POST /api/v1/licenses/heartbeat (scope: licenses:verify)
  app.post(
    '/api/v1/licenses/heartbeat',
    routeOpts,
    async (request: FastifyRequest, reply: FastifyReply) => {
      const nowMs = Date.now();
      request.slsServerTimeMs = nowMs;

      const apiKey = verifyServerRpcApiKey(request, ctx, ['licenses:verify']);
      const body = rpcHeartbeatSchema.parse(request.body ?? {});
      const replay = extractRequestReplayMeta(request, body as unknown as Record<string, unknown>);
      request.slsResponseNonce = replay.responseNonce;

      const replayErr = enforceOptionalReplayAndSkew(
        ctx,
        'rpc:heartbeat',
        replay,
        body.clientIp ?? request.slsClientIp,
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
        assertApiKeyProductScope(apiKey, existingLease.productId);
        const prod = ctx.core.products.getById(existingLease.productId);
        request.slsPreferredKid = prod?.signingKid ?? null;
        const machCheck = checkActiveLeaseMachineStatus(ctx.core, existingLease, nowMs);
        if (!machCheck.ok) {
          return reply.code(200).send(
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
      }

      const hb = ctx.core.machinesAndLeases.heartbeat({
        leaseToken: body.leaseToken,
        rotateToken: body.rotateToken,
        clientIp: body.clientIp ?? request.slsClientIp,
        clientVersion: body.clientVersion ?? null,
        seq: body.seq,
        nowMs,
      });

      if (!hb.valid || !hb.lease) {
        return reply.code(200).send(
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

      ctx.core.bus.emit({
        type: 'VALIDATION_EVENT',
        summary: {
          endpoint: '/api/v1/licenses/heartbeat',
          productId: hb.lease.productId,
          licenseId: hb.lease.licenseId,
          code: 'VALID',
          valid: true,
        },
        at: nowIso(nowMs),
      });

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
}
