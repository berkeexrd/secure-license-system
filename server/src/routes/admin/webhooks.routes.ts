import type { FastifyInstance } from 'fastify';
import { CoreError } from '@sls/core';
import { z } from 'zod';
import { okEnvelope } from '../../middleware/envelope.js';
import type { ServerContext } from '../../types.js';
import { adminOkEnvelope, normalizeAdminInput } from './compat.js';
import {
  ADMINS,
  ADMINS_AND_AUDITOR,
  appendAdminAudit,
  assertApiKeyProductAccess,
  assertNonEmptyPatch,
  idParamSchema,
  optionalBoolQuerySchema,
  resolveScopedProductFilter,
  setNoStoreHeaders,
  strictPaginationQuerySchema,
} from './helpers.js';
import { listScopedWebhooks } from './scoped-queries.js';

const WEBHOOK_MODES = ['outbound_event', 'client_proxy'] as const;
const DELIVERY_STATUSES = ['pending', 'delivered', 'retrying', 'dead_letter', 'failed'] as const;

const listWebhooksQuerySchema = strictPaginationQuerySchema.extend({
  productId: z.string().trim().min(1).max(128).optional(),
  mode: z.enum(WEBHOOK_MODES).optional(),
  isActive: optionalBoolQuerySchema,
});

const createWebhookBodySchema = z
  .object({
    productId: z.string().trim().min(1).max(128).nullable().optional(),
    name: z.string().trim().min(1).max(128),
    mode: z.enum(WEBHOOK_MODES).optional(),
    url: z.string().trim().min(1).max(2048),
    secret: z.string().trim().min(1).max(512).optional(),
    events: z.array(z.string().trim().min(1).max(128)).max(100).optional(),
    headers: z.record(z.string().max(1024)).optional(),
    isActive: z.boolean().optional(),
  })
  .superRefine((data, ctx) => {
    const mode = data.mode ?? 'outbound_event';
    const events = data.events ?? [];
    if (mode === 'outbound_event' && events.length === 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['events'],
        message: 'Outbound event webhooks require at least one event',
      });
    }
  });

const updateWebhookBodySchema = z.object({
  name: z.string().trim().min(1).max(128).optional(),
  url: z.string().trim().min(1).max(2048).optional(),
  events: z.array(z.string().trim().min(1).max(128)).max(100).optional(),
  headers: z.record(z.string().max(1024)).nullable().optional(),
  isActive: z.boolean().optional(),
});

const rotateSecretBodySchema = z.object({
  overlapSeconds: z.number().int().min(60).max(86_400 * 90).optional(),
});

const testWebhookBodySchema = z.object({
  eventType: z.string().trim().min(1).max(128).optional(),
  payload: z.record(z.unknown()).optional(),
});

const listDeliveriesQuerySchema = strictPaginationQuerySchema.extend({
  status: z.enum(DELIVERY_STATUSES).optional(),
});

const deliveryIdParamSchema = z.object({
  deliveryId: z.string().trim().min(1).max(128),
});

export async function registerAdminWebhookRoutes(
  app: FastifyInstance,
  ctx: ServerContext,
): Promise<void> {
  app.get('/api/v1/admin/webhooks', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS_AND_AUDITOR,
      requiredScope: 'webhooks:read',
    });
    const query = listWebhooksQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const scoped = resolveScopedProductFilter(principal, query.productId);

    if (scoped.allowedProductIds) {
      const scopedResult = listScopedWebhooks(ctx, scoped.allowedProductIds, {
        mode: query.mode,
        isActive: query.isActive,
        sort: query.sort,
        order: query.order,
        page: query.page,
        limit: query.limit,
      });
      return reply.code(200).send(adminOkEnvelope(scopedResult.items, scopedResult.meta));
    }

    const result = ctx.core.webhooks.list({
      productId: scoped.productId,
      mode: query.mode,
      isActive: query.isActive,
      sort: query.sort,
      order: query.order,
      page: query.page,
      limit: query.limit,
    });
    return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
  });

  app.post('/api/v1/admin/webhooks', async (request, reply) => {
    setNoStoreHeaders(reply);
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'webhooks:write',
    });
    const body = createWebhookBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const productId = body.productId ?? null;
    assertApiKeyProductAccess(principal, productId);

    if (productId !== null) {
      const product = ctx.core.products.getById(productId);
      if (!product) {
        throw new CoreError('NOT_FOUND', `Product "${productId}" not found`, 404);
      }
    }

    const { webhook, plaintextSecret } = ctx.core.webhooks.create({
      ...body,
      events: body.events ?? [],
      productId,
      actorId: principal.actorId,
    });

    return reply.code(201).send(
      adminOkEnvelope({
        ...webhook,
        webhook,
        secret: plaintextSecret,
      }),
    );
  });

  app.get('/api/v1/admin/webhooks/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS_AND_AUDITOR,
      requiredScope: 'webhooks:read',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const webhook = ctx.core.webhooks.getById(id);
    if (!webhook) {
      throw new CoreError('NOT_FOUND', `Webhook "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, webhook.productId);

    return reply.code(200).send(adminOkEnvelope(webhook));
  });

  app.patch('/api/v1/admin/webhooks/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'webhooks:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.webhooks.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Webhook "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    const body = updateWebhookBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    assertNonEmptyPatch(body);

    if (
      existing.mode === 'outbound_event' &&
      body.events !== undefined &&
      body.events.length === 0
    ) {
      throw new CoreError(
        'VALIDATION_ERROR',
        'Outbound event webhooks require at least one subscribed event',
        400,
      );
    }

    const updated = ctx.core.webhooks.update(id, body, principal.actorId);
    return reply.code(200).send(adminOkEnvelope(updated));
  });

  app.delete('/api/v1/admin/webhooks/:id', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'webhooks:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.webhooks.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Webhook "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    ctx.core.webhooks.delete(id, principal.actorId);
    return reply.code(200).send(okEnvelope({ deleted: true, id }));
  });

  app.post('/api/v1/admin/webhooks/:id/rotate-secret', async (request, reply) => {
    setNoStoreHeaders(reply);
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'webhooks:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.webhooks.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Webhook "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    const body = rotateSecretBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const rotated = ctx.core.webhooks.rotateSecret(id, body.overlapSeconds, principal.actorId);
    return reply.code(200).send(
      adminOkEnvelope({
        ...rotated.webhook,
        webhook: rotated.webhook,
        secret: rotated.plaintextSecret,
        rotateUntil: rotated.rotateUntil,
      }),
    );
  });

  app.post('/api/v1/admin/webhooks/:id/test', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'webhooks:write',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.webhooks.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Webhook "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    const body = testWebhookBodySchema.parse(normalizeAdminInput(request.body ?? {}));
    const eventType = body.eventType ?? 'webhook.test';
    const payload = body.payload ?? {
      test: true,
      webhookId: id,
      triggeredBy: principal.actorId,
    };

    const queued = ctx.core.webhooks.enqueueForWebhook(id, eventType, payload);
    const result = await ctx.webhookWorker.deliverDeliveryNow(queued.id);
    const delivery = ctx.core.webhooks.getDeliveryById(queued.id) ?? queued;

    appendAdminAudit(ctx, request, principal, {
      action: 'webhook.tested',
      resourceType: 'webhook',
      resourceId: id,
      productId: existing.productId,
      severity: 'low',
      metadata: {
        deliveryId: queued.id,
        delivered: result.delivered,
        httpStatus: result.httpStatus,
      },
    });

    return reply.code(200).send(adminOkEnvelope({ delivery, result }));
  });

  app.get('/api/v1/admin/webhooks/:id/deliveries', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS_AND_AUDITOR,
      requiredScope: 'webhooks:read',
    });
    const { id } = idParamSchema.parse(request.params ?? {});
    const existing = ctx.core.webhooks.getById(id);
    if (!existing) {
      throw new CoreError('NOT_FOUND', `Webhook "${id}" not found`, 404);
    }
    assertApiKeyProductAccess(principal, existing.productId);

    const query = listDeliveriesQuerySchema.parse(normalizeAdminInput(request.query ?? {}));
    const result = ctx.core.webhooks.listDeliveries(id, {
      status: query.status,
      sort: query.sort,
      order: query.order,
      page: query.page,
      limit: query.limit,
    });
    return reply.code(200).send(adminOkEnvelope(result.items, result.meta));
  });

  app.post('/api/v1/admin/webhook-deliveries/:deliveryId/replay', async (request, reply) => {
    const principal = ctx.auth.authenticateAdminRequest(request, {
      requiredRoles: ADMINS,
      requiredScope: 'webhooks:write',
    });
    const { deliveryId } = deliveryIdParamSchema.parse(request.params ?? {});

    const existingDelivery = ctx.core.webhooks.getDeliveryById(deliveryId);
    if (!existingDelivery) {
      throw new CoreError('NOT_FOUND', `Webhook delivery "${deliveryId}" not found`, 404);
    }
    const parentWebhook = ctx.core.webhooks.getById(existingDelivery.webhookId);
    assertApiKeyProductAccess(principal, parentWebhook?.productId ?? null);

    ctx.core.webhooks.replayDelivery(deliveryId, principal.actorId);
    const result = await ctx.webhookWorker.deliverDeliveryNow(deliveryId);
    const delivery = ctx.core.webhooks.getDeliveryById(deliveryId) ?? existingDelivery;

    return reply.code(200).send(adminOkEnvelope({ delivery, result }));
  });
}
