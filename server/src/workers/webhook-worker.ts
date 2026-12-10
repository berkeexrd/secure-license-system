import {
  addSecondsIso,
  type CoreContext,
  CoreError,
  type Logger,
  nowIso,
  randomHex,
  runImmediateTransaction,
  signStandardWebhook,
  type WebhookDeliveryRecord,
} from '@sls/core';
import type { ServerConfig } from '../config.js';
import type { ServerMetrics } from '../metrics.js';
import { HttpServerError } from '../middleware/error-handler.js';
import type {
  WebhookProxyExecutionInput,
  WebhookProxyExecutionResult,
  WebhookWorkerHandle,
} from '../types.js';
import { ssrfPinnedRequest } from './ssrf-http-client.js';

const RESERVED_WEBHOOK_HEADERS = new Set([
  'host',
  'content-length',
  'transfer-encoding',
  'connection',
  'keep-alive',
  'upgrade',
  'te',
  'trailer',
  'proxy-connection',
  'webhook-id',
  'webhook-timestamp',
  'webhook-signature',
  'x-sls-ed25519-signature',
  'content-type',
]);

// RFC 9110 §5.6.2 token characters (lowercased) & §5.5 printable ASCII + HTAB field value
const RFC9110_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9a-z]+$/;
const RFC9110_HEADER_VALUE_RE = /^[\t\x20-\x7e]*$/;

export class WebhookDeliveryWorker implements WebhookWorkerHandle {
  private readonly core: CoreContext;
  private readonly config: ServerConfig;
  private readonly logger: Logger;
  private readonly metrics: ServerMetrics;
  private timer: NodeJS.Timeout | null = null;
  private processing = false;
  private stopped = false;
  private activeCyclePromise: Promise<{ claimed: number; delivered: number; failed: number }> | null =
    null;

  constructor(deps: {
    core: CoreContext;
    config: ServerConfig;
    logger: Logger;
    metrics: ServerMetrics;
  }) {
    this.core = deps.core;
    this.config = deps.config;
    this.logger = deps.logger;
    this.metrics = deps.metrics;
  }

  start(): void {
    this.stopped = false;
    if (this.timer || this.config.webhookWorkerIntervalMs <= 0) return;
    this.timer = setInterval(() => {
      if (this.processing || this.stopped) return;
      void this.processDueOnce().catch((err) => {
        this.logger.warn({ err }, 'Webhook worker cycle failed');
      });
    }, this.config.webhookWorkerIntervalMs);
    this.timer.unref();
  }

  async stop(): Promise<void> {
    this.stopped = true;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    if (this.activeCyclePromise) {
      try {
        await this.activeCyclePromise;
      } catch {
        // ignore in-flight cycle error on shutdown
      }
    }
  }

  private buildSignedHeaders(opts: {
    webhookId: string;
    messageId: string;
    rawBody: string;
    nowMs: number;
  }): Record<string, string> {
    const timestampSec = Math.floor(opts.nowMs / 1000);
    const secrets = this.core.webhooks.getDecryptedSigningSecrets(opts.webhookId, opts.nowMs);
    const customHeaders = this.core.webhooks.getDecryptedHeaders(opts.webhookId);

    const stdHeaders = signStandardWebhook({
      messageId: opts.messageId,
      timestampSec,
      rawBody: opts.rawBody,
      secret: secrets.current,
      previousSecret: secrets.previous ?? null,
    });

    // Optional asymmetric Ed25519 signature over `${messageId}.${timestampSec}.${rawBody}`
    const edInput = Buffer.from(`${opts.messageId}.${timestampSec}.${opts.rawBody}`, 'utf8');
    const edSig = this.core.signingKeys.signBuffer(edInput);

    const normalizedCustom: Record<string, string> = {};
    for (const [k, v] of Object.entries(customHeaders)) {
      if (typeof v !== 'string') continue;
      const lower = k.trim().toLowerCase();
      if (!RFC9110_HEADER_NAME_RE.test(lower) || !RFC9110_HEADER_VALUE_RE.test(v)) continue;
      if (RESERVED_WEBHOOK_HEADERS.has(lower)) continue;
      normalizedCustom[lower] = v;
    }

    return {
      ...normalizedCustom,
      'content-type': 'application/json; charset=utf-8',
      'webhook-id': stdHeaders['webhook-id'],
      'webhook-timestamp': stdHeaders['webhook-timestamp'],
      'webhook-signature': stdHeaders['webhook-signature'],
      'x-sls-ed25519-signature': `keyid="${edSig.kid}", signature="${edSig.signatureB64}"`,
    };
  }

  private async deliverClaimed(
    delivery: WebhookDeliveryRecord,
    nowMs: number,
  ): Promise<{
    delivered: boolean;
    httpStatus: number | null;
    errorMessage: string | null;
    latencyMs: number;
  }> {
    const hook = this.core.webhooks.getById(delivery.webhookId);
    if (!hook || !hook.isActive) {
      this.core.webhooks.recordDeliveryOutcome(delivery.id, {
        success: false,
        httpStatus: null,
        latencyMs: 0,
        errorMessage: 'Webhook is inactive or deleted',
        terminal: true,
        skipFailureCount: true,
        nowMs,
      });
      this.metrics.recordWebhookOutcome('failed');
      return {
        delivered: false,
        httpStatus: null,
        errorMessage: 'Webhook is inactive or deleted',
        latencyMs: 0,
      };
    }

    const headers = this.buildSignedHeaders({
      webhookId: hook.id,
      messageId: delivery.messageId,
      rawBody: delivery.payloadJson,
      nowMs,
    });

    const startMs = Date.now();
    try {
      const resp = await ssrfPinnedRequest({
        url: hook.url,
        method: 'POST',
        headers,
        body: delivery.payloadJson,
        timeoutMs: this.config.webhookTimeoutMs,
        maxResponseBytes: this.config.webhookMaxResponseBytes,
        nodeEnv: this.config.nodeEnv,
        allowTestLoopbackPort: this.config.webhookTestAllowPort ?? null,
      });

      const is2xx = resp.statusCode >= 200 && resp.statusCode < 300;
      this.core.webhooks.recordDeliveryOutcome(delivery.id, {
        success: is2xx,
        httpStatus: resp.statusCode,
        latencyMs: resp.latencyMs,
        errorMessage: is2xx ? null : `Target returned HTTP ${resp.statusCode}`,
        responseSnippet: resp.body.slice(0, 1024),
        nowMs: Date.now(),
      });
      this.metrics.recordWebhookOutcome(is2xx ? 'delivered' : 'failed');
      return {
        delivered: is2xx,
        httpStatus: resp.statusCode,
        errorMessage: is2xx ? null : `Target returned HTTP ${resp.statusCode}`,
        latencyMs: resp.latencyMs,
      };
    } catch (err) {
      const latencyMs = Math.max(0, Date.now() - startMs);
      const isSsrf = err instanceof CoreError && err.code === 'SSRF_BLOCKED';
      const errMsg = err instanceof Error ? err.message : 'Webhook delivery failed';

      this.core.webhooks.recordDeliveryOutcome(delivery.id, {
        success: false,
        httpStatus: null,
        latencyMs,
        errorMessage: errMsg.slice(0, 512),
        nowMs: Date.now(),
      });
      this.metrics.recordWebhookOutcome(isSsrf ? 'ssrf_blocked' : 'failed');
      return {
        delivered: false,
        httpStatus: null,
        errorMessage: errMsg,
        latencyMs,
      };
    }
  }

  async processDueOnce(
    nowMs: number = Date.now(),
  ): Promise<{ claimed: number; delivered: number; failed: number }> {
    if (this.processing) {
      return { claimed: 0, delivered: 0, failed: 0 };
    }
    this.processing = true;
    const run = (async () => {
      try {
        const due = this.core.webhooks.claimDueDeliveries(20, nowMs);
        if (due.length === 0) {
          return { claimed: 0, delivered: 0, failed: 0 };
        }

        let delivered = 0;
        let failed = 0;
        const concurrency = 5;
        for (let i = 0; i < due.length; i += concurrency) {
          const slice = due.slice(i, i + concurrency);
          const results = await Promise.all(slice.map((d) => this.deliverClaimed(d, nowMs)));
          for (const r of results) {
            if (r.delivered) delivered++;
            else failed++;
          }
        }
        return { claimed: due.length, delivered, failed };
      } finally {
        this.processing = false;
        this.activeCyclePromise = null;
      }
    })();
    this.activeCyclePromise = run;
    return run;
  }

  async deliverDeliveryNow(
    deliveryId: string,
    nowMs: number = Date.now(),
  ): Promise<{
    delivered: boolean;
    httpStatus: number | null;
    errorMessage: string | null;
    latencyMs: number;
  }> {
    // Atomically increment attempt and place an in-flight `next_retry_at` hold so background
    // `claimDueDeliveries()` cannot double-deliver while this manual send is executing.
    const holdUntil = addSecondsIso(nowMs, 60);
    const now = nowIso(nowMs);
    runImmediateTransaction(this.core.db, () => {
      const info = this.core.db
        .prepare(
          `UPDATE webhook_deliveries
           SET attempt = attempt + 1, next_retry_at = ?, updated_at = ?
           WHERE id = ?`,
        )
        .run(holdUntil, now, deliveryId);
      if (info.changes !== 1) {
        throw new CoreError('NOT_FOUND', `Webhook delivery "${deliveryId}" not found`, 404);
      }
    });
    const refreshed = this.core.webhooks.getDeliveryById(deliveryId)!;
    return this.deliverClaimed(refreshed, nowMs);
  }

  async executeClientProxy(
    input: WebhookProxyExecutionInput,
  ): Promise<WebhookProxyExecutionResult> {
    const hook = this.core.webhooks.getById(input.webhookId);
    if (!hook || !hook.isActive) {
      throw new CoreError('NOT_FOUND', 'Proxy webhook not found or inactive', 404);
    }
    if (hook.mode !== 'client_proxy') {
      throw new CoreError(
        'FORBIDDEN',
        'Requested webhook is not configured for client_proxy mode',
        403,
      );
    }
    if (hook.productId !== null && hook.productId !== input.productId) {
      throw new CoreError('FORBIDDEN', 'Proxy webhook is not scoped to this product', 403);
    }

    const nowMs = Date.now();
    const messageId = `msg_${randomHex(12)}`;
    const rawBody = JSON.stringify({
      type: 'client.proxy',
      timestamp: new Date(nowMs).toISOString(),
      productId: input.productId,
      licenseId: input.licenseId,
      leaseId: input.leaseId,
      payload: input.payload,
    });

    const headers = this.buildSignedHeaders({
      webhookId: hook.id,
      messageId,
      rawBody,
      nowMs,
    });

    let resp;
    try {
      resp = await ssrfPinnedRequest({
        url: hook.url,
        method: 'POST',
        headers,
        body: rawBody,
        timeoutMs: this.config.webhookTimeoutMs,
        maxResponseBytes: this.config.webhookMaxResponseBytes,
        nodeEnv: this.config.nodeEnv,
        allowTestLoopbackPort: this.config.webhookTestAllowPort ?? null,
      });
    } catch (err) {
      if (err instanceof CoreError && err.code === 'SSRF_BLOCKED') {
        this.metrics.recordWebhookOutcome('ssrf_blocked');
        throw err;
      }
      this.metrics.recordWebhookOutcome('failed');
      if (err instanceof HttpServerError && err.code === 'WEBHOOK_TIMEOUT') {
        throw new HttpServerError('WEBHOOK_TIMEOUT', 'Upstream request timed out', 504);
      }
      this.logger.warn(
        { err, webhookId: hook.id, productId: input.productId },
        'Client proxy webhook upstream network failure',
      );
      throw new HttpServerError('WEBHOOK_NETWORK_ERROR', 'Proxy target unreachable', 502);
    }

    this.core.db
      .prepare('UPDATE webhooks SET last_status_code = ?, last_triggered_at = ? WHERE id = ?')
      .run(resp.statusCode, new Date(nowMs).toISOString(), hook.id);

    this.metrics.recordWebhookOutcome(
      resp.statusCode >= 200 && resp.statusCode < 300 ? 'delivered' : 'failed',
    );

    return {
      statusCode: resp.statusCode,
      headers: resp.headers,
      body: resp.body,
      latencyMs: resp.latencyMs,
    };
  }
}
