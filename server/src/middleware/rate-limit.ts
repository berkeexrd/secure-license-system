import type { FastifyReply } from 'fastify';
import type { CoreContext } from '@sls/core';
import type { ServerConfig } from '../config.js';
import type { ServerMetrics } from '../metrics.js';
import type { RateLimitCheckOutcome, ServerRateLimiters } from '../types.js';

/**
 * Creates server-layer rate limiters using strictly distinct key prefixes
 * (`http:global:ip:`, `http:auth:ip:`, `http:scoped:`) so they NEVER double-consume
 * `ValidationPipelineService`'s `validate:ip:` or `validate:lic:` buckets.
 */
export function createServerRateLimiters(
  core: CoreContext,
  config: ServerConfig,
  metrics: ServerMetrics,
): ServerRateLimiters {
  const disabledOutcome = (limit: number, nowMs: number): RateLimitCheckOutcome => ({
    allowed: true,
    remaining: limit,
    limit,
    retryAfterMs: 0,
    resetAtMs: nowMs + 60_000,
  });

  const consume = (
    key: string,
    limit: number,
    windowMs: number,
    nowMs: number,
  ): RateLimitCheckOutcome => {
    if (!config.rateLimitEnabled) {
      return disabledOutcome(limit, nowMs);
    }
    const res = core.rateLimiter.consume(key, limit, windowMs, 1, nowMs);
    if (!res.allowed) {
      metrics.recordRateLimitHit();
    }
    return {
      allowed: res.allowed,
      remaining: res.remaining,
      limit: res.limit,
      retryAfterMs: res.retryAfterMs,
      resetAtMs: res.resetAtMs,
    };
  };

  return {
    consumeGlobalIp(ip: string, nowMs: number = Date.now()): RateLimitCheckOutcome {
      return consume(`http:global:ip:${ip}`, config.rateLimitGlobalRpm, 60_000, nowMs);
    },
    consumeAuthIp(ip: string, nowMs: number = Date.now()): RateLimitCheckOutcome {
      return consume(`http:auth:ip:${ip}`, config.rateLimitAuthRpm, 60_000, nowMs);
    },
    consumeScoped(
      key: string,
      limit: number,
      windowMs = 60_000,
      nowMs: number = Date.now(),
    ): RateLimitCheckOutcome {
      return consume(`http:scoped:${key}`, limit, windowMs, nowMs);
    },
  };
}

export function applyRateLimitHeaders(
  reply: FastifyReply,
  outcome: RateLimitCheckOutcome,
): void {
  reply.header('X-RateLimit-Limit', String(outcome.limit));
  reply.header('X-RateLimit-Remaining', String(Math.max(0, outcome.remaining)));
  reply.header('X-RateLimit-Reset', String(Math.ceil(outcome.resetAtMs / 1000)));
  if (!outcome.allowed) {
    const retryAfterSec = Math.max(1, Math.ceil(outcome.retryAfterMs / 1000));
    reply.header('Retry-After', String(retryAfterSec));
  }
}
