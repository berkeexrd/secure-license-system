import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { normalizeIp, signHttpResponse } from '@sls/core';
import type { ServerContext } from '../types.js';
import {
  isNoCompressPath,
  isSignedApiPath,
  sanitizeResponseNonce,
} from './envelope.js';

declare module 'fastify' {
  interface FastifyRequest {
    slsStartNs: bigint;
    slsResponseNonce: string;
    slsPreferredKid: string | null;
    slsServerTimeMs: number | null;
    slsSkipSigning: boolean;
    slsClientIp: string;
  }
}

function isReadableStreamLike(payload: unknown): boolean {
  return (
    typeof payload === 'object' &&
    payload !== null &&
    !Buffer.isBuffer(payload) &&
    !(payload instanceof Uint8Array) &&
    typeof (payload as { pipe?: unknown }).pipe === 'function'
  );
}

function sanitizeHostHeader(rawHost: string | string[] | undefined, fallback: string): string {
  const candidate = Array.isArray(rawHost) ? rawHost[0] : rawHost;
  if (typeof candidate !== 'string') return fallback;
  const firstHop = candidate.split(',')[0]?.trim() ?? '';
  if (firstHop.length === 0) return fallback;
  for (let i = 0; i < firstHop.length; i++) {
    const ch = firstHop.charCodeAt(i);
    if (ch <= 0x20 || ch >= 0x7f) return fallback;
  }
  return firstHop;
}

export function registerSigningAndTimingHooks(
  app: FastifyInstance,
  ctx: ServerContext,
): void {
  app.decorateRequest('slsStartNs', 0n);
  app.decorateRequest('slsResponseNonce', 'none');
  app.decorateRequest('slsPreferredKid', null);
  app.decorateRequest('slsServerTimeMs', null);
  app.decorateRequest('slsSkipSigning', false);
  app.decorateRequest('slsClientIp', '127.0.0.1');

  app.addHook('onRequest', async (request: FastifyRequest) => {
    request.slsStartNs = process.hrtime.bigint();
    request.slsClientIp = normalizeIp(request.ip)?.canonical ?? request.ip ?? '127.0.0.1';
    request.slsPreferredKid = null;
    request.slsServerTimeMs = null;
    request.slsSkipSigning = false;

    const headerNonce = request.headers['x-request-nonce'];
    request.slsResponseNonce = sanitizeResponseNonce(
      Array.isArray(headerNonce) ? headerNonce[0] : headerNonce,
    );

    // Guarantee exact raw wire bytes on signed endpoints, binary downloads, and SSE streams:
    // stripping `accept-encoding` ensures @fastify/compress never alters bytes post-Digest.
    if (isNoCompressPath(request.url)) {
      delete request.headers['accept-encoding'];
    }
  });

  app.addHook('preHandler', async (request: FastifyRequest) => {
    if (!isSignedApiPath(request.url)) return;
    if (
      request.slsResponseNonce === 'none' &&
      request.body !== null &&
      typeof request.body === 'object' &&
      !Array.isArray(request.body)
    ) {
      const bodyNonce = (request.body as Record<string, unknown>).nonce;
      request.slsResponseNonce = sanitizeResponseNonce(bodyNonce);
    }
  });

  app.addHook(
    'onSend',
    async (request: FastifyRequest, reply: FastifyReply, payload: unknown) => {
      const startNs = request.slsStartNs || process.hrtime.bigint();
      const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
      reply.header('X-Response-Time', `${elapsedMs.toFixed(2)}ms`);

      if (!isSignedApiPath(request.url) || request.slsSkipSigning) {
        return payload;
      }

      if (isReadableStreamLike(payload)) {
        return payload;
      }

      let rawBody: Buffer;
      if (Buffer.isBuffer(payload)) {
        rawBody = payload;
      } else if (payload instanceof Uint8Array) {
        rawBody = Buffer.from(payload);
      } else if (typeof payload === 'string') {
        rawBody = Buffer.from(payload, 'utf8');
      } else if (payload === null || payload === undefined) {
        rawBody = Buffer.alloc(0);
      } else {
        rawBody = Buffer.from(JSON.stringify(payload), 'utf8');
      }

      const serverTimeMs = request.slsServerTimeMs ?? Date.now();
      const dateHeader = new Date(serverTimeMs).toUTCString();
      const fallbackHost = `${ctx.config.httpHost}:${ctx.config.httpPort}`;
      const rawHostCandidate = ctx.config.trustProxy
        ? (request.headers['x-forwarded-host'] || request.host || request.headers.host)
        : request.headers.host;
      const hostHeader = sanitizeHostHeader(
        rawHostCandidate,
        sanitizeHostHeader(request.headers.host, fallbackHost),
      );
      const safeNonce = sanitizeResponseNonce(request.slsResponseNonce);
      const acceptSig = request.headers['accept-signature'];
      const includeRfc9421 =
        (typeof acceptSig === 'string' && acceptSig.trim().length > 0) ||
        (Array.isArray(acceptSig) && acceptSig.some((v) => v.trim().length > 0));

      const signingKey = ctx.core.signingKeys.getActiveSigningKey(request.slsPreferredKid);
      const signedHeaders = signHttpResponse(
        {
          method: request.method,
          url: request.url,
          host: hostHeader,
          statusCode: reply.statusCode,
          date: dateHeader,
          serverTimeMs,
          responseNonce: safeNonce,
          rawBody,
        },
        signingKey,
        { includeRfc9421 },
      );

      reply.header('Date', signedHeaders.date);
      reply.header('X-Server-Time', signedHeaders['x-server-time']);
      reply.header('X-Response-Nonce', signedHeaders['x-response-nonce']);
      reply.header('Digest', signedHeaders.digest);
      reply.header('X-License-Signature', signedHeaders['x-license-signature']);

      if (signedHeaders['content-digest']) {
        reply.header('Content-Digest', signedHeaders['content-digest']);
      }
      if (signedHeaders['signature-input']) {
        reply.header('Signature-Input', signedHeaders['signature-input']);
      }
      if (signedHeaders.signature) {
        reply.header('Signature', signedHeaders.signature);
      }

      return rawBody;
    },
  );

  app.addHook('onResponse', async (request: FastifyRequest, reply: FastifyReply) => {
    const startNs = request.slsStartNs || process.hrtime.bigint();
    const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    const routePattern = request.routeOptions?.url ?? '__unmatched__';
    ctx.metrics.recordHttpRequest(request.method, routePattern, reply.statusCode, elapsedMs);
  });
}
