import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { CoreError, resolveAndPinUrl, type ResolveAndPinOptions, SsrfError } from '@sls/core';
import { HttpServerError } from '../middleware/error-handler.js';

export interface SsrfRequestOptions {
  url: string;
  method?: 'POST' | 'GET' | 'PUT' | 'PATCH';
  headers?: Record<string, string>;
  body?: string | Buffer;
  timeoutMs?: number;
  maxResponseBytes?: number;
  nodeEnv?: string;
  allowTestLoopbackPort?: number | null;
  resolver?: ResolveAndPinOptions['resolver'];
}

export interface SsrfResponse {
  statusCode: number;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
  latencyMs: number;
  resolvedIp: string;
}

const SAFE_RESPONSE_HEADER_ALLOWLIST = new Set([
  'content-type',
  'content-length',
  'cache-control',
  'etag',
  'x-request-id',
  'retry-after',
]);

const RESERVED_OUTBOUND_HEADERS = new Set([
  'host',
  'content-length',
  'transfer-encoding',
  'connection',
  'keep-alive',
  'upgrade',
  'te',
  'trailer',
  'proxy-connection',
]);

// RFC 9110 §5.6.2 token characters (lowercased) & §5.5 printable ASCII + HTAB field value
const RFC9110_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9a-z]+$/;
const RFC9110_HEADER_VALUE_RE = /^[\t\x20-\x7e]*$/;

/**
 * Hardened SSRF-safe outbound HTTP/HTTPS client.
 * - Uses `@sls/core` `resolveAndPinUrl()` for single-shot DNS resolution & private/reserved IP blocking.
 * - Connects via raw `node:http` / `node:https` with `lookup: pinned.lookup`, `agent: false`, explicit `Host`, and SNI `servername`.
 * - Strictly rejects ALL 3xx redirects (`redirect: 'error'` equivalent).
 * - Enforces hard wall-clock (including DNS!) + socket timeout (default 5s) and response byte cap (default 64 KiB).
 */
export async function ssrfPinnedRequest(options: SsrfRequestOptions): Promise<SsrfResponse> {
  const timeoutMs = options.timeoutMs ?? 5_000;
  const maxResponseBytes = options.maxResponseBytes ?? 65_536;
  const startNs = process.hrtime.bigint();
  const deadlineMs = Date.now() + timeoutMs;

  let dnsTimer: NodeJS.Timeout | undefined;
  let pinned;
  try {
    pinned = await Promise.race([
      resolveAndPinUrl(options.url, {
        nodeEnv: options.nodeEnv,
        allowTestLoopbackPort: options.allowTestLoopbackPort,
        resolver: options.resolver,
      }),
      new Promise<never>((_, reject) => {
        dnsTimer = setTimeout(() => {
          reject(
            new HttpServerError(
              'WEBHOOK_TIMEOUT',
              `Outbound DNS resolution exceeded ${timeoutMs}ms timeout`,
              504,
            ),
          );
        }, timeoutMs);
        dnsTimer.unref();
      }),
    ]);
  } catch (err) {
    if (err instanceof SsrfError) {
      throw new CoreError('SSRF_BLOCKED', err.message, 403, { ssrfCode: err.code });
    }
    throw err;
  } finally {
    if (dnsTimer) clearTimeout(dnsTimer);
  }

  const remainingTimeoutMs = Math.max(1, deadlineMs - Date.now());

  const bodyBuf =
    options.body === undefined
      ? Buffer.alloc(0)
      : Buffer.isBuffer(options.body)
        ? options.body
        : Buffer.from(options.body, 'utf8');

  const reqHeaders: Record<string, string> = {};
  if (options.headers) {
    for (const [k, v] of Object.entries(options.headers)) {
      if (typeof v !== 'string') continue;
      const lower = k.trim().toLowerCase();
      if (!RFC9110_HEADER_NAME_RE.test(lower) || !RFC9110_HEADER_VALUE_RE.test(v)) continue;
      if (RESERVED_OUTBOUND_HEADERS.has(lower)) continue;
      reqHeaders[lower] = v;
    }
  }
  reqHeaders.host = pinned.url.host;
  if (bodyBuf.byteLength > 0) {
    reqHeaders['content-length'] = String(bodyBuf.byteLength);
  }
  if (!reqHeaders['user-agent']) {
    reqHeaders['user-agent'] = 'SecureLicenseSystem-Webhook/2.0';
  }
  reqHeaders.connection = 'close';

  const isHttps = pinned.url.protocol === 'https:';
  const reqPath = `${pinned.url.pathname || '/'}${pinned.url.search}`;

  return await new Promise<SsrfResponse>((resolve, reject) => {
    let settled = false;
    const finishError = (err: Error): void => {
      if (settled) return;
      settled = true;
      clearTimeout(wallClockTimer);
      reject(err);
    };
    const finishOk = (resp: SsrfResponse): void => {
      if (settled) return;
      settled = true;
      clearTimeout(wallClockTimer);
      resolve(resp);
    };

    const baseOpts: http.RequestOptions = {
      hostname: pinned.hostname,
      port: pinned.port,
      path: reqPath,
      method: options.method ?? 'POST',
      headers: reqHeaders,
      lookup: pinned.lookup,
      agent: false,
      timeout: remainingTimeoutMs,
    };

    const req = isHttps
      ? https.request({
          ...baseOpts,
          servername: net.isIP(pinned.hostname) === 0 ? pinned.hostname : undefined,
          minVersion: 'TLSv1.2',
        })
      : http.request(baseOpts);

    const wallClockTimer = setTimeout(() => {
      req.destroy(
        new HttpServerError('WEBHOOK_TIMEOUT', `Outbound request exceeded ${timeoutMs}ms timeout`, 504),
      );
    }, remainingTimeoutMs);
    wallClockTimer.unref();

    req.on('timeout', () => {
      req.destroy(
        new HttpServerError('WEBHOOK_TIMEOUT', `Outbound socket timed out after ${timeoutMs}ms`, 504),
      );
    });

    req.on('error', (err) => {
      if (err instanceof CoreError || err instanceof HttpServerError || err instanceof SsrfError) {
        finishError(err);
        return;
      }
      finishError(
        new HttpServerError('WEBHOOK_NETWORK_ERROR', `Outbound request failed: ${err.message}`, 502),
      );
    });

    req.on('response', (res) => {
      const statusCode = res.statusCode ?? 0;

      // Strictly block all HTTP 3xx redirects to defeat SSRF redirect chains
      if (statusCode >= 300 && statusCode < 400) {
        res.destroy();
        req.destroy();
        finishError(
          new CoreError(
            'SSRF_BLOCKED',
            `Webhook target attempted forbidden HTTP ${statusCode} redirect`,
            403,
            { ssrfCode: 'SSRF_REDIRECT_FORBIDDEN' },
          ),
        );
        return;
      }

      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let truncated = false;

      res.on('data', (chunk: Buffer | string) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        if (totalBytes >= maxResponseBytes) {
          truncated = true;
          res.destroy();
          return;
        }
        const remaining = maxResponseBytes - totalBytes;
        if (buf.byteLength > remaining) {
          chunks.push(buf.subarray(0, remaining));
          totalBytes += remaining;
          truncated = true;
          res.destroy();
          return;
        }
        chunks.push(buf);
        totalBytes += buf.byteLength;
      });

      const finalize = (): void => {
        const latencyMs = Math.round(Number(process.hrtime.bigint() - startNs) / 1e6);
        const safeHeaders: Record<string, string> = {};
        for (const [hk, hv] of Object.entries(res.headers)) {
          const lower = hk.toLowerCase();
          if (!SAFE_RESPONSE_HEADER_ALLOWLIST.has(lower)) continue;
          if (typeof hv === 'string') safeHeaders[lower] = hv;
          else if (Array.isArray(hv)) safeHeaders[lower] = hv.join(', ');
        }
        finishOk({
          statusCode,
          headers: safeHeaders,
          body: Buffer.concat(chunks).toString('utf8'),
          truncated,
          latencyMs,
          resolvedIp: pinned.resolvedIp,
        });
      };

      res.on('end', finalize);
      res.on('close', () => {
        if (settled) return;
        if (truncated) {
          finalize();
          return;
        }
        if (!res.complete) {
          finishError(
            new HttpServerError('WEBHOOK_NETWORK_ERROR', 'Upstream closed connection prematurely', 502),
          );
        }
      });
      res.on('error', (err) => {
        if (truncated) {
          finalize();
          return;
        }
        finishError(
          new HttpServerError('WEBHOOK_NETWORK_ERROR', `Webhook response error: ${err.message}`, 502),
        );
      });
    });

    if (bodyBuf.byteLength > 0) {
      req.write(bodyBuf);
    }
    req.end();
  });
}
