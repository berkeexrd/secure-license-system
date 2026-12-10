import type { FastifyRequest } from 'fastify';

export const SAFE_NONCE_REGEX = /^[A-Za-z0-9._~-]{1,128}$/;

export interface StandardSuccessEnvelope<T> {
  success: true;
  data: T;
  meta?: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export interface StandardErrorEnvelope {
  success: false;
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
  requestId: string;
}

export interface ClientValidationEnvelope<T = Record<string, unknown> | null> {
  success: boolean;
  valid: boolean;
  code: string;
  message: string;
  serverTime: number;
  nonce: string;
  data: T;
}

export function okEnvelope<T>(
  data: T,
  meta?: StandardSuccessEnvelope<T>['meta'],
): StandardSuccessEnvelope<T> {
  return meta ? { success: true, data, meta } : { success: true, data };
}

export function errorEnvelope(
  code: string,
  message: string,
  requestId: string,
  details?: unknown,
): StandardErrorEnvelope {
  return {
    success: false,
    error: details !== undefined ? { code, message, details } : { code, message },
    requestId,
  };
}

export function clientEnvelope<T = Record<string, unknown> | null>(input: {
  success: boolean;
  valid: boolean;
  code: string;
  message: string;
  serverTime: number;
  nonce: string;
  data: T;
}): ClientValidationEnvelope<T> {
  return {
    success: input.success,
    valid: input.valid,
    code: input.code,
    message: input.message,
    serverTime: input.serverTime,
    nonce: sanitizeResponseNonce(input.nonce),
    data: input.data,
  };
}

/**
 * Validates and sanitizes an echoed response nonce so `signHttpResponse()`
 * never throws `HEADER_INJECTION` on malicious client headers/bodies.
 */
export function sanitizeResponseNonce(raw: unknown): string {
  if (typeof raw !== 'string') return 'none';
  const trimmed = raw.trim();
  if (!SAFE_NONCE_REGEX.test(trimmed)) return 'none';
  return trimmed;
}

export function stripQueryString(url: string): string {
  const idx = url.indexOf('?');
  return idx === -1 ? url : url.slice(0, idx);
}

export function isSignedApiPath(url: string): boolean {
  const pathname = stripQueryString(url);
  return (
    pathname === '/api/v1/client' ||
    pathname.startsWith('/api/v1/client/') ||
    pathname === '/api/v1/licenses' ||
    pathname.startsWith('/api/v1/licenses/')
  );
}

export function isBinaryDownloadPath(url: string): boolean {
  const pathname = stripQueryString(url);
  return /^\/api\/v1\/client\/files\/[^/]+\/download$/.test(pathname);
}

export function isNoCompressPath(url: string): boolean {
  const pathname = stripQueryString(url);
  return (
    isSignedApiPath(pathname) ||
    isBinaryDownloadPath(pathname) ||
    pathname === '/api/v1/admin/realtime/stream'
  );
}

export function isApiOrSystemPath(url: string): boolean {
  const pathname = stripQueryString(url);
  return (
    pathname === '/api' ||
    pathname.startsWith('/api/') ||
    pathname === '/.well-known' ||
    pathname.startsWith('/.well-known/') ||
    pathname === '/health' ||
    pathname.startsWith('/health/') ||
    pathname === '/ready' ||
    pathname.startsWith('/ready/') ||
    pathname === '/metrics' ||
    pathname.startsWith('/metrics/')
  );
}

export interface ExtractedRequestReplayMeta {
  rawNonce: string | null;
  responseNonce: string;
  nonceInvalid: boolean;
  timestampMs: number | null;
  timestampInvalid: boolean;
}

export function extractRequestReplayMeta(
  request: FastifyRequest,
  body?: Record<string, unknown> | null,
): ExtractedRequestReplayMeta {
  const headerNonceRaw = request.headers['x-request-nonce'];
  const headerNonceStr = Array.isArray(headerNonceRaw) ? headerNonceRaw[0] : headerNonceRaw;
  const hasHeaderNonce = typeof headerNonceStr === 'string' && headerNonceStr.length > 0;
  const hasBodyNonce =
    body !== undefined && body !== null && typeof body.nonce === 'string' && body.nonce.length > 0;

  const rawUnstripped = hasHeaderNonce
    ? headerNonceStr
    : hasBodyNonce
      ? (body.nonce as string)
      : null;

  const nonceInvalid =
    rawUnstripped !== null &&
    (!SAFE_NONCE_REGEX.test(rawUnstripped) ||
      rawUnstripped.length < 16 ||
      rawUnstripped.length > 128);

  const rawNonce = rawUnstripped !== null && !nonceInvalid ? rawUnstripped : null;
  const responseNonce = nonceInvalid ? 'none' : sanitizeResponseNonce(rawNonce);

  const headerTsRaw = request.headers['x-request-timestamp'];
  const bodyTsRaw = body?.timestamp;

  let timestampMs: number | null = null;
  let timestampInvalid = false;

  const candidate =
    headerTsRaw !== undefined && headerTsRaw !== ''
      ? headerTsRaw
      : bodyTsRaw !== undefined && bodyTsRaw !== null
        ? bodyTsRaw
        : undefined;

  if (candidate !== undefined) {
    if (typeof candidate === 'number') {
      if (Number.isFinite(candidate)) {
        timestampMs = candidate;
      } else {
        timestampInvalid = true;
      }
    } else if (typeof candidate === 'string') {
      const trimmed = candidate.trim();
      if (/^-?\d+(\.\d+)?$/.test(trimmed)) {
        const parsed = Number(trimmed);
        if (Number.isFinite(parsed)) {
          timestampMs = parsed;
        } else {
          timestampInvalid = true;
        }
      } else {
        timestampInvalid = true;
      }
    } else {
      timestampInvalid = true;
    }
  }

  return { rawNonce, responseNonce, nonceInvalid, timestampMs, timestampInvalid };
}
