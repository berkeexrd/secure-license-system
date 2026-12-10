import type {
  AuthSessionData,
  PaginationMeta,
  StandardErrorEnvelope,
  StandardSuccessEnvelope,
} from '@/types/api';

/**
 * Memory-only CSRF token & typed HTTP client.
 * NEVER stores session tokens, API keys, or CSRF tokens in localStorage or sessionStorage.
 */

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/+$/, '');

let inMemoryCsrfToken: string | null = null;

interface ApiHooks {
  onUnauthorized?: () => void;
  onTotpRequired?: () => void;
  onForbidden?: (message: string) => void;
}

let apiHooks: ApiHooks = {};

export function setApiHooks(hooks: ApiHooks): void {
  apiHooks = hooks;
}

export function setCsrfToken(token: string | null | undefined): void {
  if (typeof token === 'string' && token.length > 0) {
    inMemoryCsrfToken = token;
  } else if (token === null) {
    inMemoryCsrfToken = null;
  }
}

export function getCsrfToken(): string | null {
  return inMemoryCsrfToken;
}

export function clearCsrfToken(): void {
  inMemoryCsrfToken = null;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;
  readonly requestId?: string;
  readonly retryAfter?: number;

  constructor(params: {
    status: number;
    code: string;
    message: string;
    details?: unknown;
    requestId?: string;
    retryAfter?: number;
  }) {
    super(params.message);
    this.name = 'ApiError';
    this.status = params.status;
    this.code = params.code;
    this.details = params.details;
    this.requestId = params.requestId;
    this.retryAfter = params.retryAfter;
  }
}

export interface ApiRequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  query?: Record<string, string | number | boolean | undefined | null>;
  headers?: Record<string, string>;
  skipCsrf?: boolean;
  skipAuthHandlers?: boolean;
  signal?: AbortSignal;
}

export interface ApiResult<T> {
  data: T;
  meta?: PaginationMeta;
  headers: Headers;
  status: number;
}

export function buildApiUrl(
  path: string,
  query?: Record<string, string | number | boolean | undefined | null>,
): string {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const params = new URLSearchParams();
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === null || v === '') continue;
      params.set(k, String(v));
    }
  }
  const qs = params.toString();
  return `${API_BASE_URL}${normalizedPath}${qs ? `?${qs}` : ''}`;
}

const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function parseRetryAfter(headers: Headers): number | undefined {
  const raw = headers.get('retry-after');
  if (!raw) return undefined;
  const num = Number(raw);
  return Number.isFinite(num) && num > 0 ? Math.ceil(num) : undefined;
}

async function parseErrorResponse(res: Response): Promise<ApiError> {
  const retryAfter = parseRetryAfter(res.headers);
  let code = `HTTP_${res.status}`;
  let message = res.statusText || 'Request failed';
  let details: unknown;
  let requestId: string | undefined;

  const contentType = res.headers.get('content-type') ?? '';
  if (contentType.includes('application/json')) {
    try {
      const json = (await res.json()) as Partial<StandardErrorEnvelope> & {
        code?: string;
        message?: string;
      };
      if (json.error && typeof json.error === 'object') {
        code = json.error.code || code;
        message = json.error.message || message;
        details = json.error.details;
      } else if (typeof json.code === 'string') {
        code = json.code;
        message = json.message || message;
      }
      if (typeof json.requestId === 'string') {
        requestId = json.requestId;
      }
    } catch {
      // Fallback to status text
    }
  } else {
    try {
      const text = await res.text();
      if (text && text.length < 300) {
        message = text;
      }
    } catch {
      // Ignore
    }
  }

  return new ApiError({ status: res.status, code, message, details, requestId, retryAfter });
}

function maybeSyncCsrfFromData(data: unknown): void {
  if (data && typeof data === 'object' && 'csrfToken' in data) {
    const candidate = (data as { csrfToken?: unknown }).csrfToken;
    if (typeof candidate === 'string' && candidate.length > 0) {
      setCsrfToken(candidate);
    }
  }
}

async function resyncCsrfToken(): Promise<boolean> {
  try {
    const res = await fetch(buildApiUrl('/api/v1/admin/auth/session'), {
      method: 'GET',
      credentials: 'include',
    });
    if (!res.ok) return false;
    const envelope = (await res.json()) as StandardSuccessEnvelope<AuthSessionData>;
    if (envelope.success && envelope.data?.csrfToken) {
      setCsrfToken(envelope.data.csrfToken);
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

async function executeFetch(
  path: string,
  options: ApiRequestOptions,
  isRetry: boolean,
): Promise<Response> {
  const method = options.method ?? 'GET';
  const url = buildApiUrl(path, options.query);
  const headers = new Headers(options.headers);
  const isFormData = typeof FormData !== 'undefined' && options.body instanceof FormData;

  if (!isFormData && options.body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  if (
    MUTATION_METHODS.has(method) &&
    !options.skipCsrf &&
    path !== '/api/v1/admin/auth/login' &&
    inMemoryCsrfToken
  ) {
    headers.set('X-CSRF-Token', inMemoryCsrfToken);
  }

  const fetchInit: RequestInit = {
    method,
    credentials: 'include',
    headers,
    signal: options.signal,
  };

  if (options.body !== undefined) {
    fetchInit.body = isFormData ? (options.body as FormData) : JSON.stringify(options.body);
  } else if (MUTATION_METHODS.has(method) && method !== 'DELETE') {
    if (!headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    fetchInit.body = '{}';
  }

  const res = await fetch(url, fetchInit);

  if (!res.ok) {
    const err = await parseErrorResponse(res);

    // Single automatic CSRF resync retry on 403 CSRF_INVALID
    if (
      !isRetry &&
      res.status === 403 &&
      err.code === 'CSRF_INVALID' &&
      !options.skipCsrf &&
      path !== '/api/v1/admin/auth/login'
    ) {
      const synced = await resyncCsrfToken();
      if (synced) {
        return executeFetch(path, options, true);
      }
      clearCsrfToken();
      if (!options.skipAuthHandlers) {
        apiHooks.onUnauthorized?.();
      }
      throw err;
    }

    if (!options.skipAuthHandlers) {
      if (res.status === 401 && path !== '/api/v1/admin/auth/login') {
        clearCsrfToken();
        apiHooks.onUnauthorized?.();
      } else if (res.status === 403 && err.code === 'TOTP_REQUIRED') {
        apiHooks.onTotpRequired?.();
      } else if (res.status === 403 && err.code === 'FORBIDDEN') {
        apiHooks.onForbidden?.(err.message);
      }
    }

    throw err;
  }

  return res;
}

export async function apiRequest<T>(
  path: string,
  options: ApiRequestOptions = {},
): Promise<ApiResult<T>> {
  const res = await executeFetch(path, options, false);
  const envelope = (await res.json()) as StandardSuccessEnvelope<T>;
  maybeSyncCsrfFromData(envelope.data);
  return {
    data: envelope.data,
    meta: envelope.meta,
    headers: res.headers,
    status: res.status,
  };
}

export async function apiDownloadBlob(
  path: string,
  options: ApiRequestOptions = {},
): Promise<{ blob: Blob; filename: string | null; headers: Headers }> {
  const res = await executeFetch(path, options, false);
  const blob = await res.blob();
  const disposition = res.headers.get('content-disposition');
  let filename: string | null = null;
  if (disposition) {
    const match = /filename="?([^";]+)"?/i.exec(disposition);
    if (match?.[1]) {
      filename = match[1];
    }
  }
  return { blob, filename, headers: res.headers };
}

export function triggerBrowserDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
