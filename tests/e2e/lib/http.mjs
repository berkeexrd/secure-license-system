import { randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { randomNonce, verifySignedResponse } from './crypto.mjs';
import { uid, uniquePrefix } from './env.mjs';

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function hasHeader(headersObj, targetLower) {
  for (const key of Object.keys(headersObj)) {
    if (key.toLowerCase() === targetLower) return true;
  }
  return false;
}

function getHeaderFromPlain(headersObj, targetLower) {
  for (const [key, val] of Object.entries(headersObj)) {
    if (key.toLowerCase() === targetLower) return val;
  }
  return undefined;
}

function buildUrl(baseUrl, reqPath, query) {
  const base = baseUrl.endsWith('/') ? baseUrl.slice(0, -1) : baseUrl;
  const normalizedPath = reqPath.startsWith('/') ? reqPath : `/${reqPath}`;
  const url = new URL(`${base}${normalizedPath}`);
  if (query && typeof query === 'object') {
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === null) continue;
      if (Array.isArray(v)) {
        for (const item of v) {
          if (item !== undefined && item !== null) {
            url.searchParams.append(k, String(item));
          }
        }
      } else {
        url.searchParams.set(k, String(v));
      }
    }
  }
  return url;
}

function buildCombinedSignal(signal, timeoutMs) {
  const signals = [];
  if (signal) signals.push(signal);
  if (timeoutMs !== undefined && timeoutMs !== null && Number.isFinite(timeoutMs) && timeoutMs > 0) {
    signals.push(AbortSignal.timeout(timeoutMs));
  }
  if (signals.length === 0) return undefined;
  if (signals.length === 1) return signals[0];
  return AbortSignal.any(signals);
}

function parseSetCookieHeader(rawCookieStr) {
  const parts = rawCookieStr.split(';');
  const first = (parts[0] || '').trim();
  const eqIdx = first.indexOf('=');
  if (eqIdx <= 0) return null;

  const name = first.slice(0, eqIdx).trim();
  const value = first.slice(eqIdx + 1).trim();
  const attributes = {
    httpOnly: false,
    secure: false,
    sameSite: null,
    path: '/',
    domain: null,
    maxAge: null,
    expires: null,
    raw: rawCookieStr,
  };

  for (let i = 1; i < parts.length; i++) {
    const attr = parts[i].trim();
    if (!attr) continue;
    const attrEq = attr.indexOf('=');
    const attrName = (attrEq === -1 ? attr : attr.slice(0, attrEq)).trim().toLowerCase();
    const attrVal = attrEq === -1 ? '' : attr.slice(attrEq + 1).trim();

    if (attrName === 'httponly') {
      attributes.httpOnly = true;
    } else if (attrName === 'secure') {
      attributes.secure = true;
    } else if (attrName === 'samesite') {
      attributes.sameSite = attrVal;
    } else if (attrName === 'path') {
      attributes.path = attrVal || '/';
    } else if (attrName === 'domain') {
      attributes.domain = attrVal;
    } else if (attrName === 'max-age') {
      if (/^-?\d+$/.test(attrVal)) {
        const parsed = Number(attrVal);
        if (Number.isFinite(parsed)) attributes.maxAge = parsed;
      }
    } else if (attrName === 'expires') {
      const parsedTs = Date.parse(attrVal);
      if (Number.isFinite(parsedTs)) attributes.expires = parsedTs;
    }
  }

  return { name, value, attributes };
}

function buildMultipartBody({ fields = {}, filename, content, contentType = 'application/octet-stream', fileField = 'file' }) {
  const boundary = `----SlsE2eBoundary${randomBytes(12).toString('hex')}`;
  const chunks = [];

  // Emit ALL text fields BEFORE binary file part (critical for streaming multipart servers)
  for (const [rawKey, rawVal] of Object.entries(fields)) {
    if (rawVal === undefined || rawVal === null) continue;
    const safeKey = String(rawKey).replace(/[\r\n"]/g, '');
    const strVal =
      typeof rawVal === 'string' || typeof rawVal === 'number' || typeof rawVal === 'boolean'
        ? String(rawVal)
        : JSON.stringify(rawVal);

    chunks.push(
      Buffer.from(
        `--${boundary}\r\n` +
          `Content-Disposition: form-data; name="${safeKey}"\r\n\r\n` +
          `${strVal}\r\n`,
        'utf8',
      ),
    );
  }

  if (filename !== undefined && filename !== null) {
    const safeField = String(fileField).replace(/[\r\n"]/g, '');
    // Preserve path traversal payloads like "../../etc/passwd" inside filename while escaping quotes/CRLF
    const safeFilename = String(filename).replace(/[\r\n]/g, '').replace(/"/g, '\\"');
    const safeCt = String(contentType || 'application/octet-stream').replace(/[\r\n]/g, '');
    let fileBuf;
    if (Buffer.isBuffer(content)) {
      fileBuf = content;
    } else if (content instanceof Uint8Array) {
      fileBuf = Buffer.from(content.buffer, content.byteOffset, content.byteLength);
    } else {
      fileBuf = Buffer.from(String(content ?? ''), 'utf8');
    }

    chunks.push(
      Buffer.from(
        `--${boundary}\r\n` +
          `Content-Disposition: form-data; name="${safeField}"; filename="${safeFilename}"\r\n` +
          `Content-Type: ${safeCt}\r\n\r\n`,
        'utf8',
      ),
    );
    chunks.push(fileBuf);
    chunks.push(Buffer.from('\r\n', 'utf8'));
  }

  chunks.push(Buffer.from(`--${boundary}--\r\n`, 'utf8'));
  return {
    boundary,
    body: Buffer.concat(chunks),
  };
}

function generateFixturePassword() {
  return `E2e!Usr#${randomBytes(10).toString('base64url')}7kQ`;
}

/**
 * Structured HTTP error raised by helper assertions (e.g. fixture builders or failed SSE open).
 */
export class HttpError extends Error {
  constructor(message, { status, method, path: reqPath, body, json, headers, code } = {}) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.method = method;
    this.path = reqPath;
    this.body = body;
    this.json = json;
    this.headers = headers;
    this.code = code ?? json?.error?.code ?? json?.code;
  }
}

/**
 * Execute a raw HTTP request returning exact wire bytes, parsed JSON (when valid),
 * response headers, duration, `host`, and `pathAndQuery`.
 * Sends `Accept-Encoding: identity` by default unless caller explicitly sets `Accept-Encoding`.
 * Never throws on 4xx/5xx responses so tests can assert exact status codes and error envelopes.
 *
 * @param {string} baseUrl
 * @param {string} method
 * @param {string} reqPath
 * @param {{
 *   body?: any,
 *   rawBody?: Buffer|Uint8Array|string,
 *   headers?: Record<string, string>,
 *   query?: Record<string, any>,
 *   signal?: AbortSignal,
 *   timeoutMs?: number,
 *   redirect?: RequestRedirect
 * }} [options={}]
 */
export async function rawRequest(baseUrl, method, reqPath, options = {}) {
  const upperMethod = String(method).toUpperCase();
  const url = buildUrl(baseUrl, reqPath, options.query);
  const pathAndQuery = `${url.pathname}${url.search}`;

  const reqHeaders = {};
  if (options.headers && typeof options.headers === 'object') {
    for (const [k, v] of Object.entries(options.headers)) {
      if (v !== undefined && v !== null) {
        reqHeaders[k] = String(v);
      }
    }
  }

  if (!hasHeader(reqHeaders, 'accept-encoding')) {
    reqHeaders['accept-encoding'] = 'identity';
  }

  let wireBody;
  if (options.rawBody !== undefined) {
    wireBody = options.rawBody;
  } else if (options.body !== undefined && options.body !== null) {
    if (
      Buffer.isBuffer(options.body) ||
      options.body instanceof Uint8Array ||
      typeof options.body === 'string'
    ) {
      wireBody = options.body;
    } else {
      wireBody = JSON.stringify(options.body);
      if (!hasHeader(reqHeaders, 'content-type')) {
        reqHeaders['content-type'] = 'application/json';
      }
    }
  }

  const hostHeader = getHeaderFromPlain(reqHeaders, 'host') || url.host;
  const combinedSignal = buildCombinedSignal(options.signal, options.timeoutMs ?? 30_000);

  const start = performance.now();
  const res = await fetch(url, {
    method: upperMethod,
    headers: reqHeaders,
    body: upperMethod === 'GET' || upperMethod === 'HEAD' ? undefined : wireBody,
    redirect: options.redirect ?? 'manual',
    signal: combinedSignal,
  });

  const arrayBuf = await res.arrayBuffer();
  const durationMs = performance.now() - start;
  const rawBody = Buffer.from(arrayBuf);
  const text = rawBody.toString('utf8');

  let json = null;
  const contentType = (res.headers.get('content-type') || '').toLowerCase();
  const trimmed = text.trimStart();
  if (
    rawBody.byteLength > 0 &&
    (contentType.includes('json') || trimmed.startsWith('{') || trimmed.startsWith('['))
  ) {
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
  }

  return {
    status: res.status,
    headers: res.headers,
    rawBody,
    text,
    json,
    durationMs,
    host: hostHeader,
    pathAndQuery,
  };
}

/**
 * Stateful Admin Control Plane HTTP client managing dynamic `Set-Cookie` jars,
 * `X-CSRF-Token` headers, RFC 7578 multipart uploads, W3C SSE streams, and fixture builders.
 */
export class AdminClient {
  constructor(baseUrl, options = {}) {
    if (typeof baseUrl !== 'string' || baseUrl.length === 0) {
      throw new TypeError('AdminClient requires a non-empty baseUrl.');
    }
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.cookies = new Map();
    this.csrfToken = null;
    this.pendingToken = null;
    this.apiKey = options.apiKey || null;
    this.defaultTimeoutMs = options.timeoutMs ?? 30_000;
  }

  _ingestSetCookies(headers) {
    if (!headers || typeof headers.getSetCookie !== 'function') return;
    const setCookies = headers.getSetCookie();
    const now = Date.now();
    for (const raw of setCookies) {
      const parsed = parseSetCookieHeader(raw);
      if (!parsed) continue;
      const expired =
        parsed.attributes.maxAge !== null
          ? parsed.attributes.maxAge <= 0
          : parsed.attributes.expires !== null && parsed.attributes.expires <= now;
      if (parsed.value === '' || expired) {
        this.cookies.delete(parsed.name);
      } else {
        this.cookies.set(parsed.name, {
          value: parsed.value,
          attributes: parsed.attributes,
        });
      }
    }
  }

  _captureCsrf(res) {
    const token =
      res.json?.data?.csrfToken ??
      res.json?.csrfToken ??
      res.headers?.get?.('x-csrf-token') ??
      null;
    if (typeof token === 'string' && token.length > 0) {
      this.csrfToken = token;
    }
  }

  getCookieHeader() {
    const pairs = [];
    for (const [name, entry] of this.cookies.entries()) {
      pairs.push(`${name}=${entry.value}`);
    }
    return pairs.join('; ');
  }

  getCookie(name) {
    return this.cookies.get(name) || null;
  }

  getCookies() {
    const out = {};
    for (const [name, entry] of this.cookies.entries()) {
      out[name] = { value: entry.value, attributes: { ...entry.attributes } };
    }
    return out;
  }

  clearCookies() {
    this.cookies.clear();
    this.csrfToken = null;
    this.pendingToken = null;
  }

  async request(method, reqPath, options = {}) {
    const upperMethod = String(method).toUpperCase();
    const includeCsrf = options.includeCsrf !== undefined ? options.includeCsrf : true;
    const reqHeaders = { ...(options.headers || {}) };

    if (options.rawCookie !== undefined) {
      if (options.rawCookie) {
        reqHeaders.cookie = options.rawCookie;
      }
    } else if (this.cookies.size > 0 && !hasHeader(reqHeaders, 'cookie')) {
      reqHeaders.cookie = this.getCookieHeader();
    }

    if (this.apiKey && !hasHeader(reqHeaders, 'authorization')) {
      reqHeaders.authorization = `Bearer ${this.apiKey}`;
    }

    if (
      MUTATING_METHODS.has(upperMethod) &&
      includeCsrf &&
      this.csrfToken &&
      !hasHeader(reqHeaders, 'x-csrf-token')
    ) {
      reqHeaders['x-csrf-token'] = this.csrfToken;
    }

    const res = await rawRequest(this.baseUrl, upperMethod, reqPath, {
      body: options.body,
      rawBody: options.rawBody,
      headers: reqHeaders,
      query: options.query,
      signal: options.signal,
      timeoutMs: options.timeoutMs ?? this.defaultTimeoutMs,
      redirect: options.redirect,
    });

    if (options.rawCookie === undefined) {
      this._ingestSetCookies(res.headers);
      this._captureCsrf(res);
    }

    return res;
  }

  get(reqPath, opts = {}) {
    return this.request('GET', reqPath, opts);
  }

  post(reqPath, body, opts = {}) {
    return this.request('POST', reqPath, { ...opts, body });
  }

  patch(reqPath, body, opts = {}) {
    return this.request('PATCH', reqPath, { ...opts, body });
  }

  put(reqPath, body, opts = {}) {
    return this.request('PUT', reqPath, { ...opts, body });
  }

  delete(reqPath, opts = {}) {
    return this.request('DELETE', reqPath, opts);
  }

  async login(username, password, opts = {}) {
    const res = await this.request('POST', '/api/v1/admin/auth/login', {
      ...opts,
      body: { username, password },
      includeCsrf: false,
    });
    const pending =
      res.json?.data?.challengeToken ??
      res.json?.data?.pendingToken ??
      res.json?.challengeToken ??
      null;
    if (res.json?.data?.requiresTotp || res.json?.requiresTotp) {
      this.pendingToken = pending;
    } else if (res.status >= 200 && res.status < 300) {
      this.pendingToken = null;
    }
    return res;
  }

  async verifyTotp(codeOrBackup, opts = {}) {
    const body = {
      code: String(codeOrBackup),
      ...(this.pendingToken ? { challengeToken: this.pendingToken } : {}),
      ...(opts.body || {}),
    };
    const res = await this.request('POST', '/api/v1/admin/auth/verify-totp', {
      ...opts,
      body,
      includeCsrf: opts.includeCsrf ?? Boolean(this.csrfToken),
    });
    if (res.status >= 200 && res.status < 300) {
      this.pendingToken = null;
    }
    return res;
  }

  async logout(opts = {}) {
    const res = await this.request('POST', '/api/v1/admin/auth/logout', {
      ...opts,
      body: opts.body ?? {},
    });
    if (res.status >= 200 && res.status < 300) {
      this.csrfToken = null;
      this.pendingToken = null;
    }
    return res;
  }

  session(opts = {}) {
    return this.request('GET', '/api/v1/admin/auth/session', opts);
  }

  async uploadFile(
    reqPath,
    { fields = {}, filename, content, contentType = 'application/octet-stream', fileField = 'file', headers = {}, includeCsrf = true, timeoutMs } = {},
  ) {
    const { boundary, body } = buildMultipartBody({
      fields,
      filename,
      content,
      contentType,
      fileField,
    });
    const cleanHeaders = {};
    for (const [k, v] of Object.entries(headers || {})) {
      if (k.toLowerCase() !== 'content-type') {
        cleanHeaders[k] = v;
      }
    }
    cleanHeaders['content-type'] = `multipart/form-data; boundary=${boundary}`;
    return this.request('POST', reqPath, {
      rawBody: body,
      headers: cleanHeaders,
      includeCsrf,
      timeoutMs,
    });
  }

  async *openSse(reqPath, { signal, headers = {}, query } = {}) {
    const url = buildUrl(this.baseUrl, reqPath, query);
    const reqHeaders = {
      accept: 'text/event-stream',
      'cache-control': 'no-cache',
      'accept-encoding': 'identity',
      ...headers,
    };

    if (this.cookies.size > 0 && !hasHeader(reqHeaders, 'cookie')) {
      reqHeaders.cookie = this.getCookieHeader();
    }
    if (this.apiKey && !hasHeader(reqHeaders, 'authorization')) {
      reqHeaders.authorization = `Bearer ${this.apiKey}`;
    }

    const controller = new AbortController();
    const onExternalAbort = () => controller.abort(signal.reason);
    if (signal) {
      if (signal.aborted) {
        controller.abort(signal.reason);
      } else {
        signal.addEventListener('abort', onExternalAbort, { once: true });
      }
    }

    let reader = null;
    try {
      let res;
      try {
        res = await fetch(url, {
          method: 'GET',
          headers: reqHeaders,
          signal: controller.signal,
        });
      } catch (err) {
        if (controller.signal.aborted) return;
        throw err;
      }

      if (res.status !== 200) {
        const rawText = await res.text();
        let parsedJson = null;
        try {
          parsedJson = JSON.parse(rawText);
        } catch {
          parsedJson = null;
        }
        throw new HttpError(`SSE connection to ${reqPath} failed with HTTP ${res.status}`, {
          status: res.status,
          method: 'GET',
          path: reqPath,
          body: rawText,
          json: parsedJson,
          headers: res.headers,
        });
      }

      if (!res.body) {
        return;
      }

      reader = res.body.getReader();
      const decoder = new TextDecoder('utf-8');
      let buffer = '';
      let eventName = '';
      let dataLines = [];
      let lastEventId = undefined;

      const dispatchEvent = () => {
        if (dataLines.length === 0) {
          eventName = '';
          return null;
        }
        const rawData = dataLines.join('\n');
        let data = rawData;
        const trimmed = rawData.trimStart();
        if (trimmed.startsWith('{') || trimmed.startsWith('[') || trimmed === 'true' || trimmed === 'false' || trimmed === 'null') {
          try {
            data = JSON.parse(rawData);
          } catch {
            data = rawData;
          }
        }
        const evt = {
          event: eventName || 'message',
          data,
          id: lastEventId,
        };
        eventName = '';
        dataLines = [];
        return evt;
      };

      const processLine = (line) => {
        if (line === '') {
          return dispatchEvent();
        }
        if (line.startsWith(':')) {
          return null;
        }
        const colonIdx = line.indexOf(':');
        const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
        let value = colonIdx === -1 ? '' : line.slice(colonIdx + 1);
        if (value.startsWith(' ')) value = value.slice(1);

        if (field === 'event') {
          eventName = value;
        } else if (field === 'data') {
          dataLines.push(value);
        } else if (field === 'id' && !value.includes('\0')) {
          lastEventId = value;
        }
        return null;
      };

      while (true) {
        let chunk;
        try {
          chunk = await reader.read();
        } catch (err) {
          if (controller.signal.aborted) return;
          throw err;
        }
        if (chunk.done) break;
        buffer += decoder.decode(chunk.value, { stream: true });

        while (true) {
          const match = /\r\n|\n|\r/.exec(buffer);
          if (!match) break;
          if (match[0] === '\r' && match.index === buffer.length - 1) {
            break;
          }
          const line = buffer.slice(0, match.index);
          buffer = buffer.slice(match.index + match[0].length);
          const evt = processLine(line);
          if (evt) yield evt;
        }
      }

      buffer += decoder.decode();
      if (buffer.length > 0) {
        const tailLines = buffer.split(/\r\n|\n|\r/);
        for (const line of tailLines) {
          const evt = processLine(line);
          if (evt) yield evt;
        }
      }
      const trailing = dispatchEvent();
      if (trailing) yield trailing;
    } finally {
      if (signal) {
        signal.removeEventListener('abort', onExternalAbort);
      }
      controller.abort();
      if (reader) {
        try {
          await reader.cancel();
        } catch {
          // ignore stream cancel errors on teardown
        }
        try {
          reader.releaseLock();
        } catch {
          // ignore lock errors
        }
      }
    }
  }

  _unwrapSuccess(method, reqPath, res) {
    if (res.status < 200 || res.status >= 300 || !res.json || res.json.success === false) {
      throw new HttpError(
        `${method} ${reqPath} failed with HTTP ${res.status}: ${res.text.slice(0, 400)}`,
        {
          status: res.status,
          method,
          path: reqPath,
          body: res.text,
          json: res.json,
          headers: res.headers,
        },
      );
    }
    return res.json.data !== undefined ? res.json.data : res.json;
  }

  async createProduct(overrides = {}) {
    const slug = overrides.slug || uid('prod');
    const payload = {
      slug,
      name: `Product ${slug}`,
      key_prefix: uniquePrefix(),
      enumeration_protection: 'STANDARD',
      ...overrides,
    };
    const res = await this.post('/api/v1/admin/products', payload);
    return this._unwrapSuccess('POST', '/api/v1/admin/products', res);
  }

  async createPolicy(productId, overrides = {}) {
    const name = overrides.name || `Policy ${uid('pol')}`;
    const model = overrides.model || 'SUBSCRIPTION';
    const defaultDuration = model === 'PERPETUAL' ? null : 2_592_000;
    const payload = {
      product_id: productId,
      name,
      model,
      duration_seconds: defaultDuration,
      expiration_basis: 'FROM_CREATION',
      ...overrides,
    };
    const res = await this.post('/api/v1/admin/policies', payload);
    return this._unwrapSuccess('POST', '/api/v1/admin/policies', res);
  }

  async createEntitlement(productId, overrides = {}) {
    const slug = overrides.slug || uid('ent');
    const payload = {
      slug,
      name: `Entitlement ${slug}`,
      ...overrides,
    };
    const reqPath = `/api/v1/admin/products/${encodeURIComponent(productId)}/entitlements`;
    const res = await this.post(reqPath, payload);
    return this._unwrapSuccess('POST', reqPath, res);
  }

  async createLicense(overrides = {}) {
    const res = await this.post('/api/v1/admin/licenses', overrides);
    return this._unwrapSuccess('POST', '/api/v1/admin/licenses', res);
  }

  async createUser(overrides = {}) {
    const username = overrides.username || uid('usr');
    const password = overrides.password || generateFixturePassword();
    const payload = {
      username,
      email: `${username}@example.test`,
      password,
      role: 'user',
      ...overrides,
    };
    const res = await this.post('/api/v1/admin/users', payload);
    const data = this._unwrapSuccess('POST', '/api/v1/admin/users', res);
    if (data && typeof data === 'object' && !Object.prototype.hasOwnProperty.call(data, 'plainPassword')) {
      Object.defineProperty(data, 'plainPassword', {
        value: payload.password,
        enumerable: false,
        configurable: true,
      });
    }
    return data;
  }

  async createApiKey(overrides = {}) {
    const payload = {
      name: `ApiKey ${uid('ak')}`,
      scopes: ['licenses:verify'],
      environment: 'test',
      ...overrides,
    };
    const res = await this.post('/api/v1/admin/api-keys', payload);
    return this._unwrapSuccess('POST', '/api/v1/admin/api-keys', res);
  }
}

/**
 * Public Client License API, Authenticated Server RPC, and Customer Portal HTTP client
 * with built-in fail-closed Ed25519 signature verification against `/.well-known/jwks.json`.
 */
export class ClientApi {
  constructor(baseUrl, options = {}) {
    if (typeof baseUrl !== 'string' || baseUrl.length === 0) {
      throw new TypeError('ClientApi requires a non-empty baseUrl.');
    }
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this._jwks = null;
    this.allowSkewMs = options.allowSkewMs ?? 300_000;
    this.defaultTimeoutMs = options.timeoutMs ?? 30_000;
  }

  async fetchJwks(force = false) {
    if (!force && this._jwks) {
      return this._jwks;
    }
    const res = await rawRequest(this.baseUrl, 'GET', '/.well-known/jwks.json', {
      timeoutMs: this.defaultTimeoutMs,
    });
    if (res.status !== 200 || !res.json || !Array.isArray(res.json.keys)) {
      throw new HttpError(
        `GET /.well-known/jwks.json failed with HTTP ${res.status}: ${res.text.slice(0, 300)}`,
        {
          status: res.status,
          method: 'GET',
          path: '/.well-known/jwks.json',
          body: res.text,
          json: res.json,
          headers: res.headers,
        },
      );
    }
    this._jwks = res.json;
    return this._jwks;
  }

  async signedPost(reqPath, body = {}, opts = {}) {
    const reqHeaders = { ...(opts.headers || {}) };
    const hasBodyObj = opts.rawBody === undefined && body && typeof body === 'object' && !Buffer.isBuffer(body);
    const bodyHasNonce = hasBodyObj && body.nonce !== undefined;
    const bodyHasTimestamp = hasBodyObj && body.timestamp !== undefined;
    const headerHasNonce = hasHeader(reqHeaders, 'x-request-nonce');
    const headerHasTimestamp = hasHeader(reqHeaders, 'x-request-timestamp');

    let effectiveNonce;
    let expectedNonce;
    if (opts.omitNonce) {
      effectiveNonce = undefined;
      expectedNonce = 'none';
    } else if (opts.nonce !== undefined) {
      effectiveNonce = opts.nonce;
      expectedNonce = opts.nonce;
    } else if (headerHasNonce) {
      effectiveNonce = getHeaderFromPlain(reqHeaders, 'x-request-nonce');
      expectedNonce = effectiveNonce;
    } else if (bodyHasNonce) {
      effectiveNonce = body.nonce;
      expectedNonce = body.nonce;
    } else {
      effectiveNonce = randomNonce(24);
      expectedNonce = effectiveNonce;
    }

    let effectiveTs;
    if (opts.omitTimestamp) {
      effectiveTs = undefined;
    } else if (opts.timestamp !== undefined) {
      effectiveTs = opts.timestamp;
    } else if (headerHasTimestamp) {
      effectiveTs = getHeaderFromPlain(reqHeaders, 'x-request-timestamp');
    } else if (bodyHasTimestamp) {
      effectiveTs = body.timestamp;
    } else {
      effectiveTs = Date.now();
    }

    let payload = body;
    if (hasBodyObj) {
      payload = { ...body };
      if (opts.nonceInBody && effectiveNonce !== undefined) {
        payload.nonce = effectiveNonce;
      }
      if (opts.timestampInBody && effectiveTs !== undefined) {
        payload.timestamp = effectiveTs;
      }
    }

    if (effectiveNonce !== undefined && !opts.nonceInBody && !bodyHasNonce && !headerHasNonce) {
      reqHeaders['x-request-nonce'] = String(effectiveNonce);
    }
    if (effectiveTs !== undefined && !opts.timestampInBody && !bodyHasTimestamp && !headerHasTimestamp) {
      reqHeaders['x-request-timestamp'] = String(effectiveTs);
    }

    if (opts.acceptSignature) {
      reqHeaders['accept-signature'] =
        typeof opts.acceptSignature === 'string'
          ? opts.acceptSignature
          : 'sig1=("@status" "date" "x-server-time" "x-response-nonce" "digest");alg="ed25519";keyid;created;nonce';
    }

    if (opts.apiKey && !hasHeader(reqHeaders, 'authorization')) {
      reqHeaders.authorization = `Bearer ${opts.apiKey}`;
    }

    const res = await rawRequest(this.baseUrl, 'POST', reqPath, {
      body: opts.rawBody === undefined ? payload : undefined,
      rawBody: opts.rawBody,
      headers: reqHeaders,
      query: opts.query,
      signal: opts.signal,
      timeoutMs: opts.timeoutMs ?? this.defaultTimeoutMs,
    });

    let verified = null;
    if (!opts.skipVerify) {
      const verifyTargetNonce =
        opts.expectedNonce !== undefined ? opts.expectedNonce : expectedNonce;
      const skew = opts.allowSkewMs ?? this.allowSkewMs;
      let jwks = opts.jwks || (await this.fetchJwks());
      try {
        verified = verifySignedResponse({
          method: 'POST',
          pathAndQuery: res.pathAndQuery,
          host: res.host,
          status: res.status,
          headers: res.headers,
          rawBody: res.rawBody,
          expectedNonce: verifyTargetNonce,
          jwks,
          allowSkewMs: skew,
        });
      } catch (err) {
        if (err && err.code === 'UNKNOWN_KID' && !opts.jwks) {
          jwks = await this.fetchJwks(true);
          verified = verifySignedResponse({
            method: 'POST',
            pathAndQuery: res.pathAndQuery,
            host: res.host,
            status: res.status,
            headers: res.headers,
            rawBody: res.rawBody,
            expectedNonce: verifyTargetNonce,
            jwks,
            allowSkewMs: skew,
          });
        } else {
          throw err;
        }
      }
    }

    return {
      status: res.status,
      headers: res.headers,
      rawBody: res.rawBody,
      text: res.text,
      json: res.json,
      durationMs: res.durationMs,
      host: res.host,
      pathAndQuery: res.pathAndQuery,
      verified,
    };
  }

  challenge(opts = {}) {
    return this.signedPost('/api/v1/client/challenge', {}, opts);
  }

  validate(body, opts = {}) {
    return this.signedPost('/api/v1/client/validate', body, opts);
  }

  activate(body, opts = {}) {
    return this.signedPost('/api/v1/client/activate', body, opts);
  }

  deactivate(body, opts = {}) {
    return this.signedPost('/api/v1/client/deactivate', body, opts);
  }

  heartbeat(body, opts = {}) {
    return this.signedPost('/api/v1/client/heartbeat', body, opts);
  }

  borrow(body, opts = {}) {
    return this.signedPost('/api/v1/client/borrow', body, opts);
  }

  releaseLease(body, opts = {}) {
    return this.signedPost('/api/v1/client/leases/release', body, opts);
  }

  register(body, opts = {}) {
    return this.signedPost('/api/v1/client/register', body, opts);
  }

  login(body, opts = {}) {
    return this.signedPost('/api/v1/client/login', body, opts);
  }

  upgrade(body, opts = {}) {
    return this.signedPost('/api/v1/client/upgrade', body, opts);
  }

  variables(body, opts = {}) {
    return this.signedPost('/api/v1/client/variables', body, opts);
  }

  listFiles(body, opts = {}) {
    return this.signedPost('/api/v1/client/files', body, opts);
  }

  downloadTicket(fileid, body, opts = {}) {
    return this.signedPost(`/api/v1/client/files/${encodeURIComponent(fileid)}/ticket`, body, opts);
  }

  downloadFile(fileid, ticket, opts = {}) {
    const query = {
      ...(opts.query || {}),
      ...(ticket !== undefined && ticket !== null ? { ticket } : {}),
    };
    return rawRequest(
      this.baseUrl,
      'GET',
      `/api/v1/client/files/${encodeURIComponent(fileid)}/download`,
      {
        ...opts,
        query,
        timeoutMs: opts.timeoutMs ?? this.defaultTimeoutMs,
      },
    );
  }

  proxyWebhook(webhookId, body, opts = {}) {
    return this.signedPost(`/api/v1/client/webhooks/${encodeURIComponent(webhookId)}/proxy`, body, opts);
  }

  offlineActivate(body, opts = {}) {
    return this.signedPost('/api/v1/client/offline/activate', body, opts);
  }

  rpcPost(rpcPath, apiKey, body = {}, opts = {}) {
    let fullPath = rpcPath;
    if (!fullPath.startsWith('/api/v1/licenses/')) {
      const clean = fullPath.replace(/^\/+/, '');
      fullPath = `/api/v1/licenses/${clean}`;
    }
    return this.signedPost(fullPath, body, { ...opts, apiKey });
  }

  portalSession(body, opts = {}) {
    return rawRequest(this.baseUrl, 'POST', '/api/v1/portal/session', {
      ...opts,
      body,
      timeoutMs: opts.timeoutMs ?? this.defaultTimeoutMs,
    });
  }

  _normalizePortalPath(portalPath) {
    if (portalPath.startsWith('/api/v1/portal/')) return portalPath;
    return `/api/v1/portal/${portalPath.replace(/^\/+/, '')}`;
  }

  portalGet(portalPath, portalToken, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (portalToken && !hasHeader(headers, 'authorization')) {
      headers.authorization = `Bearer ${portalToken}`;
    }
    return rawRequest(this.baseUrl, 'GET', this._normalizePortalPath(portalPath), {
      ...opts,
      headers,
      timeoutMs: opts.timeoutMs ?? this.defaultTimeoutMs,
    });
  }

  portalPost(portalPath, portalToken, body = {}, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (portalToken && !hasHeader(headers, 'authorization')) {
      headers.authorization = `Bearer ${portalToken}`;
    }
    return rawRequest(this.baseUrl, 'POST', this._normalizePortalPath(portalPath), {
      ...opts,
      headers,
      body,
      timeoutMs: opts.timeoutMs ?? this.defaultTimeoutMs,
    });
  }
}
