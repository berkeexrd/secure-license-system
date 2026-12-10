import crypto from 'node:crypto';
import http from 'node:http';
import {
  type CoreContext,
  generateX25519KeyPair,
  type UserPublicDto,
  type UserRole,
} from '@sls/core';
import {
  rawHttpRequest,
  type RawHttpResponse,
  type TestServerHandle,
  TestTlsV2Client,
} from '../helpers/test-server.js';

export const STRONG_TEST_PASSWORD = 'Str0ng!AdminPassword#2026';

export function extractSessionCookie(headers: http.IncomingHttpHeaders): string | null {
  const raw = headers['set-cookie'];
  if (!raw) return null;
  const list = Array.isArray(raw) ? raw : [raw];
  for (const item of list) {
    const match = /^sls_session=([^;]+)/.exec(item.trim());
    if (match) {
      return match[1];
    }
  }
  return null;
}

export function extractSetCookieHeader(headers: http.IncomingHttpHeaders): string {
  const raw = headers['set-cookie'];
  if (!raw) return '';
  return Array.isArray(raw) ? raw.join('; ') : raw;
}

export async function createStaffUser(
  core: CoreContext,
  opts: {
    username: string;
    email?: string;
    password?: string;
    role: UserRole;
  },
): Promise<UserPublicDto> {
  return await core.users.create({
    username: opts.username,
    email: opts.email ?? `${opts.username}@example.test`,
    password: opts.password ?? STRONG_TEST_PASSWORD,
    role: opts.role,
  });
}

export async function adminRequest(
  port: number,
  urlPath: string,
  opts?: {
    method?: string;
    cookie?: string | null;
    csrfToken?: string | null;
    bearer?: string | null;
    headers?: Record<string, string>;
    body?: string | Buffer | Record<string, unknown>;
  },
): Promise<RawHttpResponse> {
  const headers: Record<string, string> = { ...(opts?.headers ?? {}) };
  if (opts?.cookie) {
    headers.cookie = `sls_session=${opts.cookie}`;
  }
  if (opts?.csrfToken) {
    headers['x-csrf-token'] = opts.csrfToken;
  }
  if (opts?.bearer) {
    headers.authorization = `Bearer ${opts.bearer}`;
  }
  return await rawHttpRequest(port, urlPath, {
    method: opts?.method ?? 'GET',
    headers,
    body: opts?.body,
  });
}

export interface AdminLoginResult {
  resp: RawHttpResponse;
  cookie: string | null;
  csrfToken: string | null;
  requiresTotp: boolean;
  user: UserPublicDto | null;
}

export async function loginAdmin(
  port: number,
  identifier: string,
  password: string = STRONG_TEST_PASSWORD,
): Promise<AdminLoginResult> {
  const resp = await rawHttpRequest(port, '/api/v1/admin/auth/login', {
    method: 'POST',
    body: { username: identifier, password },
  });
  const cookie = extractSessionCookie(resp.headers);
  if (resp.statusCode !== 200) {
    return { resp, cookie, csrfToken: null, requiresTotp: false, user: null };
  }
  const parsed = resp.json<{
    success: true;
    data: { requiresTotp: boolean; csrfToken: string; user: UserPublicDto };
  }>();
  return {
    resp,
    cookie,
    csrfToken: parsed.data.csrfToken,
    requiresTotp: parsed.data.requiresTotp,
    user: parsed.data.user,
  };
}

export interface MultipartPartInput {
  name: string;
  value?: string;
  filename?: string;
  contentType?: string;
  data?: Buffer;
}

export function buildMultipartPayload(parts: readonly MultipartPartInput[]): {
  contentType: string;
  body: Buffer;
} {
  const boundary = `----SlsBoundary${crypto.randomBytes(12).toString('hex')}`;
  const chunks: Buffer[] = [];

  for (const part of parts) {
    chunks.push(Buffer.from(`--${boundary}\r\n`, 'utf8'));
    if (part.filename !== undefined) {
      chunks.push(
        Buffer.from(
          `Content-Disposition: form-data; name="${part.name}"; filename="${part.filename}"\r\n`,
          'utf8',
        ),
      );
      chunks.push(
        Buffer.from(
          `Content-Type: ${part.contentType ?? 'application/octet-stream'}\r\n\r\n`,
          'utf8',
        ),
      );
      chunks.push(part.data ?? Buffer.alloc(0));
      chunks.push(Buffer.from('\r\n', 'utf8'));
    } else {
      chunks.push(Buffer.from(`Content-Disposition: form-data; name="${part.name}"\r\n\r\n`, 'utf8'));
      chunks.push(Buffer.from(part.value ?? '', 'utf8'));
      chunks.push(Buffer.from('\r\n', 'utf8'));
    }
  }
  chunks.push(Buffer.from(`--${boundary}--\r\n`, 'utf8'));

  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    body: Buffer.concat(chunks),
  };
}

export interface ParsedSseEvent {
  id: string | null;
  event: string;
  data: string;
  json<T = Record<string, unknown>>(): T;
}

export interface SseClientHandle {
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  events: ParsedSseEvent[];
  waitForEvent(
    predicate: (e: ParsedSseEvent) => boolean,
    timeoutMs?: number,
  ): Promise<ParsedSseEvent>;
  waitForClose(timeoutMs?: number): Promise<void>;
  close(): void;
}

export async function openSseStream(
  port: number,
  opts?: { cookie?: string | null; bearer?: string | null; headers?: Record<string, string> },
): Promise<SseClientHandle> {
  const headers: Record<string, string> = {
    accept: 'text/event-stream',
    ...(opts?.headers ?? {}),
  };
  if (opts?.cookie) {
    headers.cookie = `sls_session=${opts.cookie}`;
  }
  if (opts?.bearer) {
    headers.authorization = `Bearer ${opts.bearer}`;
  }

  return await new Promise<SseClientHandle>((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: '/api/v1/admin/realtime/stream',
        method: 'GET',
        headers,
      },
      (res) => {
        const events: ParsedSseEvent[] = [];
        const eventWaiters: Array<{
          predicate: (e: ParsedSseEvent) => boolean;
          resolve: (e: ParsedSseEvent) => void;
          reject: (err: Error) => void;
          timer: NodeJS.Timeout;
        }> = [];
        const closeWaiters: Array<{
          resolve: () => void;
          reject: (err: Error) => void;
          timer: NodeJS.Timeout;
        }> = [];
        let closed = false;
        let buffer = '';

        const emitParsedBlock = (block: string): void => {
          const lines = block.split(/\r?\n/);
          let id: string | null = null;
          let eventName = 'message';
          const dataLines: string[] = [];
          for (const line of lines) {
            if (!line || line.startsWith(':')) continue;
            if (line.startsWith('id:')) {
              id = line.slice(3).trim();
            } else if (line.startsWith('event:')) {
              eventName = line.slice(6).trim();
            } else if (line.startsWith('data:')) {
              dataLines.push(line.slice(5).trimStart());
            }
          }
          if (dataLines.length === 0) return;
          const data = dataLines.join('\n');
          const parsed: ParsedSseEvent = {
            id,
            event: eventName,
            data,
            json<T = Record<string, unknown>>() {
              return JSON.parse(data) as T;
            },
          };
          events.push(parsed);

          for (let i = eventWaiters.length - 1; i >= 0; i--) {
            const w = eventWaiters[i];
            if (w.predicate(parsed)) {
              clearTimeout(w.timer);
              eventWaiters.splice(i, 1);
              w.resolve(parsed);
            }
          }
        };

        res.on('data', (chunk: Buffer) => {
          buffer += chunk.toString('utf8');
          let sepIdx = buffer.indexOf('\n\n');
          while (sepIdx !== -1) {
            const block = buffer.slice(0, sepIdx);
            buffer = buffer.slice(sepIdx + 2);
            emitParsedBlock(block);
            sepIdx = buffer.indexOf('\n\n');
          }
        });

        const markClosed = (): void => {
          if (closed) return;
          closed = true;
          while (closeWaiters.length > 0) {
            const cw = closeWaiters.shift()!;
            clearTimeout(cw.timer);
            cw.resolve();
          }
          while (eventWaiters.length > 0) {
            const ew = eventWaiters.shift()!;
            clearTimeout(ew.timer);
            ew.reject(new Error('SSE stream closed before expected event arrived'));
          }
        };

        res.on('end', markClosed);
        res.on('close', markClosed);

        resolve({
          statusCode: res.statusCode ?? 0,
          headers: res.headers,
          events,
          waitForEvent(predicate, timeoutMs = 4_000) {
            const existing = events.find(predicate);
            if (existing) return Promise.resolve(existing);
            if (closed) {
              return Promise.reject(new Error('SSE stream already closed'));
            }
            return new Promise<ParsedSseEvent>((resWait, rejWait) => {
              const timer = setTimeout(() => {
                const idx = eventWaiters.findIndex((w) => w.resolve === resWait);
                if (idx >= 0) eventWaiters.splice(idx, 1);
                rejWait(new Error(`Timed out waiting for SSE event after ${timeoutMs}ms`));
              }, timeoutMs);
              eventWaiters.push({ predicate, resolve: resWait, reject: rejWait, timer });
            });
          },
          waitForClose(timeoutMs = 4_000) {
            if (closed) return Promise.resolve();
            return new Promise<void>((resClose, rejClose) => {
              const timer = setTimeout(() => {
                const idx = closeWaiters.findIndex((w) => w.resolve === resClose);
                if (idx >= 0) closeWaiters.splice(idx, 1);
                rejClose(new Error(`Timed out waiting for SSE close after ${timeoutMs}ms`));
              }, timeoutMs);
              closeWaiters.push({ resolve: resClose, reject: rejClose, timer });
            });
          },
          close() {
            req.destroy();
          },
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

export async function connectAuthenticatedTlsClient(
  server: TestServerHandle,
  opts: {
    productSlug: string;
    licenseKey?: string;
    username?: string;
    password?: string;
    fingerprint: string;
  },
): Promise<{
  client: TestTlsV2Client;
  leaseId: string;
  leaseToken: string;
  machineId: string | null;
}> {
  if (!server.tlsPort) {
    throw new Error('Test server does not have TLS enabled');
  }
  const client = await TestTlsV2Client.connect(server.tlsPort);
  const hello = await client.nextFrame();
  if (hello.type !== 'SERVER_HELLO') {
    throw new Error(`Expected SERVER_HELLO, got ${hello.type}`);
  }

  const kp = generateX25519KeyPair();
  const payload: Record<string, unknown> = {
    product: opts.productSlug,
    fingerprint: opts.fingerprint,
    client_x25519_pub: kp.publicKeyB64Url,
  };
  if (opts.licenseKey) payload.license_key = opts.licenseKey;
  if (opts.username) payload.username = opts.username;
  if (opts.password) payload.password = opts.password;

  client.sendFrame({
    type: 'AUTH_REQUEST',
    seq: 1,
    payload,
  });

  const authResp = await client.nextFrame();
  if (authResp.type !== 'AUTH_RESPONSE' || authResp.payload.valid !== true) {
    client.close();
    throw new Error(`TLS auth failed: ${JSON.stringify(authResp.payload)}`);
  }

  const leaseObj = authResp.payload.lease as { id?: string } | undefined;
  const machineObj = authResp.payload.machine as { id?: string } | undefined;
  const leaseId = String(leaseObj?.id ?? authResp.payload.lease_id ?? '');
  const leaseToken = String(authResp.payload.lease_token ?? '');
  const machineId =
    typeof authResp.payload.machine_id === 'string'
      ? authResp.payload.machine_id
      : (machineObj?.id ?? null);

  return { client, leaseId, leaseToken, machineId };
}
