import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import {
  canonicalizeJsonBuffer,
  type CoreContext,
  type CreatePolicyInput,
  type CreateProductInput,
  ed25519PublicKeyFromRaw,
  ed25519Verify,
  type JwksDocument,
  randomBase64Url,
  randomHex,
  verifyHttpResponseSignature,
  verifyRfc9421ResponseSignature,
} from '@sls/core';
import { buildServer } from '../../src/app.js';
import { encodeFrame, FrameDecoder } from '../../src/socket/framing.js';
import type { SignedServerFrame } from '../../src/socket/protocol.js';
import type { BuildServerOptions, BuiltServer } from '../../src/types.js';

let cachedCertPair: { dir: string; certPath: string; keyPath: string; spkiSha256: string } | null =
  null;

export function ensureTestTlsCerts(): {
  certPath: string;
  keyPath: string;
  spkiSha256: string;
} {
  if (cachedCertPair && fs.existsSync(cachedCertPair.certPath) && fs.existsSync(cachedCertPair.keyPath)) {
    return cachedCertPair;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-test-certs-'));
  const scriptPath = path.resolve(process.cwd(), '../scripts/generate-certs.mjs');
  const out = execFileSync(process.execPath, [scriptPath, '--out', dir, '--cn', 'localhost'], {
    encoding: 'utf8',
  });
  const parsed = JSON.parse(out.trim()) as {
    certPath: string;
    keyPath: string;
    spkiSha256: string;
  };
  cachedCertPair = { dir, ...parsed };
  return parsed;
}

export interface TestServerHandle {
  built: BuiltServer;
  core: CoreContext;
  tmpDir: string;
  httpPort: number;
  httpHost: string;
  baseUrl: string;
  tlsPort: number | null;
  tlsHost: string | null;
  certPath: string;
  spkiSha256: string;
  cleanup(): Promise<void>;
}

export async function createTestServer(opts?: {
  env?: Record<string, string | undefined>;
  tlsEnabled?: boolean;
  staticDir?: string;
  adminPlugin?: BuildServerOptions['adminPlugin'];
  startWorkers?: boolean;
}): Promise<TestServerHandle> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-server-test-'));
  const dbPath = path.join(tmpDir, 'test.db');
  const vaultDir = path.join(tmpDir, 'vault');
  const certs = ensureTestTlsCerts();

  const tlsEnabled = opts?.tlsEnabled ?? false;
  const env: Record<string, string | undefined> = {
    NODE_ENV: 'test',
    LOG_LEVEL: 'error',
    SERVER_MODE: 'combined',
    HTTP_HOST: '127.0.0.1',
    HTTP_PORT: '0',
    TLS_ENABLED: tlsEnabled ? 'true' : 'false',
    TLS_HOST: '127.0.0.1',
    TLS_PORT: '0',
    TLS_MIN_VERSION: 'TLSv1.2',
    TLS_CERT_PATH: certs.certPath,
    TLS_KEY_PATH: certs.keyPath,
    DB_DIALECT: 'sqlite',
    DB_PATH: dbPath,
    VAULT_DIR: vaultDir,
    STATIC_DIR: opts?.staticDir ?? path.join(tmpDir, 'nonexistent-spa'),
    CORS_ORIGINS: 'http://localhost:5173,http://127.0.0.1:5173',
    COOKIE_SECURE: 'false',
    TRUST_PROXY: 'false',
    CLOCK_SKEW_MS: '300000',
    RATE_LIMIT_ENABLED: 'true',
    RATE_LIMIT_GLOBAL_RPM: '5000',
    RATE_LIMIT_VALIDATE_RPM: '5000',
    RATE_LIMIT_AUTH_RPM: '100',
    MASTER_KEK: randomHex(32),
    KEY_PEPPER: randomHex(32),
    TOKEN_PEPPER: randomHex(32),
    LEASE_REAPER_INTERVAL_MS: '0',
    WEBHOOK_WORKER_INTERVAL_MS: '0',
    TELEMETRY_FLUSH_INTERVAL_MS: '0',
    ...opts?.env,
  };

  const built = await buildServer({
    env,
    adminPlugin: opts?.adminPlugin,
    startWorkersOnStart: opts?.startWorkers ?? false,
  });
  const started = await built.start();

  return {
    built,
    core: built.ctx.core,
    tmpDir,
    httpPort: started.httpPort!,
    httpHost: '127.0.0.1',
    baseUrl: started.httpUrl!,
    tlsPort: started.tlsPort,
    tlsHost: started.tlsHost,
    certPath: certs.certPath,
    spkiSha256: certs.spkiSha256,
    async cleanup() {
      await built.stop();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    },
  };
}

export interface RawHttpResponse {
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  rawBody: Buffer;
  text: string;
  json<T = Record<string, unknown>>(): T;
}

export async function rawHttpRequest(
  port: number,
  urlPath: string,
  opts?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string | Buffer | Record<string, unknown>;
    agent?: http.Agent;
  },
): Promise<RawHttpResponse> {
  const method = opts?.method ?? 'GET';
  const headers: Record<string, string> = { ...(opts?.headers ?? {}) };
  let payload: Buffer = Buffer.alloc(0);

  if (opts?.body !== undefined) {
    if (Buffer.isBuffer(opts.body)) {
      payload = opts.body;
    } else if (typeof opts.body === 'string') {
      payload = Buffer.from(opts.body, 'utf8');
    } else {
      payload = Buffer.from(JSON.stringify(opts.body), 'utf8');
      if (!Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) {
        headers['content-type'] = 'application/json';
      }
    }
    headers['content-length'] = String(payload.byteLength);
  }

  return await new Promise<RawHttpResponse>((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        path: urlPath,
        method,
        headers,
        agent: opts?.agent,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const rawBody = Buffer.concat(chunks);
          const text = rawBody.toString('utf8');
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            rawBody,
            text,
            json<T = Record<string, unknown>>() {
              return JSON.parse(text) as T;
            },
          });
        });
        res.on('error', reject);
      },
    );
    req.on('error', reject);
    if (payload.byteLength > 0) req.write(payload);
    req.end();
  });
}

export function buildKeyResolverFromJwks(
  jwks: JwksDocument,
): (kid: string) => crypto.KeyObject | null {
  const map = new Map<string, crypto.KeyObject>();
  for (const k of jwks.keys) {
    map.set(k.kid, ed25519PublicKeyFromRaw(k.x));
  }
  return (kid: string) => map.get(kid) ?? null;
}

export function verifyClientHttpSignature(opts: {
  method: string;
  url: string;
  host: string;
  resp: RawHttpResponse;
  jwks: JwksDocument;
  expectedNonce?: string;
  verifyRfc9421?: boolean;
}) {
  const resolver = buildKeyResolverFromJwks(opts.jwks);
  const dateHeader = String(opts.resp.headers.date ?? '');
  const serverTimeMs = Number(opts.resp.headers['x-server-time']);
  const responseNonce = String(opts.resp.headers['x-response-nonce'] ?? '');
  const digestHeader = String(opts.resp.headers.digest ?? '');
  const signatureHeader = String(opts.resp.headers['x-license-signature'] ?? '');

  const primary = verifyHttpResponseSignature(
    {
      method: opts.method,
      url: opts.url,
      host: opts.host,
      statusCode: opts.resp.statusCode,
      date: dateHeader,
      serverTimeMs,
      responseNonce,
      rawBody: opts.resp.rawBody,
      digestHeader,
      signatureHeader,
      expectedNonce: opts.expectedNonce,
    },
    resolver,
  );

  if (!opts.verifyRfc9421) {
    return { primary, rfc9421: null };
  }

  const rfc9421 = verifyRfc9421ResponseSignature(
    {
      method: opts.method,
      url: opts.url,
      host: opts.host,
      statusCode: opts.resp.statusCode,
      date: dateHeader,
      serverTimeMs,
      responseNonce,
      rawBody: opts.resp.rawBody,
      contentDigestHeader: String(opts.resp.headers['content-digest'] ?? ''),
      signatureInputHeader: String(opts.resp.headers['signature-input'] ?? ''),
      signatureHeader: String(opts.resp.headers.signature ?? ''),
      expectedNonce: opts.expectedNonce,
    },
    resolver,
  );
  return { primary, rfc9421 };
}

export function seedBasicFixture(
  core: CoreContext,
  opts?: {
    product?: Partial<CreateProductInput>;
    policy?: Partial<CreatePolicyInput>;
    entitlementSlugs?: string[];
  },
) {
  const slug = opts?.product?.slug ?? `app-${randomHex(4)}`;
  const product = core.products.create({
    slug,
    name: opts?.product?.name ?? 'Demo App',
    keyPrefix: opts?.product?.keyPrefix ?? 'DEMO',
    enumerationProtection: opts?.product?.enumerationProtection ?? 'STANDARD',
    ...opts?.product,
  });

  const policy = core.policies.create({
    productId: product.id,
    name: opts?.policy?.name ?? 'Default Policy',
    model: opts?.policy?.model ?? 'FLOATING',
    durationSeconds: opts?.policy?.durationSeconds ?? 86_400 * 30,
    expirationBasis: opts?.policy?.expirationBasis ?? 'FROM_CREATION',
    maxMachines: opts?.policy?.maxMachines !== undefined ? opts.policy.maxMachines : 2,
    leaseTtlSeconds: opts?.policy?.leaseTtlSeconds ?? 600,
    heartbeatIntervalSeconds: opts?.policy?.heartbeatIntervalSeconds ?? 60,
    allowOffline: opts?.policy?.allowOffline ?? true,
    allowBorrow: opts?.policy?.allowBorrow ?? true,
    maxBorrowSeconds: opts?.policy?.maxBorrowSeconds ?? 86_400,
    ...opts?.policy,
  });

  const entitlements = (opts?.entitlementSlugs ?? []).map((entSlug) => {
    const ent = core.entitlements.create(product.id, {
      slug: entSlug,
      name: entSlug.toUpperCase(),
    });
    core.policies.attachEntitlement(policy.id, ent.id);
    return ent;
  });

  const created = core.licenses.create({
    productId: product.id,
    policyId: policy.id,
  });

  return {
    product,
    policy,
    entitlements,
    license: created.license,
    licenseKey: created.plaintextKey,
  };
}

export function verifyTlsServerFrameSignature(
  frame: SignedServerFrame,
  jwks: JwksDocument,
): boolean {
  const resolver = buildKeyResolverFromJwks(jwks);
  const pub = resolver(frame.kid);
  if (!pub) return false;
  const { signature, ...unsigned } = frame;
  const canonical = canonicalizeJsonBuffer(unsigned);
  return ed25519Verify(canonical, Buffer.from(signature, 'base64'), pub);
}

export class TestTlsV2Client {
  readonly socket: tls.TLSSocket;
  private readonly decoder = new FrameDecoder(524_288);
  private readonly queue: SignedServerFrame[] = [];
  private readonly waiters: Array<{
    resolve: (f: SignedServerFrame) => void;
    reject: (e: Error) => void;
    timer: NodeJS.Timeout;
  }> = [];
  private closed = false;

  constructor(socket: tls.TLSSocket) {
    this.socket = socket;
    socket.on('data', (chunk: Buffer) => {
      const frames = this.decoder.push(chunk) as SignedServerFrame[];
      for (const f of frames) {
        const waiter = this.waiters.shift();
        if (waiter) {
          clearTimeout(waiter.timer);
          waiter.resolve(f);
        } else {
          this.queue.push(f);
        }
      }
    });
    socket.on('close', () => {
      this.closed = true;
      while (this.waiters.length > 0) {
        const w = this.waiters.shift()!;
        clearTimeout(w.timer);
        w.reject(new Error('TLS socket closed before receiving frame'));
      }
    });
  }

  static async connect(port: number, opts?: { minVersion?: tls.SecureVersion; ca?: Buffer }): Promise<TestTlsV2Client> {
    const socket = await new Promise<tls.TLSSocket>((resolve, reject) => {
      const sock = tls.connect(
        {
          host: '127.0.0.1',
          port,
          servername: 'localhost',
          ca: opts?.ca,
          rejectUnauthorized: Boolean(opts?.ca),
          minVersion: opts?.minVersion ?? 'TLSv1.2',
          maxVersion: 'TLSv1.3',
        },
        () => resolve(sock),
      );
      sock.once('error', reject);
    });
    return new TestTlsV2Client(socket);
  }

  nextFrame(timeoutMs = 5_000): Promise<SignedServerFrame> {
    if (this.queue.length > 0) {
      return Promise.resolve(this.queue.shift()!);
    }
    if (this.closed) {
      return Promise.reject(new Error('TLS socket already closed'));
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.findIndex((w) => w.resolve === resolve);
        if (idx >= 0) this.waiters.splice(idx, 1);
        reject(new Error(`Timed out waiting for TLS frame after ${timeoutMs}ms`));
      }, timeoutMs);
      this.waiters.push({ resolve, reject, timer });
    });
  }

  sendFrame(frame: {
    type: string;
    seq: number;
    timestamp?: number;
    nonce?: string;
    payload?: Record<string, unknown>;
  }): string {
    const nonce = frame.nonce ?? randomBase64Url(24);
    const wire = encodeFrame({
      type: frame.type,
      seq: frame.seq,
      timestamp: frame.timestamp ?? Date.now(),
      nonce,
      payload: frame.payload ?? {},
    });
    this.socket.write(wire);
    return nonce;
  }

  sendRaw(buf: Buffer): void {
    this.socket.write(buf);
  }

  close(): void {
    this.socket.destroy();
  }
}
