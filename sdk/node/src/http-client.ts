import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { ReadableStream as WebReadableStream } from 'node:stream/web';
import { ClockGuard, FileClockStateStore } from './clock-guard.js';
import {
  generateX25519KeyPair,
  randomBase64Url,
  safeEqual,
  unwrapX25519Payload,
} from './crypto.js';
import {
  ApiError,
  ClockRollbackError,
  IntegrityError,
  ProtocolError,
  SignatureVerificationError,
} from './errors.js';
import {
  verifyHttpResponseSignature,
  verifyRfc9421ResponseSignature,
} from './http-signature.js';
import { Ed25519KeyRing } from './key-ring.js';
import { verifyOfflineCert, verifySignedCrl } from './offline-cert.js';
import type {
  ActivateRequest,
  ActivateResponseData,
  BorrowRequest,
  BorrowResponseData,
  ChallengeData,
  ClientEnvelope,
  DeactivateRequest,
  DownloadFileResult,
  DownloadTicketData,
  GetVariablesRequest,
  HeartbeatRequest,
  HeartbeatResponseData,
  JwksDocument,
  LicenseHttpClientOptions,
  LoginRequest,
  LoginResponseData,
  OfflineActivateResponseData,
  OfflineActivationReqPayload,
  RegisterRequest,
  SignedCrlDocument,
  UpgradeRequest,
  ValidateRequest,
  ValidateResponseData,
  VariablesResponseData,
  VerifiedHttpResponse,
  VerifyOfflineCertObjectInput,
  VerifyOfflineCertOptions,
  VerifyOfflineCertResult,
} from './types.js';

export class LicenseHttpClient {
  private readonly baseUrl: URL;
  private readonly defaultProduct?: string;
  private readonly keyRing: Ed25519KeyRing;
  private readonly autoFetchJwks: boolean;
  private readonly clockSkewMs: number;
  private readonly clockGuard?: ClockGuard;
  private readonly requestRfc9421: boolean;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof globalThis.fetch;

  private lastSeenServerTimeMs: number | null = null;
  private heartbeatTimer: NodeJS.Timeout | null = null;
  private heartbeatLoopGen = 0;

  constructor(options: LicenseHttpClientOptions) {
    const rawBaseUrl = options.baseUrl ?? options.serverUrl;
    if (!rawBaseUrl) {
      throw new ProtocolError('INVALID_OPTIONS', 'baseUrl or serverUrl is required');
    }
    this.baseUrl = new URL(rawBaseUrl);
    this.defaultProduct = options.product ?? options.productSlug;
    const initialPubKey = options.publicKey ?? options.publicKeyB64Url;
    this.keyRing = new Ed25519KeyRing({
      publicKey: initialPubKey,
      jwks: options.jwks,
      refreshCooldownMs: options.jwksRefreshCooldownMs ?? 5_000,
    });
    this.autoFetchJwks = options.autoFetchJwks ?? (initialPubKey === undefined && options.jwks === undefined);
    this.clockSkewMs = options.clockSkewMs ?? 300_000;
    this.clockGuard =
      options.clockGuard ??
      (options.clockStatePath
        ? new ClockGuard({ store: new FileClockStateStore(options.clockStatePath) })
        : undefined);
    this.requestRfc9421 = options.requestRfc9421 ?? false;
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
  }

  getKeyRing(): Ed25519KeyRing {
    return this.keyRing;
  }

  getLastSeenServerTimeMs(): number | null {
    return this.lastSeenServerTimeMs;
  }

  private buildUrl(relativePath: string): URL {
    const cleanBase = this.baseUrl.toString().replace(/\/+$/, '');
    const cleanRel = relativePath.startsWith('/') ? relativePath : `/${relativePath}`;
    return new URL(`${cleanBase}${cleanRel}`);
  }

  private async fetchWithTimeout(url: URL, init: RequestInit): Promise<Response> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    timer.unref?.();
    try {
      return await this.fetchImpl(url, {
        ...init,
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  async fetchJwks(): Promise<JwksDocument> {
    const url = this.buildUrl('/.well-known/jwks.json');
    const resp = await this.fetchWithTimeout(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
    if (!resp.ok) {
      throw new ApiError(resp.status, 'JWKS_FETCH_FAILED', `Failed to fetch JWKS (HTTP ${resp.status})`);
    }
    let doc: JwksDocument;
    try {
      doc = (await resp.json()) as JwksDocument;
    } catch (err) {
      throw new SignatureVerificationError(
        'INVALID_JWKS',
        'JWKS response is not valid JSON',
        undefined,
        { cause: err },
      );
    }
    this.keyRing.loadJwks(doc, { replace: true });
    return doc;
  }

  async fetchCrl(productIdOrSlug: string): Promise<SignedCrlDocument> {
    if (this.keyRing.size() === 0 && this.autoFetchJwks) {
      await this.keyRing.refreshIfAllowed(() => this.fetchJwks(), true);
    }
    const url = this.buildUrl(`/api/v1/products/${encodeURIComponent(productIdOrSlug)}/crl`);
    const resp = await this.fetchWithTimeout(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
    if (!resp.ok) {
      throw new ApiError(resp.status, 'CRL_FETCH_FAILED', `Failed to fetch CRL (HTTP ${resp.status})`);
    }
    let crl: SignedCrlDocument;
    try {
      crl = (await resp.json()) as SignedCrlDocument;
    } catch (err) {
      throw new SignatureVerificationError(
        'MALFORMED_CRL',
        'CRL response is not valid JSON',
        undefined,
        { cause: err },
      );
    }

    let check = verifySignedCrl(crl, this.keyRing, { clockSkewMs: this.clockSkewMs });
    if (!check.valid && check.reason === 'UNKNOWN_CRL_KID' && this.autoFetchJwks) {
      const refreshed = await this.keyRing.refreshIfAllowed(() => this.fetchJwks());
      if (refreshed > 0) {
        check = verifySignedCrl(crl, this.keyRing, { clockSkewMs: this.clockSkewMs });
      }
    }
    if (!check.valid) {
      const crlKid =
        crl && typeof crl === 'object' && typeof (crl as { kid?: unknown }).kid === 'string'
          ? (crl as { kid: string }).kid
          : undefined;
      throw new SignatureVerificationError(
        check.reason ?? 'INVALID_CRL_SIGNATURE',
        `CRL signature verification failed: ${check.reason ?? 'unknown'}`,
        crlKid,
      );
    }
    return crl;
  }

  private async verifySignedRawResponse<T>(params: {
    method: string;
    url: URL;
    resp: Response;
    rawBody: Buffer;
    sentNonce: string;
    isChallengeEndpoint?: boolean;
  }): Promise<VerifiedHttpResponse<T>> {
    const { method, url, resp, rawBody, sentNonce, isChallengeEndpoint } = params;

    const headersObj: Record<string, string> = {};
    resp.headers.forEach((v, k) => {
      headersObj[k.toLowerCase()] = v;
    });

    const dateHeader = headersObj.date;
    const serverTimeRaw = headersObj['x-server-time'];
    const responseNonce = headersObj['x-response-nonce'];
    const digestHeader = headersObj.digest;
    const sigHeader = headersObj['x-license-signature'];

    if (!dateHeader || !serverTimeRaw || !responseNonce || !digestHeader || !sigHeader) {
      throw new SignatureVerificationError(
        'MISSING_REQUIRED_HEADERS',
        'Signed response missing required Ed25519 signature headers',
      );
    }

    const trimmedServerTime = serverTimeRaw.trim();
    if (!/^-?\d+$/.test(trimmedServerTime)) {
      throw new SignatureVerificationError(
        'MALFORMED_SIGNATURE_HEADER',
        'X-Server-Time header is not a valid Unix ms integer',
      );
    }
    const serverTimeMs = Number(trimmedServerTime);
    if (!Number.isSafeInteger(serverTimeMs)) {
      throw new SignatureVerificationError(
        'MALFORMED_SIGNATURE_HEADER',
        'X-Server-Time header is out of safe integer range',
      );
    }
    if (!Number.isFinite(serverTimeMs) || serverTimeMs <= 0) {
      throw new ClockRollbackError(
        `Invalid non-positive server timestamp (${String(serverTimeMs)})`,
        serverTimeMs,
        this.lastSeenServerTimeMs ?? 1,
      );
    }

    // Per PROJECT.md §3: X-Response-Nonce strictly echoes our X-Request-Nonce across all endpoints (including /challenge)
    const expectServerIssuedChallenge = Boolean(isChallengeEndpoint && resp.status === 200);
    const expectedNonce = sentNonce;
    const targetPathAndQuery = `${url.pathname}${url.search}`;
    const hostHeader = url.host.toLowerCase();

    const effectiveLastSeen = this.clockGuard?.getLastSeenMs() ?? this.lastSeenServerTimeMs;

    const runVerify = () =>
      verifyHttpResponseSignature(
        {
          method,
          url: targetPathAndQuery,
          host: hostHeader,
          date: dateHeader,
          serverTimeMs,
          responseNonce,
          rawBody,
          digestHeader,
          signatureHeader: sigHeader,
          expectedNonce,
          nowMs: Date.now(),
          maxSkewMs: this.clockSkewMs,
          lastSeenServerTimeMs: effectiveLastSeen,
        },
        (kid) => this.keyRing.resolve(kid),
      );

    let sigResult = runVerify();
    if (!sigResult.valid && sigResult.reason === 'UNKNOWN_KID' && this.autoFetchJwks) {
      const refreshed = await this.keyRing.refreshIfAllowed(() => this.fetchJwks());
      if (refreshed > 0) {
        sigResult = runVerify();
      }
    }

    if (!sigResult.valid) {
      if (sigResult.reason === 'CLOCK_ROLLBACK') {
        throw new ClockRollbackError(
          `Server response timestamp ${serverTimeMs} rolled back behind ${String(effectiveLastSeen)}`,
          serverTimeMs,
          effectiveLastSeen ?? serverTimeMs,
        );
      }
      throw new SignatureVerificationError(
        sigResult.reason ?? 'INVALID_SIGNATURE',
        `HTTP response signature verification failed: ${sigResult.reason ?? 'unknown'}`,
        sigResult.kid,
      );
    }

    // Optional / requested RFC 9421 verification
    let rfc9421Verified = false;
    const hasRfc9421Headers =
      typeof headersObj['signature-input'] === 'string' &&
      typeof headersObj.signature === 'string' &&
      typeof headersObj['content-digest'] === 'string';

    if (this.requestRfc9421 || hasRfc9421Headers) {
      if (!hasRfc9421Headers) {
        throw new SignatureVerificationError(
          'MISSING_REQUIRED_HEADERS',
          'RFC 9421 signature headers requested via Accept-Signature but missing from response',
          sigResult.kid,
        );
      }
      const rfcRes = verifyRfc9421ResponseSignature(
        {
          method,
          url: targetPathAndQuery,
          host: hostHeader,
          statusCode: resp.status,
          date: dateHeader,
          serverTimeMs,
          responseNonce,
          rawBody,
          contentDigestHeader: headersObj['content-digest'],
          signatureInputHeader: headersObj['signature-input'],
          signatureHeader: headersObj.signature,
          expectedNonce,
        },
        (kid) => this.keyRing.resolve(kid),
      );
      if (!rfcRes.valid) {
        throw new SignatureVerificationError(
          rfcRes.reason ?? 'INVALID_SIGNATURE',
          `RFC 9421 HTTP signature verification failed: ${rfcRes.reason ?? 'unknown'}`,
          rfcRes.kid,
        );
      }
      rfc9421Verified = true;
    }

    // Parse body ONLY AFTER Ed25519 signature over raw wire bytes passes!
    let parsedBody: unknown;
    try {
      parsedBody = JSON.parse(rawBody.toString('utf8'));
    } catch (err) {
      throw new ProtocolError('MALFORMED_JSON', 'Signed server response is not valid JSON', { cause: err });
    }

    if (!parsedBody || typeof parsedBody !== 'object' || Array.isArray(parsedBody)) {
      throw new ProtocolError('MALFORMED_ENVELOPE', 'Signed server response must be a JSON object');
    }

    const bodyRec = parsedBody as Record<string, unknown>;
    if (typeof bodyRec.serverTime === 'number' && bodyRec.serverTime !== serverTimeMs) {
      throw new SignatureVerificationError(
        'BODY_HEADER_MISMATCH',
        'Response body serverTime does not match signed X-Server-Time header',
        sigResult.kid,
      );
    }
    if (typeof bodyRec.nonce === 'string' && !safeEqual(bodyRec.nonce, responseNonce)) {
      throw new SignatureVerificationError(
        'NONCE_MISMATCH',
        'Response body nonce does not match signed X-Response-Nonce header',
        sigResult.kid,
      );
    }
    if (expectServerIssuedChallenge) {
      const dataObj = bodyRec.data as Record<string, unknown> | undefined;
      if (
        !dataObj ||
        typeof dataObj.challenge !== 'string' ||
        dataObj.challenge.length < 16
      ) {
        throw new SignatureVerificationError(
          'NONCE_MISMATCH',
          'Challenge response missing valid server-issued data.challenge (>= 16 chars)',
          sigResult.kid,
        );
      }
    }

    // Advance monotonic timestamp watermark ONLY AFTER full crypto & body verification!
    if (this.clockGuard) {
      this.clockGuard.observeServerTime(serverTimeMs, false);
    }
    this.lastSeenServerTimeMs =
      this.lastSeenServerTimeMs === null
        ? serverTimeMs
        : Math.max(this.lastSeenServerTimeMs, serverTimeMs);

    const envelope = parsedBody as ClientEnvelope<T>;
    return {
      status: resp.status,
      headers: headersObj,
      kid: sigResult.kid!,
      serverTime: serverTimeMs,
      rfc9421Verified,
      body: envelope,
      success: envelope.success,
      valid: envelope.valid,
      code: envelope.code,
      message: envelope.message,
      nonce: envelope.nonce,
      data: envelope.data,
    };
  }

  private async postSigned<T>(
    endpointPath: string,
    payload: Record<string, unknown>,
    options?: { explicitNonce?: string; isChallengeEndpoint?: boolean },
  ): Promise<VerifiedHttpResponse<T>> {
    if (this.keyRing.size() === 0 && this.autoFetchJwks) {
      await this.keyRing.refreshIfAllowed(() => this.fetchJwks(), true);
    }

    const nonce = options?.explicitNonce ?? randomBase64Url(24);
    const timestamp = Date.now();
    const url = this.buildUrl(endpointPath);

    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Request-Nonce': nonce,
      'X-Request-Timestamp': String(timestamp),
    };
    if (this.requestRfc9421) {
      headers['Accept-Signature'] = 'sig1=("@status" "@method";req "@path";req "@query";req "@authority";req "date" "x-server-time" "x-response-nonce" "content-digest");alg="ed25519"';
    }

    const resp = await this.fetchWithTimeout(url, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
    });

    // Read raw wire bytes BEFORE JSON.parse()
    const rawBody = Buffer.from(await resp.arrayBuffer());

    return this.verifySignedRawResponse<T>({
      method: 'POST',
      url,
      resp,
      rawBody,
      sentNonce: nonce,
      isChallengeEndpoint: options?.isChallengeEndpoint,
    });
  }

  // 1. POST /api/v1/client/challenge
  async requestChallenge(): Promise<VerifiedHttpResponse<ChallengeData>> {
    return this.postSigned<ChallengeData>('/api/v1/client/challenge', {}, { isChallengeEndpoint: true });
  }

  private withDefaultProduct<T extends { product?: string }>(req: T): Record<string, unknown> {
    const product = req.product ?? this.defaultProduct;
    return product !== undefined ? { ...req, product } : { ...req };
  }

  // 2. POST /api/v1/client/validate
  async validate(req: ValidateRequest): Promise<VerifiedHttpResponse<ValidateResponseData | null>> {
    return this.postSigned<ValidateResponseData | null>(
      '/api/v1/client/validate',
      this.withDefaultProduct(req),
    );
  }

  // 3. POST /api/v1/client/activate
  async activate(req: ActivateRequest): Promise<VerifiedHttpResponse<ActivateResponseData | null>> {
    const { encryptVariables, ...rest } = req;
    const x25519 = encryptVariables ? generateX25519KeyPair() : null;
    const body: Record<string, unknown> = {
      ...this.withDefaultProduct(rest),
      ...(x25519 ? { clientX25519Pub: x25519.publicKeyB64Url } : {}),
    };

    const res = await this.postSigned<ActivateResponseData | null>('/api/v1/client/activate', body);
    if (x25519 && res.body.valid && res.body.data?.encryptedVariables) {
      const d = res.body.data;
      const expectedAad = `activate:${d.license.productId}:${d.license.id}:${d.leaseId}`;
      d.variables = unwrapX25519Payload<Record<string, unknown>>(
        d.encryptedVariables!,
        x25519.privateKey,
        expectedAad,
      );
    }
    return res;
  }

  // 4. POST /api/v1/client/deactivate
  async deactivate(req: DeactivateRequest): Promise<VerifiedHttpResponse<Record<string, unknown> | null>> {
    return this.postSigned<Record<string, unknown> | null>(
      '/api/v1/client/deactivate',
      this.withDefaultProduct(req),
    );
  }

  // 5. POST /api/v1/client/heartbeat
  async heartbeat(req: HeartbeatRequest): Promise<VerifiedHttpResponse<HeartbeatResponseData | null>> {
    return this.postSigned<HeartbeatResponseData | null>('/api/v1/client/heartbeat', { ...req });
  }

  // 6. POST /api/v1/client/borrow
  async borrow(req: BorrowRequest): Promise<VerifiedHttpResponse<BorrowResponseData | null>> {
    return this.postSigned<BorrowResponseData | null>('/api/v1/client/borrow', { ...req });
  }

  // 7. POST /api/v1/client/leases/release
  async releaseLease(leaseToken: string): Promise<VerifiedHttpResponse<{ released: boolean; leaseId: string | null }>> {
    return this.postSigned<{ released: boolean; leaseId: string | null }>(
      '/api/v1/client/leases/release',
      { leaseToken },
    );
  }

  // 8. POST /api/v1/client/offline/activate
  async offlineActivate(
    req: OfflineActivationReqPayload | { req: string },
  ): Promise<VerifiedHttpResponse<OfflineActivateResponseData | null>> {
    let explicitNonce: string | undefined;
    if ('nonce' in req && typeof req.nonce === 'string') {
      explicitNonce = req.nonce;
    } else if ('req' in req && typeof req.req === 'string') {
      try {
        const trimmed = req.req.trim();
        const json = trimmed.startsWith('{') ? trimmed : Buffer.from(trimmed, 'base64').toString('utf8');
        const parsed = JSON.parse(json) as { nonce?: unknown };
        if (typeof parsed.nonce === 'string' && parsed.nonce.length >= 16) {
          explicitNonce = parsed.nonce;
        }
      } catch {
        // let server validate malformed payload
      }
    }
    return this.postSigned<OfflineActivateResponseData | null>(
      '/api/v1/client/offline/activate',
      { ...req },
      { explicitNonce },
    );
  }

  // 9. POST /api/v1/client/register (returns HTTP 201 on success)
  async register(req: RegisterRequest): Promise<VerifiedHttpResponse<Record<string, unknown> | null>> {
    return this.postSigned<Record<string, unknown> | null>(
      '/api/v1/client/register',
      this.withDefaultProduct(req),
    );
  }

  // 10. POST /api/v1/client/login
  async login(req: LoginRequest): Promise<VerifiedHttpResponse<LoginResponseData | null>> {
    const { encryptVariables, ...rest } = req;
    const x25519 = encryptVariables ? generateX25519KeyPair() : null;
    const body: Record<string, unknown> = {
      ...this.withDefaultProduct(rest),
      ...(x25519 ? { clientX25519Pub: x25519.publicKeyB64Url } : {}),
    };

    const res = await this.postSigned<LoginResponseData | null>('/api/v1/client/login', body);
    if (x25519 && res.body.valid && res.body.data?.encryptedVariables) {
      const d = res.body.data;
      const expectedAad = `login:${d.license.productId}:${d.license.id}:${d.leaseId}`;
      d.variables = unwrapX25519Payload<Record<string, unknown>>(
        d.encryptedVariables!,
        x25519.privateKey,
        expectedAad,
      );
    }
    return res;
  }

  // 11. POST /api/v1/client/upgrade
  async upgrade(req: UpgradeRequest): Promise<VerifiedHttpResponse<Record<string, unknown> | null>> {
    return this.postSigned<Record<string, unknown> | null>(
      '/api/v1/client/upgrade',
      this.withDefaultProduct(req),
    );
  }

  // 12. POST /api/v1/client/variables
  async getVariables(req: GetVariablesRequest): Promise<VerifiedHttpResponse<VariablesResponseData | null>> {
    const { encrypt, ...rest } = req;
    const x25519 = encrypt ? generateX25519KeyPair() : null;
    const body: Record<string, unknown> = {
      ...rest,
      ...(x25519 ? { clientX25519Pub: x25519.publicKeyB64Url } : {}),
    };

    const res = await this.postSigned<VariablesResponseData | null>('/api/v1/client/variables', body);
    if (x25519 && res.body.valid && res.body.data?.encryptedPayload) {
      const wrapped = res.body.data.encryptedPayload;
      if (typeof wrapped.aad !== 'string' || !wrapped.aad.startsWith('vars:')) {
        throw new IntegrityError('AAD_MISMATCH', 'Unexpected or missing AAD prefix on encrypted variables payload');
      }
      res.body.data.variables = unwrapX25519Payload<Record<string, unknown>>(
        wrapped,
        x25519.privateKey,
      );
    }
    return res;
  }

  // 13. POST /api/v1/client/files
  async listFiles(leaseToken: string): Promise<VerifiedHttpResponse<{ files: Array<Record<string, unknown>> }>> {
    return this.postSigned<{ files: Array<Record<string, unknown>> }>('/api/v1/client/files', {
      leaseToken,
    });
  }

  // 14. POST /api/v1/client/files/:fileid/ticket
  async createDownloadTicket(
    fileid: string,
    leaseToken: string,
    ttlSeconds?: number,
  ): Promise<VerifiedHttpResponse<DownloadTicketData>> {
    return this.postSigned<DownloadTicketData>(
      `/api/v1/client/files/${encodeURIComponent(fileid)}/ticket`,
      {
        leaseToken,
        ...(ttlSeconds !== undefined ? { ttlSeconds } : {}),
      },
    );
  }

  // 15. GET /api/v1/client/files/:fileid/download?ticket=<tok>
  async downloadFile(
    fileid: string,
    ticket: string,
    outputPath: string,
    options?: { expectedSha256?: string; range?: string },
  ): Promise<DownloadFileResult> {
    if (this.keyRing.size() === 0 && this.autoFetchJwks) {
      await this.keyRing.refreshIfAllowed(() => this.fetchJwks(), true);
    }

    const nonce = randomBase64Url(24);
    const url = this.buildUrl(
      `/api/v1/client/files/${encodeURIComponent(fileid)}/download?ticket=${encodeURIComponent(ticket)}`,
    );

    const requestedRange =
      typeof options?.range === 'string' && options.range.trim().length > 0
        ? options.range.trim()
        : undefined;
    const expectedSha256 =
      typeof options?.expectedSha256 === 'string' && options.expectedSha256.trim().length > 0
        ? options.expectedSha256.trim().toLowerCase()
        : null;

    const reqHeaders: Record<string, string> = {
      'X-Request-Nonce': nonce,
      'X-Request-Timestamp': String(Date.now()),
    };
    if (requestedRange) {
      reqHeaders.Range = requestedRange;
    }

    const resp = await this.fetchWithTimeout(url, {
      method: 'GET',
      headers: reqHeaders,
    });

    // Non-200/206 errors on download route ARE Ed25519-signed!
    if (resp.status !== 200 && resp.status !== 206) {
      const rawBody = Buffer.from(await resp.arrayBuffer());
      const verifiedErr = await this.verifySignedRawResponse<unknown>({
        method: 'GET',
        url,
        resp,
        rawBody,
        sentNonce: nonce,
      });
      throw new ApiError(
        resp.status,
        verifiedErr.body.code || 'DOWNLOAD_FAILED',
        verifiedErr.body.message || `Download failed with HTTP ${resp.status}`,
        verifiedErr.body.data,
      );
    }

    // Fail closed BEFORE touching disk on unsolicited HTTP 206 (RFC 9110 §15.3.7)
    // or HTTP 206 missing a syntactically valid Content-Range header / safe range length.
    const contentRangeRaw = resp.headers.get('content-range');
    const contentRange = contentRangeRaw !== null ? contentRangeRaw.trim() : null;
    let expectedRangeBytes: number | null = null;
    if (resp.status === 206) {
      if (!requestedRange) {
        await resp.body?.cancel().catch(() => {});
        throw new ProtocolError(
          'UNEXPECTED_STATUS',
          'Received unsolicited HTTP 206 Partial Content without a Range request',
        );
      }
      const crMatch = contentRange ? /^bytes (\d+)-(\d+)\/(\d+|\*)$/.exec(contentRange) : null;
      let validContentRange = false;
      if (crMatch) {
        const start = Number(crMatch[1]);
        const end = Number(crMatch[2]);
        const rangeLen = end - start + 1;
        const totalOk =
          crMatch[3] === '*' ||
          (Number.isSafeInteger(Number(crMatch[3])) && end < Number(crMatch[3]));
        validContentRange =
          Number.isSafeInteger(start) &&
          Number.isSafeInteger(end) &&
          start <= end &&
          Number.isSafeInteger(rangeLen) &&
          rangeLen >= 1 &&
          totalOk;
        if (validContentRange) {
          expectedRangeBytes = rangeLen;
        }
      }
      if (!validContentRange || expectedRangeBytes === null) {
        await resp.body?.cancel().catch(() => {});
        throw new ProtocolError(
          'UNEXPECTED_STATUS',
          'HTTP 206 response missing valid Content-Range header',
        );
      }
      const contentLengthRaw = resp.headers.get('content-length');
      const contentEncoding = resp.headers.get('content-encoding')?.trim().toLowerCase();
      if (contentLengthRaw !== null && (!contentEncoding || contentEncoding === 'identity')) {
        const clTrimmed = contentLengthRaw.trim();
        const clNum = Number(clTrimmed);
        if (!/^\d+$/.test(clTrimmed) || !Number.isSafeInteger(clNum) || clNum !== expectedRangeBytes) {
          await resp.body?.cancel().catch(() => {});
          throw new ProtocolError(
            'UNEXPECTED_STATUS',
            'HTTP 206 Content-Length does not match Content-Range length',
          );
        }
      }
    }

    const serverSha256Raw = resp.headers.get('x-content-sha256');
    const serverSha256 = serverSha256Raw && serverSha256Raw.trim().length > 0 ? serverSha256Raw.trim() : null;
    const contentType = resp.headers.get('content-type');
    const resolvedOut = path.resolve(outputPath);
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
    const tmpPath = `${resolvedOut}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;

    const hasher = crypto.createHash('sha256');
    let bytesWritten = 0;

    const outStream = fs.createWriteStream(tmpPath, { mode: 0o600 });
    let streamError: Error | null = null;
    outStream.on('error', (err: Error) => {
      streamError = err;
    });

    try {
      if (resp.body) {
        const nodeReadable = Readable.fromWeb(resp.body as unknown as WebReadableStream<Uint8Array>);
        const hashTap = new Transform({
          transform(chunk: Buffer | Uint8Array, _encoding, callback) {
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            hasher.update(buf);
            bytesWritten += buf.byteLength;
            if (expectedRangeBytes !== null && bytesWritten > expectedRangeBytes) {
              callback(
                new IntegrityError(
                  'CONTENT_RANGE_LENGTH_MISMATCH',
                  `HTTP 206 stream exceeded Content-Range length (expected ${expectedRangeBytes} bytes, received ${bytesWritten} bytes)`,
                ),
              );
              return;
            }
            callback(null, buf);
          },
        });
        await pipeline(nodeReadable, hashTap, outStream);
      } else {
        await new Promise<void>((resolve, reject) => {
          const onErr = (err: Error): void => {
            outStream.off('close', onClose);
            reject(err);
          };
          const onClose = (): void => {
            outStream.off('error', onErr);
            if (streamError) reject(streamError);
            else resolve();
          };
          outStream.once('error', onErr);
          outStream.once('close', onClose);
          outStream.end();
        });
      }

      const actualSha256 = hasher.digest('hex');

      // On full 200 download, fail closed if NEITHER X-Content-SHA256 NOR expectedSha256 is present,
      // and strictly verify every provided digest.
      // On 206 partial download (with Range + valid Content-Range), enforce caller-supplied expectedSha256 if provided.
      if (resp.status === 200) {
        if (!serverSha256 && !expectedSha256) {
          throw new IntegrityError(
            'MISSING_CHECKSUM',
            'HTTP 200 download response missing X-Content-SHA256 header and no expectedSha256 provided',
          );
        }
        if (serverSha256 && !safeEqual(actualSha256, serverSha256.toLowerCase())) {
          throw new IntegrityError(
            'CHECKSUM_MISMATCH',
            `Downloaded file SHA-256 mismatch against X-Content-SHA256 (expected ${serverSha256}, got ${actualSha256})`,
          );
        }
        if (expectedSha256 && !safeEqual(actualSha256, expectedSha256)) {
          throw new IntegrityError(
            'CHECKSUM_MISMATCH',
            'Downloaded file SHA-256 mismatch against expected digest',
          );
        }
      } else if (resp.status === 206) {
        if (expectedRangeBytes === null || bytesWritten !== expectedRangeBytes) {
          throw new IntegrityError(
            'CONTENT_RANGE_LENGTH_MISMATCH',
            `HTTP 206 response byte length mismatch (expected ${String(expectedRangeBytes)} from Content-Range, received ${bytesWritten})`,
          );
        }
        if (expectedSha256 && !safeEqual(actualSha256, expectedSha256)) {
          throw new IntegrityError(
            'CHECKSUM_MISMATCH',
            'Downloaded byte range SHA-256 mismatch against expected digest',
          );
        }
      }

      fs.renameSync(tmpPath, resolvedOut);
      return {
        status: resp.status,
        outputPath: resolvedOut,
        bytesWritten,
        sha256: actualSha256,
        serverSha256,
        contentType,
        contentRange,
      };
    } catch (err) {
      if (!outStream.closed) {
        await new Promise<void>((resolve) => {
          let done = false;
          const finish = (): void => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            outStream.off('close', finish);
            resolve();
          };
          const timer = setTimeout(finish, 500);
          timer.unref?.();
          outStream.once('close', finish);
          if (!outStream.destroyed) outStream.destroy();
        });
      }
      await fs.promises.unlink(tmpPath).catch(() => {});
      throw err;
    }
  }

  // 16. POST /api/v1/client/webhooks/:webhookId/proxy
  async proxyWebhook(
    webhookId: string,
    leaseToken: string,
    payload: Record<string, unknown> = {},
  ): Promise<VerifiedHttpResponse<{ statusCode: number; headers: Record<string, string>; body: string; latencyMs: number }>> {
    return this.postSigned<{
      statusCode: number;
      headers: Record<string, string>;
      body: string;
      latencyMs: number;
    }>(`/api/v1/client/webhooks/${encodeURIComponent(webhookId)}/proxy`, {
      leaseToken,
      payload,
    });
  }

  /**
   * Starts a background heartbeat timer that automatically tracks rotated lease tokens.
   */
  startHeartbeatLoop(options: {
    leaseToken: string;
    intervalMs: number;
    rotateToken?: boolean;
    clientVersion?: string;
    onHeartbeat?: (res: VerifiedHttpResponse<HeartbeatResponseData | null>, currentToken: string) => void;
    onError?: (err: unknown) => void;
  }): () => void {
    this.stopHeartbeatLoop();
    const loopGen = ++this.heartbeatLoopGen;
    let currentToken = options.leaseToken;
    let seq = 1;
    let inFlight = false;

    const tick = async (): Promise<void> => {
      if (inFlight || loopGen !== this.heartbeatLoopGen) return;
      inFlight = true;
      try {
        const res = await this.heartbeat({
          leaseToken: currentToken,
          rotateToken: options.rotateToken,
          clientVersion: options.clientVersion,
          seq: seq++,
        });
        if (loopGen !== this.heartbeatLoopGen) return;
        if (res.body.valid && res.body.data?.leaseToken) {
          currentToken = res.body.data.leaseToken;
        }
        options.onHeartbeat?.(res, currentToken);
        if (loopGen === this.heartbeatLoopGen && !res.body.valid) {
          this.stopHeartbeatLoop();
        }
      } catch (err) {
        if (loopGen !== this.heartbeatLoopGen) return;
        options.onError?.(err);
      } finally {
        inFlight = false;
      }
    };

    const intervalMs = Math.max(250, options.intervalMs);
    this.heartbeatTimer = setInterval(() => {
      void tick();
    }, intervalMs);
    this.heartbeatTimer.unref?.();

    return () => {
      if (loopGen === this.heartbeatLoopGen) {
        this.stopHeartbeatLoop();
      }
    };
  }

  stopHeartbeatLoop(): void {
    this.heartbeatLoopGen++;
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  startHeartbeat(options: Parameters<LicenseHttpClient['startHeartbeatLoop']>[0]): () => void {
    return this.startHeartbeatLoop(options);
  }

  stopHeartbeat(): void {
    this.stopHeartbeatLoop();
  }

  async close(): Promise<void> {
    this.stopHeartbeatLoop();
  }

  verifyOfflineCert(
    pemOrInput: string | VerifyOfflineCertObjectInput,
    maybeOptions?: VerifyOfflineCertOptions,
  ): VerifyOfflineCertResult {
    const fallbackJwks = this.keyRing.size() > 0 ? this.keyRing.toJwks() : undefined;
    if (typeof pemOrInput === 'string') {
      const opts = maybeOptions && typeof maybeOptions === 'object' ? maybeOptions : {};
      const hasExplicitKey = Boolean(opts.publicKey ?? opts.publicKeyB64Url ?? opts.jwks);
      return verifyOfflineCert(pemOrInput, {
        clockGuard: this.clockGuard,
        clockSkewMs: this.clockSkewMs,
        ...opts,
        jwks: hasExplicitKey ? opts.jwks : fallbackJwks,
      });
    }
    if (!pemOrInput || typeof pemOrInput !== 'object' || Array.isArray(pemOrInput)) {
      return { valid: false, reason: 'MALFORMED_PEM', code: 'MALFORMED_PEM' };
    }
    const hasExplicitKey = Boolean(
      pemOrInput.publicKey ?? pemOrInput.publicKeyB64Url ?? pemOrInput.jwks,
    );
    return verifyOfflineCert({
      clockGuard: this.clockGuard,
      clockSkewMs: this.clockSkewMs,
      ...pemOrInput,
      jwks: hasExplicitKey ? pemOrInput.jwks : fallbackJwks,
    });
  }
}
