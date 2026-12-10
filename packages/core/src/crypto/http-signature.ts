import type crypto from 'node:crypto';
import { ed25519Sign, ed25519Verify } from './ed25519.js';
import { CryptoError } from './errors.js';
import { safeEqual, sha256Base64 } from './hmac.js';

const REQUIRED_HEADERS_LIST = [
  '(request-target)',
  'host',
  'date',
  'x-server-time',
  'x-response-nonce',
  'digest',
] as const;

const REQUIRED_HEADERS_STRING = REQUIRED_HEADERS_LIST.join(' ');

const RFC9421_COMPONENTS = [
  '"@status"',
  '"@method";req',
  '"@path";req',
  '"@query";req',
  '"@authority";req',
  '"date"',
  '"x-server-time"',
  '"x-response-nonce"',
  '"content-digest"',
] as const;

const CRLF_REGEX = /[\r\n]/;

export interface HttpSignatureInput {
  method: string;
  url: string; // exact path + optional ?query
  host: string;
  statusCode: number;
  date: string; // RFC 7231 GMT string
  serverTimeMs: number;
  responseNonce: string; // echoed request nonce or "none"
  rawBody: Buffer | Uint8Array;
}

export interface SignedHttpHeaders {
  date: string;
  'x-server-time': string;
  'x-response-nonce': string;
  digest: string;
  'x-license-signature': string;
  'content-digest'?: string;
  'signature-input'?: string;
  signature?: string;
}

export interface ParsedLicenseSignature {
  keyid: string;
  algorithm: string;
  headers: string[];
  signature: Buffer; // 64 bytes
}

export interface HttpSignatureVerifyResult {
  valid: boolean;
  kid?: string;
  reason?:
    | 'MALFORMED_SIGNATURE_HEADER'
    | 'UNSUPPORTED_ALGORITHM'
    | 'MISSING_REQUIRED_HEADERS'
    | 'DIGEST_MISMATCH'
    | 'NONCE_MISMATCH'
    | 'CLOCK_SKEW'
    | 'CLOCK_ROLLBACK'
    | 'UNKNOWN_KID'
    | 'INVALID_SIGNATURE';
}

function assertNoCrLf(value: string, fieldName: string): void {
  if (CRLF_REGEX.test(value)) {
    throw new CryptoError(
      'HEADER_INJECTION',
      `Field "${fieldName}" contains illegal CR/LF characters`,
    );
  }
}

function assertSafeHeaderParam(value: string, fieldName: string): void {
  if (typeof value !== 'string' || value.length === 0) {
    throw new CryptoError(
      'HEADER_INJECTION',
      `Field "${fieldName}" must be a non-empty printable ASCII string`,
    );
  }
  assertNoCrLf(value, fieldName);
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (
      code <= 0x1f ||
      code >= 0x7f ||
      code === 0x22 || // "
      code === 0x2c || // ,
      code === 0x5c || // \
      code === 0x3b // ;
    ) {
      throw new CryptoError(
        'HEADER_INJECTION',
        `Field "${fieldName}" contains illegal header parameter characters`,
      );
    }
  }
}

function decodeStrictEd25519SignatureBase64(signatureB64: string): Buffer | null {
  if (signatureB64.length !== 88 || !/^[A-Za-z0-9+/]{86}==$/.test(signatureB64)) {
    return null;
  }
  const buf = Buffer.from(signatureB64, 'base64');
  if (buf.byteLength !== 64 || buf.toString('base64') !== signatureB64) {
    return null;
  }
  return buf;
}

export function computeHttpDigest(rawBody: Buffer | Uint8Array): {
  sha256B64: string;
  digest: string;
  contentDigest: string;
} {
  const sha256B64 = sha256Base64(rawBody);
  return {
    sha256B64,
    digest: `sha-256=${sha256B64}`,
    contentDigest: `sha-256=:${sha256B64}:`,
  };
}

/**
 * Builds the strict 6-line canonical signing string (NO trailing newline).
 */
export function buildCanonicalHttpSigningString(
  input: Omit<HttpSignatureInput, 'statusCode' | 'rawBody'> & { digest: string },
): string {
  assertNoCrLf(input.method, 'method');
  assertNoCrLf(input.url, 'url');
  assertNoCrLf(input.host, 'host');
  assertNoCrLf(input.date, 'date');
  assertNoCrLf(input.responseNonce, 'responseNonce');
  assertNoCrLf(input.digest, 'digest');

  return [
    `(request-target): ${input.method.toLowerCase()} ${input.url}`,
    `host: ${input.host.toLowerCase()}`,
    `date: ${input.date}`,
    `x-server-time: ${String(input.serverTimeMs)}`,
    `x-response-nonce: ${input.responseNonce}`,
    `digest: ${input.digest}`,
  ].join('\n');
}

function splitPathAndQuery(url: string): { path: string; query: string } {
  const qIdx = url.indexOf('?');
  if (qIdx === -1) {
    return { path: url, query: '?' };
  }
  return {
    path: url.slice(0, qIdx),
    query: url.slice(qIdx),
  };
}

function buildRfc9421SignatureBase(
  input: HttpSignatureInput,
  contentDigest: string,
  componentTokens: readonly string[],
  sigParamsValue: string,
): string {
  assertNoCrLf(input.method, 'method');
  assertNoCrLf(input.url, 'url');
  assertNoCrLf(input.host, 'host');
  assertNoCrLf(input.date, 'date');
  assertNoCrLf(input.responseNonce, 'responseNonce');
  assertNoCrLf(contentDigest, 'contentDigest');
  assertNoCrLf(sigParamsValue, 'sigParamsValue');

  const { path, query } = splitPathAndQuery(input.url);
  const componentMap: Record<string, string> = Object.assign(
    Object.create(null) as Record<string, string>,
    {
      '"@status"': String(input.statusCode),
      '"@method";req': input.method.toUpperCase(),
      '"@path";req': path,
      '"@query";req': query,
      '"@authority";req': input.host.toLowerCase(),
      '"date"': input.date,
      '"x-server-time"': String(input.serverTimeMs),
      '"x-response-nonce"': input.responseNonce,
      '"content-digest"': contentDigest,
    },
  );

  const lines: string[] = [];
  for (const tok of componentTokens) {
    if (!Object.prototype.hasOwnProperty.call(componentMap, tok)) {
      throw new CryptoError(
        'HEADER_INJECTION',
        `Unsupported RFC 9421 covered component: ${tok}`,
      );
    }
    const val = componentMap[tok];
    if (typeof val !== 'string') {
      throw new CryptoError(
        'HEADER_INJECTION',
        `Unsupported RFC 9421 covered component: ${tok}`,
      );
    }
    lines.push(`${tok}: ${val}`);
  }
  lines.push(`"@signature-params": ${sigParamsValue}`);
  return lines.join('\n');
}

export function signHttpResponse(
  input: HttpSignatureInput,
  signingKey: { kid: string; privateKey: crypto.KeyObject },
  options?: { includeRfc9421?: boolean },
): SignedHttpHeaders {
  assertSafeHeaderParam(signingKey.kid, 'kid');
  assertSafeHeaderParam(input.responseNonce, 'responseNonce');
  const { digest, contentDigest } = computeHttpDigest(input.rawBody);

  const canonical = buildCanonicalHttpSigningString({
    method: input.method,
    url: input.url,
    host: input.host,
    date: input.date,
    serverTimeMs: input.serverTimeMs,
    responseNonce: input.responseNonce,
    digest,
  });

  const sigBuf = ed25519Sign(canonical, signingKey.privateKey);
  const sigB64 = sigBuf.toString('base64');

  const headers: SignedHttpHeaders = {
    date: input.date,
    'x-server-time': String(input.serverTimeMs),
    'x-response-nonce': input.responseNonce,
    digest,
    'x-license-signature': `keyid="${signingKey.kid}", algorithm="ed25519", headers="${REQUIRED_HEADERS_STRING}", signature="${sigB64}"`,
  };

  if (options?.includeRfc9421) {
    const createdSec = Math.floor(input.serverTimeMs / 1000);
    const sigParams = `(${RFC9421_COMPONENTS.join(' ')});created=${createdSec};keyid="${signingKey.kid}";alg="ed25519";nonce="${input.responseNonce}"`;
    const sigBase = buildRfc9421SignatureBase(
      input,
      contentDigest,
      RFC9421_COMPONENTS,
      sigParams,
    );
    const rfcSigBuf = ed25519Sign(sigBase, signingKey.privateKey);
    headers['content-digest'] = contentDigest;
    headers['signature-input'] = `sig1=${sigParams}`;
    headers.signature = `sig1=:${rfcSigBuf.toString('base64')}:`;
  }

  return headers;
}

/**
 * Strictly parses `X-License-Signature` header rejecting duplicate keys or malformed syntax.
 */
export function parseLicenseSignatureHeader(
  headerValue: string,
): ParsedLicenseSignature | null {
  if (typeof headerValue !== 'string' || headerValue.trim() === '') return null;
  if (CRLF_REGEX.test(headerValue)) return null;

  const segments = headerValue.split(',');
  const fields = new Map<string, string>();
  const pairRegex = /^\s*([a-zA-Z0-9_-]+)="([^"]*)"\s*$/;

  for (const seg of segments) {
    const m = pairRegex.exec(seg);
    if (!m) return null;
    const key = m[1].toLowerCase();
    const val = m[2];
    if (fields.has(key)) return null; // Reject duplicate keys
    fields.set(key, val);
  }

  const keyid = fields.get('keyid');
  const algorithm = fields.get('algorithm');
  const headersRaw = fields.get('headers');
  const signatureB64 = fields.get('signature');

  if (!keyid || !algorithm || !headersRaw || !signatureB64) return null;
  if (fields.size !== 4) return null;

  const signature = decodeStrictEd25519SignatureBase64(signatureB64);
  if (!signature) return null;

  // Reject leading/trailing whitespace, tabs, or consecutive spaces inside headers="..."
  if (headersRaw !== headersRaw.trim() || /[^\S ]| {2,}/.test(headersRaw)) {
    return null;
  }
  const headers = headersRaw.split(' ');
  return { keyid, algorithm, headers, signature };
}

export function verifyHttpResponseSignature(
  input: HttpSignatureInput & {
    digestHeader: string;
    signatureHeader: string;
    expectedNonce?: string;
    nowMs?: number;
    maxSkewMs?: number;
    lastSeenServerTimeMs?: number;
  },
  resolvePublicKey: (kid: string) => crypto.KeyObject | null,
): HttpSignatureVerifyResult {
  const parsed = parseLicenseSignatureHeader(input.signatureHeader);
  if (!parsed) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }

  if (parsed.algorithm !== 'ed25519') {
    return { valid: false, kid: parsed.keyid, reason: 'UNSUPPORTED_ALGORITHM' };
  }

  if (parsed.headers.join(' ') !== REQUIRED_HEADERS_STRING) {
    return { valid: false, kid: parsed.keyid, reason: 'MISSING_REQUIRED_HEADERS' };
  }

  if (
    input.expectedNonce !== undefined &&
    !safeEqual(input.responseNonce, input.expectedNonce)
  ) {
    return { valid: false, kid: parsed.keyid, reason: 'NONCE_MISMATCH' };
  }

  if (input.maxSkewMs !== undefined) {
    const now = input.nowMs ?? Date.now();
    if (Math.abs(now - input.serverTimeMs) > input.maxSkewMs) {
      return { valid: false, kid: parsed.keyid, reason: 'CLOCK_SKEW' };
    }
  }

  if (
    input.lastSeenServerTimeMs !== undefined &&
    input.serverTimeMs < input.lastSeenServerTimeMs
  ) {
    return { valid: false, kid: parsed.keyid, reason: 'CLOCK_ROLLBACK' };
  }

  const { digest: computedDigest } = computeHttpDigest(input.rawBody);
  if (!safeEqual(input.digestHeader, computedDigest)) {
    return { valid: false, kid: parsed.keyid, reason: 'DIGEST_MISMATCH' };
  }

  const publicKey = resolvePublicKey(parsed.keyid);
  if (!publicKey) {
    return { valid: false, kid: parsed.keyid, reason: 'UNKNOWN_KID' };
  }

  let canonical: string;
  try {
    canonical = buildCanonicalHttpSigningString({
      method: input.method,
      url: input.url,
      host: input.host,
      date: input.date,
      serverTimeMs: input.serverTimeMs,
      responseNonce: input.responseNonce,
      digest: input.digestHeader,
    });
  } catch {
    return { valid: false, kid: parsed.keyid, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }

  const ok = ed25519Verify(canonical, parsed.signature, publicKey);
  if (!ok) {
    return { valid: false, kid: parsed.keyid, reason: 'INVALID_SIGNATURE' };
  }

  return { valid: true, kid: parsed.keyid };
}

export function verifyRfc9421ResponseSignature(
  input: HttpSignatureInput & {
    contentDigestHeader: string;
    signatureInputHeader: string;
    signatureHeader: string;
    expectedNonce?: string;
  },
  resolvePublicKey: (kid: string) => crypto.KeyObject | null,
): HttpSignatureVerifyResult {
  if (
    CRLF_REGEX.test(input.signatureInputHeader) ||
    CRLF_REGEX.test(input.signatureHeader) ||
    CRLF_REGEX.test(input.contentDigestHeader)
  ) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }

  const inputMatch = /^([a-z0-9_-]+)=(\(([^)]+)\)(.*))$/.exec(
    input.signatureInputHeader.trim(),
  );
  if (!inputMatch) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }

  const label = inputMatch[1];
  const sigParamsValue = inputMatch[2];
  const componentsRaw = inputMatch[3].trim();
  const paramsRaw = inputMatch[4];

  const sigMatch = /^([a-z0-9_-]+)=:([A-Za-z0-9+/]+={0,2}):$/.exec(
    input.signatureHeader.trim(),
  );
  if (!sigMatch || sigMatch[1] !== label) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }

  const sigBuf = decodeStrictEd25519SignatureBase64(sigMatch[2]);
  if (!sigBuf) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }

  const componentTokens = componentsRaw.split(/\s+/).filter(Boolean);
  // Reject duplicate covered component identifiers (RFC 9421 §2.2)
  if (new Set(componentTokens).size !== componentTokens.length) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }
  for (const reqComp of RFC9421_COMPONENTS) {
    if (!componentTokens.includes(reqComp)) {
      return { valid: false, reason: 'MISSING_REQUIRED_HEADERS' };
    }
  }

  // Strictly validate RFC 9421 signature params: must consist exclusively of `;key="val"`
  // (printable ASCII only, excluding `"`, `\`, `;`) or `;key=int`, with zero empty `;;` segments.
  if (
    paramsRaw.length === 0 ||
    !/^(?:;[a-z0-9_-]+=(?:"[\x20-\x21\x23-\x3a\x3c-\x5b\x5d-\x7e]*"|[0-9]+))+$/.test(paramsRaw)
  ) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }

  const paramEntries = paramsRaw.slice(1).split(';');
  const params = new Map<string, { value: string; quoted: boolean }>();
  for (const entry of paramEntries) {
    const eqIdx = entry.indexOf('=');
    if (eqIdx === -1) return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
    const k = entry.slice(0, eqIdx);
    const rawVal = entry.slice(eqIdx + 1);
    const quoted = rawVal.startsWith('"') && rawVal.endsWith('"') && rawVal.length >= 2;
    const v = quoted ? rawVal.slice(1, -1) : rawVal;
    if (params.has(k)) return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
    params.set(k, { value: v, quoted });
  }

  const kidEntry = params.get('keyid');
  const algEntry = params.get('alg');
  if (
    !kidEntry ||
    !kidEntry.quoted ||
    !kidEntry.value ||
    !algEntry ||
    !algEntry.quoted ||
    !algEntry.value
  ) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }
  const kid = kidEntry.value;
  const alg = algEntry.value;
  if (alg !== 'ed25519') {
    return { valid: false, kid, reason: 'UNSUPPORTED_ALGORITHM' };
  }

  const nonceEntry = params.get('nonce');
  if (nonceEntry !== undefined) {
    if (!nonceEntry.quoted || nonceEntry.value.length === 0) {
      return { valid: false, kid, reason: 'MALFORMED_SIGNATURE_HEADER' };
    }
    if (!safeEqual(nonceEntry.value, input.responseNonce)) {
      return { valid: false, kid, reason: 'NONCE_MISMATCH' };
    }
  }

  if (
    input.expectedNonce !== undefined &&
    !safeEqual(input.responseNonce, input.expectedNonce)
  ) {
    return { valid: false, kid, reason: 'NONCE_MISMATCH' };
  }

  const { contentDigest } = computeHttpDigest(input.rawBody);
  if (!safeEqual(input.contentDigestHeader, contentDigest)) {
    return { valid: false, kid, reason: 'DIGEST_MISMATCH' };
  }

  const publicKey = resolvePublicKey(kid);
  if (!publicKey) {
    return { valid: false, kid, reason: 'UNKNOWN_KID' };
  }

  let sigBase: string;
  try {
    sigBase = buildRfc9421SignatureBase(
      input,
      input.contentDigestHeader,
      componentTokens,
      sigParamsValue,
    );
  } catch {
    return { valid: false, kid, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }

  const ok = ed25519Verify(sigBase, sigBuf, publicKey);
  if (!ok) {
    return { valid: false, kid, reason: 'INVALID_SIGNATURE' };
  }
  return { valid: true, kid };
}
