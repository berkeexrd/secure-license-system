import type crypto from 'node:crypto';
import {
  decodeStrictEd25519SignatureBase64,
  ed25519Verify,
  safeEqual,
  sha256Base64,
} from './crypto.js';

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

export interface ParsedLicenseSignatureHeader {
  keyid: string;
  algorithm: string;
  headers: string[];
  signature: Buffer;
}

export interface HttpVerifyResult {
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

export function parseLicenseSignatureHeader(
  headerValue: string,
): ParsedLicenseSignatureHeader | null {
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
    if (fields.has(key)) return null;
    fields.set(key, val);
  }

  const keyid = fields.get('keyid');
  const algorithm = fields.get('algorithm');
  const headersRaw = fields.get('headers');
  const signatureB64 = fields.get('signature');
  if (!keyid || !algorithm || !headersRaw || !signatureB64 || fields.size !== 4) {
    return null;
  }

  const signature = decodeStrictEd25519SignatureBase64(signatureB64);
  if (!signature) return null;

  if (headersRaw !== headersRaw.trim() || /[^\S ]| {2,}/.test(headersRaw)) {
    return null;
  }
  return {
    keyid,
    algorithm,
    headers: headersRaw.split(' '),
    signature,
  };
}

export function buildCanonicalHttpSigningString(input: {
  method: string;
  url: string;
  host: string;
  date: string;
  serverTimeMs: number;
  responseNonce: string;
  digest: string;
}): string {
  for (const val of [input.method, input.url, input.host, input.date, input.responseNonce, input.digest]) {
    if (CRLF_REGEX.test(val)) {
      throw new Error('Illegal CR/LF in HTTP signature field');
    }
  }
  return [
    `(request-target): ${input.method.toLowerCase()} ${input.url}`,
    `host: ${input.host.toLowerCase()}`,
    `date: ${input.date}`,
    `x-server-time: ${String(input.serverTimeMs)}`,
    `x-response-nonce: ${input.responseNonce}`,
    `digest: ${input.digest}`,
  ].join('\n');
}

export function verifyHttpResponseSignature(
  input: {
    method: string;
    url: string;
    host: string;
    date: string;
    serverTimeMs: number;
    responseNonce: string;
    rawBody: Buffer | Uint8Array;
    digestHeader: string;
    signatureHeader: string;
    expectedNonce?: string;
    nowMs?: number;
    maxSkewMs?: number;
    lastSeenServerTimeMs?: number | null;
  },
  resolvePublicKey: (kid: string) => crypto.KeyObject | null,
): HttpVerifyResult {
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
    input.lastSeenServerTimeMs !== null &&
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

  if (!ed25519Verify(canonical, parsed.signature, publicKey)) {
    return { valid: false, kid: parsed.keyid, reason: 'INVALID_SIGNATURE' };
  }
  return { valid: true, kid: parsed.keyid };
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

export function verifyRfc9421ResponseSignature(
  input: {
    method: string;
    url: string;
    host: string;
    statusCode: number;
    date: string;
    serverTimeMs: number;
    responseNonce: string;
    rawBody: Buffer | Uint8Array;
    contentDigestHeader: string;
    signatureInputHeader: string;
    signatureHeader: string;
    expectedNonce?: string;
  },
  resolvePublicKey: (kid: string) => crypto.KeyObject | null,
): HttpVerifyResult {
  if (
    CRLF_REGEX.test(input.method) ||
    CRLF_REGEX.test(input.url) ||
    CRLF_REGEX.test(input.host) ||
    CRLF_REGEX.test(input.date) ||
    CRLF_REGEX.test(input.responseNonce) ||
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
  if (new Set(componentTokens).size !== componentTokens.length) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }
  for (const reqComp of RFC9421_COMPONENTS) {
    if (!componentTokens.includes(reqComp)) {
      return { valid: false, reason: 'MISSING_REQUIRED_HEADERS' };
    }
  }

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
  if (algEntry.value !== 'ed25519') {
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
      '"content-digest"': input.contentDigestHeader,
    },
  );

  const lines: string[] = [];
  for (const tok of componentTokens) {
    if (!Object.prototype.hasOwnProperty.call(componentMap, tok)) {
      return { valid: false, kid, reason: 'MALFORMED_SIGNATURE_HEADER' };
    }
    const val = componentMap[tok];
    if (typeof val !== 'string') {
      return { valid: false, kid, reason: 'MALFORMED_SIGNATURE_HEADER' };
    }
    lines.push(`${tok}: ${val}`);
  }
  lines.push(`"@signature-params": ${sigParamsValue}`);
  const sigBase = lines.join('\n');

  if (!ed25519Verify(sigBase, sigBuf, publicKey)) {
    return { valid: false, kid, reason: 'INVALID_SIGNATURE' };
  }
  return { valid: true, kid };
}
