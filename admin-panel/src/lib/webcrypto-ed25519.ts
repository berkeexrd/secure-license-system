import type { Ed25519Jwk, JwksDocument } from '@/types/api';

/**
 * Real Browser Web Crypto Ed25519 + SHA-256 Digest Verifier.
 * Matches server `packages/core/src/crypto/http-signature.ts` & `ed25519.ts` verbatim.
 * Zero polyfills, zero Node Buffer dependencies, zero mocked/hardcoded verdicts.
 */

const ED25519_ORDER_L =
  7237005577332262213973186563042994240857116359379907606001950938285454250989n;

const EXPECTED_SIGNED_HEADERS =
  '(request-target) host date x-server-time x-response-nonce digest';

export interface ParsedLicenseSignatureHeader {
  keyid: string;
  algorithm: string;
  headers: string;
  signatureB64: string;
  signatureBytes: Uint8Array;
}

export interface VerificationStepResult {
  id:
    | 'secure_context'
    | 'headers_present'
    | 'digest'
    | 'nonce_echo'
    | 'signature_header'
    | 'canonical_scalar'
    | 'jwks_key'
    | 'ed25519_verify';
  passed: boolean;
  detail: string;
}

export interface HttpSignatureVerificationResult {
  verdict: 'VALID' | 'TAMPERED' | 'UNAVAILABLE';
  digestValid: boolean;
  nonceMatches: boolean;
  canonicalScalarValid: boolean;
  signatureValid: boolean;
  computedDigest: string;
  receivedDigest: string;
  canonicalString: string;
  matchedKid: string | null;
  matchedJwk: Ed25519Jwk | null;
  steps: VerificationStepResult[];
  errorMessage?: string;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function base64UrlToBytes(b64url: string): Uint8Array {
  const normalized = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  return base64ToBytes(normalized + '='.repeat(padLen));
}

export function flipByteAt(source: Uint8Array, index?: number): Uint8Array {
  const copy = new Uint8Array(source);
  if (copy.length === 0) return copy;
  const targetIdx = index !== undefined ? Math.max(0, Math.min(copy.length - 1, index)) : copy.length - 1;
  copy[targetIdx] = (copy[targetIdx] ?? 0) ^ 0x01;
  return copy;
}

export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const out = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(out).set(bytes);
  return out;
}

/**
 * RFC 8032 canonical scalar check: S (little-endian 32-byte integer in bytes 32..63) MUST satisfy S < L.
 */
export function isCanonicalEd25519Signature(sigBytes: Uint8Array): boolean {
  if (sigBytes.byteLength !== 64) return false;
  let s = 0n;
  for (let i = 63; i >= 32; i -= 1) {
    s = (s << 8n) | BigInt(sigBytes[i] ?? 0);
  }
  return s < ED25519_ORDER_L;
}

/**
 * Strict parser mirroring `packages/core/src/crypto/http-signature.ts:261-297`.
 */
export function parseLicenseSignatureHeader(headerValue: string): ParsedLicenseSignatureHeader | null {
  if (!headerValue || !headerValue.trim()) return null;
  const parts = headerValue.split(',');
  if (parts.length !== 4) return null;

  const map = new Map<string, string>();
  const paramRegex = /^\s*([a-zA-Z0-9_-]+)="([^"]*)"\s*$/;

  for (const part of parts) {
    const match = paramRegex.exec(part);
    if (!match) return null;
    const key = match[1];
    const val = match[2];
    if (!key || val === undefined || map.has(key)) return null;
    map.set(key, val);
  }

  const keyid = map.get('keyid');
  const algorithm = map.get('algorithm');
  const headers = map.get('headers');
  const signatureB64 = map.get('signature');

  if (!keyid || !algorithm || !headers || !signatureB64) return null;
  if (algorithm !== 'ed25519') return null;
  if (headers !== EXPECTED_SIGNED_HEADERS) return null;
  if (!/^[A-Za-z0-9+/]{86}==$/.test(signatureB64)) return null;

  try {
    const signatureBytes = base64ToBytes(signatureB64);
    if (signatureBytes.byteLength !== 64) return null;
    return {
      keyid,
      algorithm,
      headers,
      signatureB64,
      signatureBytes,
    };
  } catch {
    return null;
  }
}

/**
 * Exact 6-line canonical signing string (NO trailing newline).
 */
export function buildCanonicalSigningString(input: {
  method: string;
  requestTargetPath: string;
  host: string;
  date: string;
  serverTime: string;
  responseNonce: string;
  digest: string;
}): string {
  return [
    `(request-target): ${input.method.toLowerCase()} ${input.requestTargetPath}`,
    `host: ${input.host.toLowerCase()}`,
    `date: ${input.date}`,
    `x-server-time: ${input.serverTime}`,
    `x-response-nonce: ${input.responseNonce}`,
    `digest: ${input.digest}`,
  ].join('\n');
}

export async function computeSha256DigestHeader(rawBytes: Uint8Array): Promise<string> {
  const hashBuffer = await globalThis.crypto.subtle.digest('SHA-256', toArrayBuffer(rawBytes));
  return `sha-256=${bytesToBase64(new Uint8Array(hashBuffer))}`;
}

export function generateCryptoNonceHex(byteLen = 16): string {
  const bytes = new Uint8Array(byteLen);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function verifySignedHttpResponse(params: {
  method: string;
  requestTargetPath: string;
  host: string;
  rawBodyBytes: Uint8Array;
  dateHeader: string;
  serverTimeHeader: string;
  responseNonceHeader: string;
  digestHeader: string;
  signatureHeader: string;
  expectedNonce?: string | null;
  jwks: JwksDocument;
  tamperBody?: boolean;
  tamperSignature?: boolean;
}): Promise<HttpSignatureVerificationResult> {
  const steps: VerificationStepResult[] = [];
  const subtle = globalThis.crypto?.subtle;

  const canonicalString = buildCanonicalSigningString({
    method: params.method,
    requestTargetPath: params.requestTargetPath,
    host: params.host,
    date: params.dateHeader,
    serverTime: params.serverTimeHeader,
    responseNonce: params.responseNonceHeader,
    digest: params.digestHeader,
  });

  if (!subtle) {
    steps.push({
      id: 'secure_context',
      passed: false,
      detail: 'Web Crypto API (crypto.subtle) requires a Secure Context (HTTPS or localhost/127.0.0.1).',
    });
    return {
      verdict: 'UNAVAILABLE',
      digestValid: false,
      nonceMatches: false,
      canonicalScalarValid: false,
      signatureValid: false,
      computedDigest: '',
      receivedDigest: params.digestHeader,
      canonicalString,
      matchedKid: null,
      matchedJwk: null,
      steps,
      errorMessage: 'Web Crypto API unavailable in insecure context',
    };
  }

  steps.push({
    id: 'secure_context',
    passed: true,
    detail: 'Native Web Crypto SubtleCrypto active',
  });

  const hasHeaders = Boolean(
    params.dateHeader &&
      params.serverTimeHeader &&
      params.responseNonceHeader &&
      params.digestHeader &&
      params.signatureHeader,
  );
  steps.push({
    id: 'headers_present',
    passed: hasHeaders,
    detail: hasHeaders
      ? 'All 5 signed response headers received'
      : 'Missing one or more required signed headers (Date, X-Server-Time, X-Response-Nonce, Digest, X-License-Signature)',
  });

  // Step 1: SHA-256 Digest over exact wire bytes (or 1-byte tampered copy)
  const bodyBytesToCheck = params.tamperBody
    ? flipByteAt(params.rawBodyBytes, Math.max(0, Math.floor(params.rawBodyBytes.length / 2)))
    : params.rawBodyBytes;
  const computedDigest = await computeSha256DigestHeader(bodyBytesToCheck);
  const digestValid = Boolean(params.digestHeader) && computedDigest === params.digestHeader;
  steps.push({
    id: 'digest',
    passed: digestValid,
    detail: digestValid
      ? `SHA-256 body digest matched (${computedDigest.slice(0, 28)}...)`
      : `SHA-256 digest mismatch — expected ${params.digestHeader || '(empty)'}, computed ${computedDigest}`,
  });

  // Step 2: Anti-replay nonce echo check
  const nonceMatches =
    !params.expectedNonce || params.responseNonceHeader === params.expectedNonce;
  steps.push({
    id: 'nonce_echo',
    passed: nonceMatches,
    detail: nonceMatches
      ? `X-Response-Nonce echoed (${params.responseNonceHeader})`
      : `Nonce mismatch: sent ${params.expectedNonce}, received ${params.responseNonceHeader}`,
  });

  // Step 3: Strict parse of X-License-Signature header
  const parsedSig = parseLicenseSignatureHeader(params.signatureHeader);
  if (!parsedSig) {
    steps.push({
      id: 'signature_header',
      passed: false,
      detail: 'Malformed X-License-Signature header format or invalid base64 length',
    });
    return {
      verdict: 'TAMPERED',
      digestValid,
      nonceMatches,
      canonicalScalarValid: false,
      signatureValid: false,
      computedDigest,
      receivedDigest: params.digestHeader,
      canonicalString,
      matchedKid: null,
      matchedJwk: null,
      steps,
    };
  }

  steps.push({
    id: 'signature_header',
    passed: true,
    detail: `Parsed keyid=${parsedSig.keyid.slice(0, 14)}..., alg=${parsedSig.algorithm}, 64-byte signature`,
  });

  const sigBytesToVerify = params.tamperSignature
    ? flipByteAt(parsedSig.signatureBytes, 0)
    : parsedSig.signatureBytes;

  // Step 4: RFC 8032 canonical scalar check S < L
  const canonicalScalarValid = isCanonicalEd25519Signature(sigBytesToVerify);
  steps.push({
    id: 'canonical_scalar',
    passed: canonicalScalarValid,
    detail: canonicalScalarValid
      ? 'RFC 8032 canonical scalar S < L verified'
      : 'Rejected non-canonical Ed25519 scalar (S >= L)',
  });

  // Step 5: Match keyid in live JWKS
  const matchedJwk = params.jwks.keys.find((k) => k.kid === parsedSig.keyid) ?? null;
  if (!matchedJwk) {
    steps.push({
      id: 'jwks_key',
      passed: false,
      detail: `Signing key "${parsedSig.keyid}" not found in /.well-known/jwks.json`,
    });
    return {
      verdict: 'TAMPERED',
      digestValid,
      nonceMatches,
      canonicalScalarValid,
      signatureValid: false,
      computedDigest,
      receivedDigest: params.digestHeader,
      canonicalString,
      matchedKid: parsedSig.keyid,
      matchedJwk: null,
      steps,
    };
  }

  steps.push({
    id: 'jwks_key',
    passed: true,
    detail: `Matched JWKS OKP Ed25519 key (${matchedJwk.status ?? 'active'})`,
  });

  // Step 6: Import raw 32-byte Ed25519 public key & verify signature over exact canonical string
  let signatureValid = false;
  try {
    const rawPubBytes = base64UrlToBytes(matchedJwk.x);
    if (rawPubBytes.byteLength !== 32) {
      throw new Error(`Invalid Ed25519 public key length: ${rawPubBytes.byteLength}`);
    }
    const cryptoKey = await subtle.importKey(
      'raw',
      toArrayBuffer(rawPubBytes),
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
    const canonicalBytes = new TextEncoder().encode(canonicalString);
    if (canonicalScalarValid) {
      signatureValid = await subtle.verify(
        { name: 'Ed25519' },
        cryptoKey,
        toArrayBuffer(sigBytesToVerify),
        toArrayBuffer(canonicalBytes),
      );
    }
  } catch (err) {
    steps.push({
      id: 'ed25519_verify',
      passed: false,
      detail: `Web Crypto verify threw: ${err instanceof Error ? err.message : String(err)}`,
    });
    return {
      verdict: 'TAMPERED',
      digestValid,
      nonceMatches,
      canonicalScalarValid,
      signatureValid: false,
      computedDigest,
      receivedDigest: params.digestHeader,
      canonicalString,
      matchedKid: matchedJwk.kid,
      matchedJwk,
      steps,
    };
  }

  steps.push({
    id: 'ed25519_verify',
    passed: signatureValid,
    detail: signatureValid
      ? 'crypto.subtle.verify("Ed25519") returned true'
      : 'crypto.subtle.verify("Ed25519") returned false — signature invalid',
  });

  const allValid =
    hasHeaders && digestValid && nonceMatches && canonicalScalarValid && signatureValid;

  return {
    verdict: allValid ? 'VALID' : 'TAMPERED',
    digestValid,
    nonceMatches,
    canonicalScalarValid,
    signatureValid,
    computedDigest,
    receivedDigest: params.digestHeader,
    canonicalString,
    matchedKid: matchedJwk.kid,
    matchedJwk,
    steps,
  };
}
