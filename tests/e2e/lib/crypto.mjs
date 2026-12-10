import {
  createDecipheriv,
  createHash,
  createHmac,
  createPublicKey,
  diffieHellman,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
  verify,
} from 'node:crypto';

/**
 * Ed25519 subgroup order L = 2^252 + 27742317777372353535851937790883648493 (RFC 8032 §5.1).
 */
export const ED25519_L = (2n ** 252n) + 27742317777372353535851937790883648493n;

const TWO_POW_256 = 1n << 256n;
const REQUIRED_SIGNED_HEADERS = '(request-target) host date x-server-time x-response-nonce digest';
const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const RFC4648_BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const VALID_OFFLINE_DOMAINS = new Set(['license', 'machine', 'borrow', 'refresh']);
const VALID_OFFLINE_ALGS = new Set(['aes-256-gcm+ed25519', 'base64+ed25519']);
const LICENSE_SIG_FULL_RE =
  /^\s*[a-zA-Z0-9_-]+="[^"]*"(?:\s*,\s*[a-zA-Z0-9_-]+="[^"]*")*\s*$/;
const LICENSE_SIG_PAIR_RE = /([a-zA-Z0-9_-]+)="([^"]*)"/g;
const OFFLINE_PEM_RE =
  /^-----BEGIN ((?:LICENSE|MACHINE|BORROW|REFRESH) (?:CERTIFICATE|FILE))-----\r?\n([\s\S]+?)\r?\n-----END \1-----$/;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const RFC8941_KEY_RE = /^[a-z*][a-z0-9_.*-]*$/;

function toBuffer(value, label = 'value') {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) {
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  }
  if (value instanceof ArrayBuffer) {
    return Buffer.from(value);
  }
  if (typeof value === 'string') {
    return Buffer.from(value, 'utf8');
  }
  throw new TypeError(`${label} must be a Buffer, Uint8Array, ArrayBuffer, or string.`);
}

function decodeStrictBase64(str, label) {
  if (typeof str !== 'string') {
    throw new Error(`${label} must be a base64 string.`);
  }
  if (str.length === 0) return Buffer.alloc(0);
  if (!STRICT_BASE64_RE.test(str)) {
    throw new Error(`${label} is not valid standard base64.`);
  }
  const buf = Buffer.from(str, 'base64');
  if (buf.toString('base64') !== str) {
    throw new Error(`${label} has non-canonical base64 padding bits.`);
  }
  return buf;
}

function decodeStrictBase64Url(str, expectedLength, label) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error(`${label} must be an unpadded base64url string.`);
  }
  const buf = Buffer.from(str, 'base64url');
  if (buf.toString('base64url') !== str) {
    throw new Error(`${label} has non-canonical base64url encoding.`);
  }
  if (expectedLength !== undefined && buf.length !== expectedLength) {
    throw new Error(`${label} must decode to ${expectedLength} bytes (got ${buf.length}).`);
  }
  return buf;
}

function getHeaderCaseInsensitive(headers, name) {
  if (!headers) return undefined;
  const lower = name.toLowerCase();
  if (headers instanceof Map) {
    if (headers.has(lower)) {
      const v = headers.get(lower);
      return Array.isArray(v) ? v.join(', ') : v;
    }
    for (const [k, v] of headers.entries()) {
      if (String(k).toLowerCase() === lower) {
        return Array.isArray(v) ? v.join(', ') : v;
      }
    }
    return undefined;
  }
  if (typeof headers.get === 'function') {
    const val = headers.get(lower);
    if (val === null || val === undefined) return undefined;
    return Array.isArray(val) ? val.join(', ') : val;
  }
  if (typeof headers === 'object') {
    if (Object.prototype.hasOwnProperty.call(headers, lower)) {
      const v = headers[lower];
      return Array.isArray(v) ? v.join(', ') : v;
    }
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === lower) {
        return Array.isArray(v) ? v.join(', ') : v;
      }
    }
  }
  return undefined;
}

function lookupVerifiedJwk(jwks, kid) {
  const keys = Array.isArray(jwks) ? jwks : jwks?.keys;
  if (!Array.isArray(keys) || keys.length === 0) {
    throw new Error('JWKS does not contain any keys.');
  }
  const jwk = keys.find((entry) => entry && typeof entry === 'object' && entry.kid === kid);
  if (!jwk) {
    const err = new Error(`Signing key kid "${kid}" not found in JWKS.`);
    err.code = 'UNKNOWN_KID';
    throw err;
  }
  if (jwk.status === 'revoked') {
    throw new Error(`Signing key kid "${kid}" is marked revoked in JWKS.`);
  }
  const thumbprint = computeJwkThumbprint(jwk);
  if (!constantTimeEqual(thumbprint, jwk.kid)) {
    throw new Error(
      `JWK kid "${jwk.kid}" does not match RFC 7638 SHA-256 thumbprint "${thumbprint}".`,
    );
  }
  return jwkToEd25519PublicKey(jwk);
}

function canonicalizeLicenseKey(licenseKey) {
  const compact = licenseKey.replace(/[\s-]+/g, '').toUpperCase();
  // Standard PROJECT.md F3 key: 2..6 char prefix + 25 Crockford body + 2 check digits (29..33 chars)
  if (compact.length >= 29 && compact.length <= 33) {
    const prefix = compact.slice(0, -27);
    const suffix = compact
      .slice(-27)
      .replace(/[IL]/g, '1')
      .replace(/O/g, '0');
    return [
      prefix,
      suffix.slice(0, 5),
      suffix.slice(5, 10),
      suffix.slice(10, 15),
      suffix.slice(15, 20),
      suffix.slice(20, 25),
      suffix.slice(25, 27),
    ].join('-');
  }
  const trimmed = licenseKey.trim().toUpperCase();
  const parts = trimmed.split('-').filter((p) => p.length > 0);
  if (parts.length >= 3) {
    const [prefix, ...rest] = parts;
    return [prefix, ...rest.map((seg) => seg.replace(/[IL]/g, '1').replace(/O/g, '0'))].join('-');
  }
  return trimmed.replace(/[IL]/g, '1').replace(/O/g, '0');
}

/**
 * Constant-time equality comparison for strings or byte buffers.
 * Always converts strings to UTF-8 Buffers first and compares byteLength before
 * calling `crypto.timingSafeEqual` (eliminates RangeError on multi-byte UTF-8 inputs).
 *
 * @param {string|Buffer|Uint8Array} a
 * @param {string|Buffer|Uint8Array} b
 * @returns {boolean}
 */
export function constantTimeEqual(a, b) {
  const bufA = toBuffer(a, 'a');
  const bufB = toBuffer(b, 'b');
  if (bufA.byteLength !== bufB.byteLength) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

/**
 * Generate a CSPRNG unpadded base64url nonce (default 24 bytes -> 32 chars).
 *
 * @param {number} [bytes=24]
 * @returns {string}
 */
export function randomNonce(bytes = 24) {
  if (!Number.isInteger(bytes) || bytes < 1 || bytes > 1024) {
    throw new RangeError(`bytes must be an integer between 1 and 1024 (got ${bytes}).`);
  }
  return randomBytes(bytes).toString('base64url');
}

/**
 * Compute RFC 7638 base64url SHA-256 thumbprint for an Ed25519 OKP JWK:
 * `{"crv":"Ed25519","kty":"OKP","x":"..."}`.
 *
 * @param {{ kty: string, crv: string, x: string }} jwk
 * @returns {string}
 */
export function computeJwkThumbprint(jwk) {
  if (!jwk || typeof jwk !== 'object') {
    throw new TypeError('jwk must be an object.');
  }
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') {
    throw new Error(`Unsupported JWK type/curve: kty=${jwk.kty}, crv=${jwk.crv} (expected OKP/Ed25519).`);
  }
  decodeStrictBase64Url(jwk.x, 32, 'jwk.x');
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
  return createHash('sha256').update(canonical, 'utf8').digest('base64url');
}

/**
 * Convert an RFC 8037 OKP Ed25519 JWK into a Node `crypto.KeyObject` public key.
 *
 * @param {{ kty: string, crv: string, x: string }} jwk
 * @returns {import('node:crypto').KeyObject}
 */
export function jwkToEd25519PublicKey(jwk) {
  if (!jwk || typeof jwk !== 'object') {
    throw new TypeError('jwk must be an object.');
  }
  if (jwk.kty !== 'OKP') {
    throw new Error(`Expected JWK kty "OKP" (got ${JSON.stringify(jwk.kty)}).`);
  }
  if (jwk.crv !== 'Ed25519') {
    throw new Error(`Expected JWK crv "Ed25519" (got ${JSON.stringify(jwk.crv)}).`);
  }
  decodeStrictBase64Url(jwk.x, 32, 'jwk.x');
  return createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x },
    format: 'jwk',
  });
}

/**
 * Strictly parse an `X-License-Signature` header (`key="value", ...`).
 * Rejects malformed syntax, unquoted values, trailing garbage, duplicate keys,
 * or missing required parameters (`keyid`, `algorithm`, `headers`, `signature`).
 *
 * @param {string} headerValue
 * @returns {{ keyid: string, algorithm: string, headers: string, signature: string }}
 */
export function parseLicenseSignatureHeader(headerValue) {
  if (typeof headerValue !== 'string' || headerValue.trim().length === 0) {
    throw new Error('X-License-Signature header is missing or empty.');
  }
  if (!LICENSE_SIG_FULL_RE.test(headerValue)) {
    throw new Error(`Malformed X-License-Signature header: ${headerValue}`);
  }

  const parsed = {};
  const seen = new Set();
  LICENSE_SIG_PAIR_RE.lastIndex = 0;
  let match;
  while ((match = LICENSE_SIG_PAIR_RE.exec(headerValue)) !== null) {
    const key = match[1].toLowerCase();
    const val = match[2];
    if (seen.has(key)) {
      throw new Error(`Duplicate parameter "${key}" in X-License-Signature header.`);
    }
    seen.add(key);
    parsed[key] = val;
  }

  for (const required of ['keyid', 'algorithm', 'headers', 'signature']) {
    if (typeof parsed[required] !== 'string' || parsed[required].length === 0) {
      throw new Error(`Missing required parameter "${required}" in X-License-Signature header.`);
    }
  }

  return parsed;
}

/**
 * Build the exact `PROJECT.md §3` canonical signing string (LF-joined, NO trailing newline).
 *
 * @param {{
 *   method: string,
 *   pathAndQuery: string,
 *   host: string,
 *   date: string,
 *   serverTime: string|number,
 *   responseNonce: string,
 *   digest: string
 * }} params
 * @returns {string}
 */
export function buildCanonicalSigningString({
  method,
  pathAndQuery,
  host,
  date,
  serverTime,
  responseNonce,
  digest,
}) {
  const st = typeof serverTime === 'number' ? String(serverTime) : serverTime;
  const fields = { method, pathAndQuery, host, date, serverTime: st, responseNonce, digest };
  for (const [k, v] of Object.entries(fields)) {
    if (typeof v !== 'string' || v.length === 0) {
      throw new TypeError(`Canonical signing field "${k}" must be a non-empty string.`);
    }
  }
  return [
    `(request-target): ${method.toLowerCase()} ${pathAndQuery}`,
    `host: ${host}`,
    `date: ${date}`,
    `x-server-time: ${st}`,
    `x-response-nonce: ${responseNonce}`,
    `digest: ${digest}`,
  ].join('\n');
}

/**
 * Perform full fail-closed cryptographic verification of a signed HTTP response.
 *
 * @param {{
 *   method: string,
 *   pathAndQuery: string,
 *   host: string,
 *   status?: number,
 *   headers: Headers|Record<string, string>|Map<string, string>,
 *   rawBody?: Buffer|Uint8Array|ArrayBuffer,
 *   expectedNonce?: string,
 *   jwks: { keys: Array<object> }|Array<object>,
 *   allowSkewMs?: number,
 *   nowMs?: number
 * }} params
 * @returns {{ kid: string, serverTime: number, signatureBytes: Buffer, canonicalString: string }}
 */
export function verifySignedResponse({
  method,
  pathAndQuery,
  host,
  status,
  headers,
  rawBody,
  expectedNonce,
  jwks,
  allowSkewMs = 300_000,
  nowMs = Date.now(),
}) {
  let rawBuf;
  if (status === 204) {
    if (rawBody === undefined || rawBody === null) {
      rawBuf = Buffer.alloc(0);
    } else {
      rawBuf = toBuffer(rawBody, 'rawBody');
      if (rawBuf.byteLength !== 0) {
        throw new Error(`HTTP 204 response must have empty rawBody (got ${rawBuf.byteLength} bytes).`);
      }
    }
  } else {
    if (rawBody === undefined || rawBody === null) {
      throw new TypeError('rawBody is required to verify signed HTTP response Digest.');
    }
    rawBuf = toBuffer(rawBody, 'rawBody');
  }

  const date = getHeaderCaseInsensitive(headers, 'date');
  const serverTimeStr = getHeaderCaseInsensitive(headers, 'x-server-time');
  const responseNonce = getHeaderCaseInsensitive(headers, 'x-response-nonce');
  const digest = getHeaderCaseInsensitive(headers, 'digest');
  const sigHeader = getHeaderCaseInsensitive(headers, 'x-license-signature');

  if (!date || !Number.isFinite(Date.parse(date))) {
    throw new Error(`Invalid or missing Date header: ${JSON.stringify(date)}`);
  }

  if (!serverTimeStr || !/^\d+$/.test(serverTimeStr)) {
    throw new Error(`Invalid or missing X-Server-Time header: ${JSON.stringify(serverTimeStr)}`);
  }
  const serverTime = Number(serverTimeStr);
  if (!Number.isSafeInteger(serverTime)) {
    throw new Error(`X-Server-Time is not a safe integer: ${serverTimeStr}`);
  }
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs)) {
    throw new RangeError(`nowMs must be a finite number (got ${nowMs}).`);
  }
  if (typeof allowSkewMs !== 'number' || Number.isNaN(allowSkewMs) || allowSkewMs < 0) {
    throw new RangeError(`allowSkewMs must be a non-negative number (got ${allowSkewMs}).`);
  }
  if (!(Math.abs(nowMs - serverTime) <= allowSkewMs)) {
    throw new Error(
      `X-Server-Time ${serverTime} exceeds allowed clock skew ±${allowSkewMs}ms relative to ${nowMs}.`,
    );
  }

  if (typeof responseNonce !== 'string' || responseNonce.length === 0) {
    throw new Error('Missing or empty X-Response-Nonce header.');
  }
  if (expectedNonce !== undefined && expectedNonce !== null) {
    if (!constantTimeEqual(responseNonce, String(expectedNonce))) {
      throw new Error(
        `X-Response-Nonce mismatch: expected ${JSON.stringify(expectedNonce)}, got ${JSON.stringify(responseNonce)}.`,
      );
    }
  }

  if (typeof digest !== 'string' || !digest.startsWith('sha-256=')) {
    throw new Error(`Missing or invalid Digest header (expected "sha-256=..."): ${JSON.stringify(digest)}`);
  }

  const parsedSig = parseLicenseSignatureHeader(sigHeader);
  if (parsedSig.algorithm !== 'ed25519') {
    throw new Error(
      `Unsupported signature algorithm ${JSON.stringify(parsedSig.algorithm)} (expected "ed25519").`,
    );
  }
  if (parsedSig.headers !== REQUIRED_SIGNED_HEADERS) {
    throw new Error(
      `Unexpected covered headers list: ${JSON.stringify(parsedSig.headers)} (expected ${JSON.stringify(REQUIRED_SIGNED_HEADERS)}).`,
    );
  }

  const signatureBytes = decodeStrictBase64(parsedSig.signature, 'X-License-Signature.signature');
  if (signatureBytes.length !== 64) {
    throw new Error(`Ed25519 signature must be 64 bytes (got ${signatureBytes.length}).`);
  }

  const expectedDigest = `sha-256=${createHash('sha256').update(rawBuf).digest('base64')}`;
  if (!constantTimeEqual(digest, expectedDigest)) {
    throw new Error(`Digest header mismatch: expected "${expectedDigest}", got "${digest}".`);
  }

  const pubKey = lookupVerifiedJwk(jwks, parsedSig.keyid);
  const canonicalString = buildCanonicalSigningString({
    method,
    pathAndQuery,
    host,
    date,
    serverTime: serverTimeStr,
    responseNonce,
    digest,
  });

  const valid = verify(null, Buffer.from(canonicalString, 'utf8'), pubKey, signatureBytes);
  if (!valid) {
    throw new Error(`Ed25519 signature verification failed for kid "${parsedSig.keyid}".`);
  }

  return {
    kid: parsedSig.keyid,
    serverTime,
    signatureBytes,
    canonicalString,
  };
}

function skipWs(str, pos) {
  let i = pos;
  while (i < str.length && (str[i] === ' ' || str[i] === '\t')) i++;
  return i;
}

function readRfc8941QuotedString(str, pos) {
  if (str[pos] !== '"') {
    throw new Error(`Expected '"' at offset ${pos} in RFC 8941 header.`);
  }
  let i = pos + 1;
  let out = '';
  while (i < str.length) {
    const ch = str[i];
    if (ch === '\\') {
      if (i + 1 >= str.length) throw new Error('Unterminated escape in RFC 8941 string.');
      const next = str[i + 1];
      if (next !== '"' && next !== '\\') {
        throw new Error(`Invalid escape "\\${next}" in RFC 8941 string.`);
      }
      out += next;
      i += 2;
      continue;
    }
    if (ch === '"') {
      return { value: out, next: i + 1 };
    }
    out += ch;
    i++;
  }
  throw new Error('Unterminated quoted string in RFC 8941 header.');
}

function readRfc8941Key(str, pos) {
  let i = pos;
  while (i < str.length && /[a-z0-9_.*-]/.test(str[i])) i++;
  const key = str.slice(pos, i);
  if (!RFC8941_KEY_RE.test(key)) {
    throw new Error(`Invalid RFC 8941 key at offset ${pos}: "${key}"`);
  }
  return { key, next: i };
}

function readRfc8941Params(str, pos) {
  const params = {};
  const paramTypes = {};
  let i = pos;
  while (i < str.length && str[i] === ';') {
    i = skipWs(str, i + 1);
    const { key, next } = readRfc8941Key(str, i);
    if (Object.prototype.hasOwnProperty.call(params, key)) {
      throw new Error(`Duplicate RFC 8941 parameter "${key}".`);
    }
    i = next;
    if (str[i] !== '=') {
      params[key] = true;
      paramTypes[key] = 'boolean';
      continue;
    }
    i++;
    if (str[i] === '"') {
      const parsed = readRfc8941QuotedString(str, i);
      params[key] = parsed.value;
      paramTypes[key] = 'string';
      i = parsed.next;
    } else if (str[i] === ':') {
      const end = str.indexOf(':', i + 1);
      if (end === -1) throw new Error('Unterminated RFC 8941 byte sequence parameter.');
      params[key] = { byteSequence: str.slice(i + 1, end) };
      paramTypes[key] = 'bytes';
      i = end + 1;
    } else if (str[i] === '?') {
      const b = str[i + 1];
      if (b !== '0' && b !== '1') throw new Error('Invalid RFC 8941 boolean parameter.');
      params[key] = b === '1';
      paramTypes[key] = 'boolean';
      i += 2;
    } else if (str[i] === '-' || (str[i] >= '0' && str[i] <= '9')) {
      const numMatch = /^-?\d+(?:\.\d+)?/.exec(str.slice(i));
      if (!numMatch) throw new Error(`Invalid RFC 8941 numeric parameter at offset ${i}.`);
      const rawNum = numMatch[0];
      params[key] = Number(rawNum);
      paramTypes[key] = /^-?\d+$/.test(rawNum) ? 'integer' : 'decimal';
      i += rawNum.length;
    } else {
      const tokMatch = /^[A-Za-z*][A-Za-z0-9:!#$%&'*+\-.^_`|~\/]*/.exec(str.slice(i));
      if (!tokMatch) throw new Error(`Invalid RFC 8941 parameter value at offset ${i}.`);
      params[key] = tokMatch[0];
      paramTypes[key] = 'token';
      i += tokMatch[0].length;
    }
  }
  return { params, paramTypes, next: i };
}

function parseRfc9421SignatureInput(headerValue) {
  const entries = new Map();
  let i = skipWs(headerValue, 0);
  while (i < headerValue.length) {
    const { key: label, next: afterKey } = readRfc8941Key(headerValue, i);
    if (entries.has(label)) {
      throw new Error(`Duplicate label "${label}" in Signature-Input header.`);
    }
    i = afterKey;
    if (headerValue[i] !== '=') {
      throw new Error(`Expected "=" after label "${label}" in Signature-Input header.`);
    }
    i++;
    if (headerValue[i] !== '(') {
      throw new Error(`Expected "(" inner list for label "${label}" in Signature-Input header.`);
    }
    i = skipWs(headerValue, i + 1);
    const components = [];
    while (i < headerValue.length && headerValue[i] !== ')') {
      const comp = readRfc8941QuotedString(headerValue, i);
      if (comp.value.length === 0) {
        throw new Error(`Empty component identifier in Signature-Input for "${label}".`);
      }
      const compParams = readRfc8941Params(headerValue, comp.next);
      components.push(comp.value);
      i = compParams.next;
      if (headerValue[i] === ')') break;
      if (headerValue[i] !== ' ' && headerValue[i] !== '\t') {
        throw new Error(`Expected whitespace or ")" in Signature-Input inner list at offset ${i}.`);
      }
      i = skipWs(headerValue, i);
    }
    if (headerValue[i] !== ')') {
      throw new Error(`Unterminated inner list for label "${label}" in Signature-Input header.`);
    }
    if (components.length === 0) {
      throw new Error(`Signature-Input inner list for "${label}" must cover at least one component.`);
    }
    i++;
    const { params, paramTypes, next: afterParams } = readRfc8941Params(headerValue, i);
    entries.set(label, { components, params, paramTypes });
    i = skipWs(headerValue, afterParams);
    if (i < headerValue.length) {
      if (headerValue[i] !== ',') {
        throw new Error(`Unexpected token at offset ${i} in Signature-Input header.`);
      }
      i = skipWs(headerValue, i + 1);
      if (i >= headerValue.length) {
        throw new Error('Trailing comma in Signature-Input header.');
      }
    }
  }
  if (entries.size === 0) {
    throw new Error('Signature-Input header is empty.');
  }
  return entries;
}

function parseRfc9421Signature(headerValue) {
  const entries = new Map();
  let i = skipWs(headerValue, 0);
  while (i < headerValue.length) {
    const { key: label, next: afterKey } = readRfc8941Key(headerValue, i);
    if (entries.has(label)) {
      throw new Error(`Duplicate label "${label}" in Signature header.`);
    }
    i = afterKey;
    if (headerValue[i] !== '=' || headerValue[i + 1] !== ':') {
      throw new Error(`Expected "=:<base64>:" byte sequence for label "${label}" in Signature header.`);
    }
    const endColon = headerValue.indexOf(':', i + 2);
    if (endColon === -1) {
      throw new Error(`Unterminated byte sequence for label "${label}" in Signature header.`);
    }
    const b64 = headerValue.slice(i + 2, endColon);
    const sigBytes = decodeStrictBase64(b64, `Signature.${label}`);
    i = endColon + 1;
    const { next: afterParams } = readRfc8941Params(headerValue, i);
    entries.set(label, sigBytes);
    i = skipWs(headerValue, afterParams);
    if (i < headerValue.length) {
      if (headerValue[i] !== ',') {
        throw new Error(`Unexpected token at offset ${i} in Signature header.`);
      }
      i = skipWs(headerValue, i + 1);
      if (i >= headerValue.length) {
        throw new Error('Trailing comma in Signature header.');
      }
    }
  }
  if (entries.size === 0) {
    throw new Error('Signature header is empty.');
  }
  return entries;
}

/**
 * Validate presence and generic RFC 8941 / RFC 9421 structure of `Signature-Input`
 * and `Signature` headers (matching label, quoted covered components, `alg="ed25519"`,
 * non-empty `keyid`, numeric integer `created`, optional non-empty `nonce`, 64-byte signature).
 *
 * @param {Headers|Record<string, string>|Map<string, string>} headers
 * @returns {{ label: string, components: string[], params: Record<string, any>, signatureBytes: Buffer }}
 */
export function verifyRfc9421Headers(headers) {
  const sigInputRaw = getHeaderCaseInsensitive(headers, 'signature-input');
  const sigRaw = getHeaderCaseInsensitive(headers, 'signature');

  if (typeof sigInputRaw !== 'string' || sigInputRaw.trim().length === 0) {
    throw new Error('Missing or empty Signature-Input header.');
  }
  if (typeof sigRaw !== 'string' || sigRaw.trim().length === 0) {
    throw new Error('Missing or empty Signature header.');
  }

  const inputEntries = parseRfc9421SignatureInput(sigInputRaw);
  const sigEntries = parseRfc9421Signature(sigRaw);

  let matched = null;
  for (const [label, { components, params, paramTypes }] of inputEntries.entries()) {
    if (!sigEntries.has(label)) {
      throw new Error(`Signature-Input label "${label}" has no matching entry in Signature header.`);
    }
    const signatureBytes = sigEntries.get(label);
    if (paramTypes.alg !== 'string' || params.alg !== 'ed25519') {
      throw new Error(
        `RFC 9421 label "${label}" must specify string alg="ed25519" (got ${paramTypes.alg || 'missing'} ${JSON.stringify(params.alg)}).`,
      );
    }
    if (paramTypes.keyid !== 'string' || typeof params.keyid !== 'string' || params.keyid.length === 0) {
      throw new Error(
        `RFC 9421 label "${label}" must specify a non-empty quoted string keyid (got ${paramTypes.keyid || 'missing'}).`,
      );
    }
    if (
      paramTypes.created !== 'integer' ||
      typeof params.created !== 'number' ||
      !Number.isSafeInteger(params.created) ||
      params.created <= 0
    ) {
      throw new Error(
        `RFC 9421 label "${label}" must specify a positive integer created timestamp (got ${paramTypes.created || 'missing'} ${JSON.stringify(params.created)}).`,
      );
    }
    if (
      params.nonce !== undefined &&
      (paramTypes.nonce !== 'string' || typeof params.nonce !== 'string' || params.nonce.length === 0)
    ) {
      throw new Error(
        `RFC 9421 label "${label}" has invalid nonce parameter (must be non-empty quoted string, got ${paramTypes.nonce}).`,
      );
    }
    if (signatureBytes.length !== 64) {
      throw new Error(
        `RFC 9421 Signature "${label}" must decode to 64 bytes (got ${signatureBytes.length}).`,
      );
    }
    if (!matched) {
      matched = { label, components, params, signatureBytes };
    }
  }

  for (const label of sigEntries.keys()) {
    if (!inputEntries.has(label)) {
      throw new Error(`Signature label "${label}" has no matching entry in Signature-Input header.`);
    }
  }

  return matched;
}

/**
 * Produce a NEW 64-byte non-canonical Ed25519 signature by keeping R (`0..31`) unchanged
 * and adding group order `ED25519_L` to the little-endian 32-byte scalar S (`32..63`).
 * Used for CVE-2026-33895 malleability rejection testing.
 *
 * @param {Buffer|Uint8Array} sig64Bytes
 * @returns {Buffer}
 */
export function makeNonCanonicalEd25519Signature(sig64Bytes) {
  if (!(Buffer.isBuffer(sig64Bytes) || sig64Bytes instanceof Uint8Array)) {
    throw new RangeError('sig64Bytes must be a 64-byte Buffer or Uint8Array.');
  }
  if (sig64Bytes.length !== 64) {
    throw new RangeError(`Ed25519 signature must be exactly 64 bytes (got ${sig64Bytes.length}).`);
  }

  let s = 0n;
  for (let i = 0; i < 32; i++) {
    s |= BigInt(sig64Bytes[32 + i]) << BigInt(8 * i);
  }
  const sPrime = s + ED25519_L;
  if (sPrime >= TWO_POW_256) {
    throw new RangeError('Adding ED25519_L to scalar S overflows 256 bits.');
  }

  const out = Buffer.alloc(64);
  out.set(sig64Bytes.subarray(0, 32), 0);
  let rem = sPrime;
  for (let i = 0; i < 32; i++) {
    out[32 + i] = Number(rem & 0xffn);
    rem >>= 8n;
  }
  return out;
}

/**
 * Deterministically mutate a single character in the license key body (`<PREFIX>-<BODY...>-<CC>`)
 * to the next character in the Crockford Base32 alphabet so check-digit validation fails.
 *
 * @param {string} licenseKey
 * @returns {string}
 */
export function mutateKeyTypo(licenseKey) {
  if (typeof licenseKey !== 'string' || licenseKey.trim().length === 0) {
    throw new TypeError('licenseKey must be a non-empty string.');
  }
  const parts = licenseKey.trim().split('-');
  if (parts.length < 3) {
    throw new Error(`Expected segmented key "<PREFIX>-<BODY...>-<CC>", got: ${licenseKey}`);
  }

  let bodyIdx = -1;
  for (let i = 1; i < parts.length - 1; i++) {
    if (parts[i].length > 0) {
      bodyIdx = i;
      break;
    }
  }
  if (bodyIdx === -1) {
    throw new Error(`License key has empty body segments: ${licenseKey}`);
  }

  const seg = parts[bodyIdx];
  const rawChar = seg[0].toUpperCase();
  const normalizedChar = rawChar === 'I' || rawChar === 'L' ? '1' : rawChar === 'O' ? '0' : rawChar;
  const alphaIdx = CROCKFORD_ALPHABET.indexOf(normalizedChar);
  if (alphaIdx === -1) {
    throw new Error(`Body character "${seg[0]}" is not valid Crockford Base32 in key: ${licenseKey}`);
  }

  const nextChar = CROCKFORD_ALPHABET[(alphaIdx + 1) % CROCKFORD_ALPHABET.length];
  parts[bodyIdx] = nextChar + seg.slice(1);
  return parts.join('-');
}

/**
 * Return a lowercase, hyphen-stripped variant of a Crockford license key substituting
 * `0 -> o` and `1 -> l` in the body+check segments while preserving the lowercased prefix.
 *
 * @param {string} licenseKey
 * @returns {string}
 */
export function normalizeVariantKey(licenseKey) {
  if (typeof licenseKey !== 'string' || licenseKey.trim().length === 0) {
    throw new TypeError('licenseKey must be a non-empty string.');
  }
  const trimmed = licenseKey.trim();
  const parts = trimmed.split('-');
  if (parts.length === 1) {
    return trimmed.toLowerCase().replace(/0/g, 'o').replace(/1/g, 'l');
  }
  const prefix = parts[0].toLowerCase();
  const rest = parts
    .slice(1)
    .join('')
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l');
  return `${prefix}${rest}`;
}

function decodeRfc4648Base32(secretBase32) {
  if (typeof secretBase32 !== 'string') {
    throw new TypeError('TOTP secret must be a Base32 string.');
  }
  const cleaned = secretBase32.replace(/[\s-]+/g, '').toUpperCase().replace(/=+$/, '');
  if (cleaned.length === 0) {
    throw new Error('TOTP Base32 secret is empty.');
  }

  let bits = 0;
  let value = 0;
  const bytes = [];
  for (let i = 0; i < cleaned.length; i++) {
    const idx = RFC4648_BASE32_ALPHABET.indexOf(cleaned[i]);
    if (idx === -1) {
      throw new Error(`Invalid RFC 4648 Base32 character "${cleaned[i]}" in TOTP secret.`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }
  if (bytes.length === 0) {
    throw new Error('TOTP Base32 secret decoded to 0 bytes.');
  }
  return Buffer.from(bytes);
}

/**
 * Generate an RFC 6238 HMAC-SHA1 TOTP code.
 *
 * @param {string} secretBase32 - RFC 4648 Base32 secret
 * @param {number} [timestampMs=Date.now()]
 * @param {number} [stepSec=30]
 * @param {number} [digits=6]
 * @returns {string}
 */
export function generateTotp(secretBase32, timestampMs = Date.now(), stepSec = 30, digits = 6) {
  if (!Number.isFinite(timestampMs) || timestampMs < 0) {
    throw new RangeError(`timestampMs must be a non-negative finite number (got ${timestampMs}).`);
  }
  if (!Number.isFinite(stepSec) || stepSec <= 0) {
    throw new RangeError(`stepSec must be a positive number (got ${stepSec}).`);
  }
  if (!Number.isInteger(digits) || digits < 1 || digits > 10) {
    throw new RangeError(`digits must be an integer between 1 and 10 (got ${digits}).`);
  }

  const key = decodeRfc4648Base32(secretBase32);
  const counter = BigInt(Math.floor(timestampMs / 1000 / stepSec));
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(counter, 0);

  const mac = createHmac('sha1', key).update(counterBuf).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const binCode =
    ((mac[offset] & 0x7f) << 24) |
    ((mac[offset + 1] & 0xff) << 16) |
    ((mac[offset + 2] & 0xff) << 8) |
    (mac[offset + 3] & 0xff);

  const mod = 10 ** digits;
  return String(binCode % mod).padStart(digits, '0');
}

/**
 * Parse an `otpauth://totp/...` URI into `{ secret, issuer, account }`.
 *
 * @param {string} uri
 * @returns {{ secret: string, issuer: string, account: string }}
 */
export function parseOtpauthUri(uri) {
  if (typeof uri !== 'string' || uri.trim().length === 0) {
    throw new TypeError('otpauth URI must be a non-empty string.');
  }
  const url = new URL(uri);
  if (url.protocol !== 'otpauth:') {
    throw new Error(`Expected otpauth: protocol (got ${url.protocol}).`);
  }
  if (url.hostname.toLowerCase() !== 'totp') {
    throw new Error(`Expected otpauth://totp URI (got type "${url.hostname}").`);
  }

  const rawLabel = decodeURIComponent(url.pathname.replace(/^\/+/, ''));
  let labelIssuer = '';
  let account = rawLabel;
  const colonIdx = rawLabel.indexOf(':');
  if (colonIdx !== -1) {
    labelIssuer = rawLabel.slice(0, colonIdx).trim();
    account = rawLabel.slice(colonIdx + 1).trim();
  }

  const secret = url.searchParams.get('secret');
  if (!secret) {
    throw new Error('otpauth URI is missing required "secret" query parameter.');
  }
  // Validate RFC 4648 Base32 immediately
  decodeRfc4648Base32(secret);

  const issuer = (url.searchParams.get('issuer') || labelIssuer).trim();
  return { secret, issuer, account };
}

/**
 * Verify a Standard Webhooks `webhook-signature` header using `whsec_<b64>` HMAC-SHA256.
 * Evaluates ALL space-separated entries without short-circuiting so `matchedCount` is exact.
 *
 * @param {{
 *   secret: string,
 *   id: string,
 *   timestamp: string|number,
 *   signatureHeader: string,
 *   rawBody: string|Buffer|Uint8Array,
 *   toleranceSec?: number,
 *   nowMs?: number
 * }} params
 * @returns {{ valid: boolean, matchedCount: number, signatures: string[] }}
 */
export function verifyStandardWebhook({
  secret,
  id,
  timestamp,
  signatureHeader,
  rawBody,
  toleranceSec = 300,
  nowMs = Date.now(),
}) {
  if (typeof secret !== 'string' || !secret.startsWith('whsec_')) {
    throw new Error('Standard Webhooks secret must start with "whsec_".');
  }
  const rawKey = decodeStrictBase64(secret.slice('whsec_'.length), 'webhook secret');
  if (rawKey.length === 0) {
    throw new Error('Decoded Standard Webhooks secret must not be empty.');
  }

  if (typeof id !== 'string' || id.length === 0) {
    return { valid: false, matchedCount: 0, signatures: [] };
  }

  const tsStr = typeof timestamp === 'number' ? String(timestamp) : timestamp;
  if (typeof tsStr !== 'string' || !/^\d+$/.test(tsStr)) {
    return { valid: false, matchedCount: 0, signatures: [] };
  }
  const tsNum = Number(tsStr);
  const nowSec = Math.floor(nowMs / 1000);
  const withinTolerance =
    toleranceSec === Infinity || (Number.isSafeInteger(tsNum) && Math.abs(nowSec - tsNum) <= toleranceSec);

  const bodyBuf = toBuffer(rawBody ?? '', 'rawBody');
  const signedPayload = Buffer.concat([Buffer.from(`${id}.${tsStr}.`, 'utf8'), bodyBuf]);
  const expectedMac = createHmac('sha256', rawKey).update(signedPayload).digest();

  const headerStr = typeof signatureHeader === 'string' ? signatureHeader.trim() : '';
  const tokens = headerStr.length === 0 ? [] : headerStr.split(/\s+/);
  const signatures = [];
  let matchedCount = 0;

  for (const token of tokens) {
    signatures.push(token);
    const commaIdx = token.indexOf(',');
    if (commaIdx <= 0) continue;
    const version = token.slice(0, commaIdx);
    const sigB64 = token.slice(commaIdx + 1);
    if (version !== 'v1' || sigB64.length === 0) continue;
    if (!STRICT_BASE64_RE.test(sigB64)) continue;
    const sigBuf = Buffer.from(sigB64, 'base64');
    if (sigBuf.length === 32 && sigBuf.toString('base64') === sigB64 && timingSafeEqual(sigBuf, expectedMac)) {
      matchedCount += 1;
    }
  }

  return {
    valid: withinTolerance && matchedCount > 0,
    matchedCount,
    signatures,
  };
}

/**
 * Parse a PEM-armored offline `.lic` certificate envelope (`{ alg, kid, enc, sig }`).
 * Requires matching `BEGIN`/`END` labels for `(LICENSE|MACHINE|BORROW|REFRESH) (CERTIFICATE|FILE)`.
 *
 * @param {string} pemText
 * @returns {{ alg: string, kid: string, enc: string, sig: string }}
 */
export function parseOfflineCertPem(pemText) {
  if (typeof pemText !== 'string' || pemText.trim().length === 0) {
    throw new TypeError('Offline certificate PEM text must be a non-empty string.');
  }
  const match = OFFLINE_PEM_RE.exec(pemText.trim());
  if (!match) {
    throw new Error('Invalid or mismatched PEM armor headers in offline certificate.');
  }

  const innerB64 = match[2].replace(/\s+/g, '');
  const jsonBuf = decodeStrictBase64(innerB64, 'offline certificate PEM body');
  let envelope;
  try {
    envelope = JSON.parse(jsonBuf.toString('utf8'));
  } catch (err) {
    throw new Error(`Invalid JSON inside offline certificate PEM: ${err.message}`);
  }

  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    throw new Error('Offline certificate envelope must be a JSON object.');
  }

  for (const field of ['alg', 'kid', 'enc', 'sig']) {
    if (typeof envelope[field] !== 'string' || envelope[field].length === 0) {
      throw new Error(`Offline certificate envelope missing required field "${field}".`);
    }
  }

  if (!VALID_OFFLINE_ALGS.has(envelope.alg)) {
    throw new Error(`Unsupported offline certificate algorithm: ${JSON.stringify(envelope.alg)}`);
  }

  return {
    alg: envelope.alg,
    kid: envelope.kid,
    enc: envelope.enc,
    sig: envelope.sig,
  };
}

/**
 * Verify domain-separated Ed25519 signature (`"${domain}/${kid}/${enc}"`) FIRST (fail-closed)
 * and then decode `base64+ed25519` or decrypt `aes-256-gcm+ed25519` via HKDF-SHA256.
 *
 * @param {{
 *   pemText: string,
 *   domain?: 'license'|'machine'|'borrow'|'refresh',
 *   jwks: { keys: Array<object> }|Array<object>,
 *   licenseKey?: string,
 *   fingerprint?: string,
 *   hkdfInfo?: string,
 *   rawKey?: boolean
 * }} params
 * @returns {any}
 */
export function verifyAndDecryptOfflineCert({
  pemText,
  domain = 'license',
  jwks,
  licenseKey,
  fingerprint,
  hkdfInfo,
  rawKey = false,
}) {
  if (!VALID_OFFLINE_DOMAINS.has(domain)) {
    throw new Error(`Invalid offline certificate domain: ${JSON.stringify(domain)}`);
  }

  const { alg, kid, enc, sig } = parseOfflineCertPem(pemText);

  // Fail-closed: always verify domain-separated Ed25519 signature + RFC 7638 thumbprint BEFORE decryption
  const pubKey = lookupVerifiedJwk(jwks, kid);
  const sigBytes = decodeStrictBase64(sig, 'offline cert sig');
  if (sigBytes.length !== 64) {
    throw new Error(`Offline certificate Ed25519 signature must be 64 bytes (got ${sigBytes.length}).`);
  }

  const signingInput = Buffer.from(`${domain}/${kid}/${enc}`, 'utf8');
  if (!verify(null, signingInput, pubKey, sigBytes)) {
    throw new Error(`Offline certificate Ed25519 signature invalid for domain "${domain}" and kid "${kid}".`);
  }

  if (alg === 'base64+ed25519') {
    const plainBuf = decodeStrictBase64(enc, 'offline cert enc (base64)');
    return JSON.parse(plainBuf.toString('utf8'));
  }

  // aes-256-gcm+ed25519
  if (typeof licenseKey !== 'string' || licenseKey.trim().length === 0) {
    throw new Error('licenseKey is required to decrypt an aes-256-gcm+ed25519 offline certificate.');
  }
  if (domain === 'machine' && (typeof fingerprint !== 'string' || fingerprint.length === 0)) {
    throw new Error('fingerprint is required to decrypt a machine-bound offline certificate.');
  }

  const parts = enc.split('.');
  if (parts.length !== 3) {
    throw new Error(`Expected enc format "<ct_b64>.<iv_b64>.<tag_b64>" (got ${parts.length} segments).`);
  }

  const ciphertext = decodeStrictBase64(parts[0], 'offline cert ciphertext');
  const iv = decodeStrictBase64(parts[1], 'offline cert iv');
  const tag = decodeStrictBase64(parts[2], 'offline cert tag');

  if (iv.length !== 12) {
    throw new Error(`Offline certificate AES-GCM IV must be 12 bytes (got ${iv.length}).`);
  }
  if (tag.length !== 16) {
    throw new Error(`Offline certificate AES-GCM auth tag must be 16 bytes (got ${tag.length}).`);
  }

  const canonKey = rawKey ? licenseKey.trim() : canonicalizeLicenseKey(licenseKey);
  const isMachineBound = domain === 'machine' || (domain !== 'license' && Boolean(fingerprint));
  const ikm = Buffer.from(isMachineBound ? `${canonKey}:${fingerprint}` : canonKey, 'utf8');
  const infoStr = hkdfInfo || `sls-${domain}-cert-v1`;
  const aesKey = Buffer.from(
    hkdfSync('sha256', ikm, Buffer.from(kid, 'utf8'), Buffer.from(infoStr, 'utf8'), 32),
  );

  const decipher = createDecipheriv('aes-256-gcm', aesKey, iv);
  decipher.setAAD(Buffer.from(`${domain}/${kid}/${alg}`, 'utf8'));
  decipher.setAuthTag(tag);
  const plainBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return JSON.parse(plainBuf.toString('utf8'));
}

function serializeCanonical(value, seen) {
  if (value !== null && typeof value === 'object' && typeof value.toJSON === 'function') {
    value = value.toJSON();
  }

  if (value === null) return 'null';

  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'string') return JSON.stringify(value);
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(`canonicalJson does not allow non-finite number: ${value}`);
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t === 'bigint') {
    throw new TypeError('canonicalJson does not allow BigInt values.');
  }
  if (t === 'undefined' || t === 'function' || t === 'symbol') {
    return undefined;
  }

  if (seen.has(value)) {
    throw new TypeError('Converting circular structure to canonical JSON.');
  }
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const items = new Array(value.length);
      for (let i = 0; i < value.length; i++) {
        const serialized = serializeCanonical(value[i], seen);
        items[i] = serialized === undefined ? 'null' : serialized;
      }
      return `[${items.join(',')}]`;
    }

    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries = [];
    for (const k of keys) {
      const serialized = serializeCanonical(value[k], seen);
      if (serialized !== undefined) {
        entries.push(`${JSON.stringify(k)}:${serialized}`);
      }
    }
    return `{${entries.join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

/**
 * RFC 8785 (JCS) deterministic UTF-16 code-unit sorted-key compact JSON serializer.
 * Supports `toJSON()`, omits `undefined`/`function`/`symbol` object properties,
 * maps `undefined`/`function`/`symbol` array elements to `null`, normalizes `-0 -> 0`,
 * and throws `TypeError` on `NaN`, `Infinity`, `-Infinity`, `BigInt`, or cycles.
 *
 * @param {any} value
 * @returns {string|undefined}
 */
export function canonicalJson(value) {
  return serializeCanonical(value, new Set());
}

/**
 * Derive a 32-byte TLS Protocol v2 session key via X25519 ECDH + HKDF-SHA256
 * (`salt = serverNonceRaw || clientNonceRaw`, `info = "sls-v2-session"`, `len = 32`).
 *
 * @param {{
 *   privateKey: import('node:crypto').KeyObject,
 *   peerPublicKeyRaw32: Buffer|Uint8Array,
 *   serverNonceRaw: Buffer|Uint8Array,
 *   clientNonceRaw: Buffer|Uint8Array
 * }} params
 * @returns {Buffer}
 */
export function deriveTlsSessionKey({
  privateKey,
  peerPublicKeyRaw32,
  serverNonceRaw,
  clientNonceRaw,
}) {
  const peerBuf = toBuffer(peerPublicKeyRaw32, 'peerPublicKeyRaw32');
  if (peerBuf.length !== 32) {
    throw new RangeError(`peerPublicKeyRaw32 must be 32 bytes (got ${peerBuf.length}).`);
  }
  const serverNonceBuf = toBuffer(serverNonceRaw, 'serverNonceRaw');
  const clientNonceBuf = toBuffer(clientNonceRaw, 'clientNonceRaw');
  if (serverNonceBuf.length === 0 || clientNonceBuf.length === 0) {
    throw new RangeError('serverNonceRaw and clientNonceRaw must be non-empty byte buffers.');
  }

  const peerSpki = Buffer.concat([X25519_SPKI_PREFIX, peerBuf]);
  const peerPublicKey = createPublicKey({ key: peerSpki, format: 'der', type: 'spki' });
  const sharedSecret = diffieHellman({ privateKey, publicKey: peerPublicKey });
  const salt = Buffer.concat([serverNonceBuf, clientNonceBuf]);
  const info = Buffer.from('sls-v2-session', 'utf8');

  return Buffer.from(hkdfSync('sha256', sharedSecret, salt, info, 32));
}

/**
 * Decrypt a TLS Protocol v2 `DOWNLOAD_CHUNK` using AES-256-GCM with AAD
 * `Buffer.from("${fileid}|${chunkIndex}|${totalChunks}")`.
 *
 * @param {{
 *   sessionKey: Buffer|Uint8Array,
 *   fileid: string,
 *   chunkIndex: number,
 *   totalChunks: number,
 *   ciphertextB64: string,
 *   ivB64: string,
 *   tagB64: string
 * }} params
 * @returns {Buffer}
 */
export function decryptTlsChunk({
  sessionKey,
  fileid,
  chunkIndex,
  totalChunks,
  ciphertextB64,
  ivB64,
  tagB64,
}) {
  const keyBuf = toBuffer(sessionKey, 'sessionKey');
  if (keyBuf.length !== 32) {
    throw new RangeError(`sessionKey must be 32 bytes (got ${keyBuf.length}).`);
  }
  if (typeof fileid !== 'string' || fileid.length === 0) {
    throw new TypeError('fileid must be a non-empty string.');
  }
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0) {
    throw new RangeError(`chunkIndex must be a non-negative integer (got ${chunkIndex}).`);
  }
  if (!Number.isInteger(totalChunks) || totalChunks < 1) {
    throw new RangeError(`totalChunks must be a positive integer (got ${totalChunks}).`);
  }

  const iv = decodeStrictBase64(ivB64, 'ivB64');
  const tag = decodeStrictBase64(tagB64, 'tagB64');
  const ciphertext = decodeStrictBase64(ciphertextB64, 'ciphertextB64');

  if (iv.length !== 12) {
    throw new RangeError(`AES-256-GCM IV must be 12 bytes (got ${iv.length}).`);
  }
  if (tag.length !== 16) {
    throw new RangeError(`AES-256-GCM auth tag must be 16 bytes (got ${tag.length}).`);
  }

  const aad = Buffer.from(`${fileid}|${chunkIndex}|${totalChunks}`, 'utf8');
  const decipher = createDecipheriv('aes-256-gcm', keyBuf, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}
