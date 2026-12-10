import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import {
  buildCanonicalSigningString,
  isCanonicalEd25519Signature,
  parseLicenseSignatureHeader,
  verifySignedHttpResponse,
} from '@/lib/webcrypto-ed25519';
import type { JwksDocument } from '@/types/api';

function createSignedFixture() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { kty: 'OKP'; crv: 'Ed25519'; x: string };
  const kid = 'test-ed25519-kid-001';
  const jwks: JwksDocument = {
    keys: [
      {
        kty: 'OKP',
        crv: 'Ed25519',
        use: 'sig',
        alg: 'EdDSA',
        kid,
        x: jwk.x,
        status: 'active',
      },
    ],
  };

  const method = 'POST';
  const requestTargetPath = '/api/v1/client/validate';
  const host = '127.0.0.1:3000';
  const dateHeader = 'Wed, 09 Dec 2026 16:00:00 GMT';
  const serverTimeHeader = '1796832000000';
  const responseNonceHeader = 'abcdef0123456789abcdef0123456789';
  const bodyString = JSON.stringify({
    success: true,
    valid: true,
    code: 'VALID',
    message: 'License is valid',
    serverTime: 1796832000000,
    nonce: responseNonceHeader,
    data: { epoch: 1 },
  });
  const rawBodyBytes = new TextEncoder().encode(bodyString);
  const digestB64 = crypto.createHash('sha256').update(rawBodyBytes).digest('base64');
  const digestHeader = `sha-256=${digestB64}`;

  const canonical = buildCanonicalSigningString({
    method,
    requestTargetPath,
    host,
    date: dateHeader,
    serverTime: serverTimeHeader,
    responseNonce: responseNonceHeader,
    digest: digestHeader,
  });

  const sigBuf = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKey);
  const signatureHeader = `keyid="${kid}", algorithm="ed25519", headers="(request-target) host date x-server-time x-response-nonce digest", signature="${sigBuf.toString('base64')}"`;

  return {
    method,
    requestTargetPath,
    host,
    rawBodyBytes,
    dateHeader,
    serverTimeHeader,
    responseNonceHeader,
    digestHeader,
    signatureHeader,
    expectedNonce: responseNonceHeader,
    jwks,
  };
}

describe('Real Web Crypto Ed25519 + SHA-256 Digest verifier', () => {
  it('returns VALID for an authentic Node-signed response', async () => {
    const fixture = createSignedFixture();
    const res = await verifySignedHttpResponse(fixture);
    expect(res.verdict).toBe('VALID');
    expect(res.digestValid).toBe(true);
    expect(res.nonceMatches).toBe(true);
    expect(res.canonicalScalarValid).toBe(true);
    expect(res.signatureValid).toBe(true);
  });

  it('returns TAMPERED when 1 byte of the response body is tampered', async () => {
    const fixture = createSignedFixture();
    const res = await verifySignedHttpResponse({ ...fixture, tamperBody: true });
    expect(res.verdict).toBe('TAMPERED');
    expect(res.digestValid).toBe(false);
  });

  it('returns TAMPERED when 1 bit of the Ed25519 signature is flipped', async () => {
    const fixture = createSignedFixture();
    const res = await verifySignedHttpResponse({ ...fixture, tamperSignature: true });
    expect(res.verdict).toBe('TAMPERED');
    expect(res.digestValid).toBe(true);
    expect(res.signatureValid).toBe(false);
  });

  it('rejects non-canonical Ed25519 scalars where S >= L (RFC 8032)', () => {
    const badSig = new Uint8Array(64);
    badSig.fill(0xff, 32, 64); // 2^256 - 1 >= L
    expect(isCanonicalEd25519Signature(badSig)).toBe(false);

    const zeroSig = new Uint8Array(64);
    expect(isCanonicalEd25519Signature(zeroSig)).toBe(true);
  });

  it('rejects malformed X-License-Signature headers', () => {
    expect(parseLicenseSignatureHeader('')).toBeNull();
    expect(parseLicenseSignatureHeader('keyid="a", algorithm="rsa"')).toBeNull();
    expect(
      parseLicenseSignatureHeader(
        'keyid="a", keyid="b", algorithm="ed25519", headers="(request-target) host date x-server-time x-response-nonce digest", signature="AAAA"',
      ),
    ).toBeNull();
  });

  it('returns TAMPERED when echoed nonce does not match expected request nonce', async () => {
    const fixture = createSignedFixture();
    const res = await verifySignedHttpResponse({
      ...fixture,
      expectedNonce: 'different-nonce-value-1234',
    });
    expect(res.verdict).toBe('TAMPERED');
    expect(res.nonceMatches).toBe(false);
  });
});
