import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Writable } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  assertSafeWebhookUrlSyntax,
  canonicalizeJson,
  createLogger,
  createOfflineCert,
  CryptoError,
  ed25519PublicKeyFromRaw,
  ed25519Sign,
  generateBackupCodes,
  generateEd25519KeyPair,
  generateTotpSecret,
  ipMatchesCidr,
  isPrivateOrReservedIp,
  loadConfig,
  normalizeIp,
  type OfflineCertPayload,
  parseCidr,
  parseLicenseSignatureHeader,
  parseNormalizedIp,
  resolveAndPinUrl,
  signHttpResponse,
  SsrfError,
  stripUndefined,
  verifyBackupCode,
  verifyHttpResponseSignature,
  verifyOfflineCert,
  verifyPasswordOrDummy,
  verifyRfc9421ResponseSignature,
  verifyTotp,
  x25519PublicKeyFromRaw,
} from '../src/index.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

describe('Iteration 2 Security Hardening — Crypto, SSRF, JCS, HTTP Signatures, Logger, TOTP & Certs (B13–B18, B22)', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const d of tempDirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('[B13] blocks multi-trailing-dot IP SSRF syntax bypasses, leading dots, loopback aliases, IPv4 %zone fail-open, and validates mapped IPv6 CIDRs', async () => {
    // Multi-trailing-dot IP literals, leading dots, and Linux loopback aliases MUST fail syntax check
    const ssrfVectors = [
      'https://169.254.169.254../latest/meta-data/',
      'https://127.0.0.1../hook',
      'https://0x7f000001../hook',
      'https://localhost../hook',
      'https://.example.com/hook',
      'https://a..b.example.com/hook',
      'https://localhost.localdomain/hook',
      'https://ip6-localhost/hook',
      'https://ip6-loopback/hook',
    ];
    for (const url of ssrfVectors) {
      expect(() => assertSafeWebhookUrlSyntax(url, { nodeEnv: 'production' })).toThrow(SsrfError);
      await expect(resolveAndPinUrl(url, { nodeEnv: 'production' })).rejects.toThrow(SsrfError);
    }

    // Disallow trailing dot on test loopback exception
    expect(() =>
      assertSafeWebhookUrlSyntax('http://localhost.:9999/hook', {
        nodeEnv: 'test',
        allowTestLoopbackPort: 9999,
      }),
    ).toThrow(SsrfError);
    expect(() =>
      assertSafeWebhookUrlSyntax('http://127.0.0.1..:9999/hook', {
        nodeEnv: 'test',
        allowTestLoopbackPort: 9999,
      }),
    ).toThrow(SsrfError);

    // IPv4 %zone MUST fail closed (null -> isPrivateOrReservedIp === true), while IPv6 %zone works
    expect(parseNormalizedIp('1.2.3.4%junk')).toBeNull();
    expect(normalizeIp('1.2.3.4%junk')).toBeNull();
    expect(parseNormalizedIp('1.2.3.4%foo:bar')).toBeNull();
    expect(isPrivateOrReservedIp('1.2.3.4%junk')).toBe(true);
    expect(parseNormalizedIp('fe80::1%')).toBeNull();
    expect(isPrivateOrReservedIp('fe80::1%')).toBe(true);
    expect(parseNormalizedIp('fe80::1%eth0')?.canonical).toBe('fe80::1');
    expect(isPrivateOrReservedIp('fe80::1%eth0')).toBe(true);

    // IPv4-mapped IPv6 CIDRs: /120 -> IPv4 /24; < /96 rejected
    const mappedCidr = parseCidr('::ffff:192.0.2.0/120');
    expect(mappedCidr).not.toBeNull();
    expect(mappedCidr?.version).toBe(4);
    expect(mappedCidr?.canonical).toBe('192.0.2.0/24');
    expect(ipMatchesCidr('192.0.2.99', mappedCidr!)).toBe(true);
    expect(ipMatchesCidr('::ffff:192.0.2.99', mappedCidr!)).toBe(true);
    expect(ipMatchesCidr('192.0.3.1', mappedCidr!)).toBe(false);
    expect(parseCidr('::ffff:192.0.2.0/24')).toBeNull();
    expect(parseCidr('::ffff:192.0.2.0/95')).toBeNull();
  });

  it('[B14] fails closed on machine-bound offline .lic certs without fingerprint and rejects non-canonical Base64 sigs', () => {
    const kp = generateEd25519KeyPair();
    const resolveKey = (kid: string) => (kid === kp.kid ? kp.publicKey : null);
    const nowMs = 1_800_000_000_000;
    const canonicalKey = 'SLS-008J4-CT4AN-K7F24-SNAXW-SQFEZ-QC';

    const basePayload: OfflineCertPayload = {
      schema: 1,
      type: 'machine',
      issued_at: nowMs - 1000,
      expires_at: nowMs + 86_400_000,
      cert_ttl_expires_at: nowMs + 86_400_000,
      revocation_epoch: 1,
      license_id: 'lic-1',
      product_id: 'prod-1',
      policy_id: 'pol-1',
      license_type: 'NODE_LOCKED',
      entitlements: ['core'],
      variables: {},
      machine_fingerprint: 'fp_real_hw_001',
      max_uses: null,
      nonce: 'n_12345678',
    };

    // 1. base64+ed25519 machine-bound cert MUST reject missing fingerprint AND wrong fingerprint
    const pemB64 = createOfflineCert(
      basePayload,
      { kid: kp.kid, privateKey: kp.privateKey },
      { alg: 'base64+ed25519' },
    );
    expect(
      verifyOfflineCert(pemB64, resolveKey, { expectedDomain: 'machine', nowMs }).reason,
    ).toBe('FINGERPRINT_MISMATCH');
    expect(
      verifyOfflineCert(pemB64, resolveKey, {
        expectedDomain: 'machine',
        fingerprint: 'fp_other',
        nowMs,
      }).reason,
    ).toBe('FINGERPRINT_MISMATCH');
    expect(
      verifyOfflineCert(pemB64, resolveKey, {
        expectedDomain: 'machine',
        fingerprint: 'fp_real_hw_001',
        nowMs,
      }).valid,
    ).toBe(true);

    // 2. aes-256-gcm+ed25519 license-domain cert carrying machine_fingerprint MUST also reject omitted fingerprint
    const encLicPem = createOfflineCert(
      { ...basePayload, type: 'license' },
      { kid: kp.kid, privateKey: kp.privateKey },
      { alg: 'aes-256-gcm+ed25519', canonicalLicenseKey: canonicalKey },
    );
    expect(
      verifyOfflineCert(encLicPem, resolveKey, {
        expectedDomain: 'license',
        canonicalLicenseKey: canonicalKey,
        nowMs,
      }).reason,
    ).toBe('FINGERPRINT_MISMATCH');
    expect(
      verifyOfflineCert(encLicPem, resolveKey, {
        expectedDomain: 'license',
        canonicalLicenseKey: canonicalKey,
        fingerprint: 'fp_real_hw_001',
        nowMs,
      }).valid,
    ).toBe(true);

    // 3. Non-canonical Base64 sig (stripped '==' padding or trailing garbage) MUST be rejected
    const innerRaw = pemB64
      .replace('-----BEGIN MACHINE CERTIFICATE-----', '')
      .replace('-----END MACHINE CERTIFICATE-----', '')
      .replace(/\s+/g, '');
    const envObj = JSON.parse(Buffer.from(innerRaw, 'base64').toString('utf8')) as {
      alg: string;
      kid: string;
      enc: string;
      sig: string;
    };
    const unpaddedEnv = { ...envObj, sig: envObj.sig.replace(/=+$/, '') };
    const unpaddedPem = `-----BEGIN LICENSE CERTIFICATE-----\n${Buffer.from(
      JSON.stringify(unpaddedEnv),
    ).toString('base64')}\n-----END LICENSE CERTIFICATE-----\n`;
    expect(
      verifyOfflineCert(unpaddedPem, resolveKey, {
        expectedDomain: 'machine',
        fingerprint: 'fp_real_hw_001',
        nowMs,
      }).reason,
    ).toBe('MALFORMED_ENVELOPE');

    const dirtyEnv = { ...envObj, sig: `${envObj.sig}!` };
    const dirtyPem = `-----BEGIN LICENSE CERTIFICATE-----\n${Buffer.from(
      JSON.stringify(dirtyEnv),
    ).toString('base64')}\n-----END LICENSE CERTIFICATE-----\n`;
    expect(
      verifyOfflineCert(dirtyPem, resolveKey, {
        expectedDomain: 'machine',
        fingerprint: 'fp_real_hw_001',
        nowMs,
      }).reason,
    ).toBe('MALFORMED_ENVELOPE');
  });

  it('[B15] prevents stripUndefined() __proto__ prototype mutation and throws TypeError on circular objects and circular toJSON()', () => {
    const parsedProto = JSON.parse(
      '{"__proto__":{"polluted":true},"constructor":2,"toString":3,"keep":1}',
    ) as Record<string, unknown>;
    parsedProto.dropMe = undefined;

    const stripped = stripUndefined(parsedProto);
    expect(Object.prototype.hasOwnProperty.call(stripped, '__proto__')).toBe(true);
    expect((stripped as { polluted?: unknown }).polluted).toBeUndefined();
    expect(Object.getPrototypeOf(stripped)).toBe(Object.prototype);
    expect(Object.prototype.hasOwnProperty.call(stripped, 'dropMe')).toBe(false);
    expect(canonicalizeJson(stripped)).toContain('"__proto__":{"polluted":true}');

    // Circular object in stripUndefined throws TypeError (not RangeError)
    const circ: Record<string, unknown> = {};
    circ.self = circ;
    expect(() => stripUndefined(circ)).toThrow(TypeError);

    // Circular toJSON() in canonicalizeJson throws TypeError (not RangeError)
    const circToJson = {
      toJSON() {
        return this;
      },
    };
    expect(() => canonicalizeJson(circToJson)).toThrow(TypeError);
  });

  it('[B16] blocks HTTP signature header parameter injection, missing RFC 9421 request components, malformed params, extra whitespace, and malleable Base64', () => {
    const kp = generateEd25519KeyPair();
    const resolveKey = (kid: string) => (kid === kp.kid ? kp.publicKey : null);
    const baseInput = {
      method: 'POST',
      url: '/api/v1/client/validate?strict=1',
      host: 'api.example.com',
      statusCode: 200,
      date: 'Wed, 09 Dec 2026 06:00:00 GMT',
      serverTimeMs: 1_796_796_000_000,
      responseNonce: 'nonce_abcdef0123456789',
      rawBody: Buffer.from('{"valid":true}', 'utf8'),
    };

    // 1. Parameter injection in responseNonce or kid MUST throw CryptoError('HEADER_INJECTION')
    for (const badNonce of [
      'abc";alg="none";x="1',
      'abc;injected=1',
      'abc\\def',
      'abc\x00def',
      'abc\r\nX-Evil: 1',
    ]) {
      expect(() =>
        signHttpResponse(
          { ...baseInput, responseNonce: badNonce },
          { kid: kp.kid, privateKey: kp.privateKey },
          { includeRfc9421: true },
        ),
      ).toThrow(CryptoError);
    }
    expect(() =>
      signHttpResponse(
        baseInput,
        { kid: 'bad"kid', privateKey: kp.privateKey },
        { includeRfc9421: true },
      ),
    ).toThrow(CryptoError);

    const signed = signHttpResponse(
      baseInput,
      { kid: kp.kid, privateKey: kp.privateKey },
      { includeRfc9421: true },
    );

    // 2. X-License-Signature rejects extra whitespace in headers="..."
    const paddedHeadersSig = signed['x-license-signature'].replace(
      'headers="(request-target) host date x-server-time x-response-nonce digest"',
      'headers="  (request-target)   host date\tx-server-time x-response-nonce digest "',
    );
    expect(parseLicenseSignatureHeader(paddedHeadersSig)).toBeNull();
    expect(
      verifyHttpResponseSignature(
        { ...baseInput, digestHeader: signed.digest, signatureHeader: paddedHeadersSig },
        resolveKey,
      ).reason,
    ).toBe('MALFORMED_SIGNATURE_HEADER');

    // 3. X-License-Signature & RFC 9421 reject non-canonical Base64 (stripped '==' AND flipped unused padding bits)
    const sigMatch = /signature="([^"]+)"/.exec(signed['x-license-signature'])!;
    const unpaddedSig = signed['x-license-signature'].replace(
      sigMatch[1],
      sigMatch[1].replace(/=+$/, ''),
    );
    expect(parseLicenseSignatureHeader(unpaddedSig)).toBeNull();

    // Flip LSB of char index 85 (unused padding bit before '==')
    const b64Chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const flipUnusedBit = (b64: string): string => {
      const idx = b64Chars.indexOf(b64[85]);
      const flipped = b64Chars[idx ^ 1];
      return `${b64.slice(0, 85)}${flipped}${b64.slice(86)}`;
    };
    const mutatedLicSig = signed['x-license-signature'].replace(
      sigMatch[1],
      flipUnusedBit(sigMatch[1]),
    );
    expect(parseLicenseSignatureHeader(mutatedLicSig)).toBeNull();

    const rfcRawB64 = signed.signature!.slice('sig1=:'.length, -1);
    expect(
      verifyRfc9421ResponseSignature(
        {
          ...baseInput,
          contentDigestHeader: signed['content-digest']!,
          signatureInputHeader: signed['signature-input']!,
          signatureHeader: `sig1=:${flipUnusedBit(rfcRawB64)}:`,
        },
        resolveKey,
      ).reason,
    ).toBe('MALFORMED_SIGNATURE_HEADER');

    // 4. RFC 9421 rejects 5-component signature missing @method/@path/@query/@authority
    const fiveComps = '("@status" "date" "x-server-time" "x-response-nonce" "content-digest")';
    const fiveParams = `${fiveComps};created=1796796000;keyid="${kp.kid}";alg="ed25519";nonce="${baseInput.responseNonce}"`;
    const fiveBase = [
      `"@status": 200`,
      `"date": ${baseInput.date}`,
      `"x-server-time": ${baseInput.serverTimeMs}`,
      `"x-response-nonce": ${baseInput.responseNonce}`,
      `"content-digest": ${signed['content-digest']}`,
      `"@signature-params": ${fiveParams}`,
    ].join('\n');
    const fiveSig = ed25519Sign(fiveBase, kp.privateKey).toString('base64');
    expect(
      verifyRfc9421ResponseSignature(
        {
          ...baseInput,
          contentDigestHeader: signed['content-digest']!,
          signatureInputHeader: `sig1=${fiveParams}`,
          signatureHeader: `sig1=:${fiveSig}:`,
        },
        resolveKey,
      ).reason,
    ).toBe('MISSING_REQUIRED_HEADERS');

    // 5. RFC 9421 rejects CRLF in host, garbage before ';', duplicate components, and mismatched ;nonce="..."
    expect(
      verifyRfc9421ResponseSignature(
        {
          ...baseInput,
          host: 'evil.com\n"x-injected": 1',
          contentDigestHeader: signed['content-digest']!,
          signatureInputHeader: signed['signature-input']!,
          signatureHeader: signed.signature!,
        },
        resolveKey,
      ).valid,
    ).toBe(false);

    const garbageInput = signed['signature-input']!.replace(');created=', ')GARBAGE;created=');
    expect(
      verifyRfc9421ResponseSignature(
        {
          ...baseInput,
          contentDigestHeader: signed['content-digest']!,
          signatureInputHeader: garbageInput,
          signatureHeader: signed.signature!,
        },
        resolveKey,
      ).reason,
    ).toBe('MALFORMED_SIGNATURE_HEADER');

    const dupCompInput = signed['signature-input']!.replace('"@status"', '"@status" "@status"');
    expect(
      verifyRfc9421ResponseSignature(
        {
          ...baseInput,
          contentDigestHeader: signed['content-digest']!,
          signatureInputHeader: dupCompInput,
          signatureHeader: signed.signature!,
        },
        resolveKey,
      ).reason,
    ).toBe('MALFORMED_SIGNATURE_HEADER');

    const wrongNonceParamInput = signed['signature-input']!.replace(
      `nonce="${baseInput.responseNonce}"`,
      'nonce="other_nonce_val"',
    );
    expect(
      verifyRfc9421ResponseSignature(
        {
          ...baseInput,
          contentDigestHeader: signed['content-digest']!,
          signatureInputHeader: wrongNonceParamInput,
          signatureHeader: signed.signature!,
        },
        resolveKey,
      ).reason,
    ).toBe('NONCE_MISMATCH');
  });

  it('[B17] logs top-level Buffers, TypedArrays, CoreConfig, Errors, circular objects, and depth-4 mixed-case secrets without crashing or leaking secrets', () => {
    const lines: string[] = [];
    const sink = new Writable({
      write(chunk, _enc, cb) {
        lines.push(chunk.toString('utf8'));
        cb();
      },
    });
    const logger = createLogger({ level: 'info', destination: sink });
    const cfg = loadConfig({ NODE_ENV: 'test', DB_PATH: ':memory:' });

    // Top-level Buffer & TypedArray & CoreConfig MUST NOT throw %TypedArray%.prototype.buffer TypeError
    const circ: Record<string, unknown> = { ok: 1 };
    circ.self = circ;
    const errWithSecret = Object.assign(new Error('db fail'), {
      password: 'err-secret-password',
      config: { headers: { Authorization: 'Bearer err-secret-token' } },
    });

    expect(() => {
      logger.info(
        {
          buf: Buffer.from('abc'),
          u8: new Uint8Array([1, 2, 3, 4]),
          masterKekBuf: Buffer.from('RAW_SECRET_KEK_BYTES'),
          cfg,
          circ,
          a: {
            b: {
              c: {
                d: {
                  password: 'depth-4-secret-password',
                  'X-Csrf-Token': 'mixed-case-csrf-secret',
                  'X-Lease-Token': 'mixed-case-lease-secret',
                },
              },
            },
          },
          err: errWithSecret,
        },
        'hardening logger check',
      );
    }).not.toThrow();

    const out = lines.join('');
    expect(out).not.toContain('unable to serialize');
    expect(out).not.toContain(cfg.masterKek);
    expect(out).not.toContain(cfg.keyPepper);
    expect(out).not.toContain(cfg.tokenPepper);
    expect(out).not.toContain('RAW_SECRET_KEK_BYTES');
    expect(out).not.toContain('depth-4-secret-password');
    expect(out).not.toContain('mixed-case-csrf-secret');
    expect(out).not.toContain('mixed-case-lease-secret');
    expect(out).not.toContain('err-secret-password');
    expect(out).not.toContain('err-secret-token');

    const parsed = JSON.parse(out) as Record<string, unknown>;
    expect(parsed.buf).toBe('[Buffer 3B]');
    expect(parsed.u8).toBe('[TypedArray 4B]');
    expect(parsed.masterKekBuf).toBe('[Redacted]');
    expect((parsed.cfg as Record<string, unknown>).masterKek).toBe('[Redacted]');
    expect((parsed.circ as Record<string, unknown>).self).toBe('[Circular]');
  });

  it('[B18/B22] guards TOTP/backup non-string inputs, overlong passwords, malformed PEM CryptoError wrapping, and generate-certs.mjs CN/IP SAN handling', async () => {
    // B18 crypto non-string guards
    const secret = generateTotpSecret();
    const pepper = crypto.randomBytes(32);
    const { records } = generateBackupCodes('u1', pepper, 2);
    expect(verifyTotp({ secret, code: null as unknown as string })).toEqual({
      valid: false,
      matchedStep: null,
      reason: 'INVALID_FORMAT',
    });
    expect(verifyTotp({ secret, code: 123456 as unknown as string }).valid).toBe(false);
    expect(verifyBackupCode(null as unknown as string, 'u1', pepper, records)).toEqual({
      valid: false,
      matchedIndex: -1,
    });

    // B22 verifyPasswordOrDummy overlong password fast-reject consistency
    const overlong = 'A'.repeat(2000);
    expect(await verifyPasswordOrDummy(overlong, null)).toBe(false);
    expect(await verifyPasswordOrDummy(overlong, '$argon2id$v=19$m=19456,t=2,p=1$fake$fake')).toBe(
      false,
    );

    // B22 PEM errors wrapped in CryptoError('INVALID_PUBLIC_KEY')
    const badPem = '-----BEGIN PUBLIC KEY-----\nNOTVALIDBASE64!!!\n-----END PUBLIC KEY-----';
    expect(() => ed25519PublicKeyFromRaw(badPem)).toThrow(CryptoError);
    expect(() => x25519PublicKeyFromRaw(badPem)).toThrow(CryptoError);

    // B22 generate-certs.mjs rejects degenerate CNs and uses IP: SAN for IP literal CNs
    const scriptPath = path.join(REPO_ROOT, 'scripts', 'generate-certs.mjs');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-cert-hardening-'));
    tempDirs.push(dir);

    for (const badCn of ['.', '..', '.example.com', 'example.com.', 'a..b', '---']) {
      expect(() =>
        execFileSync(process.execPath, [scriptPath, '--out', dir, '--cn', badCn], {
          stdio: 'pipe',
        }),
      ).toThrow();
    }

    const ipOutDir = path.join(dir, 'ip-cert');
    const stdout = execFileSync(
      process.execPath,
      [scriptPath, '--out', ipOutDir, '--cn', '192.0.2.10', '--json'],
      { encoding: 'utf8' },
    );
    const meta = JSON.parse(stdout) as { san: string; spkiSha256: string };
    expect(meta.san).toContain('IP Address:192.0.2.10');
    expect(meta.san).not.toContain('DNS:192.0.2.10');
  });
});
