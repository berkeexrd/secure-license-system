import crypto from 'node:crypto';
import { Readable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import {
  base32EncodeRfc4648,
  buildJwks,
  buildOtpauthUri,
  canonicalizeJson,
  computeEd25519Kid,
  computeHttpDigest,
  computeX25519SharedSecret,
  createAesGcmDecryptStream,
  createAesGcmEncryptStream,
  createOfflineCert,
  decryptAesGcm,
  decryptFileChunk,
  deriveMasterSubkey,
  deriveOfflineCertKey,
  deriveV2SessionKey,
  ed25519PrivateKeyFromSeed,
  ed25519PublicKeyFromRaw,
  ed25519Sign,
  ed25519Verify,
  encryptAesGcm,
  encryptFileChunk,
  generateApiKey,
  generateBackupCodes,
  generateEd25519KeyPair,
  generateLicenseKey,
  generateTotp,
  generateWebhookSecret,
  hashApiKey,
  hashPassword,
  isCanonicalEd25519Signature,
  type OfflineCertPayload,
  openEnvelope,
  parseAndValidateLicenseKey,
  parseApiKey,
  safeEqual,
  sealEnvelope,
  sha256Hex,
  signHttpResponse,
  signStandardWebhook,
  unwrapEd25519PrivateKey,
  validatePasswordStrength,
  verifyBackupCode,
  verifyHttpResponseSignature,
  verifyOfflineCert,
  verifyPassword,
  verifyPasswordOrDummy,
  verifyRfc9421ResponseSignature,
  verifyStandardWebhook,
  verifyTotp,
  wrapEd25519PrivateKey,
  x25519PrivateKeyFromRaw,
  x25519PublicKeyFromRaw,
  x25519PublicKeyToRaw,
} from '../src/crypto/index.js';

describe('Cryptography modules & verified RFC test vectors', () => {
  it('passes RFC 8032 Ed25519 TV1-TV3, RFC 7638 kid, S>=L non-canonical rejection, KEK wrap, and JWKS', () => {
    const vectors = [
      {
        sk: '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
        pk: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
        msg: '',
        sig: 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
        malleable:
          'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901554c8c7872aa064e049dbb3013fbf29380d25bf5f0595bbe24655141438e7a101b',
        kid: 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k',
      },
      {
        sk: '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
        pk: '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
        msg: '72',
        sig: '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00',
        malleable:
          '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69daf52db7415978abc61b2c2eb6aeebfca0387b2eaeb4302aeeb00d291612bb0c10',
        kid: 'FtIu-VbGrfe_KB6CH7GNwODB72MNxj_ml11dEvO-7kk',
      },
      {
        sk: 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
        pk: 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
        msg: 'af82',
        sig: '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a',
        malleable:
          '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac05d391b0a77904e98404ef037747a56e4a7c15e9716ed28dc027beceea1ec41a',
        kid: 'FVV5umTuau890q59V-4Ga_R6qWb7ON_ivJc4EjvCwTM',
      },
    ];

    for (const v of vectors) {
      const priv = ed25519PrivateKeyFromSeed(Buffer.from(v.sk, 'hex'));
      const pub = ed25519PublicKeyFromRaw(v.pk);
      const msg = Buffer.from(v.msg, 'hex');
      const sig = ed25519Sign(msg, priv);

      expect(sig.toString('hex')).toBe(v.sig);
      expect(computeEd25519Kid(Buffer.from(v.pk, 'hex'))).toBe(v.kid);
      expect(isCanonicalEd25519Signature(sig)).toBe(true);
      expect(ed25519Verify(msg, sig, pub)).toBe(true);

      // Malleable S' = S + L MUST be rejected
      const badSig = Buffer.from(v.malleable, 'hex');
      expect(isCanonicalEd25519Signature(badSig)).toBe(false);
      expect(ed25519Verify(msg, badSig, pub)).toBe(false);
    }

    // Exact S = L boundary rejected
    const sEqL = Buffer.concat([
      Buffer.alloc(32, 0x11),
      Buffer.from('edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010', 'hex'),
    ]);
    expect(isCanonicalEd25519Signature(sEqL)).toBe(false);

    // KEK wrap / unwrap + wrong AAD failure + JWKS excludes revoked
    const kek = crypto.randomBytes(32);
    const kp1 = generateEd25519KeyPair();
    const kp2 = generateEd25519KeyPair();
    const wrapped = wrapEd25519PrivateKey(kp1.privateKeyPkcs8Der, kp1.kid, kek);
    const unwrapped = unwrapEd25519PrivateKey(wrapped, kp1.kid, kek);
    const testSig = ed25519Sign('hello-world', unwrapped);
    expect(ed25519Verify('hello-world', testSig, kp1.publicKey)).toBe(true);
    expect(() => unwrapEd25519PrivateKey(wrapped, 'wrong-kid', kek)).toThrow();

    const jwks = buildJwks([
      { publicKeyB64Url: kp1.publicKeyB64Url, kid: kp1.kid, status: 'active' },
      { publicKeyB64Url: kp2.publicKeyB64Url, kid: kp2.kid, status: 'revoked' },
    ]);
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0].kid).toBe(kp1.kid);
    expect(jwks.keys[0].kty).toBe('OKP');
    expect(jwks.keys[0].crv).toBe('Ed25519');
  });

  it('matches exact X-License-Signature & RFC 9421 HTTP signing vectors and blocks tampering', () => {
    const priv = ed25519PrivateKeyFromSeed(
      Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex'),
    );
    const pub = ed25519PublicKeyFromRaw(
      'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
    );
    const kid = 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k';
    const rawBody = Buffer.from(
      '{"success":true,"valid":true,"code":"VALID","serverTime":1796793300000,"nonce":"n_0123456789abcdef0123456789abcdef"}',
      'utf8',
    );

    const input = {
      method: 'POST',
      url: '/api/v1/client/validate?mode=standard',
      host: 'license.example.com',
      statusCode: 200,
      date: 'Wed, 09 Dec 2026 05:15:00 GMT',
      serverTimeMs: 1796793300000,
      responseNonce: 'n_0123456789abcdef0123456789abcdef',
      rawBody,
    };

    const signed = signHttpResponse(input, { kid, privateKey: priv }, { includeRfc9421: true });
    expect(signed.digest).toBe('sha-256=k6Q2zOiRrxRCtvSMK8CkTgBGP3W3YsaleNhNJxiHlY0=');
    expect(signed['content-digest']).toBe('sha-256=:k6Q2zOiRrxRCtvSMK8CkTgBGP3W3YsaleNhNJxiHlY0=:');
    expect(signed['x-license-signature']).toBe(
      'keyid="kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", algorithm="ed25519", headers="(request-target) host date x-server-time x-response-nonce digest", signature="b7nH0IYtc92eHCeQ0sCDvAthwert53Pl2KORDBdVl6ReVWcOtwwi4X1ny8r2FCwDnyQizsF3R+hN7BEl87YyAQ=="',
    );
    expect(signed['signature-input']).toBe(
      'sig1=("@status" "@method";req "@path";req "@query";req "@authority";req "date" "x-server-time" "x-response-nonce" "content-digest");created=1796793300;keyid="kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";alg="ed25519";nonce="n_0123456789abcdef0123456789abcdef"',
    );
    expect(signed.signature).toBe(
      'sig1=:3RtCSxIF1zh24PrM6uzhU+zF09PQ+22WQVcXQ8eAc8AGQcJmHGfIxWjQ3KWt0c9MwxoQsYwytQ4hE2/MRhUMCg==:',
    );

    // Empty body 204 digest
    expect(computeHttpDigest(Buffer.alloc(0)).digest).toBe(
      'sha-256=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
    );

    const resolveKey = (k: string) => (k === kid ? pub : null);
    expect(
      verifyHttpResponseSignature(
        {
          ...input,
          digestHeader: signed.digest,
          signatureHeader: signed['x-license-signature'],
          expectedNonce: input.responseNonce,
        },
        resolveKey,
      ).valid,
    ).toBe(true);

    expect(
      verifyRfc9421ResponseSignature(
        {
          ...input,
          contentDigestHeader: signed['content-digest']!,
          signatureInputHeader: signed['signature-input']!,
          signatureHeader: signed.signature!,
          expectedNonce: input.responseNonce,
        },
        resolveKey,
      ).valid,
    ).toBe(true);

    // Tampered body fails DIGEST_MISMATCH
    const tampered = verifyHttpResponseSignature(
      {
        ...input,
        rawBody: Buffer.from('{"valid":false}', 'utf8'),
        digestHeader: signed.digest,
        signatureHeader: signed['x-license-signature'],
      },
      resolveKey,
    );
    expect(tampered.valid).toBe(false);
    expect(tampered.reason).toBe('DIGEST_MISMATCH');

    // Header injection rejected
    expect(() =>
      signHttpResponse({ ...input, host: 'evil.com\ndigest: fake' }, { kid, privateKey: priv }),
    ).toThrow();
  });

  it('matches RFC 7748 X25519, rejects low-order points, matches HKDF sls-v2-session & KEK domain subkeys', () => {
    const alicePriv = x25519PrivateKeyFromRaw(
      Buffer.from('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a', 'hex'),
    );
    const alicePub = crypto.createPublicKey(alicePriv);
    expect(x25519PublicKeyToRaw(alicePub).toString('hex')).toBe(
      '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a',
    );

    const bobPriv = x25519PrivateKeyFromRaw(
      Buffer.from('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb', 'hex'),
    );
    const bobPub = x25519PublicKeyFromRaw(
      'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f',
    );

    const shared = computeX25519SharedSecret(alicePriv, bobPub);
    expect(shared.toString('hex')).toBe(
      '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742',
    );
    expect(computeX25519SharedSecret(bobPriv, alicePub).equals(shared)).toBe(true);

    // Reject low-order Curve25519 points
    for (const lowOrderHex of [
      '0000000000000000000000000000000000000000000000000000000000000000',
      '0100000000000000000000000000000000000000000000000000000000000000',
      'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
    ]) {
      expect(() => computeX25519SharedSecret(alicePriv, lowOrderHex)).toThrow();
    }

    const serverNonce = Buffer.from(
      '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
      'hex',
    );
    const clientNonce = Buffer.from('202122232425262728292a2b2c2d2e2f', 'hex');
    const sessionKey = deriveV2SessionKey(shared, serverNonce, clientNonce);
    expect(sessionKey.toString('hex')).toBe(
      '45f2db2cdda2f2534f18cc63b4d9b385f9bacc6fdcf6f6da074bd4f332e977ca',
    );

    // File chunk AEAD & wrong chunk index AAD check
    const ct = encryptFileChunk(Buffer.from('chunk-data-0'), sessionKey, 'app-bin', 0, 4);
    expect(
      decryptFileChunk(ct.ciphertext, ct.iv, ct.authTag, sessionKey, 'app-bin', 0, 4).toString(),
    ).toBe('chunk-data-0');
    expect(() =>
      decryptFileChunk(ct.ciphertext, ct.iv, ct.authTag, sessionKey, 'app-bin', 1, 4),
    ).toThrow();

    // Master KEK domain subkeys exact vectors
    const masterKek = Buffer.from(
      '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
      'hex',
    );
    expect(deriveMasterSubkey(masterKek, 'ed25519').toString('hex')).toBe(
      '51179a1833f3807e8299efdf6d71be74f250c6ae24828cfa90d35134121cc479',
    );
    expect(deriveMasterSubkey(masterKek, 'file-dek').toString('hex')).toBe(
      'f6503a7d22f08b2f63f919c06069d4bdb224d8f1c01b0191cb4ea3c5eafd19bf',
    );
    expect(deriveMasterSubkey(masterKek, 'variable').toString('hex')).toBe(
      'a22d81a1c751845d156077f093a5bbe90bc9326b60f8d3dd3bf626ee0929bc82',
    );
    expect(deriveMasterSubkey(masterKek, 'totp').toString('hex')).toBe(
      '4e2357ae998a760c6463b30d51ddfd17696d259a029f3482d6b926057057c5ca',
    );
    expect(deriveMasterSubkey(masterKek, 'webhook').toString('hex')).toBe(
      '9bcb6ed31427143c658882ebb012973b67e350968d920fb6a340ce56ab41122d',
    );
  });

  it('enforces AES-256-GCM 16B tag length, AAD binding, and streaming 0-byte & chunked encryption', async () => {
    const key = crypto.randomBytes(32);
    const enc = encryptAesGcm('sensitive-payload', key, 'aad-1');
    expect(decryptAesGcm(enc.ciphertext, key, enc.iv, enc.authTag, 'aad-1').toString()).toBe(
      'sensitive-payload',
    );
    // Truncated 12B tag rejected
    expect(() =>
      decryptAesGcm(enc.ciphertext, key, enc.iv, enc.authTag.subarray(0, 12), 'aad-1'),
    ).toThrow();
    // AAD mismatch rejected
    expect(() => decryptAesGcm(enc.ciphertext, key, enc.iv, enc.authTag, 'aad-2')).toThrow();

    // Envelope roundtrip
    const env = sealEnvelope('secret-value', key, 'ctx:1');
    expect(env.startsWith('v1:')).toBe(true);
    expect(openEnvelope(env, key, 'ctx:1').toString()).toBe('secret-value');
    expect(() => openEnvelope(env, key, 'ctx:2')).toThrow();

    // Zero-byte streaming GCM roundtrip
    const handle = createAesGcmEncryptStream(key, 'empty-aad');
    const encChunks: Buffer[] = [];
    for await (const chunk of Readable.from([]).pipe(handle.transform)) {
      encChunks.push(chunk as Buffer);
    }
    const ct = Buffer.concat(encChunks);
    const tag = handle.getAuthTag();
    expect(ct.byteLength).toBe(0);
    expect(tag.byteLength).toBe(16);

    const dec = createAesGcmDecryptStream(key, handle.iv, tag, 'empty-aad');
    const decChunks: Buffer[] = [];
    for await (const chunk of Readable.from([ct]).pipe(dec)) {
      decChunks.push(chunk as Buffer);
    }
    expect(Buffer.concat(decChunks).byteLength).toBe(0);
  });

  it('handles Argon2id hashing, dummy-hash anti-timing, password policy, and multi-byte safeEqual', async () => {
    expect(validatePasswordStrength('short').valid).toBe(false);
    expect(validatePasswordStrength('NoSymbolPass123').valid).toBe(false);
    expect(validatePasswordStrength('StrongPass#2026!').valid).toBe(true);

    const hashed = await hashPassword('StrongPass#2026!');
    expect(hashed.startsWith('$argon2id$')).toBe(true);
    expect(await verifyPassword('StrongPass#2026!', hashed)).toBe(true);
    expect(await verifyPassword('WrongPass#2026!', hashed)).toBe(false);
    expect(await verifyPasswordOrDummy('StrongPass#2026!', null)).toBe(false);
    expect(await verifyPasswordOrDummy('StrongPass#2026!', undefined)).toBe(false);

    // Multi-byte UTF-8 safeEqual must NEVER throw RangeError ("éa" is 3 bytes, "ab" is 2 bytes)
    expect(safeEqual('éa', 'ab')).toBe(false);
    expect(safeEqual('éa', 'éa')).toBe(true);
    expect(safeEqual('', '')).toBe(true);
  });

  it('passes Crockford Base32 license key vector, prefix preservation, typo detection, and API key regex parser', () => {
    const pepper = Buffer.from(
      '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      'hex',
    );
    const entropy = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
    const gen = generateLicenseKey('SLS', pepper, entropy);

    expect(gen.canonicalKey).toBe('SLS-008J4-CT4AN-K7F24-SNAXW-SQFEZ-QC');
    expect(gen.keyPrefix).toBe('SLS');
    expect(gen.keyLast4).toBe('EZQC');
    expect(gen.keyHash).toBe('e3573542440759b708bc100928bfd91c29b2e9d5c912c83f76412ff4dcd25c4c');

    // Equivalent normalization forms (prefix letters L/O/I preserved, body o->0 / i,l->1 normalized)
    for (const equiv of [
      'sls-008j4-ct4an-k7f24-snaxw-sqfez-qc',
      'SLS008J4CT4ANK7F24SNAXWSQFEZQC',
      'sls oo8j4 ct4an k7f24 snaxw sqfez qc',
    ]) {
      const parsed = parseAndValidateLicenseKey(equiv);
      expect(parsed.valid).toBe(true);
      expect(parsed.canonicalKey).toBe(gen.canonicalKey);
    }

    // PRO & LIC prefix preservation without hyphens
    const proGen = generateLicenseKey('PRO', pepper, entropy);
    const proParsed = parseAndValidateLicenseKey(proGen.canonicalKey.replace(/-/g, '').toLowerCase());
    expect(proParsed.valid).toBe(true);
    expect(proParsed.prefix).toBe('PRO');

    // Every single-character substitution in body/check MUST be rejected
    const rawNoHyphens = gen.canonicalKey.replace(/-/g, '');
    for (let i = 0; i < rawNoHyphens.length; i++) {
      const orig = rawNoHyphens[i];
      const replacement = orig === 'A' ? 'B' : 'A';
      const mutated = rawNoHyphens.slice(0, i) + replacement + rawNoHyphens.slice(i + 1);
      expect(parseAndValidateLicenseKey(mutated).valid).toBe(false);
    }

    // Every adjacent transposition of distinct characters MUST be rejected
    for (let i = 0; i < rawNoHyphens.length - 1; i++) {
      if (rawNoHyphens[i] === rawNoHyphens[i + 1]) continue;
      const swapped =
        rawNoHyphens.slice(0, i) +
        rawNoHyphens[i + 1] +
        rawNoHyphens[i] +
        rawNoHyphens.slice(i + 2);
      expect(parseAndValidateLicenseKey(swapped).valid).toBe(false);
    }

    // Scoped API key vector with '_' inside 43-char base64url secret
    const tokenPepper = Buffer.from(
      'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210',
      'hex',
    );
    const secretBytes = Buffer.from(
      'ffffffff00112233445566778899aabbccddeeff00112233445566778899aabb',
      'hex',
    );
    const apiGen = generateApiKey('live', tokenPepper, {
      publicId: 'a1b2c3d4',
      secretBytes,
    });
    expect(apiGen.fullKey).toBe(
      'slsk_live_a1b2c3d4______wARIjNEVWZ3iJmqu8zd7v8AESIzRFVmd4iZqrs',
    );
    expect(apiGen.keyHash).toBe(
      'ebfde0d20836e39cd66895ed2c6707f6810ca5c0a4fc4844c462c99e1d78e2c6',
    );
    const parsedApi = parseApiKey(apiGen.fullKey);
    expect(parsedApi).not.toBeNull();
    expect(parsedApi!.publicId).toBe('a1b2c3d4');
    expect(parsedApi!.secret).toHaveLength(43);
    expect(hashApiKey(apiGen.fullKey, tokenPepper)).toBe(apiGen.keyHash);
  });

  it('passes RFC 6238 TOTP Appendix B vectors, drift window, anti-replay, otpauth://, and backup codes', () => {
    const asciiSecret = Buffer.from('12345678901234567890', 'ascii');
    expect(base32EncodeRfc4648(asciiSecret)).toBe('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    expect(base32EncodeRfc4648(Buffer.from('foobar', 'ascii'))).toBe('MZXW6YTBOI');

    const totpVectors = [
      { t: 59, code8: '94287082', code6: '287082' },
      { t: 1111111109, code8: '07081804', code6: '081804' },
      { t: 1111111111, code8: '14050471', code6: '050471' },
      { t: 1234567890, code8: '89005924', code6: '005924' },
      { t: 2000000000, code8: '69279037', code6: '279037' },
      { t: 20000000000, code8: '65353130', code6: '353130' },
    ];
    for (const tv of totpVectors) {
      expect(generateTotp(asciiSecret, { timestampMs: tv.t * 1000, digits: 8 }).code).toBe(
        tv.code8,
      );
      expect(generateTotp(asciiSecret, { timestampMs: tv.t * 1000, digits: 6 }).code).toBe(
        tv.code6,
      );
    }

    // ±1 step tolerance & anti-replay
    const step0 = generateTotp(asciiSecret, { timestampMs: 1234567890_000 });
    const okDrift = verifyTotp({
      secret: asciiSecret,
      code: step0.code,
      timestampMs: 1234567890_000 + 30_000,
      window: 1,
    });
    expect(okDrift.valid).toBe(true);
    expect(okDrift.matchedStep).toBe(step0.step);

    const replayed = verifyTotp({
      secret: asciiSecret,
      code: step0.code,
      timestampMs: 1234567890_000,
      lastUsedStep: step0.step,
    });
    expect(replayed.valid).toBe(false);
    expect(replayed.reason).toBe('REPLAYED_STEP');

    const uri = buildOtpauthUri({
      issuer: 'SecureLicense',
      accountName: 'admin@localhost',
      secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
    });
    expect(uri).toContain('otpauth://totp/');
    expect(uri).toContain('secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');

    // Single-use backup codes
    const pepper = crypto.randomBytes(32);
    const { plaintextCodes, records } = generateBackupCodes('user-1', pepper, 5);
    expect(plaintextCodes).toHaveLength(5);
    const v1 = verifyBackupCode(plaintextCodes[0].toLowerCase().replace(/-/g, ''), 'user-1', pepper, records);
    expect(v1.valid).toBe(true);
    expect(v1.matchedIndex).toBe(0);
    records[0].usedAt = new Date().toISOString();
    expect(verifyBackupCode(plaintextCodes[0], 'user-1', pepper, records).valid).toBe(false);
  });

  it('passes offline .lic cert exact vectors, cross-domain rejection, decryption failure, and Standard Webhooks / JCS', () => {
    const priv = ed25519PrivateKeyFromSeed(
      Buffer.from('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', 'hex'),
    );
    const pub = ed25519PublicKeyFromRaw(
      'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
    );
    const kid = 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k';
    const canonicalKey = 'SLS-008J4-CT4AN-K7F24-SNAXW-SQFEZ-QC';

    expect(deriveOfflineCertKey('machine', kid, canonicalKey, 'fp_abc123').toString('hex')).toBe(
      '0de4686e56e28219b64b975e0f81f794ebfcee90abd725a2b054d134aa4f8074',
    );

    const machinePayload: OfflineCertPayload = {
      schema: 1,
      type: 'machine',
      issued_at: 1796793300000,
      expires_at: 1828329300000,
      cert_ttl_expires_at: 1799385300000,
      revocation_epoch: 1,
      license_id: 'lic_01test',
      product_id: 'prod_01test',
      policy_id: 'pol_01test',
      license_type: 'NODE_LOCKED',
      entitlements: ['core', 'pro.export'],
      variables: { tier: 'pro' },
      machine_fingerprint: 'fp_abc123',
      max_uses: 1000,
      nonce: 'cert_nonce_01',
    };

    const machinePem = createOfflineCert(
      machinePayload,
      { kid, privateKey: priv },
      {
        alg: 'aes-256-gcm+ed25519',
        canonicalLicenseKey: canonicalKey,
        iv12: Buffer.from('aabbccddeeff001122334455', 'hex'),
      },
    );

    const innerJson = JSON.parse(
      Buffer.from(
        machinePem
          .replace('-----BEGIN MACHINE CERTIFICATE-----', '')
          .replace('-----END MACHINE CERTIFICATE-----', '')
          .replace(/\s+/g, ''),
        'base64',
      ).toString('utf8'),
    ) as { sig: string; enc: string };
    expect(innerJson.sig).toBe(
      'VtWx9C9Y6/GI4UIPIupV36UoKjt10uFv5LHDmeQqxl2R60MvHWmExV+5lPZrNcLtP4fmeHiBFpctZaW1DIgkDA==',
    );

    const resolveKey = (k: string) => (k === kid ? pub : null);
    const verifiedMachine = verifyOfflineCert(machinePem, resolveKey, {
      expectedDomain: 'machine',
      canonicalLicenseKey: canonicalKey,
      fingerprint: 'fp_abc123',
      nowMs: 1796793400000,
    });
    expect(verifiedMachine.valid).toBe(true);
    expect(verifiedMachine.payload?.license_id).toBe('lic_01test');

    // Cross-domain rejected
    const crossDomain = verifyOfflineCert(machinePem, resolveKey, {
      expectedDomain: 'license',
      canonicalLicenseKey: canonicalKey,
      nowMs: 1796793400000,
    });
    expect(crossDomain.valid).toBe(false);
    expect(crossDomain.reason).toBe('DOMAIN_MISMATCH');

    // Wrong HWID decryption failure
    const wrongHwid = verifyOfflineCert(machinePem, resolveKey, {
      expectedDomain: 'machine',
      canonicalLicenseKey: canonicalKey,
      fingerprint: 'fp_wrong',
      nowMs: 1796793400000,
    });
    expect(wrongHwid.valid).toBe(false);
    expect(wrongHwid.reason).toBe('DECRYPTION_FAILED');

    // License base64+ed25519 vector
    const licensePayload: OfflineCertPayload = {
      schema: 1,
      type: 'license',
      issued_at: 1796793300000,
      expires_at: 1828329300000,
      cert_ttl_expires_at: 1799385300000,
      revocation_epoch: 1,
      license_id: 'lic_01test',
      product_id: 'prod_01test',
      policy_id: 'pol_01test',
      license_type: 'PERPETUAL',
      entitlements: ['core'],
      variables: {},
      machine_fingerprint: null,
      max_uses: null,
      nonce: 'cert_nonce_02',
    };
    const licensePem = createOfflineCert(
      licensePayload,
      { kid, privateKey: priv },
      { alg: 'base64+ed25519' },
    );
    const licInner = JSON.parse(
      Buffer.from(
        licensePem
          .replace('-----BEGIN LICENSE CERTIFICATE-----', '')
          .replace('-----END LICENSE CERTIFICATE-----', '')
          .replace(/\s+/g, ''),
        'base64',
      ).toString('utf8'),
    ) as { sig: string };
    expect(licInner.sig).toBe(
      '8H3n65txTPW5Qv2MAc/LqNnE29/A7xyfTzjrS1a8P6v4ojoVw/ejvIFrRn75hImnMmw3CgPkzjsca3yzt4TxDg==',
    );

    // Standard Webhooks official vector + dual-secret rotation
    const whSecret = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw';
    const whHeaders = signStandardWebhook({
      messageId: 'msg_p5jXN8AQM9LWM0D4loKWxJek',
      timestampSec: 1614265330,
      rawBody: '{"test": 2432232314}',
      secret: whSecret,
    });
    expect(whHeaders['webhook-signature']).toBe(
      'v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=',
    );

    const newWhSecret = generateWebhookSecret();
    const dualHeaders = signStandardWebhook({
      messageId: 'msg_rot_1',
      timestampSec: 1700000000,
      rawBody: '{"ok":true}',
      secret: newWhSecret,
      previousSecret: whSecret,
    });
    expect(
      verifyStandardWebhook({
        messageId: 'msg_rot_1',
        timestamp: 1700000000,
        rawBody: '{"ok":true}',
        signatureHeader: dualHeaders['webhook-signature'],
        secrets: [whSecret],
        nowSec: 1700000010,
      }).valid,
    ).toBe(true);

    // RFC 8785 JCS UTF-16 sort vector & error rejections
    const jcsObj = {
      '\u20ac': 'Euro Sign',
      '\r': 'Carriage Return',
      '1': 'One',
      '\u0080': 'Control',
      '\ufb33': 'Hebrew Letter Dalet With Dagesh',
      '\ud83d\ude00': 'Emoji: Grinning Face',
      '\ue000': 'Private Use Area',
    };
    const jcsOut = canonicalizeJson(jcsObj);
    expect(jcsOut).toBe(
      '{"\\r":"Carriage Return","1":"One","\u0080":"Control","\u20ac":"Euro Sign","\ud83d\ude00":"Emoji: Grinning Face","\ue000":"Private Use Area","\ufb33":"Hebrew Letter Dalet With Dagesh"}',
    );
    expect(jcsOut.indexOf('\ud83d\ude00')).toBeLessThan(jcsOut.indexOf('\ue000'));
    expect(sha256Hex(jcsOut)).toBe(
      '4269562cc32fca5ce5c2b84262319f2975fad293d246823ac9df70398a41843d',
    );
    expect(canonicalizeJson({ b: -0, a: 1e21, c: 0.000001 })).toBe(
      '{"a":1e+21,"b":0,"c":0.000001}',
    );
    expect(() => canonicalizeJson(Number.NaN)).toThrow(TypeError);
    expect(() => canonicalizeJson(Number.POSITIVE_INFINITY)).toThrow(TypeError);
    expect(() => canonicalizeJson({ a: undefined })).toThrow(TypeError);
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    expect(() => canonicalizeJson(circular)).toThrow(TypeError);
  });
});
