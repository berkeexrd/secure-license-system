import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import {
  canonicalizeJson,
  ClockGuard,
  ClockRollbackError,
  collectHwid,
  computeEd25519Kid,
  computeLicenseKeyCheck,
  createOfflineActivationRequest,
  ED25519_ORDER_L,
  Ed25519KeyRing,
  ed25519PublicKeyToRaw,
  ed25519Verify,
  encodeFrame,
  FileClockStateStore,
  FrameDecoder,
  isCanonicalEd25519Signature,
  isForbiddenHardwarePlaceholder,
  LicenseClient,
  LicenseHttpClient,
  parseAndValidateLicenseKey,
  ProtocolError,
  SignatureVerificationError,
  verifyOfflineCert,
  verifyOfflineLicenseCert,
  verifyRfc9421ResponseSignature,
  verifySignedCrl,
} from '../dist/index.js';

function createTestEd25519() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const kid = computeEd25519Kid(publicKey);
  const rawPub = ed25519PublicKeyToRaw(publicKey);
  return { publicKey, privateKey, kid, rawPub, pubB64Url: rawPub.toString('base64url') };
}

function makeMalleableSig(sig64) {
  let s = 0n;
  for (let i = 63; i >= 32; i--) {
    s = (s << 8n) | BigInt(sig64[i]);
  }
  let sPrime = s + ED25519_ORDER_L;
  const out = Buffer.from(sig64);
  for (let i = 32; i < 64; i++) {
    out[i] = Number(sPrime & 0xffn);
    sPrime >>= 8n;
  }
  return out;
}

const PEM_LABEL_BY_DOMAIN = {
  license: 'LICENSE CERTIFICATE',
  machine: 'MACHINE CERTIFICATE',
  borrow: 'BORROW CERTIFICATE',
  refresh: 'REFRESH CERTIFICATE',
};

function buildOfflineCertPem(payload, keyPair, alg, canonicalLicenseKey, labelOverride) {
  const domain = payload.type;
  const canonicalPayload = canonicalizeJson(payload);
  let enc;
  if (alg === 'aes-256-gcm+ed25519') {
    const ikm =
      domain === 'machine' || domain === 'borrow'
        ? `${canonicalLicenseKey}:${payload.machine_fingerprint}`
        : canonicalLicenseKey;
    const key32 = Buffer.from(
      crypto.hkdfSync('sha256', Buffer.from(ikm, 'utf8'), Buffer.from(keyPair.kid, 'utf8'), Buffer.from(`sls-${domain}-cert-v1`, 'utf8'), 32),
    );
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key32, iv, { authTagLength: 16 });
    cipher.setAAD(Buffer.from(`${domain}/${keyPair.kid}/aes-256-gcm+ed25519`, 'utf8'));
    const ct = Buffer.concat([cipher.update(Buffer.from(canonicalPayload, 'utf8')), cipher.final()]);
    const tag = cipher.getAuthTag();
    enc = `${ct.toString('base64')}.${iv.toString('base64')}.${tag.toString('base64')}`;
  } else {
    enc = Buffer.from(canonicalPayload, 'utf8').toString('base64');
  }
  const sig = crypto.sign(null, Buffer.from(`${domain}/${keyPair.kid}/${enc}`, 'utf8'), keyPair.privateKey).toString('base64');
  const envB64 = Buffer.from(canonicalizeJson({ alg, kid: keyPair.kid, enc, sig }), 'utf8').toString('base64');
  const label = labelOverride ?? PEM_LABEL_BY_DOMAIN[domain] ?? 'LICENSE CERTIFICATE';
  return `-----BEGIN ${label}-----\n${envB64}\n-----END ${label}-----\n`;
}

describe('Zero-dep SDK crypto, JCS, offline certs, ClockGuard, HWID & framing', () => {
  it('RFC 8785 JCS sorts keys by UTF-16 code units, normalizes -0, and rejects lone surrogates', () => {
    const obj = {
      '\uE000': 2,
      '\uD83D\uDE00': 1,
      negZero: -0,
      slash: 'a/b',
    };
    const canon = canonicalizeJson(obj);
    assert.equal(canon, '{"negZero":0,"slash":"a/b","\uD83D\uDE00":1,"\uE000":2}');
    assert.throws(() => canonicalizeJson({ bad: '\uD800' }), TypeError);
  });

  it('rejects malleable Ed25519 signatures (S\' = S + L)', () => {
    const kp = createTestEd25519();
    const msg = Buffer.from('license-response-canonical', 'utf8');
    const sig = crypto.sign(null, msg, kp.privateKey);
    assert.equal(isCanonicalEd25519Signature(sig), true);
    assert.equal(ed25519Verify(msg, sig, kp.publicKey), true);

    const malleable = makeMalleableSig(sig);
    assert.equal(isCanonicalEd25519Signature(malleable), false);
    assert.equal(ed25519Verify(msg, malleable, kp.publicKey), false);
  });

  it('verifies RFC 9421 with empty query ("?") and rejects duplicate components', () => {
    const kp = createTestEd25519();
    const rawBody = Buffer.from('{"ok":true}', 'utf8');
    const digestB64 = crypto.createHash('sha256').update(rawBody).digest('base64');
    const contentDigest = `sha-256=:${digestB64}:`;
    const date = new Date().toUTCString();
    const serverTimeMs = Date.now();
    const nonce = 'nonce_1234567890abcdef';
    const comps = [
      '"@status"',
      '"@method";req',
      '"@path";req',
      '"@query";req',
      '"@authority";req',
      '"date"',
      '"x-server-time"',
      '"x-response-nonce"',
      '"content-digest"',
    ];
    const sigParams = `(${comps.join(' ')});created=${Math.floor(serverTimeMs / 1000)};keyid="${kp.kid}";alg="ed25519";nonce="${nonce}"`;
    const sigBase = [
      '"@status": 200',
      '"@method";req: POST',
      '"@path";req: /api/v1/client/validate',
      '"@query";req: ?',
      '"@authority";req: 127.0.0.1:3000',
      `"date": ${date}`,
      `"x-server-time": ${serverTimeMs}`,
      `"x-response-nonce": ${nonce}`,
      `"content-digest": ${contentDigest}`,
      `"@signature-params": ${sigParams}`,
    ].join('\n');
    const sig = crypto.sign(null, Buffer.from(sigBase, 'utf8'), kp.privateKey).toString('base64');

    const ok = verifyRfc9421ResponseSignature(
      {
        method: 'POST',
        url: '/api/v1/client/validate',
        host: '127.0.0.1:3000',
        statusCode: 200,
        date,
        serverTimeMs,
        responseNonce: nonce,
        rawBody,
        contentDigestHeader: contentDigest,
        signatureInputHeader: `sig1=${sigParams}`,
        signatureHeader: `sig1=:${sig}:`,
        expectedNonce: nonce,
      },
      (kid) => (kid === kp.kid ? kp.publicKey : null),
    );
    assert.equal(ok.valid, true);

    const dup = verifyRfc9421ResponseSignature(
      {
        method: 'POST',
        url: '/api/v1/client/validate',
        host: '127.0.0.1:3000',
        statusCode: 200,
        date,
        serverTimeMs,
        responseNonce: nonce,
        rawBody,
        contentDigestHeader: contentDigest,
        signatureInputHeader: `sig1=("@status" "@status" "@method";req "@path";req "@query";req "@authority";req "date" "x-server-time" "x-response-nonce" "content-digest");keyid="${kp.kid}";alg="ed25519"`,
        signatureHeader: `sig1=:${sig}:`,
      },
      (kid) => (kid === kp.kid ? kp.publicKey : null),
    );
    assert.equal(dup.valid, false);
    assert.equal(dup.reason, 'MALFORMED_SIGNATURE_HEADER');
  });

  it('normalizes Crockford Base32 keys while preserving prefix I/L/O and catching typos', () => {
    const body = '108J4CT4ANK7F24SNAXWSQFEZ';
    const check = computeLicenseKeyCheck('PRO', body);
    const parsed = parseAndValidateLicenseKey(`pro-lO8j4 ct4an k7f24 snaxw sqfez ${check}`);
    assert.equal(parsed.valid, true);
    assert.equal(parsed.prefix, 'PRO');
    assert.equal(parsed.canonicalKey, `PRO-108J4-CT4AN-K7F24-SNAXW-SQFEZ-${check}`);

    const bad = parseAndValidateLicenseKey(`PRO-108J5-CT4AN-K7F24-SNAXW-SQFEZ-${check}`);
    assert.equal(bad.valid, false);
    assert.equal(bad.reason, 'INVALID_CHECKSUM');
  });

  it('verifies offline .lic certs across all 4 domains, both algs, CRL, and FileClockStateStore', () => {
    const kp = createTestEd25519();
    const body = '008J4CT4ANK7F24SNAXWSQFEZ';
    const check = computeLicenseKeyCheck('SLS', body);
    const licKey = `SLS-008J4-CT4AN-K7F24-SNAXW-SQFEZ-${check}`;
    const fp = crypto.createHash('sha256').update('node-sdk-machine').digest('hex');
    const nowMs = Date.now();

    for (const domain of ['license', 'machine', 'borrow', 'refresh']) {
      const needsFp = domain === 'machine' || domain === 'borrow';
      for (const alg of ['aes-256-gcm+ed25519', 'base64+ed25519']) {
        const payload = {
          schema: 1,
          type: domain,
          issued_at: nowMs - 2000,
          expires_at: nowMs + 86_400_000,
          cert_ttl_expires_at: nowMs + 3_600_000,
          ...(domain === 'refresh' ? { refresh_seq: 3 } : {}),
          revocation_epoch: 2,
          license_id: 'lic-1',
          product_id: 'prod-1',
          policy_id: 'pol-1',
          license_type: 'SUBSCRIPTION',
          entitlements: ['pro'],
          variables: { tier: 'gold' },
          machine_fingerprint: needsFp ? fp : null,
          max_uses: null,
          nonce: 'offline_nonce_1234567890',
        };
        const pem = buildOfflineCertPem(payload, kp, alg, licKey);
        const res = verifyOfflineLicenseCert(pem, {
          publicKey: kp.pubB64Url,
          licenseKey: licKey.toLowerCase(),
          fingerprint: needsFp ? fp : undefined,
          nowMs,
          minRevocationEpoch: 2,
          lastRefreshSeq: domain === 'refresh' ? 2 : undefined,
        });
        assert.equal(res.valid, true, `Expected valid for ${domain}/${alg}, got ${res.reason}`);
        assert.equal(res.domain, domain);
        assert.equal(res.alg, alg);
      }
    }

    // CRL revocation check
    const crlPayload = {
      productId: 'prod-1',
      epoch: 3,
      generatedAt: new Date(nowMs).toISOString(),
      nextUpdate: new Date(nowMs + 3_600_000).toISOString(),
      revokedLicenseIds: ['lic-1'],
      kid: kp.kid,
    };
    const crlSig = crypto
      .sign(null, Buffer.from(canonicalizeJson(crlPayload), 'utf8'), kp.privateKey)
      .toString('base64');
    const pemLic = buildOfflineCertPem(
      {
        schema: 1,
        type: 'license',
        issued_at: nowMs - 1000,
        expires_at: nowMs + 86_400_000,
        cert_ttl_expires_at: nowMs + 3_600_000,
        revocation_epoch: 2,
        license_id: 'lic-1',
        product_id: 'prod-1',
        policy_id: 'pol-1',
        license_type: 'SUBSCRIPTION',
        entitlements: [],
        variables: {},
        machine_fingerprint: null,
        max_uses: null,
        nonce: 'offline_nonce_1234567890',
      },
      kp,
      'base64+ed25519',
      licKey,
    );
    const crlRes = verifyOfflineLicenseCert(pemLic, {
      publicKey: kp.publicKey,
      nowMs,
      crl: { ...crlPayload, kid: kp.kid, signature: crlSig },
    });
    assert.equal(crlRes.valid, false);
    assert.equal(crlRes.reason, 'REVOKED_BY_CRL');

    // Mode 0600 FileClockStateStore rollback + tamper detection
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-sdk-wm-'));
    try {
      const wmPath = path.join(tmpDir, 'wm.json');
      const store = new FileClockStateStore(wmPath, fp);
      const guard = new ClockGuard({ store, maxSkewMs: 1000, nowMs });
      guard.checkAndAdvanceLocalWallClock(nowMs);
      const st = fs.statSync(wmPath);
      assert.equal(st.mode & 0o777, 0o600);

      assert.throws(() => guard.checkAndAdvanceLocalWallClock(nowMs - 5000), ClockRollbackError);

      // Tamper HMAC in watermark file
      fs.writeFileSync(wmPath, JSON.stringify({ last_utc_ms: 1, hmac: '0000' }));
      const guard2 = new ClockGuard({ store: new FileClockStateStore(wmPath, fp), maxSkewMs: 1000, nowMs });
      assert.throws(() => guard2.checkAndAdvanceLocalWallClock(nowMs), ClockRollbackError);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // Air-gapped .req builder
    const req = createOfflineActivationRequest({
      product: 'demo',
      licenseKey: licKey,
      fingerprint: fp,
    });
    assert.ok(req.payload.nonce.length >= 16);
    assert.equal(JSON.parse(Buffer.from(req.reqBase64, 'base64').toString('utf8')).product, 'demo');
  });

  it('KeyRing filters revoked JWKs and rejects forged kid', () => {
    const active = createTestEd25519();
    const revoked = createTestEd25519();
    const kr = new Ed25519KeyRing({
      jwks: {
        keys: [
          { kty: 'OKP', crv: 'Ed25519', kid: active.kid, x: active.pubB64Url, status: 'active' },
          { kty: 'OKP', crv: 'Ed25519', kid: revoked.kid, x: revoked.pubB64Url, status: 'revoked' },
        ],
      },
    });
    assert.ok(kr.resolve(active.kid));
    assert.equal(kr.resolve(revoked.kid), null);

    assert.throws(
      () =>
        kr.loadJwks({
          keys: [{ kty: 'OKP', crv: 'Ed25519', kid: 'forged_kid', x: active.pubB64Url }],
        }),
      SignatureVerificationError,
    );
  });

  it('collects non-placeholder HWID and decodes split/coalesced Protocol v2 frames', () => {
    const hw = collectHwid('prod-1');
    assert.match(hw.fingerprint, /^[0-9a-f]{64}$/);
    assert.ok(hw.components.length >= 1);

    const f1 = encodeFrame({ type: 'PING', n: 1 });
    const f2 = encodeFrame({ type: 'PING', n: 2 });
    const combined = Buffer.concat([f1, f2]);
    const dec = new FrameDecoder();
    const out1 = dec.push(combined.subarray(0, 5));
    assert.equal(out1.length, 0);
    const out2 = dec.push(combined.subarray(5));
    assert.equal(out2.length, 2);
    assert.equal(out2[0].n, 1);
    assert.equal(out2[1].n, 2);

    // Reject 0-length frame
    assert.throws(() => dec.push(Buffer.from([0, 0, 0, 0])), ProtocolError);
  });

  it('C1-05: verifyOfflineCert and LicenseClient.verifyOfflineCert safely return MALFORMED_PEM on null/non-object/array inputs', () => {
    const client = new LicenseClient({
      baseUrl: 'http://127.0.0.1:1',
      product: 'demo',
    });

    for (const badInput of [null, undefined, [], 42, 123, false, {}]) {
      const standalone = verifyOfflineCert(badInput);
      assert.equal(standalone.valid, false);
      assert.equal(standalone.reason, 'MALFORMED_PEM');
      assert.equal(standalone.code, 'MALFORMED_PEM');

      const viaClient = client.verifyOfflineCert(badInput);
      assert.equal(viaClient.valid, false);
      assert.equal(viaClient.reason, 'MALFORMED_PEM');
      assert.equal(viaClient.code, 'MALFORMED_PEM');
    }

    const withNullOpts = verifyOfflineLicenseCert('not-a-pem', null);
    assert.equal(withNullOpts.valid, false);
    assert.equal(withNullOpts.reason, 'MALFORMED_PEM');
    assert.equal(withNullOpts.code, 'MALFORMED_PEM');
  });

  it('F20-PARITY-01: isForbiddenHardwarePlaceholder matches @sls/core OEM & dummy hardware filter', () => {
    const forbidden = [
      '',
      '   ',
      'a',
      '03000200-0400-0500-0006-000700080009',
      '03000200040005000006000700080009',
      'System Serial Number',
      'System-Serial-Number',
      'System Product Name',
      'System Manufacturer',
      'Chassis Serial Number',
      'Board Serial Number',
      'To_Be_Filled_By_O.E.M.',
      'Default_String',
      '0x00000000',
      '11111111',
      'aaaaaaaa',
      '0--------',
      '________',
      'undefined',
      'na',
      'placeholder',
      'unknown-stub',
      'oem',
      'invalid',
      'empty',
      '00000000-ffff-0000-ffff-000000000000',
    ];
    for (const bad of forbidden) {
      assert.equal(
        isForbiddenHardwarePlaceholder(bad),
        true,
        `Expected "${bad}" to be rejected as forbidden hardware placeholder`,
      );
    }

    const allowed = [
      'a1b2c3d4e5f6',
      'Intel Core i9-14900K',
      '550e8400-e29b-41d4-a716-446655440000',
      'c8:5b:76:12:34:56',
      'NVME-SN-99887766',
    ];
    for (const good of allowed) {
      assert.equal(
        isForbiddenHardwarePlaceholder(good),
        false,
        `Expected "${good}" to be accepted as real hardware identifier`,
      );
    }
  });

  it('C4 (T3-20): verifies matching domain PEM headers & ISO-8601 expires_at and rejects mismatched headers or invalid ISO timestamps fail-closed', () => {
    const kp = createTestEd25519();
    const nowMs = 1_900_000_000_000;
    const licKey = 'SLS-008J4-CT4AN-K7F24-SNAXW-SQFEZ-QC';
    const fp = 'deadbeef'.repeat(8);

    const domainHeaders = [
      { domain: 'license', label: 'LICENSE CERTIFICATE', needsFp: false },
      { domain: 'machine', label: 'MACHINE CERTIFICATE', needsFp: true },
      { domain: 'borrow', label: 'BORROW CERTIFICATE', needsFp: true },
      { domain: 'refresh', label: 'REFRESH CERTIFICATE', needsFp: false },
      { domain: 'machine', label: 'MACHINE FILE', needsFp: true },
    ];

    for (const item of domainHeaders) {
      const payload = {
        schema: 1,
        type: item.domain,
        issued_at: nowMs - 1000,
        expires_at: new Date(nowMs + 86_400_000).toISOString(),
        cert_ttl_expires_at: nowMs + 3_600_000,
        revocation_epoch: 1,
        license_id: 'lic-iso-1',
        product_id: 'prod-iso-1',
        policy_id: 'pol-iso-1',
        license_type: 'NODE_LOCKED',
        entitlements: ['core'],
        variables: {},
        machine_fingerprint: item.needsFp ? fp : null,
        max_uses: null,
        nonce: 'nonce-iso-1',
      };
      const domainPem = buildOfflineCertPem(
        payload,
        kp,
        'aes-256-gcm+ed25519',
        licKey,
        item.label,
      );

      const res = verifyOfflineLicenseCert(domainPem, {
        publicKey: kp.pubB64Url,
        expectedDomain: item.domain,
        licenseKey: licKey,
        fingerprint: item.needsFp ? fp : undefined,
        nowMs,
      });
      assert.equal(res.valid, true, `Expected ${item.label} with ISO expires_at to verify: ${res.reason}`);

      const mismatched = domainPem.replace(`-----END ${item.label}-----`, '-----END LICENSE CERTIFICATE-----');
      if (item.label !== 'LICENSE CERTIFICATE') {
        const badRes = verifyOfflineLicenseCert(mismatched, {
          publicKey: kp.pubB64Url,
          expectedDomain: item.domain,
          licenseKey: licKey,
          fingerprint: item.needsFp ? fp : undefined,
          nowMs,
        });
        assert.equal(badRes.valid, false);
        assert.equal(badRes.reason, 'MALFORMED_PEM');
      }

      // Re-armoring valid envelope with another domain's matching BEGIN/END header MUST fail closed with DOMAIN_MISMATCH
      const swappedLabel =
        item.domain === 'license' ? 'MACHINE CERTIFICATE' : 'LICENSE CERTIFICATE';
      const swappedPem = buildOfflineCertPem(
        payload,
        kp,
        'aes-256-gcm+ed25519',
        licKey,
        swappedLabel,
      );
      for (const expectedDomain of ['auto', item.domain]) {
        const swapRes = verifyOfflineLicenseCert(swappedPem, {
          publicKey: kp.pubB64Url,
          expectedDomain,
          licenseKey: licKey,
          fingerprint: item.needsFp ? fp : undefined,
          nowMs,
        });
        assert.equal(swapRes.valid, false);
        assert.equal(swapRes.reason, 'DOMAIN_MISMATCH');
      }
    }

    // Expired ISO-8601 string -> LICENSE_EXPIRED
    const expiredPem = buildOfflineCertPem(
      {
        schema: 1,
        type: 'license',
        issued_at: nowMs - 10_000,
        expires_at: new Date(nowMs - 1000).toISOString(),
        cert_ttl_expires_at: nowMs + 60_000,
        revocation_epoch: 1,
        license_id: 'lic-iso-exp',
        product_id: 'prod-iso-1',
        policy_id: 'pol-iso-1',
        license_type: 'SUBSCRIPTION',
        entitlements: [],
        variables: {},
        machine_fingerprint: null,
        max_uses: null,
        nonce: 'nonce-iso-exp',
      },
      kp,
      'base64+ed25519',
      licKey,
    );
    const expRes = verifyOfflineLicenseCert(expiredPem, { publicKey: kp.pubB64Url, nowMs });
    assert.equal(expRes.valid, false);
    assert.equal(expRes.reason, 'LICENSE_EXPIRED');

    // Non-UTC ISO offsets, invalid dates, float ms, negative ms, and wrong-type timestamps -> MALFORMED_ENVELOPE
    const badExpiresValues = [
      '2026-02-29T00:00:00Z',
      'garbage-date',
      '',
      '2026-01-01T00:00:00+02:00',
      '2099-01-01T00:00:00+02:00',
      '2099-01-01T00:00:00-05:00',
      '2099-01-01T00:00:00+00:00',
      nowMs + 60_000.5,
      -1,
      true,
      {},
    ];
    for (const badVal of badExpiresValues) {
      const badPem = buildOfflineCertPem(
        {
          schema: 1,
          type: 'license',
          issued_at: nowMs - 1000,
          expires_at: badVal,
          cert_ttl_expires_at: nowMs + 60_000,
          revocation_epoch: 1,
          license_id: 'lic-iso-bad',
          product_id: 'prod-iso-1',
          policy_id: 'pol-iso-1',
          license_type: 'SUBSCRIPTION',
          entitlements: [],
          variables: {},
          machine_fingerprint: null,
          max_uses: null,
          nonce: 'nonce-iso-bad',
        },
        kp,
        'base64+ed25519',
        licKey,
      );
      const badRes = verifyOfflineLicenseCert(badPem, { publicKey: kp.pubB64Url, nowMs });
      assert.equal(badRes.valid, false, `Expected MALFORMED_ENVELOPE for expires_at=${JSON.stringify(badVal)}`);
      assert.equal(badRes.reason, 'MALFORMED_ENVELOPE');
    }

    const badTimestampFieldCases = [
      { issued_at: '2020-01-01T00:00:00Z' },
      { issued_at: nowMs - 100.5 },
      { issued_at: -1 },
      { issued_at: true },
      { issued_at: undefined },
      { cert_ttl_expires_at: '2020-01-01T00:00:00Z' },
      { cert_ttl_expires_at: nowMs + 100.5 },
      { cert_ttl_expires_at: -1 },
      { cert_ttl_expires_at: false },
      { cert_ttl_expires_at: {} },
      { consumable_until: '2020-01-01T00:00:00Z' },
      { consumable_until: nowMs + 100.5 },
      { consumable_until: -1 },
      { consumable_until: true },
      { consumable_until: {} },
    ];
    for (const override of badTimestampFieldCases) {
      const payload = {
        schema: 1,
        type: 'license',
        issued_at: nowMs - 1000,
        expires_at: new Date(nowMs + 60_000).toISOString(),
        cert_ttl_expires_at: nowMs + 60_000,
        revocation_epoch: 1,
        license_id: 'lic-ts-bad',
        product_id: 'prod-iso-1',
        policy_id: 'pol-iso-1',
        license_type: 'SUBSCRIPTION',
        entitlements: [],
        variables: {},
        machine_fingerprint: null,
        max_uses: null,
        nonce: 'nonce-ts-bad',
        ...override,
      };
      if ('issued_at' in override && override.issued_at === undefined) {
        delete payload.issued_at;
      }
      const badPem = buildOfflineCertPem(payload, kp, 'base64+ed25519', licKey);
      const badRes = verifyOfflineLicenseCert(badPem, { publicKey: kp.pubB64Url, nowMs });
      assert.equal(badRes.valid, false, `Expected MALFORMED_ENVELOPE for override=${JSON.stringify(override)}`);
      assert.equal(badRes.reason, 'MALFORMED_ENVELOPE');
      assert.equal(badRes.code, 'MALFORMED_ENVELOPE');
    }
  });

  it('T4-07 & Advisory #3: verifyOfflineCert emits code===reason on failures, supports certificate/domain aliases, and enforces safe non-negative refresh_seq', () => {
    const kp = createTestEd25519();
    const body = 'M4N5P6Q7R8S9T2V3W4X5Y6Z7A';
    const check = computeLicenseKeyCheck('SLS', body);
    const licKey = `SLS-M4N5P-6Q7R8-S9T2V-3W4X5-Y6Z7A-${check}`;
    const nowMs = Date.now();

    const licPayload = {
      schema: 1,
      type: 'license',
      issued_at: nowMs - 1000,
      expires_at: nowMs + 86_400_000,
      cert_ttl_expires_at: nowMs + 60_000,
      revocation_epoch: 1,
      license_id: 'lic-alias-1',
      product_id: 'prod-alias-1',
      policy_id: 'pol-alias-1',
      license_type: 'FLOATING',
      entitlements: [],
      variables: {},
      machine_fingerprint: null,
      max_uses: null,
      nonce: 'nonce-alias-1',
    };
    const validPem = buildOfflineCertPem(licPayload, kp, 'aes-256-gcm+ed25519', licKey);

    // certificate + domain object aliases succeed
    const okRes = verifyOfflineCert({
      certificate: validPem,
      publicKey: kp.pubB64Url,
      licenseKey: licKey,
      domain: 'license',
      nowMs,
    });
    assert.equal(okRes.valid, true, `Expected certificate+domain alias to verify: ${JSON.stringify(okRes)}`);
    assert.equal(okRes.domain, 'license');

    // Wrong domain via `domain` alias fails closed with code === reason === DOMAIN_MISMATCH
    const wrongDomainRes = verifyOfflineCert({
      certificate: validPem,
      publicKey: kp.pubB64Url,
      licenseKey: licKey,
      domain: 'machine',
      nowMs,
    });
    assert.equal(wrongDomainRes.valid, false);
    assert.equal(wrongDomainRes.reason, 'DOMAIN_MISMATCH');
    assert.equal(wrongDomainRes.code, 'DOMAIN_MISMATCH');

    // Tampered signature emits code === reason === INVALID_SIGNATURE
    const lines = validPem.trim().split(/\r?\n/);
    const envJson = JSON.parse(Buffer.from(lines.slice(1, -1).join(''), 'base64').toString('utf8'));
    const sigBytes = Buffer.from(envJson.sig, 'base64');
    sigBytes[0] ^= 0xff;
    envJson.sig = sigBytes.toString('base64');
    const tamperedPem = [
      lines[0],
      Buffer.from(JSON.stringify(envJson), 'utf8').toString('base64'),
      lines[lines.length - 1],
    ].join('\n');
    const tamperedRes = verifyOfflineCert({
      certificate: tamperedPem,
      publicKey: kp.pubB64Url,
      licenseKey: licKey,
      domain: 'license',
      nowMs,
    });
    assert.equal(tamperedRes.valid, false);
    assert.equal(tamperedRes.reason, 'INVALID_SIGNATURE');
    assert.equal(tamperedRes.code, 'INVALID_SIGNATURE');

    // Empty / invalid input object emits code === reason === MALFORMED_PEM
    const emptyRes = verifyOfflineCert({ publicKey: kp.pubB64Url });
    assert.equal(emptyRes.valid, false);
    assert.equal(emptyRes.reason, 'MALFORMED_PEM');
    assert.equal(emptyRes.code, 'MALFORMED_PEM');

    // Safe non-negative integer refresh_seq parity
    const badRefreshSeqCases = [
      { value: '999', lastRefreshSeq: 5 },
      { value: 9.5, lastRefreshSeq: 5 },
      { value: 1e25, lastRefreshSeq: 5 },
      { value: -1, lastRefreshSeq: -10 },
      { value: null, lastRefreshSeq: 5 },
      { value: undefined, lastRefreshSeq: 5 },
    ];
    for (const tc of badRefreshSeqCases) {
      const refPayload = {
        ...licPayload,
        type: 'refresh',
        refresh_seq: tc.value,
      };
      if (tc.value === undefined) {
        delete refPayload.refresh_seq;
      }
      const refPem = buildOfflineCertPem(
        refPayload,
        kp,
        'base64+ed25519',
        licKey,
        'REFRESH CERTIFICATE',
      );
      const refRes = verifyOfflineCert({
        certificate: refPem,
        publicKey: kp.pubB64Url,
        domain: 'refresh',
        lastRefreshSeq: tc.lastRefreshSeq,
        nowMs,
      });
      assert.equal(refRes.valid, false, `Expected STALE_REFRESH_SEQ for refresh_seq=${JSON.stringify(tc.value)}`);
      assert.equal(refRes.reason, 'STALE_REFRESH_SEQ');
      assert.equal(refRes.code, 'STALE_REFRESH_SEQ');
    }
  });

  it('C1-I2-01: verifySignedCrl, verifyOfflineCert({ crl }), and live LicenseHttpClient.fetchCrl fail closed without TypeError on unsafe epochs, bad elements/dates, and lone UTF-16 surrogates', async () => {
    const kp = createTestEd25519();
    const kr = new Ed25519KeyRing({ publicKey: kp.publicKey });
    const nowMs = 1_900_000_000_000;
    const validGeneratedAt = new Date(nowMs - 60_000).toISOString();
    const validNextUpdate = new Date(nowMs + 3_600_000).toISOString();
    const forgedSigB64 = Buffer.alloc(64, 0x42).toString('base64');

    const signCrl = (overrides) => {
      const payload = {
        productId: 'prod-crl-1',
        epoch: 1,
        generatedAt: validGeneratedAt,
        nextUpdate: validNextUpdate,
        revokedLicenseIds: [],
        kid: kp.kid,
        ...overrides,
      };
      const signature = crypto
        .sign(null, Buffer.from(canonicalizeJson(payload), 'utf8'), kp.privateKey)
        .toString('base64');
      return { ...payload, signature };
    };

    // Valid safe-integer epoch boundaries (0 and MAX_SAFE_INTEGER) pass cleanly
    for (const safeEpoch of [0, Number.MAX_SAFE_INTEGER]) {
      const ok = verifySignedCrl(signCrl({ epoch: safeEpoch }), kr, { nowMs });
      assert.equal(ok.valid, true, `Expected safe epoch=${safeEpoch} to pass`);
    }

    // Expired valid ISO-8601 UTC nextUpdate still returns CRL_EXPIRED
    const expiredCrl = signCrl({ nextUpdate: new Date(nowMs - 600_000).toISOString() });
    const expRes = verifySignedCrl(expiredCrl, kr, { nowMs, clockSkewMs: 0 });
    assert.equal(expRes.valid, false);
    assert.equal(expRes.reason, 'CRL_EXPIRED');
    assert.equal(expRes.code, 'CRL_EXPIRED');

    // Unsafe / invalid epoch values (both JCS-serializable signed and non-finite forged) -> MALFORMED_CRL, zero throws
    for (const badEpoch of [9007199254740992, -1, 1.5]) {
      const res = verifySignedCrl(signCrl({ epoch: badEpoch }), kr, { nowMs });
      assert.equal(res.valid, false, `Expected MALFORMED_CRL for epoch=${badEpoch}`);
      assert.equal(res.reason, 'MALFORMED_CRL');
      assert.equal(res.code, 'MALFORMED_CRL');
    }
    for (const nonFiniteEpoch of [NaN, Infinity, -Infinity, '1']) {
      const res = verifySignedCrl(
        {
          productId: 'prod-crl-1',
          epoch: nonFiniteEpoch,
          generatedAt: validGeneratedAt,
          nextUpdate: validNextUpdate,
          revokedLicenseIds: [],
          kid: kp.kid,
          signature: forgedSigB64,
        },
        kr,
        { nowMs },
      );
      assert.equal(res.valid, false, `Expected MALFORMED_CRL for epoch=${String(nonFiniteEpoch)}`);
      assert.equal(res.reason, 'MALFORMED_CRL');
      assert.equal(res.code, 'MALFORMED_CRL');
    }

    // Invalid revokedLicenseIds elements (non-string, undefined, NaN, sparse hole) -> MALFORMED_CRL, zero throws
    const sparseIds = new Array(1);
    const badSignedList = signCrl({ revokedLicenseIds: [123] });
    const badSignedListRes = verifySignedCrl(badSignedList, kr, { nowMs });
    assert.equal(badSignedListRes.valid, false);
    assert.equal(badSignedListRes.reason, 'MALFORMED_CRL');
    assert.equal(badSignedListRes.code, 'MALFORMED_CRL');

    for (const badIds of [[123], [undefined], [NaN], [null], sparseIds]) {
      const res = verifySignedCrl(
        {
          productId: 'prod-crl-1',
          epoch: 1,
          generatedAt: validGeneratedAt,
          nextUpdate: validNextUpdate,
          revokedLicenseIds: badIds,
          kid: kp.kid,
          signature: forgedSigB64,
        },
        kr,
        { nowMs },
      );
      assert.equal(res.valid, false);
      assert.equal(res.reason, 'MALFORMED_CRL');
      assert.equal(res.code, 'MALFORMED_CRL');
    }

    // Empty/whitespace productId, kid, signature -> MALFORMED_CRL
    for (const badOverride of [
      { productId: '' },
      { productId: '   ' },
      { kid: '' },
      { kid: '   ' },
      { signature: '' },
      { signature: '   ' },
    ]) {
      const res = verifySignedCrl(
        {
          productId: 'prod-crl-1',
          epoch: 1,
          generatedAt: validGeneratedAt,
          nextUpdate: validNextUpdate,
          revokedLicenseIds: [],
          kid: kp.kid,
          signature: forgedSigB64,
          ...badOverride,
        },
        kr,
        { nowMs },
      );
      assert.equal(res.valid, false);
      assert.equal(res.reason, 'MALFORMED_CRL');
      assert.equal(res.code, 'MALFORMED_CRL');
    }

    // Malformed generatedAt and nextUpdate (non-date, invalid calendar leap day, non-UTC offset) -> MALFORMED_CRL
    const badDates = [
      'not-a-date',
      '',
      '2026-02-29T00:00:00Z',
      '2026-13-01T00:00:00Z',
      '2099-01-01T00:00:00+00:00',
      '2099-01-01T00:00:00+02:00',
    ];
    for (const badDate of badDates) {
      const genRes = verifySignedCrl(signCrl({ generatedAt: badDate }), kr, { nowMs });
      assert.equal(genRes.valid, false, `Expected MALFORMED_CRL for generatedAt=${badDate}`);
      assert.equal(genRes.reason, 'MALFORMED_CRL');
      assert.equal(genRes.code, 'MALFORMED_CRL');

      const nextRes = verifySignedCrl(signCrl({ nextUpdate: badDate }), kr, { nowMs });
      assert.equal(nextRes.valid, false, `Expected MALFORMED_CRL for nextUpdate=${badDate}`);
      assert.equal(nextRes.reason, 'MALFORMED_CRL');
      assert.equal(nextRes.code, 'MALFORMED_CRL');
    }

    // Lone UTF-16 surrogates in productId and revokedLicenseIds -> MALFORMED_CRL, zero throws
    const loneSurrogateCrl = {
      productId: 'prod_\uD800',
      epoch: 1,
      generatedAt: validGeneratedAt,
      nextUpdate: validNextUpdate,
      revokedLicenseIds: [],
      kid: kp.kid,
      signature: forgedSigB64,
    };
    const surDirect = verifySignedCrl(loneSurrogateCrl, kr, { nowMs });
    assert.equal(surDirect.valid, false);
    assert.equal(surDirect.reason, 'MALFORMED_CRL');
    assert.equal(surDirect.code, 'MALFORMED_CRL');

    const surRevokedId = verifySignedCrl(
      { ...loneSurrogateCrl, productId: 'prod-crl-1', revokedLicenseIds: ['lic_\uD800'] },
      kr,
      { nowMs },
    );
    assert.equal(surRevokedId.valid, false);
    assert.equal(surRevokedId.reason, 'MALFORMED_CRL');
    assert.equal(surRevokedId.code, 'MALFORMED_CRL');

    // verifyOfflineCert({ crl }) with lone surrogate and NaN epoch -> MALFORMED_CRL, zero throws
    const validCertPem = buildOfflineCertPem(
      {
        schema: 1,
        type: 'license',
        issued_at: nowMs - 1000,
        expires_at: nowMs + 86_400_000,
        cert_ttl_expires_at: nowMs + 60_000,
        revocation_epoch: 1,
        license_id: 'lic-crl-1',
        product_id: 'prod-crl-1',
        policy_id: 'pol-crl-1',
        license_type: 'SUBSCRIPTION',
        entitlements: [],
        variables: {},
        machine_fingerprint: null,
        max_uses: null,
        nonce: 'nonce-crl-1',
      },
      kp,
      'base64+ed25519',
      'SLS-008J4-CT4AN-K7F24-SNAXW-SQFEZ-QC',
    );
    for (const badCrl of [
      loneSurrogateCrl,
      { ...loneSurrogateCrl, productId: 'prod-crl-1', epoch: NaN },
    ]) {
      const certRes = verifyOfflineCert({
        certificate: validCertPem,
        domain: 'license',
        publicKey: kp.publicKey,
        nowMs,
        crl: badCrl,
      });
      assert.equal(certRes.valid, false);
      assert.equal(certRes.reason, 'MALFORMED_CRL');
      assert.equal(certRes.code, 'MALFORMED_CRL');
    }

    // Live local HTTP MITM test of LicenseHttpClient.fetchCrl(): lone surrogate, JSON null, non-JSON -> SignatureVerificationError (never raw TypeError/SyntaxError)
    const rawLoneSurrogateJson =
      `{"productId":"prod_\\uD800","epoch":1,"generatedAt":"${validGeneratedAt}",` +
      `"nextUpdate":"${validNextUpdate}","revokedLicenseIds":[],"kid":"${kp.kid}","signature":"${forgedSigB64}"}`;
    let responseBody = rawLoneSurrogateJson;
    const mitmServer = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(responseBody);
    });
    await new Promise((resolve) => mitmServer.listen(0, '127.0.0.1', resolve));
    try {
      const port = mitmServer.address().port;
      const httpClient = new LicenseHttpClient({
        baseUrl: `http://127.0.0.1:${port}`,
        publicKey: kp.publicKey,
        autoFetchJwks: false,
      });

      for (const body of [rawLoneSurrogateJson, 'null', 'not-json-at-all']) {
        responseBody = body;
        await assert.rejects(
          () => httpClient.fetchCrl('prod-crl-1'),
          (err) => {
            assert.equal(err instanceof SignatureVerificationError, true);
            assert.equal(err instanceof TypeError, false);
            assert.equal(err.reason, 'MALFORMED_CRL');
            return true;
          },
        );
      }
    } finally {
      await new Promise((resolve) => mitmServer.close(resolve));
    }
  });

  it('T5-C1-06: Ed25519KeyRing.loadJwks skips expired and malformed retiring keys while keeping active and non-expired retiring keys', () => {
    const activeKp = createTestEd25519();
    const retiringValidKp = createTestEd25519();
    const retiringExpiredKp = createTestEd25519();
    const retiringBadDateKp = createTestEd25519();
    const nowMs = Date.now();

    const kr = new Ed25519KeyRing();
    const loaded = kr.loadJwks(
      {
        keys: [
          {
            kty: 'OKP',
            crv: 'Ed25519',
            use: 'sig',
            alg: 'EdDSA',
            kid: activeKp.kid,
            x: activeKp.pubB64Url,
            status: 'active',
          },
          {
            kty: 'OKP',
            crv: 'Ed25519',
            use: 'sig',
            alg: 'EdDSA',
            kid: retiringValidKp.kid,
            x: retiringValidKp.pubB64Url,
            status: 'retiring',
            expires_at: new Date(nowMs + 3_600_000).toISOString(),
          },
          {
            kty: 'OKP',
            crv: 'Ed25519',
            use: 'sig',
            alg: 'EdDSA',
            kid: retiringExpiredKp.kid,
            x: retiringExpiredKp.pubB64Url,
            status: 'retiring',
            expires_at: new Date(nowMs - 1_000).toISOString(),
          },
          {
            kty: 'OKP',
            crv: 'Ed25519',
            use: 'sig',
            alg: 'EdDSA',
            kid: retiringBadDateKp.kid,
            x: retiringBadDateKp.pubB64Url,
            status: 'retiring',
            expires_at: 'not-a-valid-iso-date',
          },
        ],
      },
      { replace: true, nowMs },
    );

    assert.deepEqual(loaded.sort(), [activeKp.kid, retiringValidKp.kid].sort());
    assert.equal(kr.has(activeKp.kid), true);
    assert.equal(kr.has(retiringValidKp.kid), true);
    assert.equal(kr.has(retiringExpiredKp.kid), false);
    assert.equal(kr.has(retiringBadDateKp.kid), false);
  });

  it('T5-C1-09: verifyRfc9421ResponseSignature rejects Object.prototype tokens with MALFORMED_SIGNATURE_HEADER', () => {
    const kp = createTestEd25519();
    const rawBody = Buffer.from('{"ok":true}', 'utf8');
    const contentDigest = `sha-256=:${crypto.createHash('sha256').update(rawBody).digest('base64')}:`;
    const dummySig = `sig1=:${crypto.sign(null, Buffer.from('dummy'), kp.privateKey).toString('base64')}:`;
    const baseComponents =
      '"@status" "@method";req "@path";req "@query";req "@authority";req "date" "x-server-time" "x-response-nonce" "content-digest"';

    for (const protoTok of ['constructor', 'toString', 'valueOf', '__proto__']) {
      const res = verifyRfc9421ResponseSignature(
        {
          method: 'POST',
          url: '/api/v1/client/validate',
          host: '127.0.0.1:3000',
          statusCode: 200,
          date: 'Wed, 09 Dec 2026 05:15:00 GMT',
          serverTimeMs: 1_796_793_300_000,
          responseNonce: 'nonce-sdk-proto-0123456789',
          rawBody,
          contentDigestHeader: contentDigest,
          signatureInputHeader: `sig1=(${baseComponents} ${protoTok});created=1;keyid="${kp.kid}";alg="ed25519"`,
          signatureHeader: dummySig,
        },
        (kid) => (kid === kp.kid ? kp.publicKey : null),
      );
      assert.equal(res.valid, false);
      assert.equal(res.reason, 'MALFORMED_SIGNATURE_HEADER');
    }
  });

  it('T5-P1-01: LicenseHttpClient.fetchJwks throws typed SignatureVerificationError(INVALID_JWKS) on non-JSON / truncated HTTP 200 MITM responses', async () => {
    let bodyToServe = '<html><body>MITM captive portal</body></html>';
    const mitmServer = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(bodyToServe);
    });
    await new Promise((resolve) => mitmServer.listen(0, '127.0.0.1', resolve));
    try {
      const port = mitmServer.address().port;
      const client = new LicenseHttpClient({
        baseUrl: `http://127.0.0.1:${port}`,
        autoFetchJwks: false,
      });

      for (const malformedBody of [
        '<html><body>MITM captive portal</body></html>',
        '{"keys":[',
        '',
      ]) {
        bodyToServe = malformedBody;
        await assert.rejects(
          () => client.fetchJwks(),
          (err) => {
            assert.equal(err instanceof SignatureVerificationError, true);
            assert.equal(err.reason, 'INVALID_JWKS');
            return true;
          },
        );
      }
    } finally {
      await new Promise((resolve) => mitmServer.close(resolve));
    }
  });
});
