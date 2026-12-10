import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { getTestEnv, uid, makeFingerprint, makeComponents } from '../lib/env.mjs';
import { AdminClient, ClientApi, rawRequest } from '../lib/http.mjs';
import {
  canonicalJson,
  computeJwkThumbprint,
  jwkToEd25519PublicKey,
  verifyAndDecryptOfflineCert,
} from '../lib/crypto.mjs';
import { runLicenseCli } from '../lib/cli-runner.mjs';

function pick(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

function extractPem(res) {
  const d = res.json?.data ?? res.json;
  const fromJson = pick(
    d,
    'certificate',
    'cert',
    'lic',
    'pem',
    'offlineCert',
    'offline_cert',
    'certificatePem',
    'certificate_pem',
    'certPem',
    'cert_pem',
    'licenseFile',
    'license_file',
    'content',
  );
  if (typeof fromJson === 'string' && fromJson.trimStart().startsWith('-----BEGIN ')) {
    return fromJson.trim();
  }
  if (typeof res.text === 'string' && res.text.trimStart().startsWith('-----BEGIN ')) {
    return res.text.trim();
  }
  return undefined;
}

function assertDeterministicNonZeroExit(res, label) {
  assert.strictEqual(
    res.signal,
    null,
    `${label} crashed with signal ${res.signal} instead of deterministic non-zero exit\nstdout=${res.stdout}\nstderr=${res.stderr}`,
  );
  assert.ok(
    Number.isInteger(res.code) && res.code > 0,
    `${label} must exit with deterministic integer code > 0, got code=${res.code}\nstdout=${res.stdout}\nstderr=${res.stderr}`,
  );
}

function detectPemDomain(pemText, fallback = 'license') {
  const m = /-----BEGIN (LICENSE|MACHINE|BORROW|REFRESH) (?:CERTIFICATE|FILE)-----/.exec(pemText);
  if (!m) return fallback;
  return m[1].toLowerCase();
}

function tamperPemBody(pemText) {
  const lines = pemText.trim().split(/\r?\n/);
  assert.ok(lines.length >= 3, 'PEM must have header, body, and footer');
  const mid = Math.floor(lines.length / 2);
  const line = lines[mid];
  const idx = Math.min(4, line.length - 1);
  const replacement = line[idx] === 'A' ? 'B' : 'A';
  lines[mid] = `${line.slice(0, idx)}${replacement}${line.slice(idx + 1)}`;
  return `${lines.join('\n')}\n`;
}

function verifyCrlSignature(crl, jwks) {
  const kid = pick(crl, 'kid');
  const sigB64 = pick(crl, 'signature');
  assert.ok(typeof kid === 'string' && kid.length > 0, 'CRL must include kid');
  assert.ok(typeof sigB64 === 'string' && sigB64.length > 0, 'CRL must include signature');

  const keys = Array.isArray(jwks) ? jwks : jwks?.keys ?? [];
  const jwk = keys.find((k) => k?.kid === kid);
  assert.ok(jwk, `CRL kid ${kid} not found in JWKS`);
  assert.notStrictEqual(jwk.status, 'revoked', `CRL kid ${kid} must not be revoked`);
  assert.strictEqual(computeJwkThumbprint(jwk), kid, 'CRL JWK kid must match RFC 7638 thumbprint');

  const sigBytes = Buffer.from(sigB64, 'base64');
  assert.strictEqual(sigBytes.byteLength, 64, 'CRL Ed25519 signature must be 64 bytes');
  const pubKey = jwkToEd25519PublicKey(jwk);

  const withoutSig = { ...crl };
  delete withoutSig.signature;
  const withoutSigAndKid = { ...withoutSig };
  delete withoutSigAndKid.kid;

  const candidates = [
    Buffer.from(canonicalJson(withoutSig), 'utf8'),
    Buffer.from(canonicalJson(withoutSigAndKid), 'utf8'),
    Buffer.from(`crl/${kid}/${canonicalJson(withoutSig)}`, 'utf8'),
    Buffer.from(`crl/${kid}/${canonicalJson(withoutSigAndKid)}`, 'utf8'),
  ];
  const verified = candidates.some((msg) => crypto.verify(null, msg, pubKey, sigBytes));
  assert.ok(verified, 'CRL Ed25519 signature failed cryptographic verification against JWKS');
}

function verifyOfflineCertFlexible({ pemText, domain, jwks, licenseKey, fingerprint }) {
  try {
    return verifyAndDecryptOfflineCert({ pemText, domain, jwks, licenseKey, fingerprint });
  } catch (err) {
    // Only fall back to non-machine-bound HKDF if Ed25519 already passed and AES auth tag differed
    const msg = String(err?.message || '').toLowerCase();
    if (domain !== 'machine' && fingerprint && !msg.includes('signature') && !msg.includes('kid')) {
      return verifyAndDecryptOfflineCert({ pemText, domain, jwks, licenseKey });
    }
    throw err;
  }
}

const OFFLINE_TAMPER_ERROR_PATTERNS = [
  /^Invalid or mismatched PEM armor headers in offline certificate\.$/,
  /^offline certificate PEM body (?:is not valid standard base64|has non-canonical base64 padding bits)\.$/,
  /^Invalid JSON inside offline certificate PEM: [\s\S]+$/,
  /^Offline certificate envelope must be a JSON object\.$/,
  /^Offline certificate envelope missing required field "(?:alg|kid|enc|sig)"\.$/,
  /^Unsupported offline certificate algorithm: [\s\S]+$/,
  /^Signing key kid "[\s\S]*" not found in JWKS\.$/,
  /^offline cert sig (?:is not valid standard base64|has non-canonical base64 padding bits)\.$/,
  /^Offline certificate Ed25519 signature must be 64 bytes \(got \d+\)\.$/,
  /^Offline certificate Ed25519 signature invalid for domain "(?:license|machine|borrow|refresh)" and kid "[\s\S]*"\.$/,
];

const WRONG_HWID_DECRYPT_ERROR_RE =
  /Unsupported state or unable to authenticate data|unable to authenticate data|Offline certificate AES-256-GCM (?:decryption|authentication) failed/i;

function assertNotJsProgrammingError(err, context) {
  assert.ok(err instanceof Error, `${context}: expected Error instance, got ${typeof err}: ${String(err)}`);
  assert.ok(
    !(err instanceof TypeError) &&
      !(err instanceof ReferenceError) &&
      !(err instanceof RangeError) &&
      !(err instanceof SyntaxError) &&
      !(err instanceof assert.AssertionError),
    `${context}: caught unexpected JS/assertion error (${err.name}: ${err.message})`,
  );
}

function assertOfflineTamperRejection(err) {
  assertNotJsProgrammingError(err, 'tampered offline .lic verification');
  assert.ok(
    OFFLINE_TAMPER_ERROR_PATTERNS.some((re) => re.test(err.message)),
    `Expected specific offline certificate tamper/integrity rejection, got ${err.name}: ${err.message}`,
  );
  return true;
}

function assertWrongHwidDecryptRejection(err) {
  assertNotJsProgrammingError(err, 'wrong-HWID offline .lic decryption');
  assert.match(
    err.message,
    WRONG_HWID_DECRYPT_ERROR_RE,
    `Expected AES-256-GCM authentication failure for wrong HWID, got ${err.name}: ${err.message}`,
  );
  return true;
}

test('T4-04: Air-gapped offline .req to .lic, C++ verify-cert, refresh_seq increment, floating borrow/release & signed CRL', async (t) => {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);
  const client = new ClientApi(env.baseUrl);
  const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'sls-t4-s04-'));

  try {
    const loginRes = await admin.login(env.admin.username, env.admin.password);
    assert.strictEqual(loginRes.status, 200, `admin login failed: ${loginRes.text}`);

    const challengeRes = await client.challenge();
    assert.strictEqual(challengeRes.status, 200, `client challenge failed: ${challengeRes.status} ${challengeRes.text}`);
    const activeKid = challengeRes.verified?.kid;
    assert.ok(typeof activeKid === 'string' && activeKid.length > 0, 'challenge must return verified active kid');
    const jwks = await client.fetchJwks(true);
    const activeJwk =
      jwks.keys.find((k) => k?.kid === activeKid && k?.kty === 'OKP' && k?.crv === 'Ed25519') ??
      jwks.keys.find((k) => k?.kty === 'OKP' && k?.crv === 'Ed25519' && k?.status === 'active');
    assert.ok(activeJwk?.x, `active Ed25519 JWK matching kid ${activeKid} must be present in JWKS`);
    const activePubKeyB64Url = activeJwk.x;

    const product = await admin.createProduct({
      description: 'Tier 4 Air-Gapped Enterprise Offline Product',
      enumeration_protection: 'STANDARD',
    });

    const policy = await admin.createPolicy(product.id, {
      name: `Airgap-Offline-${uid('pol')}`,
      model: 'FLOATING',
      duration_seconds: 86_400 * 30,
      expiration_basis: 'FROM_CREATION',
      max_machines: 1,
      leasing_strategy: 'PER_MACHINE',
      overage_strategy: 'NO_OVERAGE',
      allow_offline: true,
      offline_cert_ttl_seconds: 259_200,
      offline_response_ttl_seconds: 259_200,
      allow_borrow: true,
      max_borrow_seconds: 3_600,
      lease_ttl_seconds: 120,
      heartbeat_interval_seconds: 30,
    });

    const offlineLic = await admin.createLicense({ product_id: product.id, policy_id: policy.id });
    const offlineKey = pick(offlineLic, 'key', 'licenseKey', 'license_key');
    const offlineLicId = pick(offlineLic, 'id', 'license_id', 'licenseId');
    assert.ok(offlineKey && offlineLicId);

    const airgapFp = makeFingerprint(`airgap-host-${uid('fp')}`);
    const airgapComponents = makeComponents(`airgap-host-${uid('c')}`);

    await t.test('1. Air-gapped .req -> consumable .lic verified in Node AND C++ license_cli verify-cert', async () => {
      const actRes = await client.offlineActivate({
        product: product.slug,
        licenseKey: offlineKey,
        fingerprint: airgapFp,
        components: airgapComponents,
        machineName: 'airgap-workstation-01',
        platform: 'linux',
      });
      assert.strictEqual(actRes.status, 200, `offline/activate failed: ${actRes.status} ${actRes.text}`);
      assert.strictEqual(actRes.json?.valid, true);
      assert.strictEqual(actRes.json?.code, 'VALID');
      assert.ok(actRes.verified?.kid, 'offline/activate HTTP response must be Ed25519 verified');

      const pemText = extractPem(actRes);
      assert.ok(typeof pemText === 'string' && pemText.includes('-----BEGIN '), 'offline/activate must return PEM .lic');

      const domain = detectPemDomain(pemText, 'machine');
      const payload = verifyOfflineCertFlexible({
        pemText,
        domain,
        jwks,
        licenseKey: offlineKey,
        fingerprint: airgapFp,
      });
      assert.ok(payload && typeof payload === 'object', 'decrypted offline .lic payload must be JSON object');

      const certPath = path.join(tmpDir, 'airgap.lic');
      await writeFile(certPath, pemText, 'utf8');

      // Positive C++ CLI verify-cert
      const cliOk = await runLicenseCli(
        [
          'verify-cert',
          '--cert', certPath,
          '--pubkey', activePubKeyB64Url,
          '--key', offlineKey,
          '--hwid', airgapFp,
          '--json',
        ],
        { timeoutMs: 15_000 },
      );
      assert.strictEqual(cliOk.timedOut, false);
      assert.strictEqual(cliOk.code, 0, `license_cli verify-cert failed (${cliOk.code}):\nstdout=${cliOk.stdout}\nstderr=${cliOk.stderr}`);

      // Negative Node + C++ CLI verify-cert: tampered .lic body
      const tamperedPem = tamperPemBody(pemText);
      assert.throws(
        () =>
          verifyAndDecryptOfflineCert({
            pemText: tamperedPem,
            domain,
            jwks,
            licenseKey: offlineKey,
            fingerprint: airgapFp,
          }),
        assertOfflineTamperRejection,
        'Node verifyAndDecryptOfflineCert MUST reject tampered offline .lic',
      );

      const tamperedPath = path.join(tmpDir, 'tampered.lic');
      await writeFile(tamperedPath, tamperedPem, 'utf8');
      const cliTampered = await runLicenseCli(
        [
          'verify-cert',
          '--cert', tamperedPath,
          '--pubkey', activePubKeyB64Url,
          '--key', offlineKey,
          '--hwid', airgapFp,
          '--json',
        ],
        { timeoutMs: 15_000 },
      );
      assert.strictEqual(cliTampered.timedOut, false);
      assertDeterministicNonZeroExit(cliTampered, 'tampered .lic verify-cert');

      // Negative Node + C++ CLI verify-cert: wrong --hwid
      const wrongHwid = makeFingerprint(`wrong-airgap-machine-${uid('w')}`);
      let machineBoundPem = pemText;
      let machineBoundDomain = domain;
      let machineCertPath = certPath;
      if (domain !== 'machine') {
        const machineCertRes = await admin.post(
          `/api/v1/admin/licenses/${encodeURIComponent(offlineLicId)}/offline-cert`,
          {
            type: 'machine',
            algorithm: 'aes-256-gcm+ed25519',
            licenseKey: offlineKey,
            fingerprint: airgapFp,
          },
        );
        assert.ok(
          machineCertRes.status === 200 || machineCertRes.status === 201,
          `machine offline-cert export failed: ${machineCertRes.status} ${machineCertRes.text}`,
        );
        machineBoundPem = extractPem(machineCertRes);
        assert.ok(typeof machineBoundPem === 'string' && machineBoundPem.startsWith('-----BEGIN '));
        machineBoundDomain = detectPemDomain(machineBoundPem, 'machine');
        const okMachinePayload = verifyAndDecryptOfflineCert({
          pemText: machineBoundPem,
          domain: machineBoundDomain,
          jwks,
          licenseKey: offlineKey,
          fingerprint: airgapFp,
        });
        assert.ok(okMachinePayload && typeof okMachinePayload === 'object');

        machineCertPath = path.join(tmpDir, 'machine.lic');
        await writeFile(machineCertPath, machineBoundPem, 'utf8');

        // Positive C++ CLI verify-cert control for the dedicated machine-bound .lic
        const cliMachineOk = await runLicenseCli(
          [
            'verify-cert',
            '--cert', machineCertPath,
            '--pubkey', activePubKeyB64Url,
            '--key', offlineKey,
            '--hwid', airgapFp,
            '--json',
          ],
          { timeoutMs: 15_000 },
        );
        assert.strictEqual(cliMachineOk.timedOut, false);
        assert.strictEqual(
          cliMachineOk.code,
          0,
          `license_cli verify-cert failed on machine.lic positive control (${cliMachineOk.code}):\nstdout=${cliMachineOk.stdout}\nstderr=${cliMachineOk.stderr}`,
        );
      }

      assert.throws(
        () =>
          verifyAndDecryptOfflineCert({
            pemText: machineBoundPem,
            domain: machineBoundDomain,
            jwks,
            licenseKey: offlineKey,
            fingerprint: wrongHwid,
          }),
        assertWrongHwidDecryptRejection,
        'Node verifyAndDecryptOfflineCert MUST reject machine-bound .lic with wrong HWID',
      );

      const cliWrongHwid = await runLicenseCli(
        [
          'verify-cert',
          '--cert', machineCertPath,
          '--pubkey', activePubKeyB64Url,
          '--key', offlineKey,
          '--hwid', wrongHwid,
          '--json',
        ],
        { timeoutMs: 15_000 },
      );
      assert.strictEqual(cliWrongHwid.timedOut, false);
      assertDeterministicNonZeroExit(cliWrongHwid, 'wrong --hwid verify-cert');
    });

    await t.test('2. Offline refresh .lic increments monotonic refresh_seq strictly (seq2 > seq1 >= 1)', async () => {
      const ref1Res = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(offlineLicId)}/offline-cert`, {
        type: 'refresh',
        licenseKey: offlineKey,
      });
      assert.ok(ref1Res.status === 200 || ref1Res.status === 201, `refresh cert #1 failed: ${ref1Res.status} ${ref1Res.text}`);
      const pem1 = extractPem(ref1Res);
      assert.ok(typeof pem1 === 'string' && pem1.includes('-----BEGIN '), 'refresh #1 must return PEM .lic');

      const ref2Res = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(offlineLicId)}/offline-cert`, {
        type: 'refresh',
        licenseKey: offlineKey,
      });
      assert.ok(ref2Res.status === 200 || ref2Res.status === 201, `refresh cert #2 failed: ${ref2Res.status} ${ref2Res.text}`);
      const pem2 = extractPem(ref2Res);
      assert.ok(typeof pem2 === 'string' && pem2.includes('-----BEGIN '), 'refresh #2 must return PEM .lic');

      const p1 = verifyOfflineCertFlexible({
        pemText: pem1,
        domain: detectPemDomain(pem1, 'refresh'),
        jwks,
        licenseKey: offlineKey,
      });
      const p2 = verifyOfflineCertFlexible({
        pemText: pem2,
        domain: detectPemDomain(pem2, 'refresh'),
        jwks,
        licenseKey: offlineKey,
      });

      const seq1 = pick(p1, 'refresh_seq', 'refreshSeq');
      const seq2 = pick(p2, 'refresh_seq', 'refreshSeq');
      assert.ok(Number.isInteger(seq1) && seq1 >= 1, `expected refresh_seq >= 1 on cert #1, got ${seq1}`);
      assert.ok(Number.isInteger(seq2) && seq2 > seq1, `expected strict increment seq2 (${seq2}) > seq1 (${seq1})`);
    });

    await t.test('3. Floating borrow holds seat against 2nd machine (409) & leases/release frees seat immediately (200)', async () => {
      const borrowLic = await admin.createLicense({ product_id: product.id, policy_id: policy.id });
      const borrowKey = pick(borrowLic, 'key', 'licenseKey', 'license_key');
      assert.ok(borrowKey);

      const fpA = makeFingerprint(`borrow-machine-a-${uid('a')}`);
      const fpB = makeFingerprint(`borrow-machine-b-${uid('b')}`);

      const actA = await client.activate({
        product: product.slug,
        licenseKey: borrowKey,
        fingerprint: fpA,
        components: makeComponents(fpA),
        machineName: 'borrow-host-a',
        platform: 'linux',
      });
      assert.strictEqual(actA.status, 200);
      const leaseTokenA = pick(actA.json?.data, 'leaseToken', 'lease_token');
      assert.ok(leaseTokenA, 'Machine A activation must return leaseToken');

      const borrowRes = await client.borrow({
        leaseToken: leaseTokenA,
        durationSeconds: 1800,
      });
      assert.strictEqual(borrowRes.status, 200, `borrow failed: ${borrowRes.status} ${borrowRes.text}`);
      assert.strictEqual(borrowRes.json?.valid, true);
      assert.strictEqual(borrowRes.json?.code, 'VALID');
      assert.ok(borrowRes.verified?.kid, 'borrow response must be Ed25519 verified');

      const borrowPem = extractPem(borrowRes);
      assert.ok(typeof borrowPem === 'string' && borrowPem.includes('-----BEGIN '), 'borrow must return signed borrow .lic');
      const borrowPayload = verifyOfflineCertFlexible({
        pemText: borrowPem,
        domain: detectPemDomain(borrowPem, 'borrow'),
        jwks,
        licenseKey: borrowKey,
        fingerprint: fpA,
      });
      assert.ok(borrowPayload && typeof borrowPayload === 'object', 'borrow .lic payload must decrypt cleanly');

      // Seat is occupied while borrowed -> Machine B MUST get 409 TOO_MANY_MACHINES
      const blockedB = await client.activate({
        product: product.slug,
        licenseKey: borrowKey,
        fingerprint: fpB,
        components: makeComponents(fpB),
        machineName: 'borrow-host-b',
        platform: 'linux',
      });
      assert.strictEqual(blockedB.status, 409, `expected 409 while seat borrowed, got ${blockedB.status} ${blockedB.text}`);
      assert.strictEqual(blockedB.json?.valid, false);
      assert.strictEqual(blockedB.json?.code, 'TOO_MANY_MACHINES');

      // Early release frees seat immediately (prefer borrow-returned leaseToken if rotated)
      const releaseLeaseToken = pick(borrowRes.json?.data, 'leaseToken', 'lease_token') ?? leaseTokenA;
      const relRes = await client.releaseLease({ leaseToken: releaseLeaseToken });
      assert.strictEqual(relRes.status, 200, `leases/release failed: ${relRes.status} ${relRes.text}`);
      assert.strictEqual(relRes.json?.valid, true);
      assert.ok(relRes.verified?.kid);

      // Machine B now activates cleanly
      const allowedB = await client.activate({
        product: product.slug,
        licenseKey: borrowKey,
        fingerprint: fpB,
        components: makeComponents(fpB),
        machineName: 'borrow-host-b',
        platform: 'linux',
      });
      assert.strictEqual(allowedB.status, 200, `Machine B should activate after early release, got ${allowedB.status} ${allowedB.text}`);
      assert.strictEqual(allowedB.json?.valid, true);
      assert.strictEqual(allowedB.json?.code, 'VALID');
      assert.ok(allowedB.verified?.kid);
    });

    await t.test('4. Signed CRL bumps epoch, includes revoked license ID & verifies against JWKS', async () => {
      const crlPath = `/api/v1/products/${encodeURIComponent(product.slug)}/crl`;
      const crl1Res = await rawRequest(env.baseUrl, 'GET', crlPath);
      assert.strictEqual(crl1Res.status, 200, `baseline CRL fetch failed: ${crl1Res.status} ${crl1Res.text}`);
      const crl1 = crl1Res.json?.data ?? crl1Res.json;
      verifyCrlSignature(crl1, jwks);

      const epoch1 = Number(crl1.epoch);
      assert.ok(Number.isInteger(epoch1) && epoch1 >= 1, `baseline CRL epoch must be >= 1, got ${crl1.epoch}`);
      const list1 = pick(crl1, 'revokedLicenseIds', 'revoked_license_ids') ?? [];
      assert.ok(!list1.includes(offlineLicId), 'unrevoked license must not appear in baseline CRL');

      const revRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(offlineLicId)}/revoke`, {
        reason: 'E2E air-gapped CRL revocation verification',
      });
      assert.strictEqual(revRes.status, 200, `revoke failed: ${revRes.status} ${revRes.text}`);

      const crl2Res = await rawRequest(env.baseUrl, 'GET', crlPath);
      assert.strictEqual(crl2Res.status, 200, `post-revoke CRL fetch failed: ${crl2Res.status} ${crl2Res.text}`);
      const crl2 = crl2Res.json?.data ?? crl2Res.json;
      verifyCrlSignature(crl2, jwks);

      const epoch2 = Number(crl2.epoch);
      assert.ok(epoch2 > epoch1, `CRL epoch must increment after revocation: ${epoch2} <= ${epoch1}`);
      const list2 = pick(crl2, 'revokedLicenseIds', 'revoked_license_ids') ?? [];
      assert.ok(list2.includes(offlineLicId), 'revoked license ID must appear in signed CRL');
      assert.ok(pick(crl2, 'generatedAt', 'generated_at'), 'CRL must include generatedAt');
      assert.ok(pick(crl2, 'nextUpdate', 'next_update'), 'CRL must include nextUpdate');
    });
  } finally {
    await rm(tmpDir, { recursive: true, force: true });
  }
});
