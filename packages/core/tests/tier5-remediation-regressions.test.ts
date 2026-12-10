import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { afterEach, describe, expect, it } from 'vitest';
import {
  assertSafeVaultMimeType,
  buildJwks,
  type CoreContext,
  CoreError,
  createCoreContext,
  CryptoError,
  ed25519Sign,
  generateEd25519KeyPair,
  loadConfig,
  parseWebhookEventsJson,
  sanitizeVaultMimeTypeForHeader,
  signHttpResponse,
  verifyRfc9421ResponseSignature,
} from '../src/index.js';

describe('Tier 5 Adversarial Remediation Regressions (@sls/core)', () => {
  const contexts: CoreContext[] = [];
  const tempDirs: string[] = [];

  function makeTempDir(prefix = 'sls-t5-core-'): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  function makeCtx(extraEnv: Record<string, string> = {}): CoreContext {
    const tmpDir = makeTempDir();
    const cfg = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: path.join(tmpDir, 'test.db'),
      VAULT_DIR: path.join(tmpDir, 'vault'),
      ...extraEnv,
    });
    const ctx = createCoreContext(cfg, { sweepIntervalMs: 0 });
    contexts.push(ctx);
    return ctx;
  }

  afterEach(async () => {
    for (const c of contexts.splice(0)) {
      await c.close();
    }
    for (const dir of tempDirs.splice(0)) {
      try {
        fs.chmodSync(dir, 0o700);
      } catch {
        // ignore
      }
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('T5-C1-01: VariableService.resolveForLeaseDetailed respects includeSecrets=false and shadows lower-scope keys', () => {
    const ctx = makeCtx();
    const prod = ctx.products.create({ slug: 't5-var-app', name: 'Var App', keyPrefix: 'TVR' });
    const pol = ctx.policies.create({ productId: prod.id, name: 'Default', model: 'PERPETUAL' });
    const { license } = ctx.licenses.create({ productId: prod.id, policyId: pol.id });

    ctx.variables.upsert({
      productId: prod.id,
      scope: 'product',
      scopeId: prod.id,
      varKey: 'PUBLIC_URL',
      value: 'https://api.example.com',
      isSecret: false,
    });
    ctx.variables.upsert({
      productId: prod.id,
      scope: 'product',
      scopeId: prod.id,
      varKey: 'SHADOWED_KEY',
      value: 'public-fallback',
      isSecret: false,
    });
    ctx.variables.upsert({
      productId: prod.id,
      scope: 'license',
      scopeId: license.id,
      varKey: 'SHADOWED_KEY',
      value: 'secret-override-val',
      isSecret: true,
    });
    ctx.variables.upsert({
      productId: prod.id,
      scope: 'product',
      scopeId: prod.id,
      varKey: 'STRIPE_SECRET',
      value: 'sk_live_SUPER_SECRET_999',
      isSecret: true,
    });

    const withoutSecrets = ctx.variables.resolveForLeaseDetailed({
      productId: prod.id,
      policyId: pol.id,
      licenseId: license.id,
      activeEntitlementSlugs: [],
      includeSecrets: false,
    });
    expect(withoutSecrets.variables).toEqual({ PUBLIC_URL: 'https://api.example.com' });
    expect(withoutSecrets.secretKeys).toEqual([]);
    expect(withoutSecrets.variables.STRIPE_SECRET).toBeUndefined();
    expect(withoutSecrets.variables.SHADOWED_KEY).toBeUndefined();

    const withSecrets = ctx.variables.resolveForLeaseDetailed({
      productId: prod.id,
      policyId: pol.id,
      licenseId: license.id,
      activeEntitlementSlugs: [],
      includeSecrets: true,
    });
    expect(withSecrets.variables).toEqual({
      PUBLIC_URL: 'https://api.example.com',
      SHADOWED_KEY: 'secret-override-val',
      STRIPE_SECRET: 'sk_live_SUPER_SECRET_999',
    });
    expect(withSecrets.secretKeys).toEqual(['SHADOWED_KEY', 'STRIPE_SECRET']);
  });

  it('T5-C1-03: honors policy_entitlements.default_duration_seconds across ValidationPipeline, overrides, lazy anchor, and FileVault fallback', async () => {
    const ctx = makeCtx();
    const t0 = 1_900_000_000_000;
    const prod = ctx.products.create({ slug: 't5-ent-dur', name: 'Ent Dur', keyPrefix: 'TED' });
    const ent = ctx.entitlements.create(prod.id, {
      slug: 'pro-addon-60s',
      name: 'Pro Addon 60s',
    });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Perpetual With Timed Addon',
      model: 'PERPETUAL',
      expirationBasis: 'FROM_CREATION',
    });
    ctx.policies.attachEntitlement(pol.id, ent.id, { defaultDurationSeconds: 60 });

    const { license, plaintextKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: t0,
    });

    // At T+30s: active=true and validation passes
    const at30 = ctx.licenses.getEffectiveEntitlements(license.id, pol.id, t0 + 30_000);
    expect(at30).toHaveLength(1);
    expect(at30[0].expiresAt).toBe(new Date(t0 + 60_000).toISOString());
    expect(at30[0].active).toBe(true);

    const val30 = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      requiredEntitlements: ['pro-addon-60s'],
      nowMs: t0 + 30_000,
    });
    expect(val30.valid).toBe(true);
    expect(val30.code).toBe('VALID');

    // At T+61s: active=false and validation rejects with ENTITLEMENT_MISSING (even on HotCache hit!)
    const at61 = ctx.licenses.getEffectiveEntitlements(license.id, pol.id, t0 + 61_000);
    expect(at61[0].active).toBe(false);

    const val61 = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      requiredEntitlements: ['pro-addon-60s'],
      nowMs: t0 + 61_000,
    });
    expect(val61.valid).toBe(false);
    expect(val61.code).toBe('ENTITLEMENT_MISSING');

    // Explicit license_entitlements.expires_at override extends it to T+300s
    ctx.licenses.setLicenseEntitlement(license.id, ent.id, {
      expiresAt: new Date(t0 + 300_000).toISOString(),
    });
    const valExt = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      requiredEntitlements: ['pro-addon-60s'],
      nowMs: t0 + 120_000,
    });
    expect(valExt.valid).toBe(true);
    expect(valExt.code).toBe('VALID');

    // FROM_FIRST_ACTIVATION policy anchors default_duration_seconds to first_activated_at
    const lazyPol = ctx.policies.create({
      productId: prod.id,
      name: 'Lazy Trial Addon',
      model: 'TRIAL',
      durationSeconds: 3600,
      expirationBasis: 'FROM_FIRST_ACTIVATION',
    });
    ctx.policies.attachEntitlement(lazyPol.id, ent.id, { defaultDurationSeconds: 120 });
    const lazyLic = ctx.licenses.create({
      productId: prod.id,
      policyId: lazyPol.id,
      nowMs: t0,
    });
    // Before activation: not expired even 1 hour after creation
    const beforeAct = ctx.licenses.getEffectiveEntitlements(
      lazyLic.license.id,
      lazyPol.id,
      t0 + 3_600_000,
    );
    expect(beforeAct[0].expiresAt).toBeNull();
    expect(beforeAct[0].active).toBe(true);

    // Activate at T+3600s -> expires at T+3720s
    const act = ctx.machinesAndLeases.activate({
      licenseId: lazyLic.license.id,
      fingerprint: 'lazy-ent-fp-12345678',
      nowMs: t0 + 3_600_000,
    });
    expect(act.valid).toBe(true);
    const afterActOk = ctx.licenses.getEffectiveEntitlements(
      lazyLic.license.id,
      lazyPol.id,
      t0 + 3_660_000,
    );
    expect(afterActOk[0].expiresAt).toBe(new Date(t0 + 3_720_000).toISOString());
    expect(afterActOk[0].active).toBe(true);
    const afterActExp = ctx.licenses.getEffectiveEntitlements(
      lazyLic.license.id,
      lazyPol.id,
      t0 + 3_721_000,
    );
    expect(afterActExp[0].active).toBe(false);

    // FileVault fallback (without LicenseService injected) also honors default_duration_seconds
    const { FileVaultService } = await import('../src/services/file-vault.service.js');
    const standaloneVault = new FileVaultService({
      db: ctx.db,
      vaultDir: ctx.config.vaultDir,
      masterKek: ctx.config.masterKekBuf,
      tokenPepper: ctx.config.tokenPepperBuf,
    });
    const uploaded = await standaloneVault.uploadStream({
      productId: prod.id,
      fileid: 'timed-ent-file',
      filename: 'addon.bin',
      stream: Readable.from([Buffer.from('binary-payload')]),
    });
    ctx.db
      .prepare('UPDATE files SET required_entitlement = ? WHERE id = ?')
      .run('pro-addon-60s', uploaded.id);

    // At T+3660s (entitlement active), ticket issuance succeeds; at T+3721s, ENTITLEMENT_MISSING
    const ticketOk = standaloneVault.issueDownloadTicket({
      fileId: uploaded.id,
      leaseId: act.lease!.id,
      licenseId: lazyLic.license.id,
      nowMs: t0 + 3_660_000,
    });
    expect(ticketOk.ticket).toBeTruthy();

    expect(() =>
      standaloneVault.issueDownloadTicket({
        fileId: uploaded.id,
        leaseId: act.lease!.id,
        licenseId: lazyLic.license.id,
        nowMs: t0 + 3_721_000,
      }),
    ).toThrow(CoreError);
  });

  it('T5-C1-06: expires retiring Ed25519 keys from JWKS and getVerificationKey while keeping historical audit checkpoints verifiable', () => {
    const ctx = makeCtx();
    const initialKey = ctx.signingKeys.getActiveSigningKey();
    const payload = Buffer.from('test-signing-payload', 'utf8');
    const sigByInitial = ed25519Sign(payload, initialKey.privateKey);

    ctx.auditLogs.append({
      actorType: 'system',
      actorId: 'test',
      action: 'test.pre_rotation',
      resourceType: 'system',
      resourceId: 'sys',
      severity: 'low',
    });
    const cp = ctx.auditLogs.createCheckpoint();
    expect(cp?.kid).toBe(initialKey.kid);

    // Rotate with 60s overlap -> retiring key still present in JWKS and valid for verification
    const rotated = ctx.signingKeys.rotate({ overlapSeconds: 60 });
    expect(rotated.kid).not.toBe(initialKey.kid);
    expect(ctx.signingKeys.getJwks().keys.map((k) => k.kid)).toContain(initialKey.kid);
    expect(ctx.signingKeys.getVerificationKey(initialKey.kid)).not.toBeNull();
    expect(ctx.signingKeys.verifyBuffer(initialKey.kid, payload, sigByInitial)).toBe(true);

    // Backdate retiring key expires_at into the past and reload
    const expiredIso = new Date(Date.now() - 3_600_000).toISOString();
    ctx.db
      .prepare('UPDATE signing_keys SET expires_at = ? WHERE kid = ?')
      .run(expiredIso, initialKey.kid);
    ctx.signingKeys.reloadFromDb();

    // Excluded from JWKS and buildJwks, rejected by getVerificationKey/verifyBuffer by default
    expect(ctx.signingKeys.getJwks().keys.map((k) => k.kid)).not.toContain(initialKey.kid);
    expect(ctx.signingKeys.getVerificationKey(initialKey.kid)).toBeNull();
    expect(ctx.signingKeys.verifyBuffer(initialKey.kid, payload, sigByInitial)).toBe(false);
    expect(
      ctx.signingKeys.getVerificationKey(initialKey.kid, { allowExpiredRetiring: true }),
    ).not.toBeNull();

    // Standalone buildJwks helper also excludes expired retiring keys
    const kpA = generateEd25519KeyPair();
    const kpB = generateEd25519KeyPair();
    const jwksBuilt = buildJwks([
      { publicKeyB64Url: kpA.publicKeyB64Url, kid: kpA.kid, status: 'active' },
      {
        publicKeyB64Url: kpB.publicKeyB64Url,
        kid: kpB.kid,
        status: 'retiring',
        expiresAt: expiredIso,
      },
    ]);
    expect(jwksBuilt.keys.map((k) => k.kid)).toEqual([kpA.kid]);

    // Historical audit checkpoint signed before retirement MUST still verify
    const verifyOk = ctx.auditLogs.verifyChain();
    expect(verifyOk.valid).toBe(true);
    expect(verifyOk.checkpointsVerified).toBe(1);

    // Revoking the key MUST still fail audit checkpoint verification
    ctx.signingKeys.revoke(initialKey.kid, 'Key compromised');
    expect(
      ctx.signingKeys.getVerificationKey(initialKey.kid, { allowExpiredRetiring: true }),
    ).toBeNull();
    const verifyRevoked = ctx.auditLogs.verifyChain();
    expect(verifyRevoked.valid).toBe(false);
    expect(verifyRevoked.reason).toBe('CHECKPOINT_SIGNATURE_INVALID');
  });

  it('T5-C1-07: MachineAndLeaseService.deactivate enforces multi-dimensional blacklists on self-service while permitting admin override', () => {
    const ctx = makeCtx();
    const prod = ctx.products.create({ slug: 't5-deact-bl', name: 'Deact BL', keyPrefix: 'TDB' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Node Locked',
      model: 'NODE_LOCKED',
      maxMachines: 2,
      protected: false,
      maxHwidResets: 10,
      hwidResetCooldownHours: 0,
    });
    const { license } = ctx.licenses.create({ productId: prod.id, policyId: pol.id });

    const rawFp = 'blacklisted-core-fp-12345678';
    const act = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: rawFp,
      clientIp: '198.51.100.25',
    });
    expect(act.valid).toBe(true);

    // Blacklist by RAW HWID (without supplying fingerprint to deactivate!) -> MUST throw 403 BLACKLISTED
    const bl = ctx.blacklists.add({
      productId: prod.id,
      type: 'hwid',
      value: rawFp,
      reason: 'Abusive device',
    });

    expect(() =>
      ctx.machinesAndLeases.deactivate({
        leaseToken: act.leaseToken!,
        isSelfService: true,
        isAdminOverride: false,
      }),
    ).toThrowError(expect.objectContaining({ code: 'BLACKLISTED', httpStatus: 403 }));

    // Machine MUST remain active after blocked attempt
    const machinesAfterBlock = ctx.machinesAndLeases.listMachines({ licenseId: license.id }).items;
    expect(machinesAfterBlock[0].status).toBe('active');

    // Admin override MUST still succeed for cleanup
    const adminDeact = ctx.machinesAndLeases.deactivate({
      leaseToken: act.leaseToken!,
      isSelfService: false,
      isAdminOverride: true,
      reason: 'Admin cleanup',
    });
    expect(adminDeact.deactivated).toBe(true);
    ctx.blacklists.remove(bl.id);
  });

  it('T5-C1-08: LicenseService.unfreeze restores inactive for never-used lazy/perpetual licenses while preserving FROM_CREATION resumption', () => {
    const ctx = makeCtx();
    const t0 = 1_900_000_000_000;
    const prod = ctx.products.create({ slug: 't5-unfreeze', name: 'Unfreeze', keyPrefix: 'TUF' });

    // 1. Never-used PERPETUAL -> freeze -> unfreeze restores 'inactive'
    const perpPol = ctx.policies.create({
      productId: prod.id,
      name: 'Perpetual',
      model: 'PERPETUAL',
    });
    const perpLic = ctx.licenses.create({ productId: prod.id, policyId: perpPol.id, nowMs: t0 });
    expect(perpLic.license.status).toBe('inactive');
    ctx.licenses.freeze(perpLic.license.id, 'hold', 'admin', t0 + 1000);
    const perpUnfrozen = ctx.licenses.unfreeze(perpLic.license.id, 'resume', 'admin', t0 + 5000);
    expect(perpUnfrozen.status).toBe('inactive');
    expect(perpUnfrozen.firstActivatedAt).toBeNull();
    expect(perpUnfrozen.firstValidatedAt).toBeNull();

    // 2. Never-used lazy TRIAL (FROM_FIRST_ACTIVATION) -> freeze -> unfreeze restores 'inactive'
    const lazyPol = ctx.policies.create({
      productId: prod.id,
      name: 'Lazy Trial',
      model: 'TRIAL',
      durationSeconds: 86_400,
      expirationBasis: 'FROM_FIRST_ACTIVATION',
    });
    const lazyLic = ctx.licenses.create({ productId: prod.id, policyId: lazyPol.id, nowMs: t0 });
    ctx.licenses.freeze(lazyLic.license.id, 'hold', 'admin', t0 + 1000);
    const lazyUnfrozen = ctx.licenses.unfreeze(lazyLic.license.id, 'resume', 'admin', t0 + 5000);
    expect(lazyUnfrozen.status).toBe('inactive');
    expect(lazyUnfrozen.expiresAt).toBeNull();

    // 3. Already-validated PERPETUAL -> freeze -> unfreeze restores 'active'
    const usedPerp = ctx.licenses.create({ productId: prod.id, policyId: perpPol.id, nowMs: t0 });
    ctx.licenses.applyLazyExpiry(usedPerp.license.id, 'FROM_FIRST_VALIDATION', t0 + 500);
    ctx.licenses.freeze(usedPerp.license.id, 'hold', 'admin', t0 + 1000);
    const usedUnfrozen = ctx.licenses.unfreeze(usedPerp.license.id, 'resume', 'admin', t0 + 5000);
    expect(usedUnfrozen.status).toBe('active');

    // 4. FROM_CREATION subscription -> freeze -> unfreeze resumes running clock as 'active' (T1-F03-05 contract)
    const subPol = ctx.policies.create({
      productId: prod.id,
      name: 'Sub',
      model: 'SUBSCRIPTION',
      durationSeconds: 3600,
      expirationBasis: 'FROM_CREATION',
    });
    const subLic = ctx.licenses.create({ productId: prod.id, policyId: subPol.id, nowMs: t0 });
    ctx.licenses.freeze(subLic.license.id, 'pause', 'admin', t0 + 100_000);
    const subUnfrozen = ctx.licenses.unfreeze(subLic.license.id, 'resume', 'admin', t0 + 500_000);
    expect(subUnfrozen.status).toBe('active');
    expect(subUnfrozen.expiresAt).toBe(new Date(t0 + 500_000 + 3_500_000).toISOString());
  });

  it('T5-C1-09: verifyRfc9421ResponseSignature rejects Object.prototype tokens with MALFORMED_SIGNATURE_HEADER', () => {
    const kp = generateEd25519KeyPair();
    const rawBody = Buffer.from('{"ok":true}', 'utf8');
    const signed = signHttpResponse(
      {
        method: 'POST',
        url: '/api/v1/client/validate',
        host: '127.0.0.1:3000',
        statusCode: 200,
        date: 'Wed, 09 Dec 2026 05:15:00 GMT',
        serverTimeMs: 1_796_793_300_000,
        responseNonce: 'nonce-proto-test-0123456789',
        rawBody,
      },
      kp,
      { includeRfc9421: true },
    );

    const baseComponents =
      '"@status" "@method";req "@path";req "@query";req "@authority";req "date" "x-server-time" "x-response-nonce" "content-digest"';
    for (const protoTok of ['constructor', 'toString', 'valueOf', '__proto__']) {
      const evilSigInput = `sig1=(${baseComponents} ${protoTok});created=1;keyid="${kp.kid}";alg="ed25519"`;
      const res = verifyRfc9421ResponseSignature(
        {
          method: 'POST',
          url: '/api/v1/client/validate',
          host: '127.0.0.1:3000',
          statusCode: 200,
          date: signed.date,
          serverTimeMs: 1_796_793_300_000,
          responseNonce: 'nonce-proto-test-0123456789',
          rawBody,
          contentDigestHeader: signed['content-digest']!,
          signatureInputHeader: evilSigInput,
          signatureHeader: signed.signature!,
        },
        (kid) => (kid === kp.kid ? kp.publicKey : null),
      );
      expect(res.valid).toBe(false);
      expect(res.reason).toBe('MALFORMED_SIGNATURE_HEADER');
    }
  });

  it('T5-C2-03 & T5-C2-04: enforces strict vault MIME validation and re-validates decrypted file bytes on filename extension rename', async () => {
    const ctx = makeCtx();
    const prod = ctx.products.create({ slug: 't5-vault', name: 'Vault App', keyPrefix: 'TVT' });

    // 1. Strict MIME validation rejects CR/LF, parameters, and active web content types
    for (const badMime of [
      'application/octet-stream\r\nX-Injected: pwned',
      'application/octet-stream\n',
      'text/plain; charset=utf-8',
      'text/html',
      'TEXT/HTML',
      'application/xhtml+xml',
      'image/svg+xml',
      'text/javascript',
      'application/javascript',
      'application/x-javascript',
      'text/ecmascript',
      'not-a-mime-type',
      '',
    ]) {
      expect(() => assertSafeVaultMimeType(badMime)).toThrowError(
        expect.objectContaining({ code: 'VALIDATION_ERROR', httpStatus: 400 }),
      );
      expect(sanitizeVaultMimeTypeForHeader(badMime)).toBe('application/octet-stream');
    }
    expect(assertSafeVaultMimeType('Application/Octet-Stream')).toBe('application/octet-stream');
    expect(sanitizeVaultMimeTypeForHeader('text/plain')).toBe('text/plain');

    await expect(
      ctx.fileVault.uploadStream({
        productId: prod.id,
        fileid: 'bad-mime-upload',
        filename: 'data.bin',
        mimeType: 'application/octet-stream\r\nX-Injected: 1',
        stream: Readable.from([Buffer.from('hello')]),
      }),
    ).rejects.toMatchObject({ code: 'VALIDATION_ERROR', httpStatus: 400 });

    // 2. Rename bypass prevention: upload binary+HTML polyglot as .bin, then try renaming to .exe/.png/.pdf/.txt/.log
    const polyglotPayload = Buffer.from('\x00<html><script>alert(1)</script></html>', 'utf8');
    const decoy = await ctx.fileVault.uploadStream({
      productId: prod.id,
      fileid: 'decoy-rename',
      filename: 'decoy.bin',
      mimeType: 'application/octet-stream',
      stream: Readable.from([polyglotPayload]),
    });

    for (const targetName of ['fake.exe', 'fake.png', 'fake.pdf', 'evil.txt', 'evil.log']) {
      expect(() => ctx.fileVault.updateFile(decoy.id, { filename: targetName })).toThrowError(
        expect.objectContaining({ code: 'FILE_TYPE_FORBIDDEN', httpStatus: 400 }),
      );
      expect(ctx.fileVault.getFileById(decoy.id)!.filename).toBe('decoy.bin');
    }

    // 3. Streaming NUL-byte check beyond 8 KiB header when renaming .bin -> .txt
    const largeWithLateNul = Buffer.concat([
      Buffer.alloc(12_000, 0x41), // 'A' * 12000
      Buffer.from([0x00]),
      Buffer.from('tail'),
    ]);
    const bigBin = await ctx.fileVault.uploadStream({
      productId: prod.id,
      fileid: 'big-late-nul',
      filename: 'big.bin',
      stream: Readable.from([largeWithLateNul]),
    });
    expect(() => ctx.fileVault.updateFile(bigBin.id, { filename: 'big.txt' })).toThrowError(
      expect.objectContaining({ code: 'FILE_TYPE_FORBIDDEN', httpStatus: 400 }),
    );

    // 4. Legitimate rename: valid MZ binary uploaded as .bin -> renamed to .exe succeeds
    const validMz = Buffer.concat([Buffer.from([0x4d, 0x5a]), Buffer.alloc(64, 0x90)]);
    const mzFile = await ctx.fileVault.uploadStream({
      productId: prod.id,
      fileid: 'valid-mz-rename',
      filename: 'payload.bin',
      stream: Readable.from([validMz]),
    });
    const renamed = ctx.fileVault.updateFile(mzFile.id, { filename: 'payload.exe' });
    expect(renamed.filename).toBe('payload.exe');
  });

  it('T5-C2-06: BackupService.decryptBackup propagates destination FS I/O errors instead of DECRYPTION_FAILED', async () => {
    const ctx = makeCtx();
    const outDir = makeTempDir('sls-t5-bk-');
    const created = await ctx.backups.createEncryptedBackup({ outputDir: outDir });
    try {
      // Unwritable destination directory (0555) -> must NOT throw CryptoError('DECRYPTION_FAILED')
      const roDir = path.join(outDir, 'readonly-dest');
      fs.mkdirSync(roDir, { mode: 0o555 });
      try {
        let caught: unknown;
        try {
          await ctx.backups.decryptBackup(created.encryptedPath, path.join(roDir, 'plain.db'));
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeDefined();
        expect(caught instanceof CryptoError).toBe(false);
        expect((caught as NodeJS.ErrnoException).code).toBe('EACCES');
      } finally {
        fs.chmodSync(roDir, 0o700);
      }

      // Genuine wrong KEK STILL throws CryptoError('DECRYPTION_FAILED')
      const wrongKek = crypto.randomBytes(32);
      await expect(
        ctx.backups.decryptBackup(created.encryptedPath, path.join(outDir, 'bad-kek.db'), wrongKek),
      ).rejects.toMatchObject({ name: 'CryptoError', code: 'DECRYPTION_FAILED' });
    } finally {
      await created.cleanup();
    }
  });

  it('T5-C2-07 & T5-C2-08: parseWebhookEventsJson defensive parsing and terminal inactive delivery outcome', () => {
    expect(parseWebhookEventsJson('{}')).toEqual([]);
    expect(parseWebhookEventsJson('null')).toEqual([]);
    expect(parseWebhookEventsJson('not-json')).toEqual([]);
    expect(parseWebhookEventsJson('[123, "license.created", null, "license.revoked"]')).toEqual([
      'license.created',
      'license.revoked',
    ]);

    const ctx = makeCtx();
    const { webhook } = ctx.webhooks.create({
      name: 'Inactive Hook',
      url: 'https://example.com/hook',
      events: ['license.created'],
      isActive: false,
    });
    const queued = ctx.webhooks.enqueueForWebhook(webhook.id, 'webhook.test', { test: true });
    const claimed = ctx.webhooks.claimDueDeliveries(10);
    expect(claimed.map((d) => d.id)).toContain(queued.id);

    const terminal = ctx.webhooks.recordDeliveryOutcome(queued.id, {
      success: false,
      errorMessage: 'Webhook is inactive or deleted',
      terminal: true,
      skipFailureCount: true,
    });
    expect(terminal.status).toBe('failed');
    expect(terminal.nextRetryAt).toBeNull();
    expect(ctx.webhooks.getById(webhook.id)!.failureCount).toBe(0);
    // Subsequent claims must NOT re-claim this delivery
    expect(ctx.webhooks.claimDueDeliveries(10, Date.now() + 86_400_000)).toEqual([]);
  });
});
