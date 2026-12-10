import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Worker } from 'node:worker_threads';
import { afterEach, describe, expect, it } from 'vitest';
import {
  computeAuditEntryHash,
  type CoreContext,
  CoreError,
  createCoreContext,
  evaluateHwidMatch,
  formatExternalValidationResponse,
  generateTotp,
  InProcessPubSubAdapter,
  isValidFingerprintInput,
  loadConfig,
  MAX_PAGINATION_PAGE,
  normalizePagination,
  PathTraversalError,
  type RevocationEvent,
  SecretSettingForbiddenError,
  sha256Hex,
  validateHardwareComponents,
  verifyOfflineCert,
} from '../src/index.js';

const CORE_DIST_INDEX_URL = pathToFileURL(
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'index.js'),
).href;

describe('Iteration 2 Security Hardening — Auth TOCTOU, 2FA, Pipeline, HWID, Leases, Vault, Epochs & Audit (B1–B12, B18–B22)', () => {
  const tempDirs: string[] = [];
  const contexts: CoreContext[] = [];

  function makeTempDir(prefix = 'sls-hardening-'): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  function makeMemoryCtx(): CoreContext {
    const cfg = loadConfig({ NODE_ENV: 'test', DB_PATH: ':memory:' });
    const ctx = createCoreContext(cfg, { sweepIntervalMs: 0 });
    contexts.push(ctx);
    return ctx;
  }

  function makeFileCtx(dir: string): { ctx: CoreContext; dbPath: string; vaultDir: string } {
    const dbPath = path.join(dir, 'test.db');
    const vaultDir = path.join(dir, 'vault');
    const cfg = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: dbPath,
      VAULT_DIR: vaultDir,
      MASTER_KEK: crypto.randomBytes(32).toString('hex'),
      KEY_PEPPER: crypto.randomBytes(32).toString('hex'),
      TOKEN_PEPPER: crypto.randomBytes(32).toString('hex'),
    });
    const ctx = createCoreContext(cfg, { sweepIntervalMs: 0 });
    contexts.push(ctx);
    return { ctx, dbPath, vaultDir };
  }

  afterEach(async () => {
    for (const c of contexts.splice(0)) {
      await c.close();
    }
    for (const d of tempDirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('[B1] defeats UserService.authenticate() mid-Argon2id ban/lockout TOCTOU and concurrent worker_threads lockout race', async () => {
    const dir = makeTempDir('sls-auth-toctou-');
    const dbPath = path.join(dir, 'auth.db');
    const masterKek = crypto.randomBytes(32).toString('hex');
    const keyPepper = crypto.randomBytes(32).toString('hex');
    const tokenPepper = crypto.randomBytes(32).toString('hex');

    const cfg = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: dbPath,
      MASTER_KEK: masterKek,
      KEY_PEPPER: keyPepper,
      TOKEN_PEPPER: tokenPepper,
    });
    const ctx = createCoreContext(cfg, { sweepIntervalMs: 0 });
    contexts.push(ctx);

    // 1. Mid-Argon2id ban MUST reject with BANNED (never ok: true!)
    const uBan = await ctx.users.create({
      username: 'midban',
      email: 'midban@localhost',
      password: 'ValidPassword#2026!',
    });
    const banAuthPromise = ctx.users.authenticate('midban', 'ValidPassword#2026!');
    // Execute ban synchronously on the next tick while Argon2id is hashing on libuv threadpool
    ctx.users.ban(uBan.id, 'Compromised mid-login', 'root');
    const banAuthRes = await banAuthPromise;
    expect(banAuthRes.ok).toBe(false);
    expect(banAuthRes.internalReason).toBe('BANNED');

    // 2. Mid-Argon2id lockout MUST reject with LOCKED and NOT wipe locked_until
    const uLock = await ctx.users.create({
      username: 'midlock',
      email: 'midlock@localhost',
      password: 'ValidPassword#2026!',
    });
    const lockUntil = new Date(Date.now() + 900_000).toISOString();
    const lockAuthPromise = ctx.users.authenticate('midlock', 'ValidPassword#2026!');
    ctx.db
      .prepare('UPDATE users SET login_attempts = 5, locked_until = ? WHERE id = ?')
      .run(lockUntil, uLock.id);
    const lockAuthRes = await lockAuthPromise;
    expect(lockAuthRes.ok).toBe(false);
    expect(lockAuthRes.internalReason).toBe('LOCKED');
    expect(ctx.users.getById(uLock.id)?.lockedUntil).toBe(lockUntil);

    // 3. Real multi-thread WAL race: 8 parallel bad passwords against maxAttempts=3
    await ctx.users.create({
      username: 'raceuser',
      email: 'raceuser@localhost',
      password: 'ValidPassword#2026!',
    });

    const workerScript = `
      const { parentPort, workerData } = require('node:worker_threads');
      (async () => {
        const mod = await import(workerData.coreDistUrl);
        const cfg = mod.loadConfig({
          NODE_ENV: 'test',
          DB_PATH: workerData.dbPath,
          MASTER_KEK: workerData.masterKek,
          KEY_PEPPER: workerData.keyPepper,
          TOKEN_PEPPER: workerData.tokenPepper,
        });
        const ctx = mod.createCoreContext(cfg, {
          autoMigrate: false,
          bootstrapSigningKey: false,
          sweepIntervalMs: 0,
        });
        const barrier = new Int32Array(workerData.barrierBuf);
        Atomics.add(barrier, 1, 1);
        while (Atomics.load(barrier, 0) === 0) {
          Atomics.wait(barrier, 0, 0, 20);
        }
        try {
          const r = await ctx.users.authenticate('raceuser', 'WrongPassword#2026!', {
            maxAttempts: 3,
            lockoutSec: 900,
          });
          parentPort.postMessage(r);
        } finally {
          await ctx.close();
        }
      })().catch((err) => parentPort.postMessage({ error: err.stack || String(err) }));
    `;

    const barrierBuf = new SharedArrayBuffer(8);
    const barrier = new Int32Array(barrierBuf);
    const threads = 8;
    const workers = Array.from(
      { length: threads },
      () =>
        new Promise<{ ok: boolean; internalReason?: string }>((resolve, reject) => {
          const w = new Worker(workerScript, {
            eval: true,
            workerData: {
              coreDistUrl: CORE_DIST_INDEX_URL,
              dbPath,
              masterKek,
              keyPepper,
              tokenPepper,
              barrierBuf,
            },
          });
          w.on('message', (msg) => {
            if (msg?.error) reject(new Error(String(msg.error)));
            else resolve(msg as { ok: boolean; internalReason?: string });
          });
          w.on('error', reject);
        }),
    );

    while (Atomics.load(barrier, 1) < threads) {
      await new Promise((r) => setTimeout(r, 10));
    }
    Atomics.store(barrier, 0, 1);
    Atomics.notify(barrier, 0);

    const results = await Promise.all(workers);
    expect(results.every((r) => r.ok === false)).toBe(true);
    const badPwCount = results.filter((r) => r.internalReason === 'BAD_PASSWORD').length;
    const lockedCount = results.filter((r) => r.internalReason === 'LOCKED').length;
    expect(badPwCount).toBe(2); // attempts 1 and 2
    expect(lockedCount).toBe(6); // attempt 3 triggers LOCKED + attempts 4..8 immediately LOCKED
    const afterUser = ctx.users.getByUsernameOrEmail('raceuser')!;
    expect(afterUser.loginAttempts).toBe(3);
    expect(afterUser.lockedUntil).not.toBeNull();
  });

  it('[B2/B18] blocks setupTotp() 2FA bypass when TOTP is enabled and enforces RFC 6238 §5.2 monotonic TOTP steps', async () => {
    const ctx = makeMemoryCtx();
    const user = await ctx.users.create({
      username: 'totpadmin',
      email: 'totpadmin@localhost',
      password: 'ValidPassword#2026!',
      role: 'super_admin',
    });

    const t0 = 1_800_000_000_000;
    const setup = ctx.users.setupTotp(user.id);
    const c0 = generateTotp(setup.secretBase32, { timestampMs: t0 }).code;
    ctx.users.enableTotp(user.id, c0, t0);
    expect(ctx.users.getById(user.id)?.totpEnabled).toBe(true);

    // B2: setupTotp() MUST throw 409 CONFLICT and leave totpEnabled === true
    try {
      ctx.users.setupTotp(user.id);
      expect.unreachable('Expected 409 CONFLICT from setupTotp when 2FA is active');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('CONFLICT');
      expect((err as CoreError).httpStatus).toBe(409);
    }
    expect(ctx.users.getById(user.id)?.totpEnabled).toBe(true);

    // B18: RFC 6238 §5.2 monotonicity — once step T+1 is accepted, older unused step T MUST be rejected!
    const t3 = t0 + 300_000;
    const codeNext = generateTotp(setup.secretBase32, { timestampMs: t3 + 30_000 }).code;
    const codeCur = generateTotp(setup.secretBase32, { timestampMs: t3 }).code;
    const codePrev = generateTotp(setup.secretBase32, { timestampMs: t3 - 30_000 }).code;

    expect(ctx.users.verifyTotpOrBackup(user.id, codeNext, t3)).toEqual({
      valid: true,
      method: 'totp',
    });
    expect(ctx.users.verifyTotpOrBackup(user.id, codeCur, t3)).toMatchObject({
      valid: false,
      reason: 'REPLAYED_STEP',
    });
    expect(ctx.users.verifyTotpOrBackup(user.id, codePrev, t3)).toMatchObject({
      valid: false,
      reason: 'REPLAYED_STEP',
    });
  });

  it('[B3/B4] prevents deactivate() from un-revoking revoked machines or burning quota on deactivated machines, and prevents releaseLease() from unbinding NODE_LOCKED/protected licenses', () => {
    const ctx = makeMemoryCtx();
    const prod = ctx.products.create({ slug: 'lock-app', name: 'Lock App', keyPrefix: 'LCK' });

    // B3: revoked machine cannot be deactivated & reactivated; deactivated machine doesn't burn hwid_resets_used
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Reset Policy',
      model: 'NODE_LOCKED',
      maxMachines: 1,
      maxHwidResets: 2,
      hwidResetCooldownHours: 0,
    });
    const { license } = ctx.licenses.create({ productId: prod.id, policyId: pol.id });
    const act = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'revoked-target-fp-001',
    });
    expect(act.valid).toBe(true);

    // Mark machine revoked directly (e.g. admin revocation of specific machine)
    ctx.db.prepare("UPDATE machines SET status = 'revoked' WHERE id = ?").run(act.machine!.id);
    expect(() =>
      ctx.machinesAndLeases.deactivate({
        licenseId: license.id,
        fingerprint: 'revoked-target-fp-001',
        isSelfService: true,
      }),
    ).toThrow(CoreError);
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: license.id,
        fingerprint: 'revoked-target-fp-001',
      }).code,
    ).toBe('REVOKED');

    // Already-deactivated machine returns cleanly without burning hwid_resets_used
    const { license: lic2 } = ctx.licenses.create({ productId: prod.id, policyId: pol.id });
    const act2 = ctx.machinesAndLeases.activate({
      licenseId: lic2.id,
      fingerprint: 'idempotent-deact-fp-001',
    });
    const d1 = ctx.machinesAndLeases.deactivate({
      machineId: act2.machine!.id,
      isSelfService: true,
    });
    expect(d1.deactivated).toBe(true);
    expect(ctx.licenses.getById(lic2.id)?.hwidResetsUsed).toBe(1);

    const d2 = ctx.machinesAndLeases.deactivate({
      machineId: act2.machine!.id,
      isSelfService: true,
    });
    expect(d2.deactivated).toBe(false);
    expect(ctx.licenses.getById(lic2.id)?.hwidResetsUsed).toBe(1);

    // B4: releaseLease() MUST NOT unbind NODE_LOCKED or protected licenses
    const protPol = ctx.policies.create({
      productId: prod.id,
      name: 'Protected Node Locked',
      model: 'NODE_LOCKED',
      maxMachines: 1,
      protected: true,
      maxHwidResets: 0,
      hwidResetCooldownHours: 720,
    });
    const { license: protLic } = ctx.licenses.create({ productId: prod.id, policyId: protPol.id });
    const mA = ctx.machinesAndLeases.activate({
      licenseId: protLic.id,
      fingerprint: 'node-locked-prot-a',
    });
    expect(mA.valid).toBe(true);

    const rel = ctx.machinesAndLeases.releaseLease({ leaseToken: mA.leaseToken! });
    expect(rel.released).toBe(true);
    expect(rel.lease?.status).toBe('released');

    // Machine A MUST remain 'active' (bound) and Machine B MUST fail TOO_MANY_MACHINES!
    const mARow = ctx.machinesAndLeases
      .listMachines({ licenseId: protLic.id })
      .items.find((m) => m.id === mA.machine!.id);
    expect(mARow?.status).toBe('active');
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: protLic.id,
        fingerprint: 'node-locked-prot-b',
      }).code,
    ).toBe('TOO_MANY_MACHINES');

    // Protected FLOATING license must ALSO not auto-deactivate on releaseLease
    const protFloatPol = ctx.policies.create({
      productId: prod.id,
      name: 'Protected Floating',
      model: 'FLOATING',
      maxMachines: 1,
      protected: true,
    });
    const { license: pfLic } = ctx.licenses.create({
      productId: prod.id,
      policyId: protFloatPol.id,
    });
    const pfA = ctx.machinesAndLeases.activate({
      licenseId: pfLic.id,
      fingerprint: 'prot-float-node-a',
    });
    ctx.machinesAndLeases.releaseLease({ leaseToken: pfA.leaseToken! });
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: pfLic.id,
        fingerprint: 'prot-float-node-b',
      }).code,
    ).toBe('TOO_MANY_MACHINES');
  });

  it('[B5/B6/B7] fixes cross-product STRICT oracle, maxMachinesOverride, requireHeartbeatActive, raw HWID/user/heartbeat blacklists, and atomic Step 29 rollback', async () => {
    const ctx = makeMemoryCtx();
    const prodA = ctx.products.create({ slug: 'prod-a', name: 'Prod A', keyPrefix: 'PRA' });
    const prodB = ctx.products.create({
      slug: 'prod-b',
      name: 'Prod B',
      keyPrefix: 'PRB',
      enumerationProtection: 'STRICT',
    });
    const entA = ctx.entitlements.create(prodA.id, { slug: 'ai.gen', name: 'AI Gen' });
    const polA = ctx.policies.create({
      productId: prodA.id,
      name: 'RL Policy A',
      model: 'SUBSCRIPTION',
      durationSeconds: 3600,
      expirationBasis: 'FROM_FIRST_VALIDATION',
      maxUses: 10,
      rateLimitRpm: 2,
      entitlementIds: [entA.id],
    });

    const owner = await ctx.users.create({
      username: 'alice_owner',
      email: 'Alice.Owner@Example.COM',
      password: 'ValidPassword#2026!',
    });
    const { license: licA, plaintextKey: keyA } = ctx.licenses.create({
      productId: prodA.id,
      policyId: polA.id,
      userId: owner.id,
    });
    ctx.licenses.setLicenseEntitlement(licA.id, entA.id, { maxUses: 2 });

    // B5a: Cross-product probing on STRICT Prod B NEVER trips Prod A's rate limit or leaks Prod A's objects
    const now0 = 1_800_000_000_000;
    for (let i = 0; i < 4; i++) {
      const r = ctx.validationPipeline.evaluate({
        productIdOrSlug: prodB.slug,
        licenseKey: keyA,
        nowMs: now0 + i * 100,
      });
      expect(r.code).toBe('PRODUCT_SCOPE_MISMATCH');
      expect(r.product?.id).toBe(prodB.id);
      expect(r.license).toBeUndefined();
      expect(r.policy).toBeUndefined();
      const ext = formatExternalValidationResponse(r, {
        mode: 'public',
        enumerationProtection: 'STRICT',
      });
      expect(ext.httpStatus).toBe(404);
      expect(ext.externalCode).toBe('INVALID_LICENSE');
    }
    // Legitimate Product A validation still succeeds (not DoS'd by cross-product probes!)
    const legitA = ctx.validationPipeline.evaluate({
      productIdOrSlug: prodA.slug,
      licenseKey: keyA,
      nowMs: now0 + 500,
    });
    expect(legitA.valid).toBe(true);

    // B5b: maxMachinesOverride honored in Steps 17 & 18 even when policy.maxMachines is null
    const uncappedPol = ctx.policies.create({
      productId: prodA.id,
      name: 'Uncapped',
      model: 'PERPETUAL',
      maxMachines: null,
    });
    const { license: overrideLic, plaintextKey: overrideKey } = ctx.licenses.create({
      productId: prodA.id,
      policyId: uncappedPol.id,
      maxMachinesOverride: 1,
    });
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prodA.slug,
        licenseKey: overrideKey,
        checkActivationCapacity: true,
        nowMs: now0,
      }).code,
    ).toBe('FINGERPRINT_SCOPE_REQUIRED');
    ctx.machinesAndLeases.activate({
      licenseId: overrideLic.id,
      fingerprint: 'override-fp-0001',
      nowMs: now0,
    });
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prodA.slug,
        licenseKey: overrideKey,
        fingerprint: 'override-fp-other',
        nowMs: now0,
      }).code,
    ).toBe('FINGERPRINT_MISMATCH');

    // B5c: requireHeartbeatActive: true MUST fail with HEARTBEAT_NOT_STARTED when matchedMachine === null
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prodA.slug,
        licenseKey: keyA,
        requireHeartbeatActive: true,
        skipRateLimit: true,
        nowMs: now0,
      }).code,
    ).toBe('HEARTBEAT_NOT_STARTED');

    // B6: Raw HWID, stored fingerprintHash, username, email_hash, and heartbeat HWID/component blacklists
    const blRawHwid = ctx.blacklists.add({
      type: 'hwid',
      value: 'evil-raw-hwid-001',
      reason: 'Raw HWID banned',
    });
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prodA.slug,
        licenseKey: keyA,
        fingerprint: 'evil-raw-hwid-001',
        skipRateLimit: true,
        nowMs: now0,
      }).code,
    ).toBe('BLACKLISTED');
    ctx.blacklists.remove(blRawHwid.id);

    const blUsername = ctx.blacklists.add({
      type: 'username',
      value: 'alice_owner',
      reason: 'Username blacklisted',
    });
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prodA.slug,
        licenseKey: keyA,
        skipRateLimit: true,
        nowMs: now0,
      }).code,
    ).toBe('BLACKLISTED');
    ctx.blacklists.remove(blUsername.id);

    const blEmail = ctx.blacklists.add({
      type: 'email_hash',
      value: sha256Hex('alice.owner@example.com'),
      reason: 'Email hash blacklisted',
    });
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prodA.slug,
        licenseKey: keyA,
        skipRateLimit: true,
        nowMs: now0,
      }).code,
    ).toBe('BLACKLISTED');
    ctx.blacklists.remove(blEmail.id);

    // Heartbeat blocks blacklisted machine fingerprint_hash AND component_hash
    const hbAct = ctx.machinesAndLeases.activate({
      licenseId: licA.id,
      fingerprint: 'hb-check-fp-0001',
      components: [{ type: 'motherboard', value: 'MB-HB-BLACKLIST-1' }],
      nowMs: now0,
    });
    expect(hbAct.valid).toBe(true);
    const blComp = ctx.blacklists.add({
      type: 'component_hash',
      value: ctx.machinesAndLeases.hashComponent('motherboard', 'MB-HB-BLACKLIST-1'),
      reason: 'Bad board',
    });
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: hbAct.leaseToken!, nowMs: now0 + 1000 }).code,
    ).toBe('BLACKLISTED');
    ctx.blacklists.remove(blComp.id);

    const blFpHash = ctx.blacklists.add({
      type: 'hwid',
      value: hbAct.machine!.fingerprintHash,
      reason: 'Bad machine hash',
    });
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: hbAct.leaseToken!, nowMs: now0 + 2000 }).code,
    ).toBe('BLACKLISTED');
    ctx.blacklists.remove(blFpHash.id);

    // B7: Invalid featureUsage deltas rejected at Step 0 with 0 side effects + Step 29 single-tx rollback
    const { license: freshLic, plaintextKey: freshKey } = ctx.licenses.create({
      productId: prodA.id,
      policyId: polA.id,
      nowMs: now0,
    });
    ctx.licenses.setLicenseEntitlement(freshLic.id, entA.id, { maxUses: 2 });

    for (const badDelta of [-1, 0, 1.5, Number.NaN]) {
      const res = ctx.validationPipeline.evaluate({
        productIdOrSlug: prodA.slug,
        licenseKey: freshKey,
        incrementUsage: 3,
        featureUsage: { 'ai.gen': badDelta },
        skipRateLimit: true,
        nowMs: now0,
      });
      expect(res.code).toBe('MALFORMED_REQUEST');
    }
    const afterMalformed = ctx.licenses.getById(freshLic.id)!;
    expect(afterMalformed.uses).toBe(0);
    expect(afterMalformed.expiresAt).toBeNull();
    expect(afterMalformed.status).toBe('inactive');

    // Combined incrementUsage (valid: 4 <= 10) + featureUsage overflow (5 > 2) rolls back completely!
    const overflowCommit = ctx.licenses.commitValidationSideEffects(freshLic.id, {
      applyLazyExpiryTrigger: 'FROM_FIRST_VALIDATION',
      incrementUsage: 4,
      featureUsage: { 'ai.gen': 5 },
      nowMs: now0,
    });
    expect(overflowCommit.ok).toBe(false);
    expect(overflowCommit.code).toBe('QUOTA_EXCEEDED');
    const afterRollback = ctx.licenses.getById(freshLic.id)!;
    expect(afterRollback.uses).toBe(0);
    expect(afterRollback.expiresAt).toBeNull();
    expect(afterRollback.firstValidatedAt).toBeNull();
    expect(afterRollback.status).toBe('inactive');
  });

  it('[B8] blocks 1-byte-chunked HTML/XML-SVG/BOM polyglots, accepts 2-byte-chunked valid PNG, enforces strict filenames, cleans up aborted decrypts, and honors kill-switch on download tickets', async () => {
    const dir = makeTempDir('sls-vault-hardening-');
    const { ctx, vaultDir } = makeFileCtx(dir);
    const prod = ctx.products.create({ slug: 'vlt-hard', name: 'Vault Hard', keyPrefix: 'VHD' });
    const pol = ctx.policies.create({ productId: prod.id, name: 'P', model: 'PERPETUAL' });
    const { license } = ctx.licenses.create({ productId: prod.id, policyId: pol.id });
    const act = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'vault-hard-fp-001',
    });

    const oneByteChunks = (s: string | Buffer): Readable => {
      const buf = Buffer.isBuffer(s) ? s : Buffer.from(s, 'utf8');
      const parts: Buffer[] = [];
      for (let i = 0; i < buf.byteLength; i++) {
        parts.push(buf.subarray(i, i + 1));
      }
      return Readable.from(parts);
    };

    // 1. 1-byte-chunked HTML polyglot rejected with zero orphans
    await expect(
      ctx.fileVault.uploadStream({
        productId: prod.id,
        fileid: 'poly-html',
        filename: 'payload.bin',
        stream: oneByteChunks('  <!doctype html><script>alert(1)</script>'),
      }),
    ).rejects.toThrow(CoreError);

    // 2. 1-byte-chunked UTF-8 BOM + XML-SVG polyglot rejected
    const bomXmlSvg = Buffer.concat([
      Buffer.from([0xef, 0xbb, 0xbf]),
      Buffer.from('<?xml version="1.0"?><svg onload="alert(1)"/>', 'utf8'),
    ]);
    await expect(
      ctx.fileVault.uploadStream({
        productId: prod.id,
        fileid: 'poly-xml-svg',
        filename: 'doc.txt',
        stream: oneByteChunks(bomXmlSvg),
      }),
    ).rejects.toThrow(CoreError);

    // 3. NUL byte in later chunk of .txt file rejected
    await expect(
      ctx.fileVault.uploadStream({
        productId: prod.id,
        fileid: 'txt-nul-late',
        filename: 'notes.txt',
        stream: Readable.from([Buffer.alloc(300, 0x41), Buffer.from('abc\x00def')]),
      }),
    ).rejects.toThrow(CoreError);

    // 4. Unsafe filenames in uploadStream rejected
    for (const badName of ['.', '..', '', 'evil.bin\r\nSet-Cookie: a=1', 'a"b.bin', 'a\x00.txt']) {
      await expect(
        ctx.fileVault.uploadStream({
          productId: prod.id,
          fileid: 'bad-fname',
          filename: badName,
          stream: Readable.from([Buffer.from('safe')]),
        }),
      ).rejects.toThrow(PathTraversalError);
    }
    if (fs.existsSync(vaultDir)) {
      expect(fs.readdirSync(vaultDir)).toEqual([]);
    }

    // 5. 2-byte-chunked valid PNG succeeds!
    const pngBytes = Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      Buffer.from('PNG_BODY_DATA_0123456789'),
    ]);
    const twoByteChunks: Buffer[] = [];
    for (let i = 0; i < pngBytes.byteLength; i += 2) {
      twoByteChunks.push(pngBytes.subarray(i, i + 2));
    }
    const pngFile = await ctx.fileVault.uploadStream({
      productId: prod.id,
      fileid: 'valid-png',
      filename: 'logo.png',
      stream: Readable.from(twoByteChunks),
    });
    expect(pngFile.fileSize).toBe(pngBytes.byteLength);

    // 6. Unsafe filenames in updateFile rejected
    for (const badName of ['evil.bin\0.txt', '..', 'a\r\nb.png', 'a"b.png']) {
      expect(() => ctx.fileVault.updateFile(pngFile.id, { filename: badName })).toThrow(
        PathTraversalError,
      );
    }

    // 7. Decrypt stream abort destroys cleanly
    const dec = ctx.fileVault.createDecryptStream(pngFile.id);
    dec.stream.destroy();
    expect(dec.stream.destroyed).toBe(true);

    // 8. consumeDownloadTicket rejects when product kill-switch is enabled
    const ticket = ctx.fileVault.issueDownloadTicket({
      fileId: pngFile.id,
      leaseId: act.lease!.id,
      licenseId: license.id,
    });
    ctx.products.toggleKillSwitch(prod.id, true, 'Emergency halt');
    try {
      ctx.fileVault.consumeDownloadTicket(ticket.ticket, pngFile.id);
      expect.unreachable('Expected KILL_SWITCH_ACTIVE');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('KILL_SWITCH_ACTIVE');
      expect((err as CoreError).httpStatus).toBe(503);
    }
  });

  it('[B9/B10/B11/B12] blocks HWID component stuffing & blanks, negative HW quotas, activate() missing gates, PER_INSTANCE cross-machine over-alloc, transferred-license ban heartbeat, non-atomic borrow(), and cross-product PolicyService entitlements', async () => {
    const ctx = makeMemoryCtx();
    const prodA = ctx.products.create({ slug: 'iso-a', name: 'Iso A', keyPrefix: 'ISA' });
    const prodB = ctx.products.create({ slug: 'iso-b', name: 'Iso B', keyPrefix: 'ISB' });
    const entA = ctx.entitlements.create(prodA.id, { slug: 'feat.a', name: 'Feat A' });

    // B12: Cross-product entitlement attachment in create() AND setPolicyEntitlements() MUST fail
    expect(() =>
      ctx.policies.create({
        productId: prodB.id,
        name: 'Cross Ent Policy',
        model: 'PERPETUAL',
        entitlementIds: [entA.id],
      }),
    ).toThrow(CoreError);
    const polB = ctx.policies.create({ productId: prodB.id, name: 'Pol B', model: 'PERPETUAL' });
    expect(() =>
      ctx.policies.setPolicyEntitlements(polB.id, [{ entitlementId: entA.id }]),
    ).toThrow(CoreError);

    // B9: Duplicate component types, blank/short/placeholder components rejected; evaluateHwidMatch deduplicates by type
    const hwPol = ctx.policies.create({
      productId: prodA.id,
      name: 'HW Weighted',
      model: 'NODE_LOCKED',
      maxMachines: 1,
      maxCores: 8,
      maxMemoryBytes: 16 * 1024 ** 3,
      maxDiskBytes: 500 * 1024 ** 3,
      hwidMatchingStrategy: 'WEIGHTED_SCORE',
    });
    const { license: hwLic, plaintextKey: hwKey } = ctx.licenses.create({
      productId: prodA.id,
      policyId: hwPol.id,
    });

    expect(
      ctx.machinesAndLeases.activate({
        licenseId: hwLic.id,
        fingerprint: 'stuffed-fp-0001',
        components: [
          { type: 'motherboard', value: 'MB-FAKE-1' },
          { type: 'motherboard', value: 'MB-FAKE-2' },
        ],
      }).code,
    ).toBe('MALFORMED_REQUEST');

    expect(
      ctx.machinesAndLeases.activate({
        licenseId: hwLic.id,
        fingerprint: 'blank-comp-fp-001',
        components: [{ type: 'motherboard', value: '   ' }],
      }).code,
    ).toBe('MALFORMED_REQUEST');

    expect(
      ctx.machinesAndLeases.activate({
        licenseId: hwLic.id,
        fingerprint: 'placeholder-comp-001',
        components: [{ type: 'cpu_id', value: 'unknown' }],
      }).code,
    ).toBe('MALFORMED_REQUEST');

    // evaluateHwidMatch itself deduplicates duplicate types defensively
    const matchRes = evaluateHwidMatch(
      'WEIGHTED_SCORE',
      'fp-a',
      'fp-b',
      [
        { componentType: 'motherboard', componentHash: 'mb1' },
        { componentType: 'motherboard', componentHash: 'mb2' },
        { componentType: 'motherboard', componentHash: 'mb3' },
        { componentType: 'disk', componentHash: 'd1' },
        { componentType: 'cpu_id', componentHash: 'c1' },
        { componentType: 'os_machine_id', componentHash: 'o1' },
      ],
      [
        { componentType: 'motherboard', componentHash: 'mb1' },
        { componentType: 'disk', componentHash: 'other-d' },
        { componentType: 'cpu_id', componentHash: 'other-c' },
        { componentType: 'os_machine_id', componentHash: 'other-o' },
      ],
    );
    expect(matchRes.storedCount).toBe(4);
    expect(matchRes.matched).toBe(false);

    // B10: Negative & non-integer hardware quotas rejected in activate() AND ValidationPipelineService
    for (const badHw of [
      { cores: -10 },
      { memoryBytes: -1024 },
      { diskBytes: -500 },
      { cores: 2.5 },
    ]) {
      expect(
        ctx.machinesAndLeases.activate({
          licenseId: hwLic.id,
          fingerprint: 'neg-hw-fp-0001',
          ...badHw,
        }).code,
      ).toBe('MALFORMED_REQUEST');
      expect(
        ctx.validationPipeline.evaluate({
          productIdOrSlug: prodA.slug,
          licenseKey: hwKey,
          fingerprint: 'neg-hw-fp-0001',
          checkActivationCapacity: true,
          ...badHw,
        }).code,
      ).toBe('MALFORMED_REQUEST');
    }

    // B11a: activate() enforces blacklist, owner ban, and future startsAt
    const bannedOwner = await ctx.users.create({
      username: 'bad_owner',
      email: 'bad_owner@localhost',
      password: 'ValidPassword#2026!',
    });
    const now0 = 1_800_000_000_000;
    const { license: futureLic } = ctx.licenses.create({
      productId: prodA.id,
      policyId: hwPol.id,
      userId: bannedOwner.id,
      startsAt: new Date(now0 + 86_400_000).toISOString(),
      nowMs: now0,
    });
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: futureLic.id,
        fingerprint: 'future-fp-0001',
        nowMs: now0,
      }).code,
    ).toBe('EXPIRED');

    const blIp = ctx.blacklists.add({ type: 'ip', value: '198.51.100.200', reason: 'Blocked IP' });
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: futureLic.id,
        fingerprint: 'future-fp-0001',
        clientIp: '198.51.100.200',
        nowMs: now0 + 90_000_000,
      }).code,
    ).toBe('BLACKLISTED');
    ctx.blacklists.remove(blIp.id);

    ctx.users.ban(bannedOwner.id, 'Abuse');
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: futureLic.id,
        fingerprint: 'future-fp-0001',
        nowMs: now0 + 90_000_000,
      }).code,
    ).toBe('BANNED');

    // B11b: PER_INSTANCE cross-machine cap when maxProcesses is null
    const piPol = ctx.policies.create({
      productId: prodA.id,
      name: 'Per Instance Null MaxProcs',
      model: 'FLOATING',
      maxMachines: 2,
      maxProcesses: null,
      leasingStrategy: 'PER_INSTANCE',
    });
    const { license: piLic } = ctx.licenses.create({ productId: prodA.id, policyId: piPol.id });
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: piLic.id,
        fingerprint: 'pi-machine-1',
        instanceId: 'p1',
      }).code,
    ).toBe('VALID');
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: piLic.id,
        fingerprint: 'pi-machine-1',
        instanceId: 'p2',
      }).code,
    ).toBe('VALID');
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: piLic.id,
        fingerprint: 'pi-machine-2',
        instanceId: 'p1',
      }).code,
    ).toBe('TOO_MANY_PROCESSES');

    // B11c: Transferred license user ban revokes pre-transfer leases & fails heartbeat
    const transferUser = await ctx.users.create({
      username: 'xfer_bad',
      email: 'xfer_bad@localhost',
      password: 'ValidPassword#2026!',
    });
    const { license: xferLic } = ctx.licenses.create({ productId: prodA.id, policyId: hwPol.id });
    const preXferAct = ctx.machinesAndLeases.activate({
      licenseId: xferLic.id,
      fingerprint: 'xfer-machine-001',
    });
    expect(preXferAct.lease?.userId).toBeNull();
    ctx.licenses.transfer(xferLic.id, { newUserId: transferUser.id });
    ctx.users.ban(transferUser.id, 'Chargeback');
    expect(ctx.machinesAndLeases.getLeaseById(preXferAct.lease!.id)?.status).toBe('revoked');
    expect(ctx.machinesAndLeases.heartbeat({ leaseToken: preXferAct.leaseToken! }).valid).toBe(
      false,
    );

    // B11d: borrow() leaves lease completely unmodified on error (missing key / missing raw fp / kill switch)
    const borrowPol = ctx.policies.create({
      productId: prodA.id,
      name: 'Borrow Pol',
      model: 'FLOATING',
      maxMachines: 2,
      leaseTtlSeconds: 300,
      allowBorrow: true,
      maxBorrowSeconds: 86_400,
    });
    const { license: bLic, plaintextKey: bKey } = ctx.licenses.create({
      productId: prodA.id,
      policyId: borrowPol.id,
      nowMs: now0,
    });
    const bAct = ctx.machinesAndLeases.activate({
      licenseId: bLic.id,
      fingerprint: 'borrow-hw-fp-001',
      nowMs: now0,
    });
    const origExpiresAt = bAct.lease!.expiresAt;

    // Missing canonicalLicenseKey for aes-256-gcm+ed25519 -> throws, lease untouched
    expect(() =>
      ctx.machinesAndLeases.borrow({
        leaseToken: bAct.leaseToken!,
        durationSeconds: 3600,
        alg: 'aes-256-gcm+ed25519',
        fingerprint: 'borrow-hw-fp-001',
        nowMs: now0 + 1000,
      }),
    ).toThrow(CoreError);
    // Missing raw fingerprint for aes-256-gcm+ed25519 -> throws, lease untouched
    expect(() =>
      ctx.machinesAndLeases.borrow({
        leaseToken: bAct.leaseToken!,
        durationSeconds: 3600,
        alg: 'aes-256-gcm+ed25519',
        canonicalLicenseKey: bKey,
        nowMs: now0 + 1000,
      }),
    ).toThrow(CoreError);

    const leaseAfterFailedBorrow = ctx.machinesAndLeases.getLeaseById(bAct.lease!.id)!;
    expect(leaseAfterFailedBorrow.isBorrowed).toBe(false);
    expect(leaseAfterFailedBorrow.sessionType).toBe('client_http');
    expect(leaseAfterFailedBorrow.expiresAt).toBe(origExpiresAt);

    // Valid borrow succeeds & produces verifiable offline cert
    const okBorrow = ctx.machinesAndLeases.borrow({
      leaseToken: bAct.leaseToken!,
      durationSeconds: 3600,
      alg: 'aes-256-gcm+ed25519',
      canonicalLicenseKey: bKey,
      fingerprint: 'borrow-hw-fp-001',
      nowMs: now0 + 1000,
    });
    expect(
      verifyOfflineCert(okBorrow.borrowCertPem, (kid) => ctx.signingKeys.getVerificationKey(kid), {
        expectedDomain: 'borrow',
        canonicalLicenseKey: bKey,
        fingerprint: 'borrow-hw-fp-001',
        nowMs: now0 + 2000,
      }).valid,
    ).toBe(true);
  });

  it('[B19/B20/B21/B22] verifies update() revocations, freeze/unfreeze expired guard, multi-node EpochService sync, secret setting regex, pagination clamp, audit user_agent tamper & defense-in-depth polish', async () => {
    const dir = makeTempDir('sls-multinode-');
    const dbPath = path.join(dir, 'shared.db');
    const mk = crypto.randomBytes(32).toString('hex');
    const kp = crypto.randomBytes(32).toString('hex');
    const tp = crypto.randomBytes(32).toString('hex');
    const pubSub = new InProcessPubSubAdapter();

    const cfg1 = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: dbPath,
      MASTER_KEK: mk,
      KEY_PEPPER: kp,
      TOKEN_PEPPER: tp,
    });
    const cfg2 = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: dbPath,
      MASTER_KEK: mk,
      KEY_PEPPER: kp,
      TOKEN_PEPPER: tp,
    });

    const node1 = createCoreContext(cfg1, { pubSubAdapter: pubSub, sweepIntervalMs: 0 });
    const node2 = createCoreContext(cfg2, {
      pubSubAdapter: pubSub,
      autoMigrate: false,
      bootstrapSigningKey: false,
      sweepIntervalMs: 0,
    });
    contexts.push(node1, node2);
    await node1.bus.start();
    await node2.bus.start();

    // B19a: UserService.update({ status: 'banned' }) & ProductService.update({ killSwitchEnabled: true }) revoke leases & emit bus events
    const prod = node1.products.create({ slug: 'side-path', name: 'Side Path', keyPrefix: 'SDP' });
    const pol = node1.policies.create({
      productId: prod.id,
      name: 'Grace Pol',
      model: 'SUBSCRIPTION',
      durationSeconds: 3600,
      gracePeriodSeconds: 86_400,
      expirationBasis: 'FROM_CREATION',
    });
    const u = await node1.users.create({
      username: 'upd_ban_user',
      email: 'upd_ban@localhost',
      password: 'ValidPassword#2026!',
    });
    const { license } = node1.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      userId: u.id,
    });
    const act1 = node1.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'sidepath-fp-0001',
    });

    const events: RevocationEvent[] = [];
    node1.bus.onAny((e) => events.push(e));

    node1.users.update(u.id, { status: 'banned', banReason: 'Updated to banned' }, 'admin-1');
    expect(node1.machinesAndLeases.getLeaseById(act1.lease!.id)?.status).toBe('revoked');
    expect(events.some((e) => e.type === 'USER_BANNED' && e.userId === u.id)).toBe(true);

    // Unban user & re-activate, then test ProductService.update({ killSwitchEnabled: true })
    node1.users.unban(u.id);
    const act2 = node1.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'sidepath-fp-0001',
    });
    node1.products.update(prod.id, { killSwitchEnabled: true, killSwitchMessage: 'Halted' });
    expect(node1.machinesAndLeases.getLeaseById(act2.lease!.id)?.status).toBe('revoked');
    expect(
      events.some((e) => e.type === 'PRODUCT_KILL_SWITCH' && e.productId === prod.id && e.enabled),
    ).toBe(true);
    node1.products.update(prod.id, { killSwitchEnabled: false });

    // B19b: LicenseService.freeze() rejects already-expired license (cannot resurrect grace window!)
    const now0 = 1_800_000_000_000;
    const { license: expLic } = node1.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: now0,
    });
    expect(() =>
      node1.licenses.freeze(expLic.id, 'Late freeze', 'admin-1', now0 + 10 * 86_400_000),
    ).toThrow(CoreError);

    // B20: Multi-node EpochService RAM mirror invalidates on remote RevocationBus event!
    const beforeEpoch = node1.epochs.get(`product:${prod.id}`);
    node2.licenses.revoke(expLic.id, 'Revoked on node2', 'admin-2');
    // Allow async pubsub microtask to deliver
    await new Promise((r) => setTimeout(r, 15));
    expect(node1.epochs.get(`product:${prod.id}`)).toBeGreaterThan(beforeEpoch);

    // B21a: Compound & hyphenated secret setting keys blocked
    for (const badKey of [
      'db_encryption_key',
      'custom_signing_key',
      'vault_hmac_key',
      'api-key',
      'private-key',
      'apikey',
      'bearer_token',
      'access_token',
      'auth_token',
    ]) {
      expect(() => node1.telemetryAndSettings.setSetting(badKey, 'val')).toThrow(
        SecretSettingForbiddenError,
      );
    }

    // B21b: normalizePagination() clamps huge page so offset never overflows to Infinity
    const pg = normalizePagination({ page: 1e308, limit: 25 });
    expect(pg.page).toBe(MAX_PAGINATION_PAGE);
    expect(Number.isSafeInteger(pg.offset)).toBe(true);
    expect(() => node1.users.list({ page: 1e308, limit: 25 })).not.toThrow();

    // B22a: WebhookService validates caller-supplied secret upfront
    expect(() =>
      node1.webhooks.create({
        name: 'Bad Custom Secret',
        url: 'https://hooks.example.com/events',
        events: ['*'],
        secret: 'not_a_whsec_secret',
      }),
    ).toThrow(CoreError);

    // B22b: LicenseService uniform audit logs for update/extend/transfer/unban/unfreeze
    const { license: audLic } = node1.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: now0,
    });
    node1.licenses.update(audLic.id, { note: 'audited note' }, 'admin-1');
    node1.licenses.extend(audLic.id, { addSeconds: 600, actorId: 'admin-1', nowMs: now0 });
    node1.licenses.freeze(audLic.id, 'hold', 'admin-1', now0 + 1000);
    node1.licenses.unfreeze(audLic.id, 'resume', 'admin-1', now0 + 2000);
    node1.licenses.ban(audLic.id, 'ban', 'admin-1', now0 + 3000);
    node1.licenses.unban(audLic.id, 'unban', 'admin-1', now0 + 4000);
    node1.licenses.transfer(audLic.id, { newUserId: u.id, actorId: 'admin-1', nowMs: now0 + 5000 });
    const auditActions = node1.auditLogs
      .list({ resourceId: audLic.id, limit: 50 })
      .items.map((a) => a.action);
    for (const expectedAction of [
      'license.updated',
      'license.extended',
      'license.unfrozen',
      'license.unbanned',
      'license.transferred',
    ]) {
      expect(auditActions).toContain(expectedAction);
    }

    // B22c: HotCache setLicenseBundle does not mutate hit/miss stats
    const statsBefore = node1.hotCache.stats().licenses;
    node1.hotCache.setLicenseBundle('fake-hash-1', {
      license: audLic,
      policy: pol,
      product: prod,
      entitlements: [],
      systemEpoch: 1,
      productEpoch: 1,
      licenseEpoch: 1,
    });
    const statsAfter = node1.hotCache.stats().licenses;
    expect(statsAfter.hits).toBe(statsBefore.hits);
    expect(statsAfter.misses).toBe(statsBefore.misses);

    // B22d: computeAuditEntryHash covers id + userAgent AND defeats '\x1f' field boundary collision
    const h1 = computeAuditEntryHash({
      id: 'id-1',
      sequence: 1,
      timestamp: '2026-12-09T00:00:00.000Z',
      actorType: 'admin',
      actorId: 'a\x1fb',
      action: 'c',
      resourceType: 'r',
      resourceId: '1',
      productId: null,
      severity: 'low',
      clientIp: null,
      userAgent: 'UA-1',
      metadataCanonical: 'null',
      prevHash: '0'.repeat(64),
    });
    const h2 = computeAuditEntryHash({
      id: 'id-1',
      sequence: 1,
      timestamp: '2026-12-09T00:00:00.000Z',
      actorType: 'admin',
      actorId: 'a',
      action: 'b\x1fc',
      resourceType: 'r',
      resourceId: '1',
      productId: null,
      severity: 'low',
      clientIp: null,
      userAgent: 'UA-1',
      metadataCanonical: 'null',
      prevHash: '0'.repeat(64),
    });
    expect(h1).not.toBe(h2);

    // Tampering audit_logs.user_agent MUST be detected by verifyChain()
    const uaRec = node1.auditLogs.append({
      actorType: 'admin',
      actorId: 'admin-1',
      action: 'ua.test',
      resourceType: 'system',
      resourceId: 'sys-1',
      userAgent: 'Original-UA/1.0',
    });
    expect(node1.auditLogs.verifyChain().valid).toBe(true);
    node1.db.exec('DROP TRIGGER trg_audit_logs_no_update;');
    node1.db
      .prepare("UPDATE audit_logs SET user_agent = 'Tampered-UA/9.9' WHERE sequence = ?")
      .run(uaRec.sequence);
    const tamperedVerify = node1.auditLogs.verifyChain();
    expect(tamperedVerify.valid).toBe(false);
    expect(tamperedVerify.firstBrokenSequence).toBe(uaRec.sequence);
    expect(tamperedVerify.reason).toBe('ENTRY_HASH_MISMATCH');
  });

  it('[M6-C1-01/C1-02/C1-04] blocks long/formatted/OEM HWID placeholders, enforces Step 17/18/19 machine-lock and conditions without fingerprint, and blocks clearing outbound_event webhook events', () => {
    const ctx = makeMemoryCtx();
    const prod = ctx.products.create({
      name: 'M6 Hardening Product',
      slug: 'm6-hardening-prod',
      keyPrefix: 'M6HR',
    });

    // C1-01 + C2-NB-01: Forbidden long/formatted/OEM/separator-padded placeholder HWIDs & components rejected
    const forbiddenPlaceholders = [
      '0000000000000000',
      'ffffffffffffffff',
      '00000000-0000-0000-0000-000000000000',
      '00:00:00:00:00:00',
      'ff:ff:ff:ff:ff:ff',
      '0x0000000000000000',
      'To Be Filled By O.E.M.',
      'To  Be  Filled  By  O.E.M.',
      'To_Be_Filled_By_O.E.M.',
      'placeholder-hwid',
      '0--------',
      'f::::::::',
      '0x0------',
      '________a',
      '00000000-ffff-0000-ffff-000000000000',
      'DEFAULT STRING',
      '03000200-0400-0500-0006-000700080009',
    ];
    for (const bad of forbiddenPlaceholders) {
      expect(isValidFingerprintInput(bad)).toBe(false);
      expect(validateHardwareComponents([{ type: 'cpu_id', value: bad }]).ok).toBe(false);
    }
    // C2-NB-01: Short single-character hex/separator-padded component values also rejected
    for (const shortBad of ['0x0', '0-', 'f:', '_a']) {
      expect(validateHardwareComponents([{ type: 'cpu_id', value: shortBad }]).ok).toBe(false);
    }

    // Legitimate HWIDs / UUIDs / MACs remain accepted
    const validRealHwids = [
      'a1b2c3d4e5f60718293a4b5c6d7e8f90',
      '550e8400-e29b-41d4-a716-446655440000',
      '00:1a:2b:3c:4d:5e',
      'workstation-hwid-001122334455',
    ];
    for (const ok of validRealHwids) {
      expect(isValidFingerprintInput(ok)).toBe(true);
      expect(validateHardwareComponents([{ type: 'motherboard', value: ok }]).ok).toBe(true);
    }

    // C1-01 + C1-02: Bound PERPETUAL maxMachines=1 license
    const perpOnePol = ctx.policies.create({
      productId: prod.id,
      name: 'Perpetual One Seat',
      model: 'PERPETUAL',
      maxMachines: 1,
    });
    const { license: perpLic, plaintextKey: perpKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: perpOnePol.id,
    });
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: perpLic.id,
        fingerprint: 'real-machine-a-0011223344',
      }).code,
    ).toBe('VALID');

    // Placeholder fingerprint on already-bound license MUST fail Step 17 (FINGERPRINT_SCOPE_REQUIRED), NOT Step 18
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: perpKey,
        fingerprint: '0000000000000000',
      }).code,
    ).toBe('FINGERPRINT_SCOPE_REQUIRED');

    // Placeholder component MUST fail Step 0 (MALFORMED_REQUEST)
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: perpKey,
        fingerprint: 'real-machine-a-0011223344',
        components: [{ type: 'cpu_id', value: '0000000000000000' }],
      }).code,
    ).toBe('MALFORMED_REQUEST');

    // C1-02 Attack A: Omitting fingerprint on bound maxMachines=1 PERPETUAL license MUST fail FINGERPRINT_SCOPE_REQUIRED
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: perpKey,
      }).code,
    ).toBe('FINGERPRINT_SCOPE_REQUIRED');

    // C1-02 Attack A (SUBSCRIPTION maxMachines=1 & maxMachinesOverride=1)
    const subOnePol = ctx.policies.create({
      productId: prod.id,
      name: 'Subscription One Seat',
      model: 'SUBSCRIPTION',
      durationSeconds: 86_400,
      maxMachines: 1,
    });
    const { license: subOneLic, plaintextKey: subOneKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: subOnePol.id,
    });
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: subOneLic.id,
        fingerprint: 'sub-one-machine-001122',
      }).code,
    ).toBe('VALID');
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: subOneKey,
      }).code,
    ).toBe('FINGERPRINT_SCOPE_REQUIRED');

    const uncappedPol = ctx.policies.create({
      productId: prod.id,
      name: 'Uncapped Override',
      model: 'PERPETUAL',
      maxMachines: null,
    });
    const { license: overrideLic, plaintextKey: overrideKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: uncappedPol.id,
      maxMachinesOverride: 1,
    });
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: overrideLic.id,
        fingerprint: 'override-machine-001122',
      }).code,
    ).toBe('VALID');
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: overrideKey,
      }).code,
    ).toBe('FINGERPRINT_SCOPE_REQUIRED');

    // C1-02 Attack B: Multi-seat PERPETUAL (maxMachines=5) activated with conditions={env:'prod'}
    const condPol = ctx.policies.create({
      productId: prod.id,
      name: 'Conditioned Multi-Seat',
      model: 'PERPETUAL',
      maxMachines: 5,
    });
    const { license: condLic, plaintextKey: condKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: condPol.id,
    });
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: condLic.id,
        fingerprint: 'cond-machine-00112233',
        conditions: { env: 'prod' },
      }).code,
    ).toBe('VALID');

    // Omitting fingerprint MUST fail Step 17 instead of bypassing Step 19 conditions
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: condKey,
      }).code,
    ).toBe('FINGERPRINT_SCOPE_REQUIRED');
    // Matching fingerprint + matching condition passes; wrong condition fails Step 19
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: condKey,
        fingerprint: 'cond-machine-00112233',
        conditions: { env: 'prod' },
      }).code,
    ).toBe('VALID');
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: condKey,
        fingerprint: 'cond-machine-00112233',
        conditions: { env: 'staging' },
      }).code,
    ).toBe('CONDITION_MISMATCH');

    // Zero-regression: METERED at cap (no conditions) and SUBSCRIPTION 1/5 (no conditions) stay VALID without fingerprint
    const meteredPol = ctx.policies.create({
      productId: prod.id,
      name: 'Metered Capped',
      model: 'METERED',
      maxMachines: 1,
      maxUses: 100,
    });
    const { license: meteredLic, plaintextKey: meteredKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: meteredPol.id,
    });
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: meteredLic.id,
        fingerprint: 'metered-machine-001122',
      }).code,
    ).toBe('VALID');
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: meteredKey,
      }).code,
    ).toBe('VALID');

    const subMultiPol = ctx.policies.create({
      productId: prod.id,
      name: 'Subscription Five Seats',
      model: 'SUBSCRIPTION',
      durationSeconds: 86_400,
      maxMachines: 5,
    });
    const { license: subMultiLic, plaintextKey: subMultiKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: subMultiPol.id,
    });
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: subMultiLic.id,
        fingerprint: 'sub-multi-machine-0011',
      }).code,
    ).toBe('VALID');
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: subMultiKey,
      }).code,
    ).toBe('VALID');

    // C1-04: WebhookService.update rejects events: [] on outbound_event, allows on client_proxy & partial updates
    const { webhook: outboundWh } = ctx.webhooks.create({
      productId: prod.id,
      name: 'Outbound Hook',
      url: 'https://hooks.example.com/events',
      mode: 'outbound_event',
      events: ['license.created'],
    });
    expect(() => ctx.webhooks.update(outboundWh.id, { events: [] })).toThrow(CoreError);
    expect(ctx.webhooks.update(outboundWh.id, { name: 'Outbound Hook Renamed' }).events).toEqual([
      'license.created',
    ]);

    const { webhook: proxyWh } = ctx.webhooks.create({
      productId: prod.id,
      name: 'Proxy Hook',
      url: 'https://hooks.example.com/proxy',
      mode: 'client_proxy',
      events: [],
    });
    expect(ctx.webhooks.update(proxyWh.id, { events: [] }).events).toEqual([]);
  });
});
