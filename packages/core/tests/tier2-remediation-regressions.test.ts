import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { afterEach, describe, expect, it } from 'vitest';
import {
  CHALLENGE_NONCE_PREFIX,
  type CoreContext,
  CoreError,
  createCoreContext,
  isChallengeNonce,
  isForbiddenHardwarePlaceholder,
  isValidFingerprintInput,
  loadConfig,
  randomBase64Url,
} from '../src/index.js';

describe('Tier 2 Remediation Regressions (@sls/core)', () => {
  const contexts: CoreContext[] = [];
  const tempDirs: string[] = [];

  function makeCtx(withDiskVault = false): { ctx: CoreContext; vaultDir?: string } {
    const dir = withDiskVault ? fs.mkdtempSync(path.join(os.tmpdir(), 'sls-core-t2-')) : undefined;
    if (dir) tempDirs.push(dir);
    const vaultDir = dir ? path.join(dir, 'vault') : undefined;
    const cfg = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: ':memory:',
      ...(vaultDir ? { VAULT_DIR: vaultDir } : {}),
    });
    const ctx = createCoreContext(cfg, { sweepIntervalMs: 0 });
    contexts.push(ctx);
    return { ctx, vaultDir };
  }

  afterEach(async () => {
    for (const c of contexts.splice(0)) {
      await c.close();
    }
    for (const d of tempDirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('T2-F02-02: FROM_FIRST_ACTIVATION stays inactive & unset on pre-activation validate, then locks active + expiresAt on activate', () => {
    const { ctx } = makeCtx();
    const now0 = 1_900_000_000_000;
    const prod = ctx.products.create({ slug: 'ffa-app', name: 'FFA App', keyPrefix: 'FFA' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'FFA Sub',
      model: 'SUBSCRIPTION',
      durationSeconds: 3600,
      expirationBasis: 'FROM_FIRST_ACTIVATION',
      maxMachines: 2,
    });
    const { license, plaintextKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: now0,
    });
    expect(license.status).toBe('inactive');
    expect(license.expiresAt).toBeNull();

    // Pre-activation validate MUST leave status === 'inactive' and expiresAt === null
    const preVal = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      nowMs: now0 + 1000,
      skipRateLimit: true,
    });
    expect(preVal.valid).toBe(true);
    const afterPreVal = ctx.licenses.getById(license.id)!;
    expect(afterPreVal.status).toBe('inactive');
    expect(afterPreVal.expiresAt).toBeNull();

    // Direct applyLazyExpiryInTx with FROM_FIRST_VALIDATION must also keep status inactive
    const lazyRes = ctx.licenses.applyLazyExpiry(license.id, 'FROM_FIRST_VALIDATION', now0 + 2000);
    expect(lazyRes.status).toBe('inactive');
    expect(lazyRes.expiresAt).toBeNull();

    // First activation MUST flip status to 'active' and lock expiresAt
    const act = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'ffa-machine-hwid-0001',
      nowMs: now0 + 5000,
    });
    expect(act.valid).toBe(true);
    const afterAct = ctx.licenses.getById(license.id)!;
    expect(afterAct.status).toBe('active');
    expect(afterAct.expiresAt).not.toBeNull();
  });

  it('T2-F05-05: 2-step chl_ challenge nonces enforce single-use, 30s TTL expiry, anti-forgery, and Step 2 CLOCK_SKEW > Step 3 REPLAY_DETECTED precedence', () => {
    const { ctx } = makeCtx();
    const t0 = 1_900_000_000_000;
    const prod = ctx.products.create({ slug: 'chl-app', name: 'Chl App', keyPrefix: 'CHL' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Chl Perp',
      model: 'PERPETUAL',
    });
    const { plaintextKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: t0,
    });

    // Issued challenge starts with chl_
    const ch1 = ctx.nonceStore.issueChallenge('challenge', 30, t0);
    expect(ch1.nonce.startsWith(CHALLENGE_NONCE_PREFIX)).toBe(true);
    expect(isChallengeNonce(ch1.nonce)).toBe(true);
    expect(ch1.nonce.length).toBeGreaterThanOrEqual(32);

    // Step 2 CLOCK_SKEW wins over Step 3 REPLAY_DETECTED and does NOT burn the valid challenge
    const skewed = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      nonce: ch1.nonce,
      timestampMs: t0 - 600_000,
      nowMs: t0 + 1000,
      skipRateLimit: true,
    });
    expect(skewed.code).toBe('CLOCK_SKEW');

    // Same valid chl_ passed as BOTH nonce and challengeNonce consumes ONCE -> VALID
    const okBoth = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      nonce: ch1.nonce,
      challengeNonce: ch1.nonce,
      timestampMs: t0 + 2000,
      nowMs: t0 + 2000,
      skipRateLimit: true,
    });
    expect(okBoth.valid).toBe(true);

    // Replaying consumed ch1 via nonce or challengeNonce fails 409 REPLAY_DETECTED
    const replay = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      nonce: ch1.nonce,
      timestampMs: t0 + 3000,
      nowMs: t0 + 3000,
      skipRateLimit: true,
    });
    expect(replay.code).toBe('REPLAY_DETECTED');
    expect(replay.httpStatus).toBe(409);

    // Expired (>30s) challenge rejected via checkAndRecord / evaluate
    const chExp = ctx.nonceStore.issueChallenge('challenge', 30, t0);
    const expiredEval = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      nonce: chExp.nonce,
      timestampMs: t0 + 31_000,
      nowMs: t0 + 31_000,
      skipRateLimit: true,
    });
    expect(expiredEval.code).toBe('REPLAY_DETECTED');

    // Forged chl_... nonce never issued by server is rejected
    const forged = `${CHALLENGE_NONCE_PREFIX}${randomBase64Url(32)}`;
    expect(ctx.nonceStore.checkAndRecord('validate:chl-app', forged, 60_000, t0)).toBe(false);
  });

  it('T2-F08-03/04: FLOATING + fingerprint enforces HEARTBEAT_NOT_STARTED / HEARTBEAT_DEAD (with PER_INSTANCE scoping) while key-only validate stays VALID', () => {
    const { ctx } = makeCtx();
    const now0 = 1_900_000_000_000;
    const prod = ctx.products.create({ slug: 'flt-hb', name: 'Float HB', keyPrefix: 'FLHB' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Float Per Inst',
      model: 'FLOATING',
      maxMachines: 2,
      maxProcesses: 2,
      leasingStrategy: 'PER_INSTANCE',
      leaseTtlSeconds: 2,
      heartbeatIntervalSeconds: 1,
      cullStrategy: 'KEEP_DEAD',
      resurrectionStrategy: '1_MINUTE_REVIVE',
    });
    const { license, plaintextKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: now0,
    });

    // Key-only FLOATING validate without fingerprint remains VALID
    const keyOnly = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      nowMs: now0,
      skipRateLimit: true,
    });
    expect(keyOnly.valid).toBe(true);

    // FLOATING + fingerprint before activation -> 403 HEARTBEAT_NOT_STARTED (without requireHeartbeatActive flag!)
    const unstarted = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      fingerprint: 'floating-box-hwid-0001',
      nowMs: now0,
      skipRateLimit: true,
    });
    expect(unstarted.valid).toBe(false);
    expect(unstarted.code).toBe('HEARTBEAT_NOT_STARTED');
    expect(unstarted.httpStatus).toBe(403);

    // Activate two PER_INSTANCE processes on the same machine
    const act1 = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'floating-box-hwid-0001',
      instanceId: 'inst-1',
      nowMs: now0,
    });
    const act2 = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'floating-box-hwid-0001',
      instanceId: 'inst-2',
      nowMs: now0,
    });
    expect(act1.valid).toBe(true);
    expect(act2.valid).toBe(true);

    // Keep inst-2 alive while inst-1 expires past 2s TTL
    const hb2 = ctx.machinesAndLeases.heartbeat({
      leaseToken: act2.leaseToken!,
      nowMs: now0 + 1500,
    });
    expect(hb2.valid).toBe(true);

    // Validating inst-1 at now0 + 2500 MUST return 403 HEARTBEAT_DEAD (NOT masked by active inst-2!)
    const inst1Dead = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      fingerprint: 'floating-box-hwid-0001',
      instanceId: 'inst-1',
      nowMs: now0 + 2500,
      skipRateLimit: true,
    });
    expect(inst1Dead.valid).toBe(false);
    expect(inst1Dead.code).toBe('HEARTBEAT_DEAD');
    expect(inst1Dead.httpStatus).toBe(403);

    // Validating active inst-2 at now0 + 2500 MUST still return 200 VALID
    const inst2Alive = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      fingerprint: 'floating-box-hwid-0001',
      instanceId: 'inst-2',
      nowMs: now0 + 2500,
      skipRateLimit: true,
    });
    expect(inst2Alive.valid).toBe(true);
  });

  it('T2-F07-06 & T2-F08-05: Exhausted maxHwidResets throws 429 HWID_RESET_COOLDOWN and borrow > maxBorrowSeconds throws 400 VALIDATION_ERROR', () => {
    const { ctx } = makeCtx();
    const now0 = 1_900_000_000_000;
    const prod = ctx.products.create({ slug: 'hwid-bor', name: 'HWID Borrow', keyPrefix: 'HWBR' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Float Borrow',
      model: 'FLOATING',
      maxMachines: 2,
      allowBorrow: true,
      maxBorrowSeconds: 3600,
      maxHwidResets: 1,
      hwidResetCooldownHours: 0,
    });
    const { license } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: now0,
    });
    const act1 = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'borrow-machine-hwid-01',
      nowMs: now0,
    });
    expect(act1.valid).toBe(true);

    // Borrow exceeding maxBorrowSeconds (7200 > 3600) MUST reject with 400 VALIDATION_ERROR
    try {
      ctx.machinesAndLeases.borrow({
        leaseToken: act1.leaseToken!,
        durationSeconds: 7200,
        nowMs: now0 + 1000,
      });
      expect.unreachable('Expected borrow > maxBorrowSeconds to throw');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).httpStatus).toBe(400);
      expect((err as CoreError).code).toBe('VALIDATION_ERROR');
    }

    // 1st self-service deactivate succeeds (uses 1/1 reset quota)
    ctx.machinesAndLeases.deactivate({
      licenseId: license.id,
      machineId: act1.machine!.id,
      isSelfService: true,
      nowMs: now0 + 2000,
    });

    const act2 = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'borrow-machine-hwid-02',
      nowMs: now0 + 3000,
    });
    expect(act2.valid).toBe(true);

    // 2nd self-service deactivate with exhausted maxHwidResets MUST throw 429 HWID_RESET_COOLDOWN
    try {
      ctx.machinesAndLeases.deactivate({
        licenseId: license.id,
        machineId: act2.machine!.id,
        isSelfService: true,
        nowMs: now0 + 4000,
      });
      expect.unreachable('Expected exhausted maxHwidResets to throw 429 HWID_RESET_COOLDOWN');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).httpStatus).toBe(429);
      expect((err as CoreError).code).toBe('HWID_RESET_COOLDOWN');
    }
  });

  it('T2-F09-06: Saturated featureUsage returns 400 QUOTA_EXCEEDED while preserving Step 27 ENTITLEMENT_MISSING precedence', () => {
    const { ctx } = makeCtx();
    const now0 = 1_900_000_000_000;
    const prod = ctx.products.create({ slug: 'quota-ent', name: 'Quota Ent', keyPrefix: 'QENT' });
    const ent = ctx.entitlements.create(prod.id, { slug: 'credits', name: 'Credits' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Perp',
      model: 'PERPETUAL',
    });
    const { license, plaintextKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: now0,
    });
    ctx.licenses.setLicenseEntitlement(license.id, ent.id, { maxUses: 5 });

    // Consume all 5/5 units
    const use5 = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      requiredEntitlements: ['credits'],
      featureUsage: { credits: 5 },
      nowMs: now0,
      skipRateLimit: true,
    });
    expect(use5.valid).toBe(true);

    // Saturated entitlement WITH featureUsage -> 400 QUOTA_EXCEEDED
    const over1 = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      requiredEntitlements: ['credits'],
      featureUsage: { credits: 1 },
      nowMs: now0 + 1000,
      skipRateLimit: true,
    });
    expect(over1.valid).toBe(false);
    expect(over1.code).toBe('QUOTA_EXCEEDED');
    expect(over1.httpStatus).toBe(400);

    // Saturated entitlement + ANOTHER missing entitlement -> Step 27 403 ENTITLEMENT_MISSING wins!
    const missingOther = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      requiredEntitlements: ['credits', 'nonexistent'],
      featureUsage: { credits: 1 },
      nowMs: now0 + 1500,
      skipRateLimit: true,
    });
    expect(missingOther.code).toBe('ENTITLEMENT_MISSING');
    expect(missingOther.httpStatus).toBe(403);

    // Saturated entitlement WITHOUT featureUsage -> 403 ENTITLEMENT_MISSING
    const entOnly = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      requiredEntitlements: ['credits'],
      nowMs: now0 + 2000,
      skipRateLimit: true,
    });
    expect(entOnly.code).toBe('ENTITLEMENT_MISSING');
    expect(entOnly.httpStatus).toBe(403);
  });

  it('T2-F11-02: Vault FORBIDDEN_EXTENSIONS rejects .sh, .bash, .bat, .cmd, .ps1 with 0 orphan files on disk', async () => {
    const { ctx, vaultDir } = makeCtx(true);
    const prod = ctx.products.create({ slug: 'vault-sh', name: 'Vault SH', keyPrefix: 'VLSH' });

    for (const filename of ['payload.sh', 'init.bash', 'run.bat', 'cmd.cmd', 'exec.ps1']) {
      await expect(
        ctx.fileVault.uploadStream({
          productId: prod.id,
          fileid: `fid-${filename}`,
          filename,
          stream: Readable.from([Buffer.from('#!/bin/sh\necho hi\n')]),
        }),
      ).rejects.toMatchObject({ code: 'FILE_TYPE_FORBIDDEN', httpStatus: 400 });
    }

    const filesOnDisk = vaultDir && fs.existsSync(vaultDir) ? fs.readdirSync(vaultDir) : [];
    expect(filesOnDisk).toHaveLength(0);
  });

  it('Advisory #1 (F20-PARITY-01 symmetry): @sls/core rejects OEM DMI placeholder strings across case and separator variants', () => {
    const oemPlaceholders = [
      'System Product Name',
      'system product name',
      'System_Product_Name',
      'SYSTEM-PRODUCT-NAME',
      'System Manufacturer',
      'system_manufacturer',
      'Chassis Serial Number',
      'CHASSIS-SERIAL-NUMBER',
      'Board Serial Number',
      'Board.Serial.Number',
    ];
    for (const bad of oemPlaceholders) {
      expect(isForbiddenHardwarePlaceholder(bad)).toBe(true);
      expect(isValidFingerprintInput(bad)).toBe(false);
    }

    // Valid genuine hardware IDs continue to pass
    expect(isForbiddenHardwarePlaceholder('ASUS-PRIME-Z790-SN98421A')).toBe(false);
    expect(isValidFingerprintInput('ASUS-PRIME-Z790-SN98421A')).toBe(true);
  });
});
