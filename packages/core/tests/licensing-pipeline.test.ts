import crypto from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  type CoreContext,
  CoreError,
  createCoreContext,
  formatExternalValidationResponse,
  loadConfig,
  type RevocationEvent,
} from '../src/index.js';

describe('License lifecycle, lazy expiry, atomic usage, ValidationPipeline (0..29) & HotCache revocation', () => {
  let ctx: CoreContext;

  beforeEach(() => {
    const cfg = loadConfig({ NODE_ENV: 'test', DB_PATH: ':memory:' });
    ctx = createCoreContext(cfg, { sweepIntervalMs: 0 });
  });

  afterEach(async () => {
    await ctx.close();
  });

  it('enforces license state machine (irreversible revoke, suspend/reinstate, freeze/unfreeze, rotate, bulk, CRL)', () => {
    const prod = ctx.products.create({
      slug: 'app-pro',
      name: 'App Pro',
      keyPrefix: 'PRO',
    });
    const policy = ctx.policies.create({
      productId: prod.id,
      name: 'Annual Sub',
      model: 'SUBSCRIPTION',
      durationSeconds: 3600,
      expirationBasis: 'FROM_CREATION',
    });

    const baseNow = 1_800_000_000_000;
    const { license, plaintextKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: policy.id,
      nowMs: baseNow,
    });
    expect(license.expiresAt).toBe(new Date(baseNow + 3600_000).toISOString());

    // Suspend -> Reinstate
    const suspended = ctx.licenses.suspend(license.id, 'Billing hold', 'admin-1', baseNow + 1000);
    expect(suspended.status).toBe('suspended');
    const reinstated = ctx.licenses.reinstate(license.id, 'Paid', 'admin-1', baseNow + 2000);
    expect(reinstated.status).toBe('inactive');

    // Freeze at +1000s (2600s remaining) -> Unfreeze at +5000s -> expires at +7600s!
    const frozen = ctx.licenses.freeze(license.id, 'Vacation', 'admin-1', baseNow + 1_000_000);
    expect(frozen.status).toBe('frozen');
    expect(frozen.frozenRemainingSec).toBe(2600);
    const unfrozen = ctx.licenses.unfreeze(license.id, 'Back', 'admin-1', baseNow + 5_000_000);
    expect(unfrozen.status).toBe('active');
    expect(unfrozen.expiresAt).toBe(new Date(baseNow + 5_000_000 + 2_600_000).toISOString());

    // Rotate key synchronously evicts old key hash
    expect(ctx.licenses.lookupByKey(plaintextKey).bundle?.license.id).toBe(license.id);
    const { newPlaintextKey } = ctx.licenses.rotateKey(license.id, 'Key leaked', 'admin-1');
    expect(ctx.licenses.lookupByKey(plaintextKey).bundle).toBeUndefined();
    expect(ctx.licenses.lookupByKey(newPlaintextKey).bundle?.license.id).toBe(license.id);

    // Irreversible revoke + signed CRL
    const events: RevocationEvent[] = [];
    ctx.bus.on('LICENSE_REVOKED', (e) => events.push(e));
    const revoked = ctx.licenses.revoke(license.id, 'Fraud', 'admin-1');
    expect(revoked.status).toBe('revoked');
    expect(events).toHaveLength(1);
    expect(() => ctx.licenses.reinstate(license.id)).toThrow(CoreError);
    expect(() => ctx.licenses.extend(license.id, { addSeconds: 100 })).toThrow(CoreError);

    const crl = ctx.licenses.buildProductCrl(prod.slug);
    expect(crl.revokedLicenseIds).toContain(license.id);
    expect(crl.signature.length).toBeGreaterThan(40);

    // Bulk generation <= 1000 & CSV export; > 1000 rejected
    const bulk = ctx.licenses.createBulk({ productId: prod.id, policyId: policy.id, count: 5 });
    expect(bulk.items).toHaveLength(5);
    const csv = ctx.licenses.exportBulkToCsv(bulk.items);
    expect(csv.split('\n').filter(Boolean)).toHaveLength(6); // header + 5 rows
    expect(() =>
      ctx.licenses.createBulk({ productId: prod.id, policyId: policy.id, count: 1001 }),
    ).toThrow(CoreError);
  });

  it('supports all 5 lazy expiration_basis modes atomically', () => {
    const prod = ctx.products.create({ slug: 'lazy-app', name: 'Lazy App', keyPrefix: 'LAZ' });
    const now0 = 1_800_000_000_000;

    const bases = [
      'FROM_CREATION',
      'FROM_FIRST_VALIDATION',
      'FROM_FIRST_ACTIVATION',
      'FROM_FIRST_DOWNLOAD',
      'FROM_FIRST_USE',
    ] as const;

    for (const basis of bases) {
      const pol = ctx.policies.create({
        productId: prod.id,
        name: `Pol ${basis}`,
        model: 'SUBSCRIPTION',
        durationSeconds: 1000,
        expirationBasis: basis,
      });
      const { license } = ctx.licenses.create({
        productId: prod.id,
        policyId: pol.id,
        nowMs: now0,
      });

      if (basis === 'FROM_CREATION') {
        expect(license.expiresAt).toBe(new Date(now0 + 1_000_000).toISOString());
      } else {
        expect(license.expiresAt).toBeNull();
        const triggerMs = now0 + 50_000;
        const updated = ctx.licenses.applyLazyExpiry(license.id, basis, triggerMs);
        expect(updated.expiresAt).toBe(new Date(triggerMs + 1_000_000).toISOString());
        // Second call later must NOT shift expires_at
        const second = ctx.licenses.applyLazyExpiry(license.id, basis, triggerMs + 90_000);
        expect(second.expiresAt).toBe(updated.expiresAt);
      }
    }
  });

  it('enforces atomic usage & per-feature entitlement quotas with 0-deduct on overflow', () => {
    const prod = ctx.products.create({ slug: 'metered-app', name: 'Metered', keyPrefix: 'MTR' });
    const entA = ctx.entitlements.create(prod.id, { slug: 'feat.a', name: 'Feat A' });
    const entB = ctx.entitlements.create(prod.id, { slug: 'feat.b', name: 'Feat B' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Metered Policy',
      model: 'METERED',
      maxUses: 10,
      entitlementIds: [entA.id, entB.id],
    });
    const { license } = ctx.licenses.create({ productId: prod.id, policyId: pol.id });
    ctx.licenses.setLicenseEntitlement(license.id, entA.id, { maxUses: 5 });
    ctx.licenses.setLicenseEntitlement(license.id, entB.id, { maxUses: 2 });

    expect(ctx.licenses.adjustUsage(license.id, { action: 'increment', amount: 8 })).toMatchObject({
      ok: true,
      uses: 8,
      remaining: 2,
    });
    // Overflow by 5 -> 0 deducted (stays at 8)
    expect(ctx.licenses.adjustUsage(license.id, { action: 'increment', amount: 5 })).toMatchObject({
      ok: false,
      code: 'QUOTA_EXCEEDED',
      uses: 8,
      remaining: 2,
    });
    expect(ctx.licenses.getById(license.id)?.uses).toBe(8);

    // Feature batch overflow on feat.b -> 0 deducted from feat.a as well!
    const featFail = ctx.licenses.consumeFeatureUsage(license.id, { 'feat.a': 3, 'feat.b': 5 });
    expect(featFail).toEqual({ ok: false, code: 'QUOTA_EXCEEDED', failedSlug: 'feat.b' });
    const entsAfterFail = ctx.licenses.getEffectiveEntitlements(license.id, pol.id);
    expect(entsAfterFail.find((e) => e.slug === 'feat.a')?.uses).toBe(0);

    // Valid feature batch succeeds atomically
    expect(ctx.licenses.consumeFeatureUsage(license.id, { 'feat.a': 3, 'feat.b': 2 })).toEqual({
      ok: true,
      code: 'VALID',
    });
    const entsAfterOk = ctx.licenses.getEffectiveEntitlements(license.id, pol.id);
    expect(entsAfterOk.find((e) => e.slug === 'feat.a')?.uses).toBe(3);
    expect(entsAfterOk.find((e) => e.slug === 'feat.b')?.uses).toBe(2);
  });

  it('evaluates ordered 0..29 ValidationPipeline, STRICT 404 anti-enumeration collapse, and instant HotCache eviction', () => {
    const binHash = crypto.createHash('sha256').update('valid-binary').digest('hex');
    const prod = ctx.products.create({
      slug: 'strict-app',
      name: 'Strict App',
      keyPrefix: 'STR',
      minClientVersion: '2.0.0',
      blockedVersions: ['2.0.1'],
      allowedBinaryHashes: [binHash],
      enforceBinaryHash: true,
      enumerationProtection: 'STRICT',
    });
    const ent = ctx.entitlements.create(prod.id, { slug: 'pro.export', name: 'Export' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Strict Policy',
      model: 'SUBSCRIPTION',
      durationSeconds: 3600,
      expirationBasis: 'FROM_CREATION',
      maxUses: 5,
      entitlementIds: [ent.id],
    });

    const nowMs = 1_800_000_000_000;
    const { license, plaintextKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs,
    });

    // Step 0: MALFORMED_REQUEST
    expect(
      ctx.validationPipeline.evaluate({ productIdOrSlug: '', licenseKey: '' }).code,
    ).toBe('MALFORMED_REQUEST');

    // Step 2: CLOCK_SKEW
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: plaintextKey,
        timestampMs: nowMs - 999_999,
        nowMs,
      }).code,
    ).toBe('CLOCK_SKEW');

    // Step 3: REPLAY_DETECTED
    const nonce = 'nonce_0123456789abcdef';
    const rValid = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      clientVersion: '2.1.0',
      binarySha256: binHash,
      requiredEntitlements: ['pro.export'],
      nonce,
      timestampMs: nowMs,
      nowMs,
    });
    expect(rValid.valid).toBe(true);
    expect(rValid.code).toBe('VALID');

    // Replay same nonce -> REPLAY_DETECTED
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: plaintextKey,
        clientVersion: '2.1.0',
        binarySha256: binHash,
        nonce,
        timestampMs: nowMs,
        nowMs,
      }).code,
    ).toBe('REPLAY_DETECTED');

    // Step 5: Bad Crockford key format + STRICT 404 collapse
    const badFmt = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: 'STR-AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-ZZ',
      skipReplayCheck: true,
      nowMs,
    });
    expect(badFmt.code).toBe('KEY_FORMAT_INVALID');
    const strictFmt = formatExternalValidationResponse(badFmt, {
      mode: 'public',
      enumerationProtection: 'STRICT',
    });
    expect(strictFmt.httpStatus).toBe(404);
    expect(strictFmt.externalCode).toBe('INVALID_LICENSE');
    expect(strictFmt.internalCode).toBe('KEY_FORMAT_INVALID');

    const rpcFmt = formatExternalValidationResponse(badFmt, {
      mode: 'server_rpc',
      enumerationProtection: 'STRICT',
    });
    expect(rpcFmt.httpStatus).toBe(200);
    expect(rpcFmt.externalCode).toBe('KEY_FORMAT_INVALID');

    // Step 14: VERSION_OUTDATED (blocked version & old version)
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: plaintextKey,
        clientVersion: '1.9.9',
        binarySha256: binHash,
        nowMs,
      }).code,
    ).toBe('VERSION_OUTDATED');
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: plaintextKey,
        clientVersion: '2.0.1',
        binarySha256: binHash,
        nowMs,
      }).code,
    ).toBe('VERSION_OUTDATED');

    // Step 15: CHECKSUM_MISMATCH
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: plaintextKey,
        clientVersion: '2.1.0',
        binarySha256: '0'.repeat(64),
        nowMs,
      }).code,
    ).toBe('CHECKSUM_MISMATCH');

    // Step 27: ENTITLEMENT_MISSING (0 usage deducted!)
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: plaintextKey,
        clientVersion: '2.1.0',
        binarySha256: binHash,
        requiredEntitlements: ['nonexistent.ent'],
        incrementUsage: 2,
        nowMs,
      }).code,
    ).toBe('ENTITLEMENT_MISSING');
    expect(ctx.licenses.getById(license.id)?.uses).toBe(0);

    // Step 13 EXPIRED short-circuits BEFORE usage deduction
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: plaintextKey,
        clientVersion: '2.1.0',
        binarySha256: binHash,
        incrementUsage: 3,
        nowMs: nowMs + 7_200_000,
      }).code,
    ).toBe('EXPIRED');
    expect(ctx.licenses.getById(license.id)?.uses).toBe(0);

    // HotCache populated -> immediate revoke() synchronously evicts cache -> next validate returns REVOKED
    expect(ctx.hotCache.stats().licenses.size).toBeGreaterThan(0);
    ctx.licenses.revoke(license.id, 'Compromised', 'admin-1', nowMs);
    const afterRevoke = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      clientVersion: '2.1.0',
      binarySha256: binHash,
      nowMs,
    });
    expect(afterRevoke.code).toBe('REVOKED');
    expect(
      formatExternalValidationResponse(afterRevoke, {
        mode: 'public',
        enumerationProtection: 'STRICT',
      }),
    ).toMatchObject({ httpStatus: 404, externalCode: 'INVALID_LICENSE', internalCode: 'REVOKED' });

    // Step 4: Kill-switch preempts everything (even revoked/invalid keys)
    ctx.products.toggleKillSwitch(prod.id, true, 'Emergency maintenance', 'admin-1');
    expect(
      ctx.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: 'BAD-KEY',
        nowMs,
      }).code,
    ).toBe('KILL_SWITCH_ACTIVE');
  });
});
