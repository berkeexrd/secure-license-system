import { afterEach, describe, expect, it } from 'vitest';
import {
  canonicalizeJson,
  type CoreContext,
  createCoreContext,
  createOfflineCert,
  ed25519Verify,
  loadConfig,
  type OfflineCertPayload,
  verifyOfflineCert,
} from '../src/index.js';

describe('Tier 3 Remediation Regressions (@sls/core)', () => {
  const contexts: CoreContext[] = [];

  function makeCtx(): CoreContext {
    const cfg = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: ':memory:',
    });
    const ctx = createCoreContext(cfg, { sweepIntervalMs: 0 });
    contexts.push(ctx);
    return ctx;
  }

  afterEach(async () => {
    for (const c of contexts.splice(0)) {
      await c.close();
    }
  });

  it('C2 (T3-03): KEEP_DEAD counts dead leases against max_processes under PER_INSTANCE, excludes portal sessions, and allows self-reclaim & resurrection', () => {
    const ctx = makeCtx();
    const now0 = 1_900_000_000_000;
    const prod = ctx.products.create({ slug: 'keepdead-app', name: 'KeepDead App', keyPrefix: 'KDD' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Floating KeepDead PerInstance',
      model: 'FLOATING',
      maxMachines: 2,
      maxProcesses: 2,
      leasingStrategy: 'PER_INSTANCE',
      cullStrategy: 'KEEP_DEAD',
      resurrectionStrategy: '1_MINUTE_REVIVE',
      leaseTtlSeconds: 2,
      heartbeatIntervalSeconds: 1,
    });
    const { license, plaintextKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: now0,
    });

    const fp = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f60001';
    const act1 = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: fp,
      instanceId: 'inst-1',
      nowMs: now0,
    });
    expect(act1.valid).toBe(true);
    expect(act1.leaseToken).toBeTruthy();

    const act2 = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: fp,
      instanceId: 'inst-2',
      nowMs: now0 + 500,
    });
    expect(act2.valid).toBe(true);

    // Portal session MUST NOT count against max_processes
    ctx.db
      .prepare(
        `INSERT INTO leases (
          id, token_hash, license_id, machine_id, product_id, user_id, instance_id,
          session_type, last_seq, epoch_at_issue, is_borrowed, status,
          issued_at, expires_at, last_heartbeat_at
        ) VALUES ('portal-lease-1', 'portal-hash-1', ?, NULL, ?, NULL, NULL,
                  'portal', 0, 1, 0, 'active', ?, ?, ?)`,
      )
      .run(
        license.id,
        prod.id,
        new Date(now0).toISOString(),
        new Date(now0 + 60_000).toISOString(),
        new Date(now0).toISOString(),
      );

    // Keep inst-2 alive while inst-1 expires and is reaped to status='dead'
    const hb2 = ctx.machinesAndLeases.heartbeat({
      leaseToken: act2.leaseToken!,
      nowMs: now0 + 1800,
    });
    expect(hb2.valid).toBe(true);

    const tReap = now0 + 3000;
    ctx.machinesAndLeases.reapDeadLeases(tReap);
    const lease1Row = ctx.db
      .prepare('SELECT status FROM leases WHERE id = ?')
      .get(act1.lease!.id) as { status: string };
    expect(lease1Row.status).toBe('dead');

    // Distinct inst-3 MUST be blocked (1 active + 1 dead = 2 >= 2)
    const blocked3 = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: fp,
      instanceId: 'inst-3',
      nowMs: tReap + 100,
    });
    expect(blocked3.valid).toBe(false);
    expect(blocked3.code).toBe('TOO_MANY_PROCESSES');

    // ValidationPipeline checkActivationCapacity mirrors KEEP_DEAD PER_INSTANCE cap
    const pipeBlocked3 = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      fingerprint: fp,
      instanceId: 'inst-3',
      checkActivationCapacity: true,
      skipRateLimit: true,
      nowMs: tReap + 100,
    });
    expect(pipeBlocked3.valid).toBe(false);
    expect(pipeBlocked3.code).toBe('TOO_MANY_PROCESSES');

    // Resurrecting dead inst-1 via heartbeat succeeds (counts only other leases = 1 < 2)
    const revived1 = ctx.machinesAndLeases.heartbeat({
      leaseToken: act1.leaseToken!,
      nowMs: tReap + 200,
    });
    expect(revived1.valid).toBe(true);
    expect(revived1.resurrected).toBe(true);

    // Let inst-1 die again and verify self-reclaim via activate(instanceId: 'inst-1') succeeds
    const hb2Again = ctx.machinesAndLeases.heartbeat({
      leaseToken: act2.leaseToken!,
      nowMs: tReap + 2000,
    });
    expect(hb2Again.valid).toBe(true);
    const tReap2 = tReap + 3500;
    ctx.machinesAndLeases.reapDeadLeases(tReap2);
    const reclaim1 = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: fp,
      instanceId: 'inst-1',
      nowMs: tReap2 + 100,
    });
    expect(reclaim1.valid).toBe(true);
    expect(reclaim1.code).toBe('VALID');
  });

  it('C2 (R2-BLOCKING-1 & R2-BLOCKING-2): enforces NULL-safe KEEP_DEAD self-reclaim and dead-machine Step 22 across PER_INSTANCE & PER_MACHINE', () => {
    const ctx = makeCtx();
    const now0 = 1_900_000_000_000;
    const prod = ctx.products.create({ slug: 'keepdead-null-app', name: 'KeepDead Null App', keyPrefix: 'KDN' });

    // P1: PER_INSTANCE dead lease with instance_id = NULL MUST NOT be dropped when a named inst-2 activates
    const polPerInst = ctx.policies.create({
      productId: prod.id,
      name: 'KeepDead PerInstance Null',
      model: 'FLOATING',
      maxMachines: 5,
      maxProcesses: 2,
      leasingStrategy: 'PER_INSTANCE',
      cullStrategy: 'KEEP_DEAD',
      resurrectionStrategy: '1_MINUTE_REVIVE',
      leaseTtlSeconds: 2,
      heartbeatIntervalSeconds: 1,
    });
    const { license: lic1, plaintextKey: key1 } = ctx.licenses.create({
      productId: prod.id,
      policyId: polPerInst.id,
      nowMs: now0,
    });
    const fp1 = '1111111111111111111111111111111111111111111111111111111111111101';
    const actNull = ctx.machinesAndLeases.activate({
      licenseId: lic1.id,
      fingerprint: fp1,
      nowMs: now0,
    });
    expect(actNull.valid).toBe(true);
    const actNamed = ctx.machinesAndLeases.activate({
      licenseId: lic1.id,
      fingerprint: fp1,
      instanceId: 'inst-1',
      nowMs: now0 + 500,
    });
    expect(actNamed.valid).toBe(true);
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: actNamed.leaseToken!, nowMs: now0 + 1800 })
        .valid,
    ).toBe(true);
    ctx.machinesAndLeases.reapDeadLeases(now0 + 3000);

    const p1Pipe = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key1,
      fingerprint: fp1,
      instanceId: 'inst-2',
      checkActivationCapacity: true,
      skipRateLimit: true,
      nowMs: now0 + 3100,
    });
    expect(p1Pipe.valid).toBe(false);
    expect(p1Pipe.code).toBe('TOO_MANY_PROCESSES');

    const p1Act = ctx.machinesAndLeases.activate({
      licenseId: lic1.id,
      fingerprint: fp1,
      instanceId: 'inst-2',
      nowMs: now0 + 3100,
    });
    expect(p1Act.valid).toBe(false);
    expect(p1Act.code).toBe('TOO_MANY_PROCESSES');

    // Total occupying leases must still be strictly 2 (1 active inst-1 + 1 dead NULL)
    const p1Cnt = (
      ctx.db
        .prepare("SELECT COUNT(*) AS cnt FROM leases WHERE license_id = ? AND status IN ('active', 'dead')")
        .get(lic1.id) as { cnt: number }
    ).cnt;
    expect(p1Cnt).toBe(2);

    // Self-reclaiming the NULL instanceId lease on the same machine succeeds
    const p1SelfReclaim = ctx.machinesAndLeases.activate({
      licenseId: lic1.id,
      fingerprint: fp1,
      nowMs: now0 + 3200,
    });
    expect(p1SelfReclaim.valid).toBe(true);

    // P2: Dead machine under KEEP_DEAD + PER_INSTANCE MUST still enforce Step 22 TOO_MANY_PROCESSES in ValidationPipeline
    const { license: lic2, plaintextKey: key2 } = ctx.licenses.create({
      productId: prod.id,
      policyId: polPerInst.id,
      nowMs: now0,
    });
    const fp2 = '2222222222222222222222222222222222222222222222222222222222222202';
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: lic2.id,
        fingerprint: fp2,
        instanceId: 'inst-1',
        nowMs: now0,
      }).valid,
    ).toBe(true);
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: lic2.id,
        fingerprint: fp2,
        instanceId: 'inst-2',
        nowMs: now0,
      }).valid,
    ).toBe(true);
    ctx.machinesAndLeases.reapDeadLeases(now0 + 5000);

    const m2Status = ctx.db
      .prepare('SELECT status FROM machines WHERE license_id = ?')
      .get(lic2.id) as { status: string };
    expect(m2Status.status).toBe('dead');

    const p2PipeBlocked = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key2,
      fingerprint: fp2,
      instanceId: 'inst-3',
      checkActivationCapacity: true,
      skipRateLimit: true,
      nowMs: now0 + 5100,
    });
    expect(p2PipeBlocked.valid).toBe(false);
    expect(p2PipeBlocked.code).toBe('TOO_MANY_PROCESSES');

    const p2ActBlocked = ctx.machinesAndLeases.activate({
      licenseId: lic2.id,
      fingerprint: fp2,
      instanceId: 'inst-3',
      nowMs: now0 + 5100,
    });
    expect(p2ActBlocked.valid).toBe(false);
    expect(p2ActBlocked.code).toBe('TOO_MANY_PROCESSES');

    // Self-reclaiming dead inst-1 on the dead machine is allowed by both pipeline and activate
    const p2PipeSelf = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key2,
      fingerprint: fp2,
      instanceId: 'inst-1',
      checkActivationCapacity: true,
      skipRateLimit: true,
      nowMs: now0 + 5100,
    });
    expect(p2PipeSelf.valid).toBe(true);

    // P3: PER_MACHINE + KEEP_DEAD with a dead lease whose machine_id IS NULL MUST block re-activation
    const polPerMach = ctx.policies.create({
      productId: prod.id,
      name: 'KeepDead PerMachine Null',
      model: 'FLOATING',
      maxMachines: 5,
      maxProcesses: 1,
      leasingStrategy: 'PER_MACHINE',
      cullStrategy: 'KEEP_DEAD',
      resurrectionStrategy: '1_MINUTE_REVIVE',
      leaseTtlSeconds: 2,
      heartbeatIntervalSeconds: 1,
    });
    const { license: lic3, plaintextKey: key3 } = ctx.licenses.create({
      productId: prod.id,
      policyId: polPerMach.id,
      nowMs: now0,
    });
    const fp3 = '3333333333333333333333333333333333333333333333333333333333333303';
    const act3 = ctx.machinesAndLeases.activate({
      licenseId: lic3.id,
      fingerprint: fp3,
      nowMs: now0,
    });
    expect(act3.valid).toBe(true);
    ctx.machinesAndLeases.reapDeadLeases(now0 + 5000);
    // Detach machine_id on the dead lease (simulating orphaned dead lease with machine_id = NULL)
    ctx.db.prepare('UPDATE leases SET machine_id = NULL WHERE id = ?').run(act3.lease!.id);

    const p3PipeDead = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key3,
      fingerprint: fp3,
      checkActivationCapacity: true,
      skipRateLimit: true,
      nowMs: now0 + 5100,
    });
    expect(p3PipeDead.valid).toBe(false);
    expect(p3PipeDead.code).toBe('TOO_MANY_PROCESSES');

    const p3ActDead = ctx.machinesAndLeases.activate({
      licenseId: lic3.id,
      fingerprint: fp3,
      nowMs: now0 + 5100,
    });
    expect(p3ActDead.valid).toBe(false);
    expect(p3ActDead.code).toBe('TOO_MANY_PROCESSES');

    // Also test deactivated machine re-activating with machine_id = NULL dead lease occupying seat
    ctx.machinesAndLeases.deactivate({
      machineId: act3.machine!.id,
      isAdminOverride: true,
      reason: 'Admin deactivate for P3 null machine_id test',
      nowMs: now0 + 5200,
    });
    const p3ActDeact = ctx.machinesAndLeases.activate({
      licenseId: lic3.id,
      fingerprint: fp3,
      nowMs: now0 + 5300,
    });
    expect(p3ActDeact.valid).toBe(false);
    expect(p3ActDeact.code).toBe('TOO_MANY_PROCESSES');
  });

  it('C3 (T3-06, T3-14, T3-21): enqueues quota.exceeded, signing_key.rotated, signing_key.revoked, and machine.deactivated webhooks', () => {
    const ctx = makeCtx();
    const now0 = 1_900_000_000_000;
    const prod = ctx.products.create({ slug: 'wh-events-app', name: 'WH App', keyPrefix: 'WHE' });
    const ent = ctx.entitlements.create(prod.id, { slug: 'ai-calls', name: 'AI Calls' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Metered',
      model: 'METERED',
      maxMachines: 2,
      maxUses: 3,
      entitlementIds: [ent.id],
    });
    const { license, plaintextKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: now0,
    });
    ctx.licenses.setLicenseEntitlement(license.id, ent.id, { maxUses: 1 });

    // Create product-scoped webhook for quota.exceeded + machine.deactivated and global webhook for signing_key.*
    const prodHook = ctx.webhooks.create({
      productId: prod.id,
      name: 'Product Events',
      url: 'https://hooks.example.com/prod',
      mode: 'outbound_event',
      events: ['quota.exceeded', 'machine.deactivated'],
    });
    const globalHook = ctx.webhooks.create({
      productId: null,
      name: 'Global Key Events',
      url: 'https://hooks.example.com/global',
      mode: 'outbound_event',
      events: ['signing_key.rotated', 'signing_key.revoked'],
    });

    // 1. VALID consumption MUST NOT emit quota.exceeded
    const okVal = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      incrementUsage: 2,
      skipRateLimit: true,
      nowMs: now0,
    });
    expect(okVal.valid).toBe(true);
    expect(ctx.webhooks.listDeliveries(prodHook.webhook.id).items).toHaveLength(0);

    // 2. Metered overflow via validationPipeline MUST enqueue quota.exceeded
    const overVal = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      incrementUsage: 2,
      skipRateLimit: true,
      nowMs: now0 + 100,
    });
    expect(overVal.valid).toBe(false);
    expect(overVal.code).toBe('QUOTA_EXCEEDED');

    // 3. Feature usage overflow via validationPipeline MUST enqueue quota.exceeded
    const featOver = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      featureUsage: { 'ai-calls': 2 },
      skipRateLimit: true,
      nowMs: now0 + 200,
    });
    expect(featOver.valid).toBe(false);
    expect(featOver.code).toBe('QUOTA_EXCEEDED');

    // 4. Admin adjustUsage overflow MUST enqueue quota.exceeded
    const adjOver = ctx.licenses.adjustUsage(license.id, {
      action: 'increment',
      amount: 5,
      nowMs: now0 + 300,
    });
    expect(adjOver.ok).toBe(false);
    expect(adjOver.code).toBe('QUOTA_EXCEEDED');

    // 5. Machine deactivation MUST enqueue machine.deactivated once (not duplicated on idempotent repeat)
    const act = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'b1c2d3e4f5a6b1c2d3e4f5a6b1c2d3e4f5a6b1c2d3e4f5a6b1c2d3e4f5a60002',
      nowMs: now0 + 400,
    });
    expect(act.valid).toBe(true);
    const deact1 = ctx.machinesAndLeases.deactivate({
      machineId: act.machine!.id,
      isAdminOverride: true,
      reason: 'Admin reset',
      nowMs: now0 + 500,
    });
    expect(deact1.deactivated).toBe(true);
    const deact2 = ctx.machinesAndLeases.deactivate({
      machineId: act.machine!.id,
      isAdminOverride: true,
      reason: 'Duplicate reset',
      nowMs: now0 + 600,
    });
    expect(deact2.deactivated).toBe(false);

    const prodDeliveries = ctx.webhooks.listDeliveries(prodHook.webhook.id).items;
    expect(prodDeliveries.filter((d) => d.eventType === 'quota.exceeded')).toHaveLength(3);
    expect(prodDeliveries.filter((d) => d.eventType === 'machine.deactivated')).toHaveLength(1);

    // 6. Signing key rotation & revocation MUST enqueue global webhooks
    const rotated = ctx.signingKeys.rotate({ overlapSeconds: 3600 });
    ctx.signingKeys.revoke(rotated.kid, 'Test compromise');
    const globalDeliveries = ctx.webhooks.listDeliveries(globalHook.webhook.id).items;
    expect(globalDeliveries.filter((d) => d.eventType === 'signing_key.rotated')).toHaveLength(1);
    expect(globalDeliveries.filter((d) => d.eventType === 'signing_key.revoked')).toHaveLength(1);
  });

  it('C4 (T3-20): emits domain-matched PEM armor & ISO-8601 expires_at, rejects mismatched headers and invalid ISO timestamps fail-closed', () => {
    const ctx = makeCtx();
    const now0 = 1_900_000_000_000;
    const prod = ctx.products.create({ slug: 'off-app', name: 'Offline App', keyPrefix: 'OFF' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'NodeLocked Offline',
      model: 'NODE_LOCKED',
      durationSeconds: 86_400,
      expirationBasis: 'FROM_CREATION',
      allowOffline: true,
      allowBorrow: true,
      offlineCertTtlSeconds: 3600,
    });
    const { license, plaintextKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: now0,
    });
    const resolveKey = (kid: string) => ctx.signingKeys.getVerificationKey(kid);
    const fp = 'c1d2e3f4a5b6c1d2e3f4a5b6c1d2e3f4a5b6c1d2e3f4a5b6c1d2e3f4a5b60003';

    const domains: Array<{
      domain: 'license' | 'machine' | 'borrow' | 'refresh';
      header: string;
      needsFp: boolean;
    }> = [
      { domain: 'license', header: 'LICENSE CERTIFICATE', needsFp: false },
      { domain: 'machine', header: 'MACHINE CERTIFICATE', needsFp: true },
      { domain: 'borrow', header: 'BORROW CERTIFICATE', needsFp: true },
      { domain: 'refresh', header: 'REFRESH CERTIFICATE', needsFp: false },
    ];

    for (const entry of domains) {
      const generated = ctx.licenses.generateOfflineCert(license.id, {
        domain: entry.domain,
        alg: 'aes-256-gcm+ed25519',
        canonicalLicenseKey: plaintextKey,
        fingerprint: entry.needsFp ? fp : undefined,
        nowMs: now0,
      });
      expect(generated.pem.startsWith(`-----BEGIN ${entry.header}-----\n`)).toBe(true);
      expect(generated.pem.trimEnd().endsWith(`-----END ${entry.header}-----`)).toBe(true);
      expect(typeof generated.payload.expires_at).toBe('string');
      expect(Number.isFinite(Date.parse(generated.payload.expires_at as string))).toBe(true);

      const verified = verifyOfflineCert(generated.pem, resolveKey, {
        expectedDomain: entry.domain,
        canonicalLicenseKey: plaintextKey,
        fingerprint: entry.needsFp ? fp : undefined,
        nowMs: now0 + 1000,
      });
      expect(verified.valid).toBe(true);

      // Mismatched BEGIN/END header MUST be rejected fail-closed
      const mismatched = generated.pem.replace(
        `-----END ${entry.header}-----`,
        '-----END LICENSE FILE-----',
      );
      expect(
        verifyOfflineCert(mismatched, resolveKey, {
          expectedDomain: entry.domain,
          canonicalLicenseKey: plaintextKey,
          fingerprint: entry.needsFp ? fp : undefined,
          nowMs: now0 + 1000,
        }).reason,
      ).toBe('MALFORMED_PEM');
      // Re-armoring valid envelope inside another domain's PEM header MUST fail closed with DOMAIN_MISMATCH
      const swappedHeader =
        entry.domain === 'license' ? 'MACHINE CERTIFICATE' : 'LICENSE CERTIFICATE';
      const swappedPem = generated.pem
        .replace(`-----BEGIN ${entry.header}-----`, `-----BEGIN ${swappedHeader}-----`)
        .replace(`-----END ${entry.header}-----`, `-----END ${swappedHeader}-----`);
      expect(
        verifyOfflineCert(swappedPem, resolveKey, {
          expectedDomain: 'auto',
          canonicalLicenseKey: plaintextKey,
          fingerprint: entry.needsFp ? fp : undefined,
          nowMs: now0 + 1000,
        }),
      ).toMatchObject({ valid: false, reason: 'DOMAIN_MISMATCH' });
      expect(
        verifyOfflineCert(swappedPem, resolveKey, {
          expectedDomain: entry.domain,
          canonicalLicenseKey: plaintextKey,
          fingerprint: entry.needsFp ? fp : undefined,
          nowMs: now0 + 1000,
        }),
      ).toMatchObject({ valid: false, reason: 'DOMAIN_MISMATCH' });
    }

    // Strict ISO-8601 UTC Z-only + safe-integer + timestamp-field type fail-closed checks
    const activeKey = ctx.signingKeys.getActiveSigningKey();
    const basePayload: OfflineCertPayload = {
      schema: 1,
      type: 'license',
      issued_at: now0 - 1000,
      expires_at: new Date(now0 - 500).toISOString(),
      cert_ttl_expires_at: now0 + 60_000,
      revocation_epoch: 1,
      license_id: license.id,
      product_id: prod.id,
      policy_id: pol.id,
      license_type: 'NODE_LOCKED',
      entitlements: [],
      variables: {},
      machine_fingerprint: null,
      max_uses: null,
      nonce: 'n_iso_test_1',
    };
    const expiredIsoPem = createOfflineCert(basePayload, activeKey, { alg: 'base64+ed25519' });
    expect(verifyOfflineCert(expiredIsoPem, resolveKey, { nowMs: now0 }).reason).toBe(
      'LICENSE_EXPIRED',
    );

    const invalidExpiresValues: unknown[] = [
      'not-a-date',
      '',
      '2026-02-29T00:00:00Z',
      '12345',
      '2026-01-01T00:00:00+02:00',
      '2099-01-01T00:00:00+02:00',
      '2099-01-01T00:00:00-05:00',
      '2099-01-01T00:00:00+00:00',
      now0 + 60_000.5,
      -1000,
      true,
      {},
    ];
    for (const badVal of invalidExpiresValues) {
      const badPayload = JSON.parse(
        JSON.stringify({ ...basePayload, expires_at: badVal }),
      ) as OfflineCertPayload;
      const badPem = createOfflineCert(badPayload, activeKey, { alg: 'base64+ed25519' });
      expect(verifyOfflineCert(badPem, resolveKey, { nowMs: now0 }).reason).toBe(
        'MALFORMED_ENVELOPE',
      );
    }

    // Wrong-type / float / negative / missing issued_at, cert_ttl_expires_at, consumable_until MUST fail closed
    const badFieldCases: Array<Record<string, unknown>> = [
      { issued_at: '2020-01-01T00:00:00Z' },
      { issued_at: now0 - 100.5 },
      { issued_at: -1 },
      { issued_at: true },
      { issued_at: undefined },
      { cert_ttl_expires_at: '2020-01-01T00:00:00Z' },
      { cert_ttl_expires_at: now0 + 100.5 },
      { cert_ttl_expires_at: -1 },
      { cert_ttl_expires_at: false },
      { cert_ttl_expires_at: {} },
      { consumable_until: '2020-01-01T00:00:00Z' },
      { consumable_until: now0 + 100.5 },
      { consumable_until: -1 },
      { consumable_until: true },
      { consumable_until: {} },
    ];
    for (const override of badFieldCases) {
      const raw: Record<string, unknown> = {
        ...basePayload,
        expires_at: new Date(now0 + 60_000).toISOString(),
        ...override,
      };
      if (override.issued_at === undefined && 'issued_at' in override) {
        delete raw.issued_at;
      }
      const badPem = createOfflineCert(raw as unknown as OfflineCertPayload, activeKey, {
        alg: 'base64+ed25519',
      });
      expect(verifyOfflineCert(badPem, resolveKey, { nowMs: now0 })).toMatchObject({
        valid: false,
        reason: 'MALFORMED_ENVELOPE',
      });
    }
  });

  it('C6 (T3-30): signs audit checkpoints over canonical { up_to_sequence, head_hash } and verifies both new and legacy persisted checkpoints', () => {
    const ctx = makeCtx();
    ctx.auditLogs.append({
      actorType: 'system',
      actorId: 'test',
      action: 'system.test_event',
      resourceType: 'system',
      resourceId: 'sys-1',
      severity: 'low',
    });

    const cp = ctx.auditLogs.createCheckpoint();
    expect(cp).not.toBeNull();

    // External Ed25519 verification over canonical { up_to_sequence, head_hash }
    const pubKey = ctx.signingKeys.getVerificationKey(cp!.kid)!;
    const expectedBytes = Buffer.from(
      canonicalizeJson({
        up_to_sequence: cp!.upToSequence,
        head_hash: cp!.headHash,
      }),
      'utf8',
    );
    expect(ed25519Verify(expectedBytes, Buffer.from(cp!.signature, 'base64'), pubKey)).toBe(true);
    expect(ctx.auditLogs.verifyChain().valid).toBe(true);

    // Append another event and manually insert a legacy-format checkpoint ({ up_to_sequence, head_hash, kid, created_at })
    const entry2 = ctx.auditLogs.append({
      actorType: 'system',
      actorId: 'test',
      action: 'system.test_event_2',
      resourceType: 'system',
      resourceId: 'sys-2',
      severity: 'low',
    });
    const createdAt = new Date().toISOString();
    const activeKey = ctx.signingKeys.getActiveSigningKey();
    const legacyBytes = Buffer.from(
      canonicalizeJson({
        up_to_sequence: entry2.sequence,
        head_hash: entry2.entryHash,
        kid: activeKey.kid,
        created_at: createdAt,
      }),
      'utf8',
    );
    const legacySig = ctx.signingKeys.signBuffer(legacyBytes, activeKey.kid).signatureB64;
    ctx.db
      .prepare(
        `INSERT INTO audit_checkpoints (id, up_to_sequence, head_hash, kid, signature, created_at)
         VALUES ('legacy-cp-1', ?, ?, ?, ?, ?)`,
      )
      .run(entry2.sequence, entry2.entryHash, activeKey.kid, legacySig, createdAt);

    const verifyRes = ctx.auditLogs.verifyChain();
    expect(verifyRes.valid).toBe(true);
    expect(verifyRes.checkpointsVerified).toBe(2);
  });
});
