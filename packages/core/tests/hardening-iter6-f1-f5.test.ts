import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  type CoreContext,
  CoreError,
  createCoreContext,
  type EpochReader,
  HotCache,
  InProcessPubSubAdapter,
  loadConfig,
  type RevocationEvent,
} from '../src/index.js';

describe('Iteration 6 Precision Hardening Regression Suite (F1–F5)', () => {
  const tempDirs: string[] = [];
  const contexts: CoreContext[] = [];

  function makeTempDir(prefix = 'sls-iter6-'): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  function makeMemoryCtx(): CoreContext {
    const cfg = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: ':memory:',
    });
    const ctx = createCoreContext(cfg, { sweepIntervalMs: 0 });
    contexts.push(ctx);
    return ctx;
  }

  function makeClusterNodes(count: number): {
    nodes: CoreContext[];
    adapter: InProcessPubSubAdapter;
    dbPath: string;
  } {
    const dir = makeTempDir('sls-iter6-cluster-');
    const dbPath = path.join(dir, 'cluster.db');
    const vaultDir = path.join(dir, 'vault');
    const secrets = {
      MASTER_KEK: crypto.randomBytes(32).toString('hex'),
      KEY_PEPPER: crypto.randomBytes(32).toString('hex'),
      TOKEN_PEPPER: crypto.randomBytes(32).toString('hex'),
    };
    const adapter = new InProcessPubSubAdapter();
    const nodes: CoreContext[] = [];
    for (let i = 0; i < count; i++) {
      const cfg = loadConfig({
        NODE_ENV: 'test',
        DB_PATH: dbPath,
        VAULT_DIR: vaultDir,
        ...secrets,
      });
      const node = createCoreContext(cfg, {
        pubSubAdapter: adapter,
        sweepIntervalMs: 0,
        bootstrapSigningKey: i === 0,
      });
      contexts.push(node);
      nodes.push(node);
    }
    return { nodes, adapter, dbPath };
  }

  function expectCoreError(fn: () => unknown, code: string, httpStatus: number): CoreError {
    try {
      fn();
      expect.unreachable(`Expected CoreError(${code}, ${httpStatus}) to be thrown`);
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      const coreErr = err as CoreError;
      expect(coreErr.code).toBe(code);
      expect(coreErr.httpStatus).toBe(httpStatus);
      return coreErr;
    }
  }

  afterEach(async () => {
    for (const c of contexts.splice(0)) {
      await c.close();
    }
    for (const d of tempDirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('[F1] rejects invalid/revoked/released/dead/expired leaseTokens and enforces self-service kill-switch, license, and user status gates in deactivate() while preserving admin override and E1', async () => {
    const ctx = makeMemoryCtx();
    const t0 = 1_800_000_000_000;

    const prod = ctx.products.create({ slug: 'f1-deact', name: 'F1 Deact', keyPrefix: 'F1D' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Node Locked Self-Reset',
      model: 'NODE_LOCKED',
      maxMachines: 2,
      leaseTtlSeconds: 60,
      cullStrategy: 'DEACTIVATE_DEAD',
      resurrectionStrategy: '15_MINUTE_REVIVE',
      protected: false,
      maxHwidResets: 5,
      hwidResetCooldownHours: 24,
      gracePeriodSeconds: 30,
    });
    const polFloat = ctx.policies.create({
      productId: prod.id,
      name: 'Floating Unprotected',
      model: 'FLOATING',
      maxMachines: 2,
      leaseTtlSeconds: 60,
      cullStrategy: 'DEACTIVATE_DEAD',
      resurrectionStrategy: '15_MINUTE_REVIVE',
      protected: false,
      maxHwidResets: 5,
      hwidResetCooldownHours: 0,
    });

    const userA = await ctx.users.create({
      username: 'f1_user_a',
      email: 'f1_user_a@example.com',
      password: 'UserAPassword#2026!',
      role: 'user',
    });
    const userB = await ctx.users.create({
      username: 'f1_user_b',
      email: 'f1_user_b@example.com',
      password: 'UserBPassword#2026!',
      role: 'user',
    });

    // 1. Unknown / empty leaseToken -> 401 UNAUTHORIZED ('Invalid lease token')
    expectCoreError(
      () => ctx.machinesAndLeases.deactivate({ leaseToken: 'not-a-real-token', isSelfService: true, nowMs: t0 }),
      'UNAUTHORIZED',
      401,
    );
    expectCoreError(
      () => ctx.machinesAndLeases.deactivate({ leaseToken: '', isSelfService: true, nowMs: t0 }),
      'UNAUTHORIZED',
      401,
    );

    // 2. Revoked leaseToken after rotateKey() MUST fail 401 and leave legit fresh lease VALID & hwidResetsUsed === 0
    const { license: licRot } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      userId: userA.id,
      nowMs: t0,
    });
    const act1 = ctx.machinesAndLeases.activate({
      licenseId: licRot.id,
      fingerprint: 'F1-ROT-MACH-0001',
      userId: userA.id,
      nowMs: t0,
    });
    expect(act1.valid).toBe(true);
    ctx.licenses.rotateKey(licRot.id, 'Compromised key', 'admin-1', t0 + 1_000);
    const act2 = ctx.machinesAndLeases.activate({
      licenseId: licRot.id,
      fingerprint: 'F1-ROT-MACH-0001',
      userId: userA.id,
      nowMs: t0 + 2_000,
    });
    expect(act2.valid).toBe(true);

    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          leaseToken: act1.leaseToken!,
          isSelfService: true,
          nowMs: t0 + 3_000,
        }),
      'UNAUTHORIZED',
      401,
    );
    expect(ctx.licenses.getById(licRot.id)?.hwidResetsUsed).toBe(0);
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: act2.leaseToken!, nowMs: t0 + 4_000 }),
    ).toMatchObject({ valid: true, code: 'VALID' });

    // 3. Revoked leaseToken after kickLease() -> 401 UNAUTHORIZED
    const kickedAct = ctx.machinesAndLeases.activate({
      licenseId: licRot.id,
      fingerprint: 'F1-KICK-MACH-0002',
      userId: userA.id,
      nowMs: t0 + 5_000,
    });
    expect(kickedAct.valid).toBe(true);
    ctx.machinesAndLeases.kickLease(kickedAct.lease!.id, 'Admin kick', 'admin-1');
    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          leaseToken: kickedAct.leaseToken!,
          isSelfService: true,
          nowMs: t0 + 6_000,
        }),
      'UNAUTHORIZED',
      401,
    );

    // 4. Released leaseToken -> 401 UNAUTHORIZED (keeps fresh lease VALID)
    const { license: licRel } = ctx.licenses.create({
      productId: prod.id,
      policyId: polFloat.id,
      userId: userA.id,
      nowMs: t0,
    });
    const relAct1 = ctx.machinesAndLeases.activate({
      licenseId: licRel.id,
      fingerprint: 'F1-REL-MACH-0001',
      userId: userA.id,
      nowMs: t0,
    });
    expect(ctx.machinesAndLeases.releaseLease({ leaseToken: relAct1.leaseToken!, nowMs: t0 + 1_000 }).released).toBe(
      true,
    );
    const relAct2 = ctx.machinesAndLeases.activate({
      licenseId: licRel.id,
      fingerprint: 'F1-REL-MACH-0001',
      userId: userA.id,
      nowMs: t0 + 2_000,
    });
    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          leaseToken: relAct1.leaseToken!,
          isSelfService: true,
          nowMs: t0 + 3_000,
        }),
      'UNAUTHORIZED',
      401,
    );
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: relAct2.leaseToken!, nowMs: t0 + 4_000 }),
    ).toMatchObject({ valid: true, code: 'VALID' });

    // 5. Dead, naturally-expired active, and DB-expired leaseTokens -> 401 UNAUTHORIZED
    const { license: licDead } = ctx.licenses.create({
      productId: prod.id,
      policyId: polFloat.id,
      userId: userA.id,
      nowMs: t0,
    });
    const deadAct = ctx.machinesAndLeases.activate({
      licenseId: licDead.id,
      fingerprint: 'F1-DEAD-MACH-0001',
      userId: userA.id,
      nowMs: t0,
    });
    // Naturally expired (still status = 'active' in DB, expires_at <= nowMs)
    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          leaseToken: deadAct.leaseToken!,
          isSelfService: true,
          nowMs: t0 + 60_000,
        }),
      'UNAUTHORIZED',
      401,
    );
    // Reaped to 'dead'
    ctx.machinesAndLeases.reapDeadLeases(t0 + 65_000);
    expect(ctx.machinesAndLeases.getLeaseById(deadAct.lease!.id)?.status).toBe('dead');
    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          leaseToken: deadAct.leaseToken!,
          isSelfService: true,
          nowMs: t0 + 66_000,
        }),
      'UNAUTHORIZED',
      401,
    );
    // DB 'expired' status
    ctx.db.prepare("UPDATE leases SET status = 'expired' WHERE id = ?").run(deadAct.lease!.id);
    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          leaseToken: deadAct.leaseToken!,
          isSelfService: true,
          nowMs: t0 + 67_000,
        }),
      'UNAUTHORIZED',
      401,
    );

    // 6. Lease without machine_id -> 404 NOT_FOUND; cross-field mismatch (licenseId / machineId / fingerprint) -> 403 FORBIDDEN
    const portalRawToken = 'f1-portal-no-machine-token-00001';
    ctx.db
      .prepare(
        `INSERT INTO leases (
          id, token_hash, license_id, machine_id, product_id, user_id,
          session_type, last_seq, epoch_at_issue, is_borrowed, status,
          issued_at, expires_at, last_heartbeat_at
        ) VALUES (?, ?, ?, NULL, ?, ?, 'portal', 0, 1, 0, 'active', ?, ?, ?)`,
      )
      .run(
        crypto.randomUUID(),
        ctx.machinesAndLeases.hashLeaseToken(portalRawToken),
        licRel.id,
        prod.id,
        userA.id,
        new Date(t0).toISOString(),
        new Date(t0 + 3600_000).toISOString(),
        new Date(t0).toISOString(),
      );
    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          leaseToken: portalRawToken,
          isSelfService: true,
          nowMs: t0 + 1_000,
        }),
      'NOT_FOUND',
      404,
    );

    const activeMismatchAct = ctx.machinesAndLeases.activate({
      licenseId: licRel.id,
      fingerprint: 'F1-MISMATCH-ACTIVE-01',
      userId: userA.id,
      nowMs: t0 + 70_000,
    });
    expect(activeMismatchAct.valid).toBe(true);

    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          leaseToken: activeMismatchAct.leaseToken!,
          licenseId: licRot.id,
          isSelfService: true,
          nowMs: t0 + 75_000,
        }),
      'FORBIDDEN',
      403,
    );
    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          leaseToken: activeMismatchAct.leaseToken!,
          fingerprint: 'WRONG-FINGERPRINT-9999',
          isSelfService: true,
          nowMs: t0 + 75_000,
        }),
      'FORBIDDEN',
      403,
    );
    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          leaseToken: activeMismatchAct.leaseToken!,
          machineId: act2.machine!.id,
          isSelfService: true,
          nowMs: t0 + 75_000,
        }),
      'FORBIDDEN',
      403,
    );

    // 7. Self-service security gates (for BOTH leaseToken AND licenseId + fingerprint callers)
    const prodGate = ctx.products.create({ slug: 'f1-gates', name: 'F1 Gates', keyPrefix: 'F1G' });
    const polGate = ctx.policies.create({
      productId: prodGate.id,
      name: 'Gate Policy',
      model: 'NODE_LOCKED',
      maxMachines: 4,
      leaseTtlSeconds: 3600,
      protected: false,
      maxHwidResets: 10,
      hwidResetCooldownHours: 0,
      gracePeriodSeconds: 30,
    });
    const { license: licGate } = ctx.licenses.create({
      productId: prodGate.id,
      policyId: polGate.id,
      userId: userA.id,
      nowMs: t0,
    });
    const gateAct = ctx.machinesAndLeases.activate({
      licenseId: licGate.id,
      fingerprint: 'F1-GATE-MACH-0001',
      userId: userA.id,
      nowMs: t0,
    });
    expect(gateAct.valid).toBe(true);

    // 7a. Product kill-switch active -> 503 KILL_SWITCH_ACTIVE (for both fingerprint and active leaseToken)
    ctx.db
      .prepare("UPDATE products SET kill_switch_enabled = 1, kill_switch_message = 'Emergency stop' WHERE id = ?")
      .run(prodGate.id);
    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          leaseToken: gateAct.leaseToken!,
          isSelfService: true,
          nowMs: t0 + 1_000,
        }),
      'KILL_SWITCH_ACTIVE',
      503,
    );
    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          licenseId: licGate.id,
          fingerprint: 'F1-GATE-MACH-0001',
          isSelfService: true,
          nowMs: t0 + 1_000,
        }),
      'KILL_SWITCH_ACTIVE',
      503,
    );
    ctx.db.prepare('UPDATE products SET kill_switch_enabled = 0, kill_switch_message = NULL WHERE id = ?').run(prodGate.id);

    // 7b. Invalid license statuses -> 403 FORBIDDEN (both leaseToken and licenseId + fingerprint)
    for (const badStatus of ['revoked', 'banned', 'suspended', 'frozen', 'expired'] as const) {
      ctx.db.prepare('UPDATE licenses SET status = ? WHERE id = ?').run(badStatus, licGate.id);
      expectCoreError(
        () =>
          ctx.machinesAndLeases.deactivate({
            leaseToken: gateAct.leaseToken!,
            isSelfService: true,
            nowMs: t0 + 1_000,
          }),
        'FORBIDDEN',
        403,
      );
      expectCoreError(
        () =>
          ctx.machinesAndLeases.deactivate({
            licenseId: licGate.id,
            fingerprint: 'F1-GATE-MACH-0001',
            isSelfService: true,
            nowMs: t0 + 1_000,
          }),
        'FORBIDDEN',
        403,
      );
    }
    ctx.db.prepare("UPDATE licenses SET status = 'active' WHERE id = ?").run(licGate.id);

    // 7c. Future starts_at and expired past grace_period_seconds -> 403 FORBIDDEN
    ctx.db
      .prepare('UPDATE licenses SET starts_at = ? WHERE id = ?')
      .run(new Date(t0 + 10_000).toISOString(), licGate.id);
    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          licenseId: licGate.id,
          fingerprint: 'F1-GATE-MACH-0001',
          isSelfService: true,
          nowMs: t0 + 1_000,
        }),
      'FORBIDDEN',
      403,
    );
    ctx.db
      .prepare('UPDATE licenses SET starts_at = NULL, expires_at = ? WHERE id = ?')
      .run(new Date(t0 + 10_000).toISOString(), licGate.id);
    // Past grace (expiresAt + 30s <= nowMs)
    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          leaseToken: gateAct.leaseToken!,
          isSelfService: true,
          nowMs: t0 + 40_000,
        }),
      'FORBIDDEN',
      403,
    );
    ctx.db.prepare('UPDATE licenses SET expires_at = NULL WHERE id = ?').run(licGate.id);

    // 7d. Banned / suspended license owner user -> 403 FORBIDDEN
    for (const badUserStatus of ['banned', 'suspended'] as const) {
      ctx.db.prepare('UPDATE users SET status = ? WHERE id = ?').run(badUserStatus, userA.id);
      expectCoreError(
        () =>
          ctx.machinesAndLeases.deactivate({
            leaseToken: gateAct.leaseToken!,
            isSelfService: true,
            nowMs: t0 + 2_000,
          }),
        'FORBIDDEN',
        403,
      );
      expectCoreError(
        () =>
          ctx.machinesAndLeases.deactivate({
            licenseId: licGate.id,
            fingerprint: 'F1-GATE-MACH-0001',
            isSelfService: true,
            nowMs: t0 + 2_000,
          }),
        'FORBIDDEN',
        403,
      );
    }
    ctx.db.prepare("UPDATE users SET status = 'active' WHERE id = ?").run(userA.id);

    // 7e. Distinct lease.user_id vs license.userId after transfer(clearMachines: false): banning EITHER blocks self-service deactivate!
    ctx.licenses.transfer(licGate.id, {
      newUserId: userB.id,
      clearMachines: false,
      nowMs: t0 + 2_500,
    });
    // lease.user_id is userA, license.userId is userB; ban userA directly in DB while lease remains active
    ctx.db.prepare("UPDATE users SET status = 'banned' WHERE id = ?").run(userA.id);
    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          leaseToken: gateAct.leaseToken!,
          isSelfService: true,
          nowMs: t0 + 3_000,
        }),
      'FORBIDDEN',
      403,
    );
    ctx.db.prepare("UPDATE users SET status = 'active' WHERE id = ?").run(userA.id);
    ctx.db.prepare("UPDATE users SET status = 'suspended' WHERE id = ?").run(userB.id);
    expectCoreError(
      () =>
        ctx.machinesAndLeases.deactivate({
          leaseToken: gateAct.leaseToken!,
          isSelfService: true,
          nowMs: t0 + 3_500,
        }),
      'FORBIDDEN',
      403,
    );
    ctx.db.prepare("UPDATE users SET status = 'active' WHERE id = ?").run(userB.id);

    // 8. Valid active leaseToken self-service deactivate succeeds cleanly when all gates pass!
    const okSelf = ctx.machinesAndLeases.deactivate({
      leaseToken: gateAct.leaseToken!,
      isSelfService: true,
      nowMs: t0 + 4_000,
    });
    expect(okSelf).toEqual({
      deactivated: true,
      machineId: gateAct.machine!.id,
      revokedLeases: 1,
    });

    // 9. Admin override STILL succeeds on killed product + banned license + banned user AND preserves E1 DEACTIVATE_DEAD lingering-lease revocation!
    const admAct = ctx.machinesAndLeases.activate({
      licenseId: licGate.id,
      fingerprint: 'F1-ADMIN-OVR-0001',
      userId: userB.id,
      nowMs: t0 + 5_000,
    });
    expect(admAct.valid).toBe(true);
    ctx.products.toggleKillSwitch(prodGate.id, true, 'Emergency halt', 'admin-1');
    ctx.licenses.ban(licGate.id, 'Fraud', 'admin-1', t0 + 6_000);
    ctx.users.ban(userB.id, 'Fraud user', 'admin-1');

    const admRes = ctx.machinesAndLeases.deactivate({
      machineId: admAct.machine!.id,
      isAdminOverride: true,
      reason: 'Admin incident cleanup',
      actorId: 'admin-1',
      nowMs: t0 + 7_000,
    });
    expect(admRes.deactivated).toBe(true);
    expect(admRes.machineId).toBe(admAct.machine!.id);

    // Preserve E1: already-deactivated machine under DEACTIVATE_DEAD revokes lingering dead lease via admin override without burning hwid_resets_used
    const { license: licE1 } = ctx.licenses.create({
      productId: prod.id,
      policyId: polFloat.id,
      nowMs: t0,
    });
    const actE1 = ctx.machinesAndLeases.activate({
      licenseId: licE1.id,
      fingerprint: 'F1-E1-PRESERVE-0001',
      nowMs: t0,
    });
    ctx.machinesAndLeases.reapDeadLeases(t0 + 70_000);
    const e1Deact = ctx.machinesAndLeases.deactivate({
      machineId: actE1.machine!.id,
      isAdminOverride: true,
      reason: 'Stolen reaped device',
      actorId: 'admin-1',
      nowMs: t0 + 75_000,
    });
    expect(e1Deact).toEqual({
      deactivated: false,
      machineId: actE1.machine!.id,
      revokedLeases: 1,
    });
    expect(ctx.licenses.getById(licE1.id)?.hwidResetsUsed).toBe(0);
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: actE1.leaseToken!, nowMs: t0 + 80_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });
  });

  it('[F2] anchors dead_at strictly at min(expires_at, now) across heartbeat(), reapDeadLeases(), and inline reaps, blocking double-heartbeat and late-reaper resurrection bypasses', () => {
    const ctx = makeMemoryCtx();
    const t0 = 1_800_000_000_000;
    const thirtyDaysMs = 30 * 86_400_000;

    const prod = ctx.products.create({ slug: 'f2-dead-anchor', name: 'F2 Anchor', keyPrefix: 'F2A' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: '1 Min Revive',
      model: 'FLOATING',
      maxMachines: 2,
      leaseTtlSeconds: 60,
      cullStrategy: 'DEACTIVATE_DEAD',
      resurrectionStrategy: '1_MINUTE_REVIVE',
    });

    // 1. 30-day-expired lease fails HEARTBEAT_DEAD on 1st, 2nd (+1ms), and 3rd (+2ms) heartbeat; dead_at === expires_at
    const { license: lic1 } = ctx.licenses.create({ productId: prod.id, policyId: pol.id, nowMs: t0 });
    const act1 = ctx.machinesAndLeases.activate({
      licenseId: lic1.id,
      fingerprint: 'F2-DOUBLE-HB-0001',
      nowMs: t0,
    });
    expect(act1.valid).toBe(true);
    const expectedExpiresAt = act1.lease!.expiresAt;

    const hb1 = ctx.machinesAndLeases.heartbeat({
      leaseToken: act1.leaseToken!,
      nowMs: t0 + thirtyDaysMs,
    });
    expect(hb1).toMatchObject({ valid: false, code: 'HEARTBEAT_DEAD' });
    const leaseAfterHb1 = ctx.machinesAndLeases.getLeaseById(act1.lease!.id)!;
    expect(leaseAfterHb1.status).toBe('dead');
    expect(leaseAfterHb1.deadAt).toBe(expectedExpiresAt);

    const hb2 = ctx.machinesAndLeases.heartbeat({
      leaseToken: act1.leaseToken!,
      nowMs: t0 + thirtyDaysMs + 1,
    });
    expect(hb2).toMatchObject({ valid: false, code: 'HEARTBEAT_DEAD' });

    const hb3 = ctx.machinesAndLeases.heartbeat({
      leaseToken: act1.leaseToken!,
      nowMs: t0 + thirtyDaysMs + 2,
    });
    expect(hb3).toMatchObject({ valid: false, code: 'HEARTBEAT_DEAD' });

    // 2. Late reapDeadLeases() run 30 days after expiry anchors dead_at === expires_at and NEVER grants a fresh resurrection window
    const { license: lic2 } = ctx.licenses.create({ productId: prod.id, policyId: pol.id, nowMs: t0 });
    const act2 = ctx.machinesAndLeases.activate({
      licenseId: lic2.id,
      fingerprint: 'F2-LATE-REAP-0002',
      nowMs: t0,
    });
    const reapRes = ctx.machinesAndLeases.reapDeadLeases(t0 + thirtyDaysMs);
    expect(reapRes.reapedLeases).toBe(1);
    const lease2AfterReap = ctx.machinesAndLeases.getLeaseById(act2.lease!.id)!;
    expect(lease2AfterReap.status).toBe('dead');
    expect(lease2AfterReap.deadAt).toBe(act2.lease!.expiresAt);

    expect(
      ctx.machinesAndLeases.heartbeat({
        leaseToken: act2.leaseToken!,
        nowMs: t0 + thirtyDaysMs + 1,
      }),
    ).toMatchObject({ valid: false, code: 'HEARTBEAT_DEAD' });

    // 3. Inline reap during another machine's activate() 30 days later also anchors dead_at === expires_at
    const { license: lic3 } = ctx.licenses.create({ productId: prod.id, policyId: pol.id, nowMs: t0 });
    const act3a = ctx.machinesAndLeases.activate({
      licenseId: lic3.id,
      fingerprint: 'F2-INLINE-REAP-3A',
      nowMs: t0,
    });
    const act3b = ctx.machinesAndLeases.activate({
      licenseId: lic3.id,
      fingerprint: 'F2-INLINE-REAP-3B',
      nowMs: t0 + thirtyDaysMs,
    });
    expect(act3b.valid).toBe(true);
    expect(ctx.machinesAndLeases.getLeaseById(act3a.lease!.id)?.deadAt).toBe(act3a.lease!.expiresAt);
    expect(
      ctx.machinesAndLeases.heartbeat({
        leaseToken: act3a.leaseToken!,
        nowMs: t0 + thirtyDaysMs + 1,
      }),
    ).toMatchObject({ valid: false, code: 'HEARTBEAT_DEAD' });

    // 4. Even if DB already had a polluted dead_at > expires_at, heartbeat() clamps deadSinceMs <= expires_at and re-anchors dead_at
    ctx.db
      .prepare('UPDATE leases SET dead_at = ? WHERE id = ?')
      .run(new Date(t0 + thirtyDaysMs).toISOString(), act1.lease!.id);
    expect(
      ctx.machinesAndLeases.heartbeat({
        leaseToken: act1.leaseToken!,
        nowMs: t0 + thirtyDaysMs + 5,
      }),
    ).toMatchObject({ valid: false, code: 'HEARTBEAT_DEAD' });
    expect(ctx.machinesAndLeases.getLeaseById(act1.lease!.id)?.deadAt).toBe(expectedExpiresAt);

    // 5. Genuine within-window (< 60s past expires_at) dead lease STILL resurrects cleanly!
    const { license: licValid } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: t0,
    });
    const actValid = ctx.machinesAndLeases.activate({
      licenseId: licValid.id,
      fingerprint: 'F2-GENUINE-REVIVE-01',
      nowMs: t0,
    });
    ctx.machinesAndLeases.reapDeadLeases(t0 + 75_000);
    expect(ctx.machinesAndLeases.getLeaseById(actValid.lease!.id)?.deadAt).toBe(
      actValid.lease!.expiresAt,
    );
    // expires_at = t0 + 60_000, window = 60_000 -> t0 + 100_000 is 40s past expiry (within 60s window!)
    const revived = ctx.machinesAndLeases.heartbeat({
      leaseToken: actValid.leaseToken!,
      nowMs: t0 + 100_000,
    });
    expect(revived).toMatchObject({ valid: true, code: 'VALID', resurrected: true });
    expect(revived.lease?.status).toBe('active');
    expect(revived.lease?.deadAt).toBeNull();
  });

  it('[F3] eliminates permanent floating seat leak under DEACTIVATE_DEAD after late heartbeat(), sweeps stranded active machines in reapers, and propagates LICENSE_UPDATED across cluster nodes', async () => {
    const { nodes } = makeClusterNodes(2);
    const [n1, n2] = nodes;
    await n1.bus.start();
    await n2.bus.start();

    const t0 = 1_800_000_000_000;
    const prod = n2.products.create({ slug: 'f3-seat-leak', name: 'F3 Seat Leak', keyPrefix: 'F3S' });
    const polFloatDeact = n2.policies.create({
      productId: prod.id,
      name: 'Floating 1-Seat Deactivate Dead',
      model: 'FLOATING',
      maxMachines: 1,
      leaseTtlSeconds: 60,
      cullStrategy: 'DEACTIVATE_DEAD',
      resurrectionStrategy: 'NO_REVIVE',
      protected: true,
    });
    const polFloatKeep = n2.policies.create({
      productId: prod.id,
      name: 'Floating 1-Seat Keep Dead',
      model: 'FLOATING',
      maxMachines: 1,
      leaseTtlSeconds: 60,
      cullStrategy: 'KEEP_DEAD',
      resurrectionStrategy: 'NO_REVIVE',
      protected: true,
    });
    const polPerInst = n2.policies.create({
      productId: prod.id,
      name: 'Per Instance Multi Lease',
      model: 'FLOATING',
      maxMachines: 1,
      maxProcesses: 2,
      leaseTtlSeconds: 60,
      leasingStrategy: 'PER_INSTANCE',
      cullStrategy: 'DEACTIVATE_DEAD',
      resurrectionStrategy: 'NO_REVIVE',
    });

    // 1. Late heartbeat() under DEACTIVATE_DEAD + NO_REVIVE immediately deactivates M1 & broadcasts LICENSE_UPDATED to Node 1
    const { license: lic1, plaintextKey: key1 } = n2.licenses.create({
      productId: prod.id,
      policyId: polFloatDeact.id,
      nowMs: t0,
    });
    const actM1 = n2.machinesAndLeases.activate({
      licenseId: lic1.id,
      fingerprint: 'F3-SEAT-LEAK-M1-001',
      nowMs: t0,
    });
    expect(actM1.valid).toBe(true);

    // Warm Node 1 HotCache & epoch mirror (first validate stamps first_validated_at; second populates HotCache)
    expect(
      n1.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: key1,
        fingerprint: 'F3-SEAT-LEAK-M1-001',
        skipRateLimit: true,
        nowMs: t0 + 1_000,
      }).valid,
    ).toBe(true);
    expect(
      n1.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: key1,
        fingerprint: 'F3-SEAT-LEAK-M1-001',
        skipRateLimit: true,
        nowMs: t0 + 2_000,
      }).valid,
    ).toBe(true);
    expect(n1.hotCache.stats().licenses.size).toBe(1);
    const n1Events: RevocationEvent[] = [];
    n1.bus.on('LICENSE_UPDATED', (e) => n1Events.push(e));
    const epochBeforeLateHb = n1.epochs.get(`license:${lic1.id}`);

    const lateHb = n2.machinesAndLeases.heartbeat({
      leaseToken: actM1.leaseToken!,
      nowMs: t0 + 120_000,
    });
    expect(lateHb).toMatchObject({ valid: false, code: 'HEARTBEAT_DEAD' });

    const m1Row = n2.db.prepare('SELECT status, deactivated_at FROM machines WHERE id = ?').get(
      actM1.machine!.id,
    ) as { status: string; deactivated_at: string | null };
    expect(m1Row.status).toBe('deactivated');
    expect(m1Row.deactivated_at).not.toBeNull();
    expect(n1Events.some((e) => e.type === 'LICENSE_UPDATED' && e.licenseId === lic1.id)).toBe(true);
    expect(n1.epochs.get(`license:${lic1.id}`)).toBeGreaterThan(epochBeforeLateHb);
    expect(n1.hotCache.stats().licenses.size).toBe(0);

    // M2 immediately claims the floating seat!
    const actM2 = n2.machinesAndLeases.activate({
      licenseId: lic1.id,
      fingerprint: 'F3-SEAT-LEAK-M2-002',
      nowMs: t0 + 121_000,
    });
    expect(actM2).toMatchObject({ valid: true, code: 'VALID' });

    // 2. Late heartbeat() under KEEP_DEAD transitions M1 to 'dead' (reserving seat against M2)
    const { license: licKeep } = n2.licenses.create({
      productId: prod.id,
      policyId: polFloatKeep.id,
      nowMs: t0,
    });
    const actKeepM1 = n2.machinesAndLeases.activate({
      licenseId: licKeep.id,
      fingerprint: 'F3-KEEP-DEAD-M1-001',
      nowMs: t0,
    });
    expect(
      n2.machinesAndLeases.heartbeat({ leaseToken: actKeepM1.leaseToken!, nowMs: t0 + 120_000 }),
    ).toMatchObject({ valid: false, code: 'HEARTBEAT_DEAD' });
    const keepM1Row = n2.db
      .prepare('SELECT status FROM machines WHERE id = ?')
      .get(actKeepM1.machine!.id) as { status: string };
    expect(keepM1Row.status).toBe('dead');
    expect(
      n2.machinesAndLeases.activate({
        licenseId: licKeep.id,
        fingerprint: 'F3-KEEP-DEAD-M2-002',
        nowMs: t0 + 121_000,
      }),
    ).toMatchObject({ valid: false, code: 'TOO_MANY_MACHINES' });

    // 3. Stranded 'active' machine with 0 active leases and 1 'dead' lease -> swept cleanly by BOTH reapDeadLeases() AND inline activate()!
    const { license: licStrandReap } = n2.licenses.create({
      productId: prod.id,
      policyId: polFloatDeact.id,
      nowMs: t0,
    });
    const actSR = n2.machinesAndLeases.activate({
      licenseId: licStrandReap.id,
      fingerprint: 'F3-STRAND-REAP-001',
      nowMs: t0,
    });
    // Manually strand machine as 'active' with only a 'dead' lease
    n2.db
      .prepare("UPDATE leases SET status = 'dead', dead_at = expires_at WHERE id = ?")
      .run(actSR.lease!.id);
    const epochBeforeReap = n1.epochs.get(`license:${licStrandReap.id}`);
    const sweepRes = n2.machinesAndLeases.reapDeadLeases(t0 + 130_000);
    expect(sweepRes.deactivatedMachines).toBe(1);
    expect(
      (n2.db.prepare('SELECT status FROM machines WHERE id = ?').get(actSR.machine!.id) as { status: string })
        .status,
    ).toBe('deactivated');
    expect(n1.epochs.get(`license:${licStrandReap.id}`)).toBeGreaterThan(epochBeforeReap);

    // Stranded 'active' machine reclaimed directly by M2's activate() inline reaper (without calling reapDeadLeases first!)
    const { license: licStrandAct } = n2.licenses.create({
      productId: prod.id,
      policyId: polFloatDeact.id,
      nowMs: t0,
    });
    const actSA1 = n2.machinesAndLeases.activate({
      licenseId: licStrandAct.id,
      fingerprint: 'F3-STRAND-ACT-M1-1',
      nowMs: t0,
    });
    n2.db.prepare("UPDATE leases SET status = 'expired' WHERE id = ?").run(actSA1.lease!.id);
    const actSA2 = n2.machinesAndLeases.activate({
      licenseId: licStrandAct.id,
      fingerprint: 'F3-STRAND-ACT-M2-2',
      nowMs: t0 + 130_000,
    });
    expect(actSA2).toMatchObject({ valid: true, code: 'VALID' });
    expect(
      (n2.db.prepare('SELECT status FROM machines WHERE id = ?').get(actSA1.machine!.id) as { status: string })
        .status,
    ).toBe('deactivated');

    // 4. Safety: freshly activated machine with active lease, multi-instance machine with 1 remaining active lease, and NODE_LOCKED machine with only 'released' lease are NEVER mistakenly reaped!
    const { license: licMulti } = n2.licenses.create({
      productId: prod.id,
      policyId: polPerInst.id,
      nowMs: t0,
    });
    const inst1 = n2.machinesAndLeases.activate({
      licenseId: licMulti.id,
      fingerprint: 'F3-MULTI-INST-001',
      instanceId: 'inst-1',
      nowMs: t0,
    });
    const inst2 = n2.machinesAndLeases.activate({
      licenseId: licMulti.id,
      fingerprint: 'F3-MULTI-INST-001',
      instanceId: 'inst-2',
      nowMs: t0 + 40_000,
    });
    expect(inst1.valid && inst2.valid).toBe(true);
    // inst-1 expires at t0 + 60s while inst-2 stays active until t0 + 100s
    expect(
      n2.machinesAndLeases.heartbeat({ leaseToken: inst1.leaseToken!, nowMs: t0 + 70_000 }),
    ).toMatchObject({ valid: false, code: 'HEARTBEAT_DEAD' });
    expect(
      (n2.db.prepare('SELECT status FROM machines WHERE id = ?').get(inst1.machine!.id) as { status: string })
        .status,
    ).toBe('active');
    const safeReap = n2.machinesAndLeases.reapDeadLeases(t0 + 75_000);
    expect(safeReap.deactivatedMachines).toBe(0);
    expect(
      (n2.db.prepare('SELECT status FROM machines WHERE id = ?').get(inst1.machine!.id) as { status: string })
        .status,
    ).toBe('active');

    // NODE_LOCKED protected machine with a 'released' lease (0 active, 0 dead/expired) MUST remain 'active'
    const polNodeLocked = n2.policies.create({
      productId: prod.id,
      name: 'Node Locked Protected',
      model: 'NODE_LOCKED',
      maxMachines: 1,
      protected: true,
      cullStrategy: 'DEACTIVATE_DEAD',
    });
    const { license: licNl } = n2.licenses.create({
      productId: prod.id,
      policyId: polNodeLocked.id,
      nowMs: t0,
    });
    const actNl = n2.machinesAndLeases.activate({
      licenseId: licNl.id,
      fingerprint: 'F3-NL-RELEASED-01',
      nowMs: t0 + 75_000,
    });
    expect(n2.machinesAndLeases.releaseLease({ leaseToken: actNl.leaseToken!, nowMs: t0 + 76_000 }).released).toBe(
      true,
    );
    const nlReap = n2.machinesAndLeases.reapDeadLeases(t0 + 80_000);
    expect(nlReap.deactivatedMachines).toBe(0);
    expect(
      (n2.db.prepare('SELECT status FROM machines WHERE id = ?').get(actNl.machine!.id) as { status: string })
        .status,
    ).toBe('active');
  });

  it('[F4] revokes superseded dead/expired leases on machine re-activation under PER_MACHINE and same-instanceId PER_INSTANCE while keeping distinct instances independent', () => {
    const ctx = makeMemoryCtx();
    const t0 = 1_800_000_000_000;

    const prod = ctx.products.create({ slug: 'f4-supersede', name: 'F4 Supersede', keyPrefix: 'F4S' });
    const polPerMach = ctx.policies.create({
      productId: prod.id,
      name: 'Per Machine Revive',
      model: 'FLOATING',
      maxMachines: 2,
      leaseTtlSeconds: 60,
      leasingStrategy: 'PER_MACHINE',
      cullStrategy: 'DEACTIVATE_DEAD',
      resurrectionStrategy: '15_MINUTE_REVIVE',
    });
    const polPerMachKeep = ctx.policies.create({
      productId: prod.id,
      name: 'Per Machine Keep Dead Always Revive',
      model: 'FLOATING',
      maxMachines: 2,
      leaseTtlSeconds: 60,
      leasingStrategy: 'PER_MACHINE',
      cullStrategy: 'KEEP_DEAD',
      resurrectionStrategy: 'ALWAYS_REVIVE',
    });
    const polPerInst = ctx.policies.create({
      productId: prod.id,
      name: 'Per Instance Revive',
      model: 'FLOATING',
      maxMachines: 2,
      maxProcesses: 4,
      leaseTtlSeconds: 60,
      leasingStrategy: 'PER_INSTANCE',
      cullStrategy: 'DEACTIVATE_DEAD',
      resurrectionStrategy: '15_MINUTE_REVIVE',
    });

    // 1. PER_MACHINE after reapDeadLeases() under DEACTIVATE_DEAD: re-activation revokes old dead lease
    const { license: licPm } = ctx.licenses.create({ productId: prod.id, policyId: polPerMach.id, nowMs: t0 });
    const pm1 = ctx.machinesAndLeases.activate({
      licenseId: licPm.id,
      fingerprint: 'F4-PM-MACH-0001',
      nowMs: t0,
    });
    ctx.machinesAndLeases.reapDeadLeases(t0 + 70_000);
    expect(ctx.machinesAndLeases.getLeaseById(pm1.lease!.id)?.status).toBe('dead');

    const pm2 = ctx.machinesAndLeases.activate({
      licenseId: licPm.id,
      fingerprint: 'F4-PM-MACH-0001',
      nowMs: t0 + 75_000,
    });
    expect(pm2.valid).toBe(true);
    expect(ctx.machinesAndLeases.getLeaseById(pm1.lease!.id)).toMatchObject({
      status: 'revoked',
      revokeReason: 'Superseded by re-activation',
    });
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: pm1.leaseToken!, nowMs: t0 + 80_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: pm2.leaseToken!, nowMs: t0 + 80_000 }),
    ).toMatchObject({ valid: true, code: 'VALID' });
    const activePm = (
      ctx.db
        .prepare("SELECT COUNT(*) AS cnt FROM leases WHERE license_id = ? AND status = 'active'")
        .get(licPm.id) as { cnt: number }
    ).cnt;
    expect(activePm).toBe(1);

    // 2. PER_MACHINE via inline reap under KEEP_DEAD + ALWAYS_REVIVE
    const { license: licPmKeep } = ctx.licenses.create({
      productId: prod.id,
      policyId: polPerMachKeep.id,
      nowMs: t0,
    });
    const pmK1 = ctx.machinesAndLeases.activate({
      licenseId: licPmKeep.id,
      fingerprint: 'F4-PM-KEEP-0001',
      nowMs: t0,
    });
    const pmK2 = ctx.machinesAndLeases.activate({
      licenseId: licPmKeep.id,
      fingerprint: 'F4-PM-KEEP-0001',
      nowMs: t0 + 70_000,
    });
    expect(pmK2.valid).toBe(true);
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: pmK1.leaseToken!, nowMs: t0 + 80_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });
    expect(
      (
        ctx.db
          .prepare("SELECT COUNT(*) AS cnt FROM leases WHERE license_id = ? AND status = 'active'")
          .get(licPmKeep.id) as { cnt: number }
      ).cnt,
    ).toBe(1);

    // 3. PER_INSTANCE when machine was deactivated: re-activating inst-1 revokes old dead inst-1 ONLY; distinct inst-2 stays resurrectable!
    const { license: licPi } = ctx.licenses.create({ productId: prod.id, policyId: polPerInst.id, nowMs: t0 });
    const pi1Old = ctx.machinesAndLeases.activate({
      licenseId: licPi.id,
      fingerprint: 'F4-PI-MACH-0001',
      instanceId: 'inst-1',
      nowMs: t0,
    });
    const pi2Dead = ctx.machinesAndLeases.activate({
      licenseId: licPi.id,
      fingerprint: 'F4-PI-MACH-0001',
      instanceId: 'inst-2',
      nowMs: t0,
    });
    ctx.machinesAndLeases.reapDeadLeases(t0 + 70_000);

    const pi1New = ctx.machinesAndLeases.activate({
      licenseId: licPi.id,
      fingerprint: 'F4-PI-MACH-0001',
      instanceId: 'inst-1',
      nowMs: t0 + 75_000,
    });
    expect(pi1New.valid).toBe(true);
    // Old inst-1 MUST be revoked
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: pi1Old.leaseToken!, nowMs: t0 + 80_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: pi1New.leaseToken!, nowMs: t0 + 80_000 }),
    ).toMatchObject({ valid: true, code: 'VALID' });
    // Distinct inst-2 MUST remain independent and resurrectable within 15m window
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: pi2Dead.leaseToken!, nowMs: t0 + 85_000 }),
    ).toMatchObject({ valid: true, code: 'VALID', resurrected: true });

    const activeInst1Cnt = (
      ctx.db
        .prepare(
          "SELECT COUNT(*) AS cnt FROM leases WHERE license_id = ? AND instance_id = 'inst-1' AND status = 'active'",
        )
        .get(licPi.id) as { cnt: number }
    ).cnt;
    expect(activeInst1Cnt).toBe(1);

    // 4. PER_INSTANCE while machine stays 'active' (inst-2 active, inst-1 dead): re-activating inst-1 STILL revokes dead inst-1!
    const { license: licPiMixed } = ctx.licenses.create({
      productId: prod.id,
      policyId: polPerInst.id,
      nowMs: t0,
    });
    const mix1Old = ctx.machinesAndLeases.activate({
      licenseId: licPiMixed.id,
      fingerprint: 'F4-PI-MIXED-0001',
      instanceId: 'inst-1',
      nowMs: t0,
    });
    const mix2Active = ctx.machinesAndLeases.activate({
      licenseId: licPiMixed.id,
      fingerprint: 'F4-PI-MIXED-0001',
      instanceId: 'inst-2',
      nowMs: t0 + 40_000,
    });
    expect(mix1Old.valid && mix2Active.valid).toBe(true);
    // Reap at t0 + 70s -> mix1Old becomes dead while mix2Active remains active (machine stays 'active'!)
    ctx.machinesAndLeases.reapDeadLeases(t0 + 70_000);
    expect(
      (
        ctx.db
          .prepare('SELECT status FROM machines WHERE id = ?')
          .get(mix1Old.machine!.id) as { status: string }
      ).status,
    ).toBe('active');
    const mix1New = ctx.machinesAndLeases.activate({
      licenseId: licPiMixed.id,
      fingerprint: 'F4-PI-MIXED-0001',
      instanceId: 'inst-1',
      nowMs: t0 + 75_000,
    });
    expect(mix1New.valid).toBe(true);
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: mix1Old.leaseToken!, nowMs: t0 + 80_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });
    expect(
      (
        ctx.db
          .prepare(
            "SELECT COUNT(*) AS cnt FROM leases WHERE license_id = ? AND instance_id = 'inst-1' AND status = 'active'",
          )
          .get(licPiMixed.id) as { cnt: number }
      ).cnt,
    ).toBe(1);

    // 5. PER_INSTANCE with null/undefined instanceId revokes superseded null-instance dead leases without touching named instances
    const { license: licPiNull } = ctx.licenses.create({
      productId: prod.id,
      policyId: polPerInst.id,
      nowMs: t0,
    });
    const nullOld = ctx.machinesAndLeases.activate({
      licenseId: licPiNull.id,
      fingerprint: 'F4-PI-NULL-0001',
      nowMs: t0,
    });
    const namedDead = ctx.machinesAndLeases.activate({
      licenseId: licPiNull.id,
      fingerprint: 'F4-PI-NULL-0001',
      instanceId: 'named-worker',
      nowMs: t0,
    });
    ctx.machinesAndLeases.reapDeadLeases(t0 + 70_000);
    const nullNew = ctx.machinesAndLeases.activate({
      licenseId: licPiNull.id,
      fingerprint: 'F4-PI-NULL-0001',
      nowMs: t0 + 75_000,
    });
    expect(nullNew.valid).toBe(true);
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: nullOld.leaseToken!, nowMs: t0 + 80_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: namedDead.leaseToken!, nowMs: t0 + 85_000 }),
    ).toMatchObject({ valid: true, code: 'VALID', resurrected: true });
  });

  it('[F5] eliminates HotCache ID-vs-slug namespace conflation via getProductById()/getProductBySlug() and guards ProductService.delete() transactionally', () => {
    const ctx = makeMemoryCtx();
    const prodA = ctx.products.create({
      slug: 'f5-product-alpha',
      name: 'Product Alpha',
      keyPrefix: 'F5A',
    });

    // Warm prodA in HotCache
    expect(ctx.products.getById(prodA.id)?.id).toBe(prodA.id);
    expect(ctx.products.getBySlug(prodA.slug)?.id).toBe(prodA.id);

    // Looking up prodA.id via getBySlug MUST return null (matching uncached DB behavior!)
    expect(ctx.hotCache.getProductBySlug(prodA.id, undefined, ctx.epochs)).toBeUndefined();
    expect(ctx.products.getBySlug(prodA.id)).toBeNull();
    // Looking up prodA.slug via getById MUST return null
    expect(ctx.hotCache.getProductById(prodA.slug, undefined, ctx.epochs)).toBeUndefined();
    expect(ctx.products.getById(prodA.slug)).toBeNull();

    // Create prodB whose slug equals prodA.id (valid UUID matches SLUG_REGEX)
    const prodB = ctx.products.create({
      slug: prodA.id,
      name: 'Product Beta With Alpha ID As Slug',
      keyPrefix: 'F5B',
    });

    // Warm BOTH products in HotCache and verify strict namespace separation!
    expect(ctx.products.getById(prodA.id)?.id).toBe(prodA.id);
    expect(ctx.products.getById(prodB.id)?.id).toBe(prodB.id);
    expect(ctx.products.getBySlug(prodA.id)?.id).toBe(prodB.id);
    expect(ctx.products.getBySlug(prodB.slug)?.id).toBe(prodB.id);
    expect(ctx.products.getBySlug(prodA.slug)?.id).toBe(prodA.id);
    expect(ctx.products.getByIdOrSlug(prodA.id)?.id).toBe(prodA.id);

    // Standalone HotCache checks: getProductById, getProductBySlug, backward-compatible getProduct, and epoch invalidation
    const epochs = new Map<string, number>([
      ['system', 1],
      [`product:${prodA.id}`, 1],
      [`product:${prodB.id}`, 1],
    ]);
    const reader: EpochReader = { get: (scope) => epochs.get(scope) ?? 1 };
    const cache = new HotCache(undefined, { epochReader: reader });
    cache.setProduct(prodA);
    cache.setProduct(prodB);
    expect(cache.getProductById(prodA.id)?.id).toBe(prodA.id);
    expect(cache.getProductBySlug(prodA.id)?.id).toBe(prodB.id);
    expect(cache.getProduct(prodA.slug)?.id).toBe(prodA.id);
    expect(cache.getProduct(prodB.id)?.id).toBe(prodB.id);

    // Invalidating prodB does NOT corrupt prodA, and bumping prodA's epoch invalidates prodA only
    cache.invalidateProduct(prodB.id);
    expect(cache.getProductBySlug(prodA.id)).toBeUndefined();
    expect(cache.getProductById(prodA.id)?.id).toBe(prodA.id);
    epochs.set(`product:${prodA.id}`, 2);
    expect(cache.getProductById(prodA.id)).toBeUndefined();
    expect(cache.getProductBySlug(prodA.slug)).toBeUndefined();
    cache.close();

    // ProductService.delete() atomic transactional guard: blocks deleting product with licenses (409), 404 on unknown, deletes cleanly when license-free
    const polB = ctx.policies.create({
      productId: prodB.id,
      name: 'Perpetual B',
      model: 'PERPETUAL',
    });
    ctx.licenses.create({ productId: prodB.id, policyId: polB.id });

    expectCoreError(() => ctx.products.delete(prodB.id, 'admin-1'), 'CONFLICT', 409);
    expect(ctx.products.getById(prodB.id)?.id).toBe(prodB.id);

    expectCoreError(() => ctx.products.delete(crypto.randomUUID(), 'admin-1'), 'NOT_FOUND', 404);

    // License-free prodA deletes cleanly and evicts from cache
    ctx.products.delete(prodA.id, 'admin-1');
    expect(ctx.products.getById(prodA.id)).toBeNull();
    expect(ctx.products.getBySlug(prodA.slug)).toBeNull();
    // prodB (whose slug === prodA.id) remains intact!
    expect(ctx.products.getBySlug(prodA.id)?.id).toBe(prodB.id);
  });
});
