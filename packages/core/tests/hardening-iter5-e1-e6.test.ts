import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable, Writable } from 'node:stream';
import { afterEach, describe, expect, it } from 'vitest';
import {
  type CoreContext,
  CoreError,
  createCoreContext,
  createLogger,
  type EpochReader,
  HotCache,
  InProcessPubSubAdapter,
  loadConfig,
  type PubSubAdapter,
  RevocationBus,
  type RevocationEvent,
  verifyOfflineCert,
} from '../src/index.js';

describe('Iteration 5 Precision Hardening Regression Suite (E1–E6)', () => {
  const tempDirs: string[] = [];
  const contexts: CoreContext[] = [];

  function makeTempDir(prefix = 'sls-iter5-'): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  function makeMemoryCtx(vaultDir?: string): CoreContext {
    const cfg = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: ':memory:',
      ...(vaultDir ? { VAULT_DIR: vaultDir } : {}),
    });
    const ctx = createCoreContext(cfg, { sweepIntervalMs: 0 });
    contexts.push(ctx);
    return ctx;
  }

  function makeClusterNodes(
    count: number,
    nodeOptions: Array<{ maxProducts?: number }> = [],
  ): {
    nodes: CoreContext[];
    adapter: InProcessPubSubAdapter;
    dbPath: string;
    vaultDir: string;
  } {
    const dir = makeTempDir('sls-iter5-cluster-');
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
        hotCacheOptions: nodeOptions[i],
      });
      contexts.push(node);
      nodes.push(node);
    }
    return { nodes, adapter, dbPath, vaultDir };
  }

  afterEach(async () => {
    for (const c of contexts.splice(0)) {
      await c.close();
    }
    for (const d of tempDirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('[E1-license-product-machine] blocks dead and expired lease resurrection across license lifecycle, transfer secret isolation, machine deactivation (KEEP_DEAD & DEACTIVATE_DEAD), kick/release, and kill-switch paths', async () => {
    const ctx = makeMemoryCtx();
    const t0 = 1_800_000_000_000;

    const prod = ctx.products.create({ slug: 'revive-e1', name: 'Revive E1', keyPrefix: 'RV1' });
    const polKeep = ctx.policies.create({
      productId: prod.id,
      name: 'Keep Dead 15m Revive',
      model: 'FLOATING',
      maxMachines: 4,
      leaseTtlSeconds: 60,
      cullStrategy: 'KEEP_DEAD',
      resurrectionStrategy: '15_MINUTE_REVIVE',
    });
    const polDeact = ctx.policies.create({
      productId: prod.id,
      name: 'Deactivate Dead 15m Revive',
      model: 'FLOATING',
      maxMachines: 4,
      leaseTtlSeconds: 60,
      cullStrategy: 'DEACTIVATE_DEAD',
      resurrectionStrategy: '15_MINUTE_REVIVE',
      maxHwidResets: 5,
      hwidResetCooldownHours: 0,
    });

    const userA = await ctx.users.create({
      username: 'e1_user_a',
      email: 'e1_user_a@example.com',
      password: 'UserAPassword#2026!',
      role: 'user',
    });
    const userB = await ctx.users.create({
      username: 'e1_user_b',
      email: 'e1_user_b@example.com',
      password: 'UserBPassword#2026!',
      role: 'user',
    });

    // Attach an encrypted secret runtime variable scoped strictly to User B
    ctx.variables.upsert({
      productId: prod.id,
      scope: 'user',
      scopeId: userB.id,
      varKey: 'userB_secret',
      value: 'TOP_SECRET_USER_B',
      isSecret: true,
    });

    // Helper: create license, activate a machine, reap it to 'dead', and optionally add an 'expired' status lease
    const createDeadLease = (
      policyId: string,
      fp: string,
      ownerId?: string,
    ): { licenseId: string; machineId: string; leaseId: string; leaseToken: string } => {
      const { license } = ctx.licenses.create({
        productId: prod.id,
        policyId,
        userId: ownerId,
        nowMs: t0,
      });
      const act = ctx.machinesAndLeases.activate({
        licenseId: license.id,
        fingerprint: fp,
        userId: ownerId,
        nowMs: t0,
      });
      expect(act.valid).toBe(true);
      ctx.machinesAndLeases.reapDeadLeases(t0 + 70_000);
      expect(ctx.machinesAndLeases.getLeaseById(act.lease!.id)?.status).toBe('dead');
      return {
        licenseId: license.id,
        machineId: act.machine!.id,
        leaseId: act.lease!.id,
        leaseToken: act.leaseToken!,
      };
    };

    // 1. rotateKey() revokes dead AND expired leases
    const sRot = createDeadLease(polKeep.id, 'E1-ROT-DEAD-0001', userA.id);
    const actRotExp = ctx.machinesAndLeases.activate({
      licenseId: sRot.licenseId,
      fingerprint: 'E1-ROT-EXP-0002',
      userId: userA.id,
      nowMs: t0 + 71_000,
    });
    ctx.db.prepare("UPDATE leases SET status = 'expired' WHERE id = ?").run(actRotExp.lease!.id);
    ctx.licenses.rotateKey(sRot.licenseId, 'Compromised key', 'admin-1', t0 + 80_000);
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: sRot.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: actRotExp.leaseToken!, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    // 2. transfer({ newUserId: userB, clearMachines: true }) revokes User A's dead lease & NEVER leaks User B's secret!
    const sTr = createDeadLease(polKeep.id, 'E1-TRF-DEAD-0001', userA.id);
    ctx.licenses.transfer(sTr.licenseId, {
      newUserId: userB.id,
      clearMachines: true,
      reason: 'Sold to User B',
      nowMs: t0 + 80_000,
    });
    const hbAfterTr = ctx.machinesAndLeases.heartbeat({
      leaseToken: sTr.leaseToken,
      nowMs: t0 + 90_000,
    });
    expect(hbAfterTr.valid).toBe(false);
    expect(hbAfterTr.code).toBe('REVOKED');
    expect(hbAfterTr.variables).toBeUndefined();
    const trMachStatus = (
      ctx.db.prepare('SELECT status FROM machines WHERE id = ?').get(sTr.machineId) as {
        status: string;
      }
    ).status;
    expect(trMachStatus).toBe('deactivated');

    // Verify transfer(clearMachines: false) continues preserving active leases when both users are active
    const { license: licKeepMach } = ctx.licenses.create({
      productId: prod.id,
      policyId: polKeep.id,
      userId: userA.id,
      nowMs: t0,
    });
    const actKeepMach = ctx.machinesAndLeases.activate({
      licenseId: licKeepMach.id,
      fingerprint: 'E1-TRF-NO-CLEAR-0001',
      userId: userA.id,
      nowMs: t0 + 80_000,
    });
    ctx.licenses.transfer(licKeepMach.id, {
      newUserId: userB.id,
      clearMachines: false,
      nowMs: t0 + 85_000,
    });
    expect(
      ctx.machinesAndLeases.heartbeat({
        leaseToken: actKeepMach.leaseToken!,
        nowMs: t0 + 90_000,
      }).valid,
    ).toBe(true);

    // 3. suspend() -> reinstate() blocks dead lease resurrection
    const sSusp = createDeadLease(polKeep.id, 'E1-SUSP-DEAD-0001');
    ctx.licenses.suspend(sSusp.licenseId, 'Temp hold', 'admin-1', t0 + 80_000);
    ctx.licenses.reinstate(sSusp.licenseId, 'Cleared', 'admin-1', t0 + 85_000);
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: sSusp.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    // 4. freeze() -> unfreeze() blocks dead lease resurrection
    const sFrz = createDeadLease(polKeep.id, 'E1-FRZ-DEAD-0001');
    ctx.licenses.freeze(sFrz.licenseId, 'Vacation', 'admin-1', t0 + 80_000);
    ctx.licenses.unfreeze(sFrz.licenseId, 'Returned', 'admin-1', t0 + 85_000);
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: sFrz.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    // 5. license.ban() -> unban() and license.revoke() revoke dead leases
    const sLicBan = createDeadLease(polKeep.id, 'E1-LBAN-DEAD-0001');
    ctx.licenses.ban(sLicBan.licenseId, 'Abuse', 'admin-1', t0 + 80_000);
    ctx.licenses.unban(sLicBan.licenseId, 'Appeal ok', 'admin-1', t0 + 85_000);
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: sLicBan.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    const sLicRev = createDeadLease(polKeep.id, 'E1-LREV-DEAD-0001');
    ctx.licenses.revoke(sLicRev.licenseId, 'Refunded', 'admin-1', t0 + 80_000);
    expect(ctx.machinesAndLeases.getLeaseById(sLicRev.leaseId)?.status).toBe('revoked');
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: sLicRev.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    // 6. deactivate() under KEEP_DEAD revokes dead lease & blocks resurrection
    const sDeactKeep = createDeadLease(polKeep.id, 'E1-DEACT-KEEP-0001');
    const resKeep = ctx.machinesAndLeases.deactivate({
      machineId: sDeactKeep.machineId,
      isAdminOverride: true,
      reason: 'Stolen laptop',
      actorId: 'admin-1',
      nowMs: t0 + 80_000,
    });
    expect(resKeep).toEqual({
      deactivated: true,
      machineId: sDeactKeep.machineId,
      revokedLeases: 1,
    });
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: sDeactKeep.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    // 7. deactivate() under DEACTIVATE_DEAD (machine already 'deactivated' by reaper!) STILL revokes dead lease without burning hwid_resets_used!
    const sDeactDead = createDeadLease(polDeact.id, 'E1-DEACT-DEAD-0001');
    const machBeforeDeact = ctx.db
      .prepare('SELECT status FROM machines WHERE id = ?')
      .get(sDeactDead.machineId) as { status: string };
    expect(machBeforeDeact.status).toBe('deactivated');
    const resDeactDead = ctx.machinesAndLeases.deactivate({
      machineId: sDeactDead.machineId,
      isAdminOverride: true,
      reason: 'Stolen reaped laptop',
      actorId: 'admin-1',
      nowMs: t0 + 80_000,
    });
    expect(resDeactDead).toEqual({
      deactivated: false,
      machineId: sDeactDead.machineId,
      revokedLeases: 1,
    });
    expect(ctx.licenses.getById(sDeactDead.licenseId)?.hwidResetsUsed).toBe(0);
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: sDeactDead.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    // 8. kickLease() and releaseLease() cleanly revoke/release dead & expired leases without allowing resurrection
    const sKickDead = createDeadLease(polKeep.id, 'E1-KICK-DEAD-0001');
    const kicked = ctx.machinesAndLeases.kickLease(sKickDead.leaseId, 'Manual kick', 'admin-1');
    expect(kicked.status).toBe('revoked');
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: sKickDead.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    const sRelDead = createDeadLease(polKeep.id, 'E1-REL-DEAD-0001');
    const relDead = ctx.machinesAndLeases.releaseLease({
      leaseToken: sRelDead.leaseToken,
      nowMs: t0 + 80_000,
    });
    expect(relDead.released).toBe(true);
    expect(relDead.lease?.status).toBe('released');
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: sRelDead.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    // Already-revoked lease MUST NOT be overwritten by releaseLease()
    expect(
      ctx.machinesAndLeases.releaseLease({ leaseToken: sKickDead.leaseToken, nowMs: t0 + 90_000 })
        .released,
    ).toBe(false);
    expect(ctx.machinesAndLeases.getLeaseById(sKickDead.leaseId)?.status).toBe('revoked');

    // 9. ProductService.toggleKillSwitch(true -> false) AND ProductService.update({ killSwitchEnabled: true -> false }) revoke dead leases
    const sKsToggle = createDeadLease(polKeep.id, 'E1-KS-TOGGLE-0001');
    ctx.products.toggleKillSwitch(prod.id, true, 'Emergency stop', 'admin-1');
    ctx.products.toggleKillSwitch(prod.id, false, null, 'admin-1');
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: sKsToggle.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    const sKsUpd = createDeadLease(polKeep.id, 'E1-KS-UPD-0001');
    ctx.products.update(
      prod.id,
      { killSwitchEnabled: true, killSwitchMessage: 'Patch stop' },
      'admin-1',
    );
    ctx.products.update(prod.id, { killSwitchEnabled: false }, 'admin-1');
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: sKsUpd.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });
  });

  it('[E1-user] blocks dead-lease resurrection across UserService kickAllSessions, resetPassword, changePassword, ban->unban, and update(role)', async () => {
    const ctx = makeMemoryCtx();
    const t0 = 1_800_000_000_000;

    const prod = ctx.products.create({ slug: 'revive-user-e1', name: 'Revive User E1', keyPrefix: 'RU1' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'User Revive 15m',
      model: 'FLOATING',
      maxMachines: 4,
      leaseTtlSeconds: 60,
      cullStrategy: 'KEEP_DEAD',
      resurrectionStrategy: '15_MINUTE_REVIVE',
    });

    async function makeUserWithDeadLease(suffix: string, pass = 'InitialUserPass#2026!') {
      const user = await ctx.users.create({
        username: `e1_u_${suffix}`,
        email: `e1_u_${suffix}@example.com`,
        password: pass,
        role: 'admin',
      });
      const { license } = ctx.licenses.create({
        productId: prod.id,
        policyId: pol.id,
        userId: user.id,
        nowMs: t0,
      });
      const act = ctx.machinesAndLeases.activate({
        licenseId: license.id,
        fingerprint: `E1-USER-${suffix.toUpperCase()}-0001`,
        userId: user.id,
        nowMs: t0,
      });
      expect(act.valid).toBe(true);
      ctx.machinesAndLeases.reapDeadLeases(t0 + 70_000);
      expect(ctx.machinesAndLeases.getLeaseById(act.lease!.id)?.status).toBe('dead');
      return { user, license, leaseToken: act.leaseToken!, leaseId: act.lease!.id };
    }

    // 1. kickAllSessions()
    const uKick = await makeUserWithDeadLease('kick');
    const kickCounts = ctx.users.kickAllSessions(uKick.user.id, 'Incident kick', 'super_admin');
    expect(kickCounts.revokedLeases).toBe(1);
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: uKick.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    // 2. resetPassword()
    const uReset = await makeUserWithDeadLease('reset');
    await ctx.users.resetPassword(uReset.user.id, 'AdminResetPass#2026!', 'super_admin');
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: uReset.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    // 3. changePassword()
    const uChpw = await makeUserWithDeadLease('chpw', 'CurrentPass#2026!');
    await ctx.users.changePassword(uChpw.user.id, 'CurrentPass#2026!', 'NewUserPass#2026!');
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: uChpw.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    // 4. user.ban() -> user.unban()
    const uBan = await makeUserWithDeadLease('ban');
    ctx.users.ban(uBan.user.id, 'Compromised', 'super_admin');
    ctx.users.unban(uBan.user.id, 'super_admin');
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: uBan.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    // 5. user.update({ role }) demotion
    const uRole = await makeUserWithDeadLease('role');
    ctx.users.update(uRole.user.id, { role: 'user' }, 'super_admin');
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: uRole.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });

    // 6. user.update({ status: 'suspended' }) -> update({ status: 'active' })
    const uSusp = await makeUserWithDeadLease('susp');
    ctx.users.update(uSusp.user.id, { status: 'suspended' }, 'super_admin');
    ctx.users.update(uSusp.user.id, { status: 'active' }, 'super_admin');
    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: uSusp.leaseToken, nowMs: t0 + 90_000 }),
    ).toMatchObject({ valid: false, code: 'REVOKED' });
  });

  it('[E2] preserves logger child/grandchild isolation, prevents root contamination across 50 requests, preserves level/redaction, and safely handles throwing getters/toJSON', () => {
    const lines: string[] = [];
    const logger = createLogger({
      level: 'info',
      redactExtra: ['customSecret'],
      destination: new Writable({
        write(chunk, _enc, cb) {
          lines.push(chunk.toString('utf8').trim());
          cb();
        },
      }),
    });

    // 1. child.setBindings() applies ONLY to child, NOT rootLogger or sibling child2
    const reqChildA = logger.child({ reqId: 'req-A' });
    reqChildA.setBindings({
      tenantId: 'tenant-A',
      actorId: 'alice',
      auth: { password: 'LEAK_CHILD_A_PASS', customSecret: 'LEAK_CHILD_A_CUSTOM' },
    });
    reqChildA.info('msg_from_reqA');

    logger.info('msg_from_root_after_reqA');

    const reqChildB = logger.child({ reqId: 'req-B' });
    reqChildB.info('msg_from_reqB');

    expect(reqChildA.bindings()).toMatchObject({
      reqId: 'req-A',
      tenantId: 'tenant-A',
      actorId: 'alice',
      auth: { password: '[Redacted]', customSecret: '[Redacted]' },
    });
    expect(logger.bindings()).not.toHaveProperty('tenantId');
    expect(logger.bindings()).not.toHaveProperty('actorId');
    expect(reqChildB.bindings()).not.toHaveProperty('tenantId');
    expect(reqChildB.bindings()).not.toHaveProperty('actorId');

    const parsedA = JSON.parse(lines[0]) as Record<string, unknown>;
    const parsedRoot = JSON.parse(lines[1]) as Record<string, unknown>;
    const parsedB = JSON.parse(lines[2]) as Record<string, unknown>;
    expect(parsedA.tenantId).toBe('tenant-A');
    expect(parsedA.actorId).toBe('alice');
    expect(parsedRoot.tenantId).toBeUndefined();
    expect(parsedB.tenantId).toBeUndefined();
    expect(parsedB.reqId).toBe('req-B');

    // 2. 50-request sequential child.setBindings() stress test -> zero root contamination
    const initialRootKeys = Object.keys(logger.bindings()).sort();
    for (let i = 1; i <= 50; i++) {
      const c = logger.child({ reqId: `req-${i}` });
      c.setBindings({ [`user_${i}`]: `tenant_${i}`, requestNum: i });
    }
    expect(Object.keys(logger.bindings()).sort()).toEqual(initialRootKeys);
    const req51StartIdx = lines.length;
    const req51 = logger.child({ reqId: 'req-51' });
    req51.info('msg_from_req51');
    const req51Line = lines[req51StartIdx];
    expect(req51Line).not.toContain('user_1');
    expect(req51Line).not.toContain('user_50');
    expect(req51Line).not.toContain('requestNum');

    // 3. grandChild = debugChild.child({ spanId }) preserves bindings + level: 'debug', isolates setBindings, and redacts at all depths
    const debugChild = logger.child({ reqId: 'req-C', component: 'auth' }, { level: 'debug' });
    const grandChild = debugChild.child({ spanId: 'span-1' });
    const greatGrandChild = grandChild.child({ step: 'verify' });
    expect(debugChild.level).toBe('debug');
    expect(grandChild.level).toBe('debug');
    expect(greatGrandChild.level).toBe('debug');

    grandChild.setBindings({
      op: 'db_read',
      token: 'LEAK_GC_TOKEN',
      req: { headers: { Authorization: 'Bearer LEAK_GC_AUTH' } },
      rawBuf: Buffer.from('LEAK_GC_BUF'),
    });

    const gcStartIdx = lines.length;
    grandChild.debug('debug_from_grandchild');
    greatGrandChild.debug({ nestedKey: Buffer.from('LEAK_GGC_BUF') }, 'debug_from_greatgrandchild');
    const gcDebugLine = lines[gcStartIdx];
    const ggcDebugLine = lines[gcStartIdx + 1];

    const parsedGc = JSON.parse(gcDebugLine) as Record<string, unknown>;
    expect(parsedGc.msg).toBe('debug_from_grandchild');
    expect(parsedGc.reqId).toBe('req-C');
    expect(parsedGc.component).toBe('auth');
    expect(parsedGc.spanId).toBe('span-1');
    expect(parsedGc.op).toBe('db_read');
    expect(parsedGc.token).toBe('[Redacted]');
    expect(parsedGc.rawBuf).toBe('[Buffer 11B]');

    expect(debugChild.bindings()).not.toHaveProperty('op');
    expect(debugChild.bindings()).not.toHaveProperty('spanId');
    expect(logger.bindings()).not.toHaveProperty('op');
    expect(ggcDebugLine).toContain('"step":"verify"');
    expect(ggcDebugLine).toContain('"spanId":"span-1"');
    expect(ggcDebugLine).toContain('[Buffer 12B]');

    // 4. Throwing property getters, throwing toJSON getter/method, throwing array getter, and throwing Error property never crash logging
    const throwingPropObj: Record<string, unknown> = { ok: 'yes' };
    Object.defineProperty(throwingPropObj, 'badGetter', {
      enumerable: true,
      get() {
        throw new Error('getter exploded');
      },
    });
    const throwingToJsonGetter: Record<string, unknown> = {};
    Object.defineProperty(throwingToJsonGetter, 'toJSON', {
      enumerable: true,
      get() {
        throw new Error('toJSON getter exploded');
      },
    });
    const throwingToJsonFn = {
      toJSON() {
        throw new Error('toJSON fn exploded');
      },
    };
    const throwingArr: unknown[] = ['safe'];
    Object.defineProperty(throwingArr, 1, {
      enumerable: true,
      get() {
        throw new Error('array getter exploded');
      },
    });
    const throwingErr = new Error('outer error');
    Object.defineProperty(throwingErr, 'explodingMeta', {
      enumerable: true,
      get() {
        throw new Error('error prop exploded');
      },
    });

    const hostileStartIdx = lines.length;
    expect(() => {
      const hostileChild = logger.child({
        hostileProp: throwingPropObj,
        hostileToJsonGetter: throwingToJsonGetter,
        hostileToJsonFn: throwingToJsonFn,
        hostileArr: throwingArr,
      });
      hostileChild.setBindings({ extraHostile: throwingPropObj });
      hostileChild.error(throwingErr, 'hostile_err_logged');
    }).not.toThrow();

    const hostileLine = lines[hostileStartIdx];
    expect(hostileLine).toContain('[Unserializable]');

    const allOutput = lines.join('\n');
    for (const secret of [
      'LEAK_CHILD_A_PASS',
      'LEAK_CHILD_A_CUSTOM',
      'LEAK_GC_TOKEN',
      'LEAK_GC_AUTH',
      'LEAK_GC_BUF',
      'LEAK_GGC_BUF',
    ]) {
      expect(allOutput).not.toContain(secret);
    }
  });

  it('[E3] enforces canonical ID-only HotCache.products LRU + epoch verification and defensive kill-switch check across cluster nodes', async () => {
    const { nodes } = makeClusterNodes(2, [{ maxProducts: 3 }, {}]);
    const [n1, n2] = nodes;
    await n1.bus.start();
    await n2.bus.start();

    const now0 = 1_800_000_000_000;
    const prodA = n2.products.create({ slug: 'prod-alpha', name: 'Prod Alpha', keyPrefix: 'PRA' });
    const prodB = n2.products.create({ slug: 'prod-beta', name: 'Prod Beta', keyPrefix: 'PRB' });
    const prodC = n2.products.create({ slug: 'prod-gamma', name: 'Prod Gamma', keyPrefix: 'PRG' });
    const prodD = n2.products.create({ slug: 'prod-delta', name: 'Prod Delta', keyPrefix: 'PRD' });

    const polA = n2.policies.create({
      productId: prodA.id,
      name: 'Perpetual A',
      model: 'PERPETUAL',
    });
    const { plaintextKey: keyA } = n2.licenses.create({
      productId: prodA.id,
      policyId: polA.id,
      nowMs: now0,
    });

    // 1. Warm prodA and prodB by slug on Node 1 (with maxProducts: 3, canonical ID-only cache holds 2 entries, never splitting id/slug)
    expect(n1.products.getByIdOrSlug(prodA.slug)?.id).toBe(prodA.id);
    expect(n1.products.getByIdOrSlug(prodB.slug)?.id).toBe(prodB.id);
    expect(n1.hotCache.stats().products.size).toBe(2);

    // 2. Also warm prodC & prodD to force genuine LRU capacity eviction of prodA (must clean both id & slug maps atomically!)
    expect(n1.products.getByIdOrSlug(prodC.slug)?.id).toBe(prodC.id);
    expect(n1.products.getByIdOrSlug(prodD.slug)?.id).toBe(prodD.id);
    expect(n1.hotCache.stats().products.size).toBe(3);

    // Re-warm prodA + license bundle on Node 1, then evict under capacity pressure again while prodA is accessed by slug
    expect(
      n1.validationPipeline.evaluate({
        productIdOrSlug: prodA.slug,
        licenseKey: keyA,
        skipRateLimit: true,
        nowMs: now0 + 1000,
      }).valid,
    ).toBe(true);
    expect(n1.products.getByIdOrSlug(prodB.slug)?.id).toBe(prodB.id);
    expect(n1.products.getByIdOrSlug(prodC.slug)?.id).toBe(prodC.id);
    expect(n1.products.getByIdOrSlug(prodA.slug)?.id).toBe(prodA.id);

    // 3. Sibling node enables emergency kill-switch on prodA -> Node 1 MUST immediately return 503 KILL_SWITCH_ACTIVE (0 stale 200 VALID!)
    n2.products.toggleKillSwitch(prodA.id, true, 'EMERGENCY HALT', 'admin-1');
    const n1EvalKilled = n1.validationPipeline.evaluate({
      productIdOrSlug: prodA.slug,
      licenseKey: keyA,
      skipRateLimit: true,
      nowMs: now0 + 2000,
    });
    expect(n1EvalKilled.valid).toBe(false);
    expect(n1EvalKilled.code).toBe('KILL_SWITCH_ACTIVE');
    expect(n1EvalKilled.httpStatus).toBe(503);
    expect(n1.products.getBySlug(prodA.slug)?.killSwitchEnabled).toBe(true);

    // Cross-product key check: submitting prodB + keyA (whose product prodA has kill-switch ON) MUST still return PRODUCT_SCOPE_MISMATCH (no cross-product kill-switch oracle!)
    const crossEval = n1.validationPipeline.evaluate({
      productIdOrSlug: prodB.slug,
      licenseKey: keyA,
      skipRateLimit: true,
      nowMs: now0 + 2500,
    });
    expect(crossEval.valid).toBe(false);
    expect(crossEval.code).toBe('PRODUCT_SCOPE_MISMATCH');

    // 4. Sibling node deletes prodC -> Node 1 MUST return null for BOTH id and slug (zero deleted product resurrection!)
    expect(n1.products.getBySlug(prodC.slug)?.id).toBe(prodC.id);
    n2.products.delete(prodC.id, 'admin-1');
    expect(n1.products.getBySlug(prodC.slug)).toBeNull();
    expect(n1.products.getById(prodC.id)).toBeNull();
    expect(n1.products.getByIdOrSlug(prodC.slug)).toBeNull();

    // 4b. Creating a new product reusing the deleted slug resolves to the NEW product ID on Node 1
    const prodCReused = n2.products.create({
      slug: prodC.slug,
      name: 'Prod Gamma v2',
      keyPrefix: 'PG2',
    });
    expect(n1.products.getBySlug(prodC.slug)?.id).toBe(prodCReused.id);

    // 5. Direct HotCache epoch verification without bus: bumping productEpoch or systemEpoch invalidates cached slug & id lookups
    const epochMap = new Map<string, number>([
      ['system', 1],
      [`product:${prodB.id}`, 1],
    ]);
    const reader: EpochReader = {
      get: (scope) => epochMap.get(scope) ?? 1,
    };
    const standalone = new HotCache(undefined, { maxProducts: 2, epochReader: reader });
    standalone.setProduct(prodB);
    expect(standalone.getProduct(prodB.slug)?.id).toBe(prodB.id);
    expect(standalone.getProduct(prodB.id)?.id).toBe(prodB.id);

    // Bump product epoch -> slug lookup MUST miss & evict
    epochMap.set(`product:${prodB.id}`, 2);
    expect(standalone.getProduct(prodB.slug)).toBeUndefined();
    expect(standalone.getProduct(prodB.id)).toBeUndefined();

    // Re-cache & bump system epoch -> id lookup MUST miss & evict
    standalone.setProduct(prodB);
    expect(standalone.getProduct(prodB.slug)?.id).toBe(prodB.id);
    epochMap.set('system', 2);
    expect(standalone.getProduct(prodB.id)).toBeUndefined();
    expect(standalone.getProduct(prodB.slug)).toBeUndefined();
    standalone.close();

    // 6. Defensive ValidationPipelineService kill-switch check against lookup.bundle.product even if requestedProduct snapshot had killSwitchEnabled=false
    const origGetByIdOrSlug = n1.products.getByIdOrSlug.bind(n1.products);
    let injectedStaleRequested = false;
    n1.products.getByIdOrSlug = (idOrSlug: string) => {
      const p = origGetByIdOrSlug(idOrSlug);
      if (p && p.id === prodA.id && !injectedStaleRequested) {
        injectedStaleRequested = true;
        return { ...p, killSwitchEnabled: false };
      }
      return p;
    };
    try {
      const defEval = n1.validationPipeline.evaluate({
        productIdOrSlug: prodA.slug,
        licenseKey: keyA,
        skipRateLimit: true,
        nowMs: now0 + 3000,
      });
      expect(injectedStaleRequested).toBe(true);
      expect(defEval.valid).toBe(false);
      expect(defEval.code).toBe('KILL_SWITCH_ACTIVE');
      expect(defEval.httpStatus).toBe(503);
    } finally {
      n1.products.getByIdOrSlug = origGetByIdOrSlug;
    }
  });

  it('[E4] transactionally revokes direct and owned-license active/dead leases inside UserService.delete() BEFORE ON DELETE SET NULL', async () => {
    const { nodes } = makeClusterNodes(2);
    const [n1, n2] = nodes;
    await n1.bus.start();
    await n2.bus.start();

    const now0 = 1_800_000_000_000;
    const prod = n2.products.create({ slug: 'udel-e4', name: 'User Del E4', keyPrefix: 'UD4' });
    const pol = n2.policies.create({
      productId: prod.id,
      name: 'Borrow & Revive',
      model: 'FLOATING',
      maxMachines: 4,
      leaseTtlSeconds: 60,
      cullStrategy: 'KEEP_DEAD',
      resurrectionStrategy: '15_MINUTE_REVIVE',
      allowBorrow: true,
      maxBorrowSeconds: 3600,
    });

    const user = await n2.users.create({
      username: 'e4_victim',
      email: 'e4_victim@example.com',
      password: 'VictimPassword#2026!',
      role: 'user',
    });

    // Owned license (licenses.user_id = user.id) with BOTH an active lease AND a dead lease
    const { license: licOwned } = n2.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      userId: user.id,
      nowMs: now0,
    });
    const actOwnedDead = n2.machinesAndLeases.activate({
      licenseId: licOwned.id,
      fingerprint: 'E4-OWNED-DEAD-0001',
      nowMs: now0,
    });
    n2.machinesAndLeases.reapDeadLeases(now0 + 70_000);
    expect(n2.machinesAndLeases.getLeaseById(actOwnedDead.lease!.id)?.status).toBe('dead');

    const actOwnedActive = n2.machinesAndLeases.activate({
      licenseId: licOwned.id,
      fingerprint: 'E4-OWNED-ACT-0002',
      nowMs: now0 + 75_000,
    });

    // Unowned license (licenses.user_id = null) with a direct user_id lease (leases.user_id = user.id)
    const { license: licDirect } = n2.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: now0,
    });
    const actDirectActive = n2.machinesAndLeases.activate({
      licenseId: licDirect.id,
      fingerprint: 'E4-DIRECT-ACT-0003',
      userId: user.id,
      nowMs: now0 + 75_000,
    });

    // Upload an open vault file & issue a ticket BEFORE delete
    const vaultFile = await n2.fileVault.uploadStream({
      productId: prod.id,
      fileid: 'e4-payload',
      filename: 'payload.bin',
      stream: Readable.from([Buffer.from('E4_VAULT_SECRET_DATA', 'utf8')]),
    });
    const preDeleteTicket = n2.fileVault.issueDownloadTicket({
      fileId: vaultFile.id,
      leaseId: actOwnedActive.lease!.id,
      licenseId: licOwned.id,
      nowMs: now0 + 76_000,
    });

    const kickEvents: RevocationEvent[] = [];
    n1.bus.on('USER_SESSIONS_KICKED', (e) => kickEvents.push(e));
    const sysBefore = n1.epochs.get('system');

    // Delete user
    n2.users.delete(user.id, 'super_admin', now0 + 80_000);

    // Multi-node propagation & epoch bump
    expect(kickEvents.length).toBe(1);
    expect(n1.epochs.get('system')).toBeGreaterThan(sysBefore);
    expect(n1.epochs.get('system')).toBe(n2.epochs.get('system'));

    // All 3 leases MUST be status = 'revoked' with revoke_reason = 'User deleted'
    for (const lid of [actOwnedDead.lease!.id, actOwnedActive.lease!.id, actDirectActive.lease!.id]) {
      const row = n2.machinesAndLeases.getLeaseById(lid)!;
      expect(row.status).toBe('revoked');
      expect(row.revokeReason).toBe('User deleted');
      expect(row.userId).toBeNull();
    }

    // Post-delete heartbeat MUST reject ALL leases (active & dead, owned & direct) with REVOKED
    for (const tok of [
      actOwnedDead.leaseToken!,
      actOwnedActive.leaseToken!,
      actDirectActive.leaseToken!,
    ]) {
      expect(
        n2.machinesAndLeases.heartbeat({ leaseToken: tok, nowMs: now0 + 85_000 }),
      ).toMatchObject({ valid: false, code: 'REVOKED' });
    }

    // Post-delete issueDownloadTicket MUST throw 403 FORBIDDEN
    expect(() =>
      n2.fileVault.issueDownloadTicket({
        fileId: vaultFile.id,
        leaseId: actOwnedActive.lease!.id,
        licenseId: licOwned.id,
        nowMs: now0 + 85_000,
      }),
    ).toThrowError(CoreError);
    try {
      n2.fileVault.issueDownloadTicket({
        fileId: vaultFile.id,
        leaseId: actOwnedActive.lease!.id,
        licenseId: licOwned.id,
        nowMs: now0 + 85_000,
      });
    } catch (err) {
      expect((err as CoreError).httpStatus).toBe(403);
    }

    // Pre-delete download ticket MUST fail consumeDownloadTicket with 403 FORBIDDEN
    try {
      n2.fileVault.consumeDownloadTicket(preDeleteTicket.ticket, vaultFile.id, now0 + 85_000);
      expect.unreachable('Expected 403 FORBIDDEN on pre-delete ticket');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).httpStatus).toBe(403);
    }

    // Post-delete borrow() MUST throw 401 UNAUTHORIZED
    try {
      n2.machinesAndLeases.borrow({
        leaseToken: actOwnedActive.leaseToken!,
        durationSeconds: 300,
        nowMs: now0 + 85_000,
      });
      expect.unreachable('Expected 401 UNAUTHORIZED on post-delete borrow');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).httpStatus).toBe(401);
    }
  });

  it('[E5] enforces policy.allowBorrow in LicenseService.generateOfflineCert() for domain: borrow', () => {
    const ctx = makeMemoryCtx();
    const now0 = 1_800_000_000_000;
    const prod = ctx.products.create({ slug: 'borrow-gate-e5', name: 'Borrow Gate E5', keyPrefix: 'BG5' });

    const polNoOffNoBorrow = ctx.policies.create({
      productId: prod.id,
      name: 'No Offline No Borrow',
      model: 'NODE_LOCKED',
      allowOffline: false,
      allowBorrow: false,
      maxMachines: 1,
    });
    const polOffNoBorrow = ctx.policies.create({
      productId: prod.id,
      name: 'Offline Only No Borrow',
      model: 'NODE_LOCKED',
      allowOffline: true,
      allowBorrow: false,
      maxMachines: 1,
    });
    const polNoOffYesBorrow = ctx.policies.create({
      productId: prod.id,
      name: 'Borrow Allowed No General Offline',
      model: 'FLOATING',
      allowOffline: false,
      allowBorrow: true,
      maxBorrowSeconds: 3600,
      maxMachines: 2,
    });

    const { license: licA, plaintextKey: keyA } = ctx.licenses.create({
      productId: prod.id,
      policyId: polNoOffNoBorrow.id,
      nowMs: now0,
    });
    const { license: licB } = ctx.licenses.create({
      productId: prod.id,
      policyId: polOffNoBorrow.id,
      nowMs: now0,
    });
    const { license: licC, plaintextKey: keyC } = ctx.licenses.create({
      productId: prod.id,
      policyId: polNoOffYesBorrow.id,
      nowMs: now0,
    });

    // 1. allowOffline: false & allowBorrow: false -> domain: 'borrow' MUST throw 403 FORBIDDEN (both algs)
    for (const alg of ['base64+ed25519', 'aes-256-gcm+ed25519'] as const) {
      try {
        ctx.licenses.generateOfflineCert(licA.id, {
          domain: 'borrow',
          alg,
          canonicalLicenseKey: alg === 'aes-256-gcm+ed25519' ? keyA : undefined,
          fingerprint: 'E5-MACH-A-0001',
          nowMs: now0,
        });
        expect.unreachable('Expected 403 FORBIDDEN when allowBorrow=false & allowOffline=false');
      } catch (err) {
        expect(err).toBeInstanceOf(CoreError);
        expect((err as CoreError).code).toBe('FORBIDDEN');
        expect((err as CoreError).httpStatus).toBe(403);
      }
    }

    // 2. allowOffline: true & allowBorrow: false -> domain: 'borrow' MUST throw 403 FORBIDDEN, domain: 'license' still succeeds
    try {
      ctx.licenses.generateOfflineCert(licB.id, {
        domain: 'borrow',
        alg: 'base64+ed25519',
        fingerprint: 'E5-MACH-B-0001',
        nowMs: now0,
      });
      expect.unreachable('Expected 403 FORBIDDEN when allowBorrow=false & allowOffline=true');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('FORBIDDEN');
      expect((err as CoreError).httpStatus).toBe(403);
    }
    const licCertB = ctx.licenses.generateOfflineCert(licB.id, {
      domain: 'license',
      alg: 'base64+ed25519',
      nowMs: now0,
    });
    expect(
      verifyOfflineCert(licCertB.pem, (kid) => ctx.signingKeys.getVerificationKey(kid), {
        expectedDomain: 'license',
        nowMs: now0,
      }).valid,
    ).toBe(true);

    // 3. allowOffline: false & allowBorrow: true -> domain: 'borrow' SUCCEEDS, domain: 'license' throws 403 FORBIDDEN
    const borrowCertC = ctx.licenses.generateOfflineCert(licC.id, {
      domain: 'borrow',
      alg: 'aes-256-gcm+ed25519',
      canonicalLicenseKey: keyC,
      fingerprint: 'E5-MACH-C-0001',
      ttlSeconds: 600,
      nowMs: now0,
    });
    const verifiedBorrow = verifyOfflineCert(
      borrowCertC.pem,
      (kid) => ctx.signingKeys.getVerificationKey(kid),
      {
        expectedDomain: 'borrow',
        canonicalLicenseKey: keyC,
        fingerprint: 'E5-MACH-C-0001',
        nowMs: now0,
      },
    );
    expect(verifiedBorrow.valid).toBe(true);

    try {
      ctx.licenses.generateOfflineCert(licC.id, {
        domain: 'license',
        alg: 'base64+ed25519',
        nowMs: now0,
      });
      expect.unreachable('Expected 403 FORBIDDEN for domain: license when allowOffline=false');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('FORBIDDEN');
      expect((err as CoreError).httpStatus).toBe(403);
    }
  });

  it('[E6] leaves 0 lingering PubSubAdapter handlers when RevocationBus.close() completes mid-start()', async () => {
    const activeHandlers = new Set<(message: string) => void>();
    const pendingSubscribes: Array<() => void> = [];

    const delayedAdapter: PubSubAdapter = {
      async publish(_channel, message) {
        for (const h of [...activeHandlers]) {
          h(message);
        }
      },
      async subscribe(_channel, handler) {
        await new Promise<void>((resolve) => {
          pendingSubscribes.push(() => {
            activeHandlers.add(handler);
            resolve();
          });
        });
      },
      async unsubscribe(_channel, handler) {
        if (handler) {
          activeHandlers.delete(handler);
        } else {
          activeHandlers.clear();
        }
      },
      async close() {
        activeHandlers.clear();
      },
    };

    const errors: unknown[] = [];
    const received: RevocationEvent[] = [];
    const bus = new RevocationBus({
      adapter: delayedAdapter,
      onError: (err) => errors.push(err),
    });
    bus.onAny((ev) => received.push(ev));

    // Start asynchronously, then close BEFORE adapter.subscribe() finishes
    const startPromise = bus.start();
    expect(pendingSubscribes.length).toBe(1);
    await bus.close();

    // Now let delayed adapter.subscribe() resolve
    pendingSubscribes.shift()!();
    await startPromise;

    // Zero lingering handlers & zero post-close error/event dispatches
    expect(activeHandlers.size).toBe(0);
    await delayedAdapter.publish('sls:revocations', '{malformed-json');
    expect(errors.length).toBe(0);
    expect(received.length).toBe(0);

    // Also verify overlapping start1 -> close -> start2 leaves ONLY start2's handler active
    const received2: RevocationEvent[] = [];
    bus.onAny((ev) => received2.push(ev));
    const start1 = bus.start();
    await bus.close();
    bus.onAny((ev) => received2.push(ev));
    const start2 = bus.start();
    expect(pendingSubscribes.length).toBe(2);

    // Resolve start2 first, then resolve stale start1
    const resolve1 = pendingSubscribes.shift()!;
    const resolve2 = pendingSubscribes.shift()!;
    resolve2();
    await start2;
    resolve1();
    await start1;

    expect(activeHandlers.size).toBe(1);
    await delayedAdapter.publish(
      'sls:revocations',
      JSON.stringify({
        instanceId: 'other-node',
        event: {
          type: 'PRODUCT_UPDATED',
          productId: 'p-1',
          epoch: 2,
          at: new Date().toISOString(),
        },
      }),
    );
    expect(received2.length).toBe(1);
    await bus.close();
    expect(activeHandlers.size).toBe(0);
  });
});
