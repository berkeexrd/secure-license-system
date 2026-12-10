import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Worker } from 'node:worker_threads';
import { afterEach, describe, expect, it } from 'vitest';
import {
  type CoreContext,
  CoreError,
  createCoreContext,
  loadConfig,
  verifyOfflineCert,
} from '../src/index.js';

const CORE_DIST_INDEX_URL = pathToFileURL(
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'index.js'),
).href;

describe('HWID fuzzy matching, anti-trial-abuse, leases, borrow & 50-parallel worker_threads TOCTOU', () => {
  const tempDirs: string[] = [];
  const contexts: CoreContext[] = [];

  function makeMemoryCtx(): CoreContext {
    const cfg = loadConfig({ NODE_ENV: 'test', DB_PATH: ':memory:' });
    const ctx = createCoreContext(cfg, { sweepIntervalMs: 0 });
    contexts.push(ctx);
    return ctx;
  }

  afterEach(async () => {
    for (const c of contexts.splice(0)) {
      await c.close();
    }
    for (const d of tempDirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('prevents seat TOCTOU under 50 parallel activations across real multi-connection worker_threads on WAL DB AND keeps same-machine retries idempotent', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-toctou-'));
    tempDirs.push(dir);
    const dbPath = path.join(dir, 'toctou.db');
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

    const prod = ctx.products.create({ slug: 'race-app', name: 'Race App', keyPrefix: 'RAC' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Single Seat Floating',
      model: 'FLOATING',
      maxMachines: 1,
      overageStrategy: 'NO_OVERAGE',
    });
    const { license } = ctx.licenses.create({ productId: prod.id, policyId: pol.id });

    // Worker script that opens its own independent SQLite WAL connection via @sls/core dist
    const workerCode = `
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
        Atomics.notify(barrier, 1);
        // Wait for all workers to be connected and armed
        while (Atomics.load(barrier, 0) === 0) {
          Atomics.wait(barrier, 0, 0, 50);
        }
        const codes = [];
        try {
          for (const fp of workerData.fingerprints) {
            const res = ctx.machinesAndLeases.activate({
              licenseId: workerData.licenseId,
              fingerprint: fp,
            });
            codes.push(res.code);
          }
        } finally {
          await ctx.close();
        }
        parentPort.postMessage(codes);
      })().catch((err) => {
        parentPort.postMessage({ error: err.stack || String(err) });
      });
    `;

    const runBarrierWorkers = async (batches: string[][]): Promise<string[]> => {
      const barrierBuf = new SharedArrayBuffer(8);
      const barrier = new Int32Array(barrierBuf);

      const promises = batches.map(
        (fingerprints) =>
          new Promise<string[]>((resolve, reject) => {
            const w = new Worker(workerCode, {
              eval: true,
              workerData: {
                coreDistUrl: CORE_DIST_INDEX_URL,
                dbPath,
                masterKek,
                keyPepper,
                tokenPepper,
                licenseId: license.id,
                fingerprints,
                barrierBuf,
              },
            });
            w.on('message', (msg) => {
              if (Array.isArray(msg)) resolve(msg);
              else reject(new Error(String(msg?.error ?? 'Worker error')));
            });
            w.on('error', reject);
          }),
      );

      // Wait until all workers are armed
      while (Atomics.load(barrier, 1) < batches.length) {
        await new Promise((r) => setTimeout(r, 10));
      }
      // Fire all workers simultaneously!
      Atomics.store(barrier, 0, 1);
      Atomics.notify(barrier, 0);

      const nested = await Promise.all(promises);
      return nested.flat();
    };

    // 10 real OS worker threads × 5 distinct HWIDs = 50 parallel activations against max_machines = 1
    const distinctBatches: string[][] = [];
    for (let t = 0; t < 10; t++) {
      const batch: string[] = [];
      for (let j = 0; j < 5; j++) {
        batch.push(`distinct-hwid-worker-${t}-item-${j}-${crypto.randomBytes(4).toString('hex')}`);
      }
      distinctBatches.push(batch);
    }

    const distinctCodes = await runBarrierWorkers(distinctBatches);
    expect(distinctCodes).toHaveLength(50);
    const validCount = distinctCodes.filter((c) => c === 'VALID').length;
    const tooManyCount = distinctCodes.filter((c) => c === 'TOO_MANY_MACHINES').length;
    expect(validCount).toBe(1);
    expect(tooManyCount).toBe(49);

    const activeMachines = ctx.machinesAndLeases.listMachines({
      licenseId: license.id,
      status: 'active',
    });
    expect(activeMachines.meta.total).toBe(1);

    // Parallel idempotent same-machine re-activation on a fresh single-seat license
    const { license: lic2 } = ctx.licenses.create({ productId: prod.id, policyId: pol.id });
    const sameHwid = 'same-machine-hwid-99999999';
    const sameBatches = Array.from({ length: 10 }, () => [sameHwid]);
    const barrierBuf2 = new SharedArrayBuffer(8);
    const barrier2 = new Int32Array(barrierBuf2);

    const sameResults = await (async () => {
      const ps = sameBatches.map(
        (fingerprints) =>
          new Promise<string[]>((resolve, reject) => {
            const w = new Worker(workerCode, {
              eval: true,
              workerData: {
                coreDistUrl: CORE_DIST_INDEX_URL,
                dbPath,
                masterKek,
                keyPepper,
                tokenPepper,
                licenseId: lic2.id,
                fingerprints,
                barrierBuf: barrierBuf2,
              },
            });
            w.on('message', (msg) => {
              if (Array.isArray(msg)) resolve(msg);
              else reject(new Error(String(msg?.error ?? 'Worker error')));
            });
            w.on('error', reject);
          }),
      );
      while (Atomics.load(barrier2, 1) < sameBatches.length) {
        await new Promise((r) => setTimeout(r, 10));
      }
      Atomics.store(barrier2, 0, 1);
      Atomics.notify(barrier2, 0);
      return (await Promise.all(ps)).flat();
    })();

    expect(sameResults).toHaveLength(10);
    expect(sameResults.every((c) => c === 'VALID')).toBe(true);
    expect(
      ctx.machinesAndLeases.listMachines({ licenseId: lic2.id, status: 'active' }).meta.total,
    ).toBe(1);
  });

  it('enforces fuzzy HWID strategies, anti-trial-abuse surviving soft-deactivation, VM block, HW quotas & reset cooldown', () => {
    const ctx = makeMemoryCtx();
    const prod = ctx.products.create({ slug: 'hwid-app', name: 'HWID App', keyPrefix: 'HWD' });

    // 1. FUZZY_MOST (4/5 match passes with driftDetected=true, EXACT fails)
    const fuzzyPol = ctx.policies.create({
      productId: prod.id,
      name: 'Fuzzy Policy',
      model: 'NODE_LOCKED',
      maxMachines: 1,
      hwidMatchingStrategy: 'FUZZY_MOST',
      blockVms: true,
      maxCores: 16,
      maxMemoryBytes: 32 * 1024 ** 3,
      maxDiskBytes: 500 * 1024 ** 3,
      maxHwidResets: 1,
      hwidResetCooldownHours: 24,
    });
    const { license: fuzzyLic } = ctx.licenses.create({ productId: prod.id, policyId: fuzzyPol.id });

    // Reject placeholder HWIDs
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: fuzzyLic.id,
        fingerprint: 'placeholder_hwid',
      }).code,
    ).toBe('MALFORMED_REQUEST');

    // Reject VMs
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: fuzzyLic.id,
        fingerprint: 'real-machine-fp-0001',
        isVm: true,
      }).code,
    ).toBe('VM_NOT_ALLOWED');

    // Reject excess hardware quotas
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: fuzzyLic.id,
        fingerprint: 'real-machine-fp-0001',
        cores: 32,
      }).code,
    ).toBe('TOO_MANY_CORES');
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: fuzzyLic.id,
        fingerprint: 'real-machine-fp-0001',
        memoryBytes: 64 * 1024 ** 3,
      }).code,
    ).toBe('TOO_MUCH_MEMORY');
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: fuzzyLic.id,
        fingerprint: 'real-machine-fp-0001',
        diskBytes: 1000 * 1024 ** 3,
      }).code,
    ).toBe('TOO_MUCH_DISK');

    const baseComponents = [
      { type: 'cpu_id' as const, value: 'CPU-INTEL-9900K' },
      { type: 'motherboard' as const, value: 'MB-ASUS-Z790-001' },
      { type: 'disk' as const, value: 'NVME-SAMSUNG-990' },
      { type: 'os_machine_id' as const, value: 'OS-UUID-OLD-111' },
      { type: 'mac' as const, value: 'AA:BB:CC:DD:EE:FF' },
    ];
    const now0 = 1_800_000_000_000;
    const act1 = ctx.machinesAndLeases.activate({
      licenseId: fuzzyLic.id,
      fingerprint: 'machine-fp-orig-001',
      components: baseComponents,
      cores: 8,
      nowMs: now0,
    });
    expect(act1.valid).toBe(true);

    // 4/5 components match (MAC changed + fingerprint changed) -> FUZZY_MOST matches with driftDetected!
    const driftedComponents = [
      ...baseComponents.slice(0, 4),
      { type: 'mac' as const, value: '11:22:33:44:55:66' },
    ];
    const actDrifted = ctx.machinesAndLeases.activate({
      licenseId: fuzzyLic.id,
      fingerprint: 'machine-fp-drifted-001',
      components: driftedComponents,
      nowMs: now0 + 5000,
    });
    expect(actDrifted.valid).toBe(true);
    expect(actDrifted.driftDetected).toBe(true);
    expect(actDrifted.machine?.id).toBe(act1.machine?.id);

    // WEIGHTED_SCORE test (motherboard 35 + disk 25 = 60/100 >= 0.60 passes)
    const weightedPol = ctx.policies.create({
      productId: prod.id,
      name: 'Weighted Policy',
      model: 'NODE_LOCKED',
      maxMachines: 1,
      hwidMatchingStrategy: 'WEIGHTED_SCORE',
    });
    const { license: wLic } = ctx.licenses.create({ productId: prod.id, policyId: weightedPol.id });
    const wAct1 = ctx.machinesAndLeases.activate({
      licenseId: wLic.id,
      fingerprint: 'weighted-fp-orig',
      components: baseComponents,
    });
    expect(wAct1.valid).toBe(true);
    const wAct2 = ctx.machinesAndLeases.activate({
      licenseId: wLic.id,
      fingerprint: 'weighted-fp-new',
      components: [
        { type: 'motherboard', value: 'MB-ASUS-Z790-001' }, // 35
        { type: 'disk', value: 'NVME-SAMSUNG-990' }, // 25 -> 60/100 = 0.60
        { type: 'cpu_id', value: 'CPU-NEW' },
        { type: 'os_machine_id', value: 'OS-NEW' },
        { type: 'mac', value: 'FF:EE:DD:CC:BB:AA' },
      ],
    });
    expect(wAct2.valid).toBe(true);
    expect(wAct2.driftDetected).toBe(true);

    // 2. Anti-trial-abuse UNIQUE_PER_POLICY surviving OS reinstall AND soft-deactivation
    const trialPol = ctx.policies.create({
      productId: prod.id,
      name: 'Trial Policy',
      model: 'TRIAL',
      maxMachines: 1,
      hwidUniquenessStrategy: 'UNIQUE_PER_POLICY',
    });
    const { license: trial1 } = ctx.licenses.create({ productId: prod.id, policyId: trialPol.id });
    const { license: trial2 } = ctx.licenses.create({ productId: prod.id, policyId: trialPol.id });

    const tAct1 = ctx.machinesAndLeases.activate({
      licenseId: trial1.id,
      fingerprint: 'trial-box-fp-001',
      components: [
        { type: 'motherboard', value: 'MB-TRIAL-UNIQUE-99' },
        { type: 'os_machine_id', value: 'OS-INSTALL-1' },
      ],
    });
    expect(tAct1.valid).toBe(true);

    // Soft-deactivate first trial machine
    ctx.machinesAndLeases.deactivate({
      machineId: tAct1.machine!.id,
      isAdminOverride: true,
      reason: 'User deactivated',
      actorId: 'admin-1',
    });

    // Attempt second trial license with different OS & fingerprint but same motherboard -> TRIAL_ALREADY_USED!
    const tAct2 = ctx.machinesAndLeases.activate({
      licenseId: trial2.id,
      fingerprint: 'trial-box-fp-reinstalled',
      components: [
        { type: 'motherboard', value: 'MB-TRIAL-UNIQUE-99' },
        { type: 'os_machine_id', value: 'OS-INSTALL-2-FRESH' },
      ],
    });
    expect(tAct2.valid).toBe(false);
    expect(tAct2.code).toBe('TRIAL_ALREADY_USED');

    // 3. Self-service HWID reset cooldown & limit enforcement
    const cooldownPol = ctx.policies.create({
      productId: prod.id,
      name: 'Cooldown Policy',
      model: 'NODE_LOCKED',
      maxMachines: 2,
      maxHwidResets: 2,
      hwidResetCooldownHours: 24,
    });
    const { license: cdLic } = ctx.licenses.create({ productId: prod.id, policyId: cooldownPol.id });
    const mA = ctx.machinesAndLeases.activate({
      licenseId: cdLic.id,
      fingerprint: 'cd-machine-a-001',
      nowMs: now0,
    });
    const mB = ctx.machinesAndLeases.activate({
      licenseId: cdLic.id,
      fingerprint: 'cd-machine-b-002',
      nowMs: now0,
    });
    expect(mA.valid && mB.valid).toBe(true);

    // First self-service deactivate succeeds
    ctx.machinesAndLeases.deactivate({
      machineId: mA.machine!.id,
      isSelfService: true,
      nowMs: now0 + 1000,
    });
    // Immediate second self-service deactivate blocked by 24h cooldown (429 HWID_RESET_COOLDOWN)
    try {
      ctx.machinesAndLeases.deactivate({
        machineId: mB.machine!.id,
        isSelfService: true,
        nowMs: now0 + 2000,
      });
      expect.unreachable('Expected HWID_RESET_COOLDOWN');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('HWID_RESET_COOLDOWN');
      expect((err as CoreError).httpStatus).toBe(429);
    }
  });

  it('handles heartbeats, rotation, dead-lease reaper (DEACTIVATE_DEAD vs KEEP_DEAD + 5m revive), overage, PER_INSTANCE & offline borrow', () => {
    const ctx = makeMemoryCtx();
    const prod = ctx.products.create({ slug: 'float-app', name: 'Float App', keyPrefix: 'FLT' });
    const now0 = 1_800_000_000_000;

    // 1. Overage 1.5x (base 2 -> effective 3) + DEACTIVATE_DEAD
    const overagePol = ctx.policies.create({
      productId: prod.id,
      name: 'Floating Overage',
      model: 'FLOATING',
      maxMachines: 2,
      overageStrategy: 'ALLOW_1_5X_OVERAGE',
      leaseTtlSeconds: 60,
      cullStrategy: 'DEACTIVATE_DEAD',
      allowBorrow: true,
      maxBorrowSeconds: 86400,
    });
    const { license: oLic, plaintextKey: oKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: overagePol.id,
      nowMs: now0,
    });

    const a1 = ctx.machinesAndLeases.activate({ licenseId: oLic.id, fingerprint: 'flt-node-0001', nowMs: now0 });
    const a2 = ctx.machinesAndLeases.activate({ licenseId: oLic.id, fingerprint: 'flt-node-0002', nowMs: now0 });
    const a3 = ctx.machinesAndLeases.activate({ licenseId: oLic.id, fingerprint: 'flt-node-0003', nowMs: now0 });
    const a4 = ctx.machinesAndLeases.activate({ licenseId: oLic.id, fingerprint: 'flt-node-0004', nowMs: now0 });
    expect(a1.valid && a2.valid && a3.valid).toBe(true);
    expect(a3.overage).toBe(true);
    expect(a4.valid).toBe(false);
    expect(a4.code).toBe('TOO_MANY_MACHINES');

    // Heartbeat renew & rotate token
    const hb = ctx.machinesAndLeases.heartbeat({
      leaseToken: a1.leaseToken!,
      rotateToken: true,
      nowMs: now0 + 30_000,
    });
    expect(hb.valid).toBe(true);
    expect(hb.leaseToken).not.toBe(a1.leaseToken);

    // Offline borrow + verify signed borrow .lic cert + early release
    const borrowed = ctx.machinesAndLeases.borrow({
      leaseToken: hb.leaseToken!,
      durationSeconds: 3600,
      canonicalLicenseKey: oKey,
      fingerprint: 'flt-node-0001',
      nowMs: now0 + 35_000,
    });
    expect(borrowed.lease.isBorrowed).toBe(true);
    const verifiedBorrow = verifyOfflineCert(
      borrowed.borrowCertPem,
      (kid) => ctx.signingKeys.getVerificationKey(kid),
      {
        expectedDomain: 'borrow',
        canonicalLicenseKey: oKey,
        fingerprint: 'flt-node-0001',
        nowMs: now0 + 40_000,
      },
    );
    expect(verifiedBorrow.valid).toBe(true);
    expect(ctx.machinesAndLeases.releaseLease({ leaseToken: hb.leaseToken! }).released).toBe(true);

    // Reap dead leases on a2 & a3 after 65s -> frees seats under DEACTIVATE_DEAD
    const reaped = ctx.machinesAndLeases.reapDeadLeases(now0 + 65_000);
    expect(reaped.reapedLeases).toBe(2);
    expect(reaped.deactivatedMachines).toBe(2);

    // 2. KEEP_DEAD + 5_MINUTE_REVIVE resurrection window
    const revivePol = ctx.policies.create({
      productId: prod.id,
      name: 'Keep Dead Revive',
      model: 'FLOATING',
      maxMachines: 1,
      leaseTtlSeconds: 60,
      cullStrategy: 'KEEP_DEAD',
      resurrectionStrategy: '5_MINUTE_REVIVE',
    });
    const { license: rLic } = ctx.licenses.create({ productId: prod.id, policyId: revivePol.id, nowMs: now0 });
    const rAct = ctx.machinesAndLeases.activate({
      licenseId: rLic.id,
      fingerprint: 'revive-node-001',
      nowMs: now0,
    });
    expect(rAct.valid).toBe(true);

    // Expire at +70s -> marked dead (KEEP_DEAD keeps seat reserved!)
    const reaped2 = ctx.machinesAndLeases.reapDeadLeases(now0 + 70_000);
    expect(reaped2.markedDeadMachines).toBe(1);
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: rLic.id,
        fingerprint: 'intruder-node-002',
        nowMs: now0 + 80_000,
      }).code,
    ).toBe('TOO_MANY_MACHINES');

    // Heartbeat within 5 min window revives lease!
    const revived = ctx.machinesAndLeases.heartbeat({
      leaseToken: rAct.leaseToken!,
      nowMs: now0 + 180_000,
    });
    expect(revived.valid).toBe(true);
    expect(revived.resurrected).toBe(true);

    // Beyond 5 min window -> HEARTBEAT_DEAD
    const deadHb = ctx.machinesAndLeases.heartbeat({
      leaseToken: rAct.leaseToken!,
      nowMs: now0 + 180_000 + 60_000 + 360_000,
    });
    expect(deadHb.valid).toBe(false);
    expect(deadHb.code).toBe('HEARTBEAT_DEAD');

    // 3. PER_INSTANCE enforces maxProcesses
    const procPol = ctx.policies.create({
      productId: prod.id,
      name: 'Per Instance',
      model: 'FLOATING',
      maxMachines: 1,
      maxProcesses: 2,
      leasingStrategy: 'PER_INSTANCE',
    });
    const { license: pLic } = ctx.licenses.create({ productId: prod.id, policyId: procPol.id, nowMs: now0 });
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: pLic.id,
        fingerprint: 'proc-host-0001',
        instanceId: 'pid-1',
        nowMs: now0,
      }).valid,
    ).toBe(true);
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: pLic.id,
        fingerprint: 'proc-host-0001',
        instanceId: 'pid-2',
        nowMs: now0,
      }).valid,
    ).toBe(true);
    expect(
      ctx.machinesAndLeases.activate({
        licenseId: pLic.id,
        fingerprint: 'proc-host-0001',
        instanceId: 'pid-3',
        nowMs: now0,
      }).code,
    ).toBe('TOO_MANY_PROCESSES');
  });
});
