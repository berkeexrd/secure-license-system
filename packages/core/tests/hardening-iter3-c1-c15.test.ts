import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable, Writable } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Worker } from 'node:worker_threads';
import { afterEach, describe, expect, it } from 'vitest';
import {
  assertSafeWebhookUrlSyntax,
  computeHttpDigest,
  type CoreContext,
  CoreError,
  createCoreContext,
  createLogger,
  CryptoError,
  ed25519PrivateKeyFromPkcs8Der,
  ed25519Sign,
  generateEd25519KeyPair,
  generateTotp,
  InProcessPubSubAdapter,
  loadConfig,
  parseNormalizedIp,
  type RevocationEvent,
  signHttpResponse,
  SsrfError,
  verifyOfflineCert,
  verifyRfc9421ResponseSignature,
} from '../src/index.js';

const CORE_DIST_INDEX_URL = pathToFileURL(
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'index.js'),
).href;

describe('Iteration 3 Precision Hardening Regression Suite (C1–C15)', () => {
  const tempDirs: string[] = [];
  const contexts: CoreContext[] = [];

  function makeTempDir(prefix = 'sls-iter3-'): string {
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

  function makeFileCtx(dir: string): {
    ctx: CoreContext;
    dbPath: string;
    vaultDir: string;
    secrets: { masterKek: string; keyPepper: string; tokenPepper: string };
  } {
    const dbPath = path.join(dir, 'test.db');
    const vaultDir = path.join(dir, 'vault');
    const secrets = {
      masterKek: crypto.randomBytes(32).toString('hex'),
      keyPepper: crypto.randomBytes(32).toString('hex'),
      tokenPepper: crypto.randomBytes(32).toString('hex'),
    };
    const cfg = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: dbPath,
      VAULT_DIR: vaultDir,
      MASTER_KEK: secrets.masterKek,
      KEY_PEPPER: secrets.keyPepper,
      TOKEN_PEPPER: secrets.tokenPepper,
    });
    const ctx = createCoreContext(cfg, { sweepIntervalMs: 0 });
    contexts.push(ctx);
    return { ctx, dbPath, vaultDir, secrets };
  }

  afterEach(async () => {
    for (const c of contexts.splice(0)) {
      await c.close();
    }
    for (const d of tempDirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  it('[C1] blocks cross-machine and wrong-key offline borrow certificate forgery in MachineAndLeaseService.borrow()', () => {
    const ctx = makeMemoryCtx();
    const now0 = 1_800_000_000_000;
    const prod = ctx.products.create({ slug: 'borrow-c1', name: 'Borrow C1', keyPrefix: 'BRW' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Floating Borrow',
      model: 'FLOATING',
      maxMachines: 1,
      leaseTtlSeconds: 300,
      allowBorrow: true,
      maxBorrowSeconds: 86_400,
    });
    const { license: lic1, plaintextKey: key1 } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: now0,
    });
    const { plaintextKey: key2 } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: now0,
    });

    const act = ctx.machinesAndLeases.activate({
      licenseId: lic1.id,
      fingerprint: 'BORROW-MACH-1111',
      nowMs: now0,
    });
    expect(act.valid).toBe(true);
    const origExpiresAt = act.lease!.expiresAt;

    // 1. Cross-machine fingerprint forgery (both encrypted and base64) MUST throw 403 FORBIDDEN
    for (const alg of ['aes-256-gcm+ed25519', 'base64+ed25519'] as const) {
      let caught: unknown;
      try {
        ctx.machinesAndLeases.borrow({
          leaseToken: act.leaseToken!,
          durationSeconds: 3600,
          alg,
          canonicalLicenseKey: key1,
          fingerprint: 'PIRATE-MACHINE-B-HWID-9999',
          nowMs: now0 + 1000,
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(CoreError);
      expect((caught as CoreError).code).toBe('FORBIDDEN');
      expect((caught as CoreError).httpStatus).toBe(403);
    }

    // 2. Wrong canonicalLicenseKey MUST throw 403 FORBIDDEN (both encrypted and base64)
    for (const alg of ['aes-256-gcm+ed25519', 'base64+ed25519'] as const) {
      let caught: unknown;
      try {
        ctx.machinesAndLeases.borrow({
          leaseToken: act.leaseToken!,
          durationSeconds: 3600,
          alg,
          canonicalLicenseKey: key2,
          fingerprint: 'BORROW-MACH-1111',
          nowMs: now0 + 1000,
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(CoreError);
      expect((caught as CoreError).code).toBe('FORBIDDEN');
      expect((caught as CoreError).httpStatus).toBe(403);
    }

    // 3. Blank whitespace fingerprint rejected with 400 VALIDATION_ERROR
    expect(() =>
      ctx.machinesAndLeases.borrow({
        leaseToken: act.leaseToken!,
        durationSeconds: 3600,
        alg: 'base64+ed25519',
        fingerprint: '   ',
        nowMs: now0 + 1000,
      }),
    ).toThrow(CoreError);

    // Lease MUST remain completely untouched after all rejected attempts
    const untouched = ctx.machinesAndLeases.getLeaseById(act.lease!.id)!;
    expect(untouched.isBorrowed).toBe(false);
    expect(untouched.expiresAt).toBe(origExpiresAt);

    // 4. Matching padded fingerprint + matching key trims cleanly and produces verifiable borrow cert
    const ok = ctx.machinesAndLeases.borrow({
      leaseToken: act.leaseToken!,
      durationSeconds: 3600,
      alg: 'aes-256-gcm+ed25519',
      canonicalLicenseKey: key1,
      fingerprint: '  BORROW-MACH-1111  ',
      nowMs: now0 + 2000,
    });
    const verified = verifyOfflineCert(
      ok.borrowCertPem,
      (kid) => ctx.signingKeys.getVerificationKey(kid),
      {
        expectedDomain: 'borrow',
        canonicalLicenseKey: key1,
        fingerprint: 'BORROW-MACH-1111',
        nowMs: now0 + 3000,
      },
    );
    expect(verified.valid).toBe(true);
    expect(verified.payload?.machine_fingerprint).toBe('BORROW-MACH-1111');
  });

  it('[C2] defeats UserService.changePassword() mid-Argon2id ban/resetPassword TOCTOU, prevents token_version rollback, and revokes active client leases', async () => {
    const ctx = makeMemoryCtx();
    const oldPw = 'InitialPass#2026!';
    const attackerPw = 'AttackerPw#2026!';
    const adminPw = 'AdminReset#2026!';

    // Case A: Mid-Argon2id ban + admin resetPassword MUST fail changePassword and keep token_version = 3 & adminPw
    const u1 = await ctx.users.create({
      username: 'cp_toctou_ban',
      email: 'cp_toctou_ban@localhost',
      password: oldPw,
    });
    const s1 = ctx.adminSessions.createSession({
      userId: u1.id,
      tokenVersion: u1.tokenVersion,
      ttlSeconds: 3600,
    });

    const errAPromise = ctx.users
      .changePassword(u1.id, oldPw, attackerPw, {
        preserveSessionId: s1.session.id,
      })
      .then(() => null, (e: unknown) => e);
    ctx.users.ban(u1.id, 'Compromised', 'root'); // token_version 1 -> 2
    await ctx.users.resetPassword(u1.id, adminPw, 'root'); // token_version 2 -> 3

    const errA = await errAPromise;
    expect(errA).toBeInstanceOf(CoreError);
    expect((errA as CoreError).code).toBe('FORBIDDEN');
    expect((errA as CoreError).httpStatus).toBe(403);

    const u1After = ctx.users.getById(u1.id)!;
    expect(u1After.status).toBe('banned');
    expect(u1After.tokenVersion).toBe(3);

    ctx.users.unban(u1.id, 'root');
    expect((await ctx.users.authenticate('cp_toctou_ban', attackerPw)).ok).toBe(false);
    expect((await ctx.users.authenticate('cp_toctou_ban', adminPw)).ok).toBe(true);

    // Case B: Mid-Argon2id concurrent resetPassword while still active MUST reject with 401 UNAUTHORIZED
    const u2 = await ctx.users.create({
      username: 'cp_toctou_reset',
      email: 'cp_toctou_reset@localhost',
      password: oldPw,
    });
    const errBPromise = ctx.users
      .changePassword(u2.id, oldPw, attackerPw)
      .then(() => null, (e: unknown) => e);
    await ctx.users.resetPassword(u2.id, adminPw, 'root'); // token_version 1 -> 2

    const errB = await errBPromise;
    expect(errB).toBeInstanceOf(CoreError);
    expect((errB as CoreError).code).toBe('UNAUTHORIZED');
    expect((errB as CoreError).httpStatus).toBe(401);
    expect(ctx.users.getById(u2.id)!.tokenVersion).toBe(2);
    expect((await ctx.users.authenticate('cp_toctou_reset', adminPw)).ok).toBe(true);
    expect((await ctx.users.authenticate('cp_toctou_reset', attackerPw)).ok).toBe(false);

    // Case C: Legitimate changePassword revokes active client leases (both user_id & license-owned)
    const u3 = await ctx.users.create({
      username: 'cp_leases',
      email: 'cp_leases@localhost',
      password: oldPw,
    });
    const prod = ctx.products.create({ slug: 'cp-prod', name: 'CP Prod', keyPrefix: 'CPP' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'CP Pol',
      model: 'FLOATING',
      maxMachines: 4,
      leaseTtlSeconds: 600,
    });
    const { license: licOwned } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      userId: u3.id,
    });
    const { license: licDirect } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
    });
    const actOwned = ctx.machinesAndLeases.activate({
      licenseId: licOwned.id,
      fingerprint: 'cp-lease-mach-001',
    });
    const actDirect = ctx.machinesAndLeases.activate({
      licenseId: licDirect.id,
      fingerprint: 'cp-lease-mach-002',
      userId: u3.id,
    });
    // Force null user_id on actOwned lease to ensure license-owner subquery revokes it too
    ctx.db.prepare('UPDATE leases SET user_id = NULL WHERE id = ?').run(actOwned.lease!.id);

    const keptSess = ctx.adminSessions.createSession({
      userId: u3.id,
      tokenVersion: u3.tokenVersion,
      ttlSeconds: 3600,
    });
    const otherSess = ctx.adminSessions.createSession({
      userId: u3.id,
      tokenVersion: u3.tokenVersion,
      ttlSeconds: 3600,
    });

    await ctx.users.changePassword(u3.id, oldPw, 'FreshStrong#2026!', {
      preserveSessionId: keptSess.session.id,
    });

    expect(ctx.users.getById(u3.id)!.tokenVersion).toBe(2);
    expect(ctx.machinesAndLeases.getLeaseById(actOwned.lease!.id)!.status).toBe('revoked');
    expect(ctx.machinesAndLeases.getLeaseById(actDirect.lease!.id)!.status).toBe('revoked');
    expect(ctx.adminSessions.verifySession(keptSess.sessionToken).valid).toBe(true);
    expect(ctx.adminSessions.verifySession(otherSess.sessionToken).valid).toBe(false);
  });

  it('[C3] redacts logger.child(), grandchild, printf %o/%j nested secrets/buffers and preserves message after top-level Buffer/TypedArray/Date/Array', () => {
    const lines: string[] = [];
    const sink = new Writable({
      write(chunk, _enc, cb) {
        lines.push(chunk.toString('utf8'));
        cb();
      },
    });

    const logger = createLogger({
      level: 'trace',
      destination: sink,
      redactExtra: ['customSecretField'],
    });

    // 1. logger.child() + grandchild nested secrets, mixed-case headers & raw Buffer key bytes
    const child = logger.child({
      user: {
        password: 'LEAK_CHILD_USER_PASS',
        apiKey: 'LEAK_CHILD_APIKEY',
        customSecretField: 'LEAK_CHILD_EXTRA',
      },
      req: {
        headers: {
          'X-Csrf-Token': 'LEAK_CHILD_CSRF',
          'X-Lease-Token': 'LEAK_CHILD_LEASE',
          'Set-Cookie': 'sid=LEAK_CHILD_SETCOOKIE',
        },
      },
      nested: {
        masterKekBuf: Buffer.from('LEAK_CHILD_KEK_BUF'),
        rawBin: Buffer.from('RAW_CHILD_BIN_BYTES'),
      },
    });
    child.info({ extra: 'ok' }, 'child log 1');
    child
      .child({
        deep: {
          secret: 'LEAK_GRANDCHILD_SECRET',
          headers: { 'X-Api-Key': 'LEAK_GRANDCHILD_APIKEY' },
        },
      })
      .info('grandchild log');

    // Non-plain object binding passed to child() must not crash or leak
    logger
      .child(Buffer.from('NONPLAIN_CHILD_SECRET') as unknown as Record<string, unknown>)
      .info('non-plain child ok');

    // 2. Printf-style %o / %j nested object leaks & BigInt args
    logger.info('printf %o', {
      user: { password: 'LEAK_PRINTF_NESTED_O' },
      req: { headers: { 'X-Csrf-Token': 'LEAK_PRINTF_CSRF' } },
      buf: Buffer.from('LEAK_PRINTF_BUF'),
    });
    logger.info('printf %j', { a: { b: { token: 'LEAK_PRINTF_NESTED_J' } } });
    logger.info({ ok: 1 }, 'printf2 %o', { user: { password: 'LEAK_PRINTF_ARG2_NESTED' } });
    logger.info('bigint %s', 9007199254740993n);

    // 3. Top-level Buffer / TypedArray / ArrayBuffer / Date / Array + message MUST preserve message
    logger.info(Buffer.from('abc'), 'IMPORTANT_MSG_AFTER_BUF');
    logger.info(new Uint8Array([1, 2, 3, 4]), 'IMPORTANT_MSG_AFTER_U8');
    logger.info(new ArrayBuffer(8), 'IMPORTANT_MSG_AFTER_AB');
    logger.info(new Date('2026-01-02T03:04:05.000Z'), 'IMPORTANT_MSG_AFTER_DATE');
    logger.info([1, { password: 'LEAK_TOP_ARR_PASSWORD' }], 'IMPORTANT_MSG_AFTER_ARR');

    const fullOutput = lines.join('');

    const forbiddenNeedles = [
      'LEAK_CHILD_USER_PASS',
      'LEAK_CHILD_APIKEY',
      'LEAK_CHILD_EXTRA',
      'LEAK_CHILD_CSRF',
      'LEAK_CHILD_LEASE',
      'LEAK_CHILD_SETCOOKIE',
      'LEAK_CHILD_KEK_BUF',
      'RAW_CHILD_BIN_BYTES',
      'LEAK_GRANDCHILD_SECRET',
      'LEAK_GRANDCHILD_APIKEY',
      'NONPLAIN_CHILD_SECRET',
      'LEAK_PRINTF_NESTED_O',
      'LEAK_PRINTF_CSRF',
      'LEAK_PRINTF_BUF',
      'LEAK_PRINTF_NESTED_J',
      'LEAK_PRINTF_ARG2_NESTED',
      'LEAK_TOP_ARR_PASSWORD',
      '"type":"Buffer"',
    ];
    for (const needle of forbiddenNeedles) {
      expect(fullOutput).not.toContain(needle);
    }

    // All preserved messages MUST be present in parsed JSON lines
    const parsed = lines.map((l) => JSON.parse(l) as Record<string, unknown>);
    const msgs = parsed.map((p) => p.msg);
    expect(msgs).toContain('child log 1');
    expect(msgs).toContain('grandchild log');
    expect(msgs).toContain('non-plain child ok');
    expect(msgs).toContain('IMPORTANT_MSG_AFTER_BUF');
    expect(msgs).toContain('IMPORTANT_MSG_AFTER_U8');
    expect(msgs).toContain('IMPORTANT_MSG_AFTER_AB');
    expect(msgs).toContain('IMPORTANT_MSG_AFTER_DATE');
    expect(msgs).toContain('IMPORTANT_MSG_AFTER_ARR');
    expect(fullOutput).toContain('9007199254740993');
    expect(parsed.find((p) => p.msg === 'IMPORTANT_MSG_AFTER_BUF')?.value).toBe('[Buffer 3B]');
  });

  it('[C4] syncs SigningKeyService revocations/rotations and PolicyService/EntitlementService/LicenseService mutations across cluster nodes over RevocationBus', async () => {
    const dir = makeTempDir('sls-c4-cluster-');
    const dbPath = path.join(dir, 'cluster.db');
    const mk = crypto.randomBytes(32).toString('hex');
    const kp = crypto.randomBytes(32).toString('hex');
    const tp = crypto.randomBytes(32).toString('hex');
    const adapter = new InProcessPubSubAdapter();

    const makeCfg = () =>
      loadConfig({
        NODE_ENV: 'test',
        DB_PATH: dbPath,
        MASTER_KEK: mk,
        KEY_PEPPER: kp,
        TOKEN_PEPPER: tp,
      });

    const nodeA = createCoreContext(makeCfg(), { pubSubAdapter: adapter, sweepIntervalMs: 0 });
    const nodeB = createCoreContext(makeCfg(), {
      pubSubAdapter: adapter,
      autoMigrate: false,
      bootstrapSigningKey: false,
      sweepIntervalMs: 0,
    });
    contexts.push(nodeA, nodeB);
    await nodeA.bus.start();
    await nodeB.bus.start();

    // 1. Two-node SigningKeyService revocation sync
    const initialKid = nodeA.signingKeys.getActiveSigningKey().kid;
    expect(nodeB.signingKeys.getActiveSigningKey().kid).toBe(initialKid);
    const sigByInitial = nodeA.signingKeys.signBuffer(Buffer.from('payload'), initialKid).signature;
    expect(nodeB.signingKeys.verifyBuffer(initialKid, Buffer.from('payload'), sigByInitial)).toBe(
      true,
    );

    const { replacement } = nodeA.signingKeys.revoke(initialKid, 'compromised', 'admin-1');
    expect(replacement).toBeDefined();
    await new Promise((r) => setTimeout(r, 20));

    // Node B MUST immediately stop signing with AND verifying the revoked key
    expect(nodeB.signingKeys.getActiveSigningKey().kid).toBe(replacement!.kid);
    expect(nodeB.signingKeys.getVerificationKey(initialKid)).toBeNull();
    expect(nodeB.signingKeys.verifyBuffer(initialKid, Buffer.from('payload'), sigByInitial)).toBe(
      false,
    );

    // 2. Two-node SigningKeyService rotation sync (new key active, old key retiring & verifiable)
    const rotated = nodeA.signingKeys.rotate({ actorId: 'admin-1' });
    await new Promise((r) => setTimeout(r, 20));
    expect(nodeB.signingKeys.getActiveSigningKey().kid).toBe(rotated.kid);
    expect(nodeB.signingKeys.getVerificationKey(replacement!.kid)).not.toBeNull();

    // 3. Two-node PolicyService, EntitlementService & LicenseService entitlement cache eviction
    const prod = nodeA.products.create({ slug: 'c4-prod', name: 'C4 Prod', keyPrefix: 'CFP' });
    const entPro = nodeA.entitlements.create(prod.id, { slug: 'pro-feat', name: 'Pro' });
    const entExtra = nodeA.entitlements.create(prod.id, { slug: 'extra-feat', name: 'Extra' });
    const pol = nodeA.policies.create({
      productId: prod.id,
      name: 'C4 Policy',
      model: 'SUBSCRIPTION',
      durationSeconds: 86_400,
      blockVms: false,
      entitlementIds: [entPro.id],
    });
    const { license, plaintextKey } = nodeA.licenses.create({
      productId: prod.id,
      policyId: pol.id,
    });

    // Warm Node A HotCache (call 1 transitions inactive->active; call 2 populates cache; call 3 hits cache!)
    const warm1 = nodeA.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      isVm: true,
      requiredEntitlements: ['pro-feat'],
      skipRateLimit: true,
    });
    expect(warm1.valid).toBe(true);
    const warm2 = nodeA.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      isVm: true,
      requiredEntitlements: ['pro-feat'],
      skipRateLimit: true,
    });
    expect(warm2.valid).toBe(true);
    const warm3 = nodeA.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      isVm: true,
      requiredEntitlements: ['pro-feat'],
      skipRateLimit: true,
    });
    expect(warm3.valid).toBe(true);
    expect(nodeA.hotCache.stats().licenses.hits).toBe(1);

    const busEventsOnA: RevocationEvent[] = [];
    nodeA.bus.onAny((e) => busEventsOnA.push(e));

    // Mutate policy & detach entitlement on Node B
    nodeB.policies.update(pol.id, { blockVms: true });
    nodeB.policies.detachEntitlement(pol.id, entPro.id);
    await new Promise((r) => setTimeout(r, 20));

    expect(busEventsOnA.some((e) => e.type === 'PRODUCT_UPDATED' && e.productId === prod.id)).toBe(
      true,
    );

    // Node A MUST immediately enforce updated policy (VM_NOT_ALLOWED) & detached entitlement (ENTITLEMENT_MISSING)
    const afterVm = nodeA.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      isVm: true,
      skipRateLimit: true,
    });
    expect(afterVm.code).toBe('VM_NOT_ALLOWED');

    const afterDetach = nodeA.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      isVm: false,
      requiredEntitlements: ['pro-feat'],
      skipRateLimit: true,
    });
    expect(afterDetach.code).toBe('ENTITLEMENT_MISSING');

    // Re-warm Node A cache, then override license entitlement on Node B (set & remove)
    nodeB.licenses.setLicenseEntitlement(license.id, entExtra.id, { maxUses: 10 });
    await new Promise((r) => setTimeout(r, 20));
    expect(
      busEventsOnA.some((e) => e.type === 'LICENSE_UPDATED' && e.licenseId === license.id),
    ).toBe(true);

    const afterLicEntSet = nodeA.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      isVm: false,
      requiredEntitlements: ['extra-feat'],
      skipRateLimit: true,
    });
    expect(afterLicEntSet.valid).toBe(true);

    nodeB.licenses.removeLicenseEntitlement(license.id, entExtra.id);
    await new Promise((r) => setTimeout(r, 20));
    const afterLicEntRemove = nodeA.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      isVm: false,
      requiredEntitlements: ['extra-feat'],
      skipRateLimit: true,
    });
    expect(afterLicEntRemove.code).toBe('ENTITLEMENT_MISSING');

    // PolicyService.attachEntitlement + setPolicyEntitlements + EntitlementService.delete emit PRODUCT_UPDATED
    busEventsOnA.length = 0;
    nodeB.policies.attachEntitlement(pol.id, entExtra.id);
    await new Promise((r) => setTimeout(r, 20));
    expect(
      nodeA.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: plaintextKey,
        isVm: false,
        requiredEntitlements: ['extra-feat'],
        skipRateLimit: true,
      }).valid,
    ).toBe(true);

    nodeB.entitlements.delete(entExtra.id);
    await new Promise((r) => setTimeout(r, 20));
    expect(
      nodeA.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: plaintextKey,
        isVm: false,
        requiredEntitlements: ['extra-feat'],
        skipRateLimit: true,
      }).code,
    ).toBe('ENTITLEMENT_MISSING');
  });

  it('[C5] prevents ApiKeyService.rotate() multi-thread TOCTOU race under 10 synchronized worker_threads', async () => {
    const dir = makeTempDir('sls-c5-apikey-race-');
    const { ctx, dbPath, secrets } = makeFileCtx(dir);

    const created = ctx.apiKeys.create({
      name: 'Race Key',
      environment: 'live',
      scopes: ['admin:full'],
    });

    const threadCount = 10;
    const sab = new SharedArrayBuffer(8);
    const barrier = new Int32Array(sab); // [0] = arrived count, [1] = go flag

    const workerCode = `
      import { parentPort, workerData } from 'node:worker_threads';
      const core = await import(workerData.coreUrl);
      const cfg = core.loadConfig({
        NODE_ENV: 'test',
        DB_PATH: workerData.dbPath,
        MASTER_KEK: workerData.masterKek,
        KEY_PEPPER: workerData.keyPepper,
        TOKEN_PEPPER: workerData.tokenPepper,
      });
      const ctx = core.createCoreContext(cfg, {
        autoMigrate: false,
        bootstrapSigningKey: false,
        sweepIntervalMs: 0,
      });
      const barrier = new Int32Array(workerData.sab);
      Atomics.add(barrier, 0, 1);
      Atomics.notify(barrier, 0, 1);
      while (Atomics.load(barrier, 1) === 0) {
        Atomics.wait(barrier, 1, 0, 50);
      }
      let result;
      try {
        const res = ctx.apiKeys.rotate(workerData.apiKeyId);
        result = { ok: true, newId: res.apiKey.id };
      } catch (err) {
        result = { ok: false, code: err?.code ?? 'UNKNOWN', httpStatus: err?.httpStatus ?? 0 };
      } finally {
        await ctx.close();
      }
      parentPort.postMessage(result);
    `;

    const workers: Worker[] = [];
    const resultsPromise = Promise.all(
      Array.from({ length: threadCount }, () => {
        const w = new Worker(workerCode, {
          eval: true,
          workerData: {
            coreUrl: CORE_DIST_INDEX_URL,
            dbPath,
            masterKek: secrets.masterKek,
            keyPepper: secrets.keyPepper,
            tokenPepper: secrets.tokenPepper,
            apiKeyId: created.apiKey.id,
            sab,
          },
        });
        workers.push(w);
        return new Promise<{ ok: boolean; newId?: string; code?: string; httpStatus?: number }>(
          (resolve, reject) => {
            w.once('message', resolve);
            w.once('error', reject);
          },
        );
      }),
    );

    // Wait until all 10 workers are armed at the barrier, then release simultaneously
    const deadline = Date.now() + 10_000;
    while (Atomics.load(barrier, 0) < threadCount && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 10));
    }
    Atomics.store(barrier, 1, 1);
    Atomics.notify(barrier, 1, threadCount);

    const outcomes = await resultsPromise;
    await Promise.all(workers.map((w) => w.terminate()));

    const succeeded = outcomes.filter((o) => o.ok);
    const failed = outcomes.filter((o) => !o.ok);
    expect(succeeded.length).toBe(1);
    expect(failed.length).toBe(threadCount - 1);
    for (const f of failed) {
      expect(f.code).toBe('INVALID_STATE_TRANSITION');
      expect(f.httpStatus).toBe(409);
    }

    const activeInDb = (
      ctx.db
        .prepare('SELECT COUNT(*) AS cnt FROM api_keys WHERE revoked_at IS NULL')
        .get() as { cnt: number }
    ).cnt;
    expect(activeInDb).toBe(1);
  });

  it('[C6] enforces suspended owner, revoked machine, PER_INSTANCE heartbeat priority, exhausted feature QUOTA_EXCEEDED, and Step 29 status guard', async () => {
    const ctx = makeMemoryCtx();
    const now0 = 1_800_000_000_000;

    const prod = ctx.products.create({ slug: 'c6-prod', name: 'C6 Prod', keyPrefix: 'C6P' });
    const entMetered = ctx.entitlements.create(prod.id, { slug: 'ai-calls', name: 'AI Calls' });
    const entExpiring = ctx.entitlements.create(prod.id, { slug: 'beta', name: 'Beta' });

    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'C6 Policy',
      model: 'FLOATING',
      maxMachines: 3,
      maxProcesses: 4,
      leasingStrategy: 'PER_INSTANCE',
      leaseTtlSeconds: 600,
    });
    ctx.policies.attachEntitlement(pol.id, entMetered.id, { defaultMaxUses: 2 });

    // 1. Suspended owner -> Step 11 returns SUSPENDED (403)
    const owner = await ctx.users.create({
      username: 'susp_owner',
      email: 'susp_owner@localhost',
      password: 'ValidPassword#2026!',
    });
    const { license: lic1, plaintextKey: key1 } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      userId: owner.id,
      nowMs: now0,
    });
    ctx.users.update(owner.id, { status: 'suspended' });
    const suspEval = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key1,
      fingerprint: 'susp-owner-fp-001',
      nowMs: now0 + 1000,
      skipRateLimit: true,
    });
    expect(suspEval.valid).toBe(false);
    expect(suspEval.code).toBe('SUSPENDED');
    expect(suspEval.httpStatus).toBe(403);
    ctx.users.update(owner.id, { status: 'active' });

    // 2. Revoked machine with 0 active machines on license -> Step 18 returns REVOKED (403), NOT VALID
    const actRev = ctx.machinesAndLeases.activate({
      licenseId: lic1.id,
      fingerprint: 'revoked-mach-fp-01',
      nowMs: now0 + 2000,
    });
    expect(actRev.valid).toBe(true);
    ctx.db.prepare("UPDATE machines SET status = 'revoked' WHERE id = ?").run(actRev.machine!.id);
    const revMachEval = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key1,
      fingerprint: 'revoked-mach-fp-01',
      nowMs: now0 + 3000,
      skipRateLimit: true,
    });
    expect(revMachEval.valid).toBe(false);
    expect(revMachEval.code).toBe('REVOKED');
    expect(revMachEval.httpStatus).toBe(403);

    // 3. PER_INSTANCE requireHeartbeatActive: active Instance 1 NOT shadowed by newer released Instance 2
    const inst1 = ctx.machinesAndLeases.activate({
      licenseId: lic1.id,
      fingerprint: 'per-inst-mach-001',
      instanceId: 'inst-1',
      nowMs: now0 + 4000,
    });
    const inst2 = ctx.machinesAndLeases.activate({
      licenseId: lic1.id,
      fingerprint: 'per-inst-mach-001',
      instanceId: 'inst-2',
      nowMs: now0 + 5000,
    });
    expect(inst1.valid && inst2.valid).toBe(true);
    ctx.machinesAndLeases.releaseLease({ leaseToken: inst2.leaseToken!, nowMs: now0 + 6000 });

    const hbActiveEval = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key1,
      fingerprint: 'per-inst-mach-001',
      requireHeartbeatActive: true,
      nowMs: now0 + 7000,
      skipRateLimit: true,
    });
    expect(hbActiveEval.valid).toBe(true);
    expect(hbActiveEval.code).toBe('VALID');

    // Once Instance 1 expires past leaseTtlSeconds (600s), evaluate() MUST return HEARTBEAT_DEAD
    const hbExpiredEval = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key1,
      fingerprint: 'per-inst-mach-001',
      requireHeartbeatActive: true,
      nowMs: now0 + 700_000,
      skipRateLimit: true,
    });
    expect(hbExpiredEval.valid).toBe(false);
    expect(hbExpiredEval.code).toBe('HEARTBEAT_DEAD');

    // Releasing Instance 1 too auto-deactivates the unprotected FLOATING machine -> HEARTBEAT_NOT_STARTED
    ctx.machinesAndLeases.releaseLease({ leaseToken: inst1.leaseToken!, nowMs: now0 + 8000 });
    const hbReleasedEval = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key1,
      fingerprint: 'per-inst-mach-001',
      requireHeartbeatActive: true,
      nowMs: now0 + 9000,
      skipRateLimit: true,
    });
    expect(hbReleasedEval.valid).toBe(false);
    expect(hbReleasedEval.code).toBe('HEARTBEAT_NOT_STARTED');

    // 4. Exhausted feature quota returns 400 QUOTA_EXCEEDED (NOT 403 ENTITLEMENT_MISSING),
    // while missing or expired feature returns 403 ENTITLEMENT_MISSING
    const f1 = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key1,
      featureUsage: { 'ai-calls': 1 },
      nowMs: now0 + 10_000,
      skipRateLimit: true,
    });
    const f2 = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key1,
      featureUsage: { 'ai-calls': 1 },
      nowMs: now0 + 11_000,
      skipRateLimit: true,
    });
    const f3 = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key1,
      featureUsage: { 'ai-calls': 1 },
      nowMs: now0 + 12_000,
      skipRateLimit: true,
    });
    expect(f1.code).toBe('VALID');
    expect(f2.code).toBe('VALID');
    expect(f3.valid).toBe(false);
    expect(f3.code).toBe('QUOTA_EXCEEDED');
    expect(f3.httpStatus).toBe(400);

    // Direct consumeFeatureUsage & commitValidationSideEffects also return QUOTA_EXCEEDED
    expect(ctx.licenses.consumeFeatureUsage(lic1.id, { 'ai-calls': 1 }, now0 + 12_000).code).toBe(
      'QUOTA_EXCEEDED',
    );
    expect(
      ctx.licenses.commitValidationSideEffects(lic1.id, {
        featureUsage: { 'ai-calls': 1 },
        nowMs: now0 + 12_000,
      }).code,
    ).toBe('QUOTA_EXCEEDED');

    // Expired feature entitlement returns 403 ENTITLEMENT_MISSING
    ctx.licenses.setLicenseEntitlement(lic1.id, entExpiring.id, {
      expiresAt: new Date(now0 + 1000).toISOString(),
      maxUses: 10,
    });
    const expFeat = ctx.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key1,
      featureUsage: { beta: 1 },
      nowMs: now0 + 12_000,
      skipRateLimit: true,
    });
    expect(expFeat.code).toBe('ENTITLEMENT_MISSING');
    expect(expFeat.httpStatus).toBe(403);

    // 5. Multi-process Step 29 status guard in commitValidationSideEffects()
    const { license: lic2 } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      maxUsesOverride: 10,
      nowMs: now0,
    });
    ctx.licenses.revoke(lic2.id, 'Concurrent revoke');
    const lateCommit = ctx.licenses.commitValidationSideEffects(lic2.id, {
      incrementUsage: 1,
      nowMs: now0 + 15_000,
    });
    expect(lateCommit.ok).toBe(false);
    expect(lateCommit.code).toBe('REVOKED');
    expect(ctx.licenses.getById(lic2.id)!.uses).toBe(0);
  });

  it('[C7] blocks activate() COALESCE hardware quota bypass and stored conditions overwrite on dead/deactivated re-activation', () => {
    const ctx = makeMemoryCtx();
    const now0 = 1_800_000_000_000;
    const prod = ctx.products.create({ slug: 'c7-prod', name: 'C7 Prod', keyPrefix: 'C7P' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'HW Quota Pol',
      model: 'FLOATING',
      maxMachines: 2,
      maxCores: 8,
      maxMemoryBytes: 16_000_000_000,
      maxDiskBytes: 500_000_000_000,
      leaseTtlSeconds: 600,
    });
    const { license } = ctx.licenses.create({ productId: prod.id, policyId: pol.id, nowMs: now0 });

    // Machine A activates with 8 cores / 16 GB / 500 GB + enforced conditions, then deactivates
    const actA = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'c7-machine-A-001',
      cores: 8,
      memoryBytes: 16_000_000_000,
      diskBytes: 500_000_000_000,
      conditions: { env: 'prod', org: 'acme' },
      nowMs: now0,
    });
    expect(actA.valid).toBe(true);
    ctx.machinesAndLeases.deactivate({
      licenseId: license.id,
      fingerprint: 'c7-machine-A-001',
      isAdminOverride: true,
      reason: 'Admin test reset',
      nowMs: now0 + 1000,
    });

    // Machine B takes 4 cores / 8 GB / 250 GB
    const actB = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'c7-machine-B-002',
      cores: 4,
      memoryBytes: 8_000_000_000,
      diskBytes: 250_000_000_000,
      nowMs: now0 + 2000,
    });
    expect(actB.valid).toBe(true);

    // 1. Machine A attempts to overwrite enforced conditions on re-activation -> CONDITION_MISMATCH
    const badCond = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'c7-machine-A-001',
      conditions: { env: 'evil-overwritten' },
      nowMs: now0 + 3000,
    });
    expect(badCond.valid).toBe(false);
    expect(badCond.code).toBe('CONDITION_MISMATCH');

    // 2. Machine A passes matching conditions but omits cores/memory/disk -> COALESCE restored values exceed quotas!
    const omitCores = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'c7-machine-A-001',
      conditions: { env: 'prod', org: 'acme' },
      nowMs: now0 + 3500,
    });
    expect(omitCores.valid).toBe(false);
    expect(omitCores.code).toBe('TOO_MANY_CORES');

    const omitMem = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'c7-machine-A-001',
      cores: 2,
      conditions: { env: 'prod', org: 'acme' },
      nowMs: now0 + 3600,
    });
    expect(omitMem.valid).toBe(false);
    expect(omitMem.code).toBe('TOO_MUCH_MEMORY');

    const omitDisk = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'c7-machine-A-001',
      cores: 2,
      memoryBytes: 4_000_000_000,
      conditions: { env: 'prod', org: 'acme' },
      nowMs: now0 + 3700,
    });
    expect(omitDisk.valid).toBe(false);
    expect(omitDisk.code).toBe('TOO_MUCH_DISK');

    // 3. Deactivate B, re-activate A with superset conditions -> succeeds AND preserves original stored conditions_json
    ctx.machinesAndLeases.deactivate({
      licenseId: license.id,
      fingerprint: 'c7-machine-B-002',
      isAdminOverride: true,
      reason: 'Admin test reset',
      nowMs: now0 + 4000,
    });
    const okReact = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'c7-machine-A-001',
      conditions: { env: 'prod', org: 'acme', extra: 'ignored-for-storage' },
      nowMs: now0 + 5000,
    });
    expect(okReact.valid).toBe(true);
    expect(okReact.machine!.conditions).toEqual({ env: 'prod', org: 'acme' });
  });

  it('[C8] enforces heartbeat() resurrection hardware/process quotas AND activate() PER_MACHINE maxProcesses cap', () => {
    const ctx = makeMemoryCtx();
    const now0 = 1_800_000_000_000;
    const prod = ctx.products.create({ slug: 'c8-prod', name: 'C8 Prod', keyPrefix: 'C8P' });

    // 1. Heartbeat resurrection enforces maxCores (with maxProcesses unrestricted)
    const polCores = ctx.policies.create({
      productId: prod.id,
      name: 'Revive Cores',
      model: 'FLOATING',
      maxMachines: 2,
      maxCores: 8,
      leaseTtlSeconds: 60,
      cullStrategy: 'DEACTIVATE_DEAD',
      resurrectionStrategy: '5_MINUTE_REVIVE',
    });
    const { license: licCores } = ctx.licenses.create({
      productId: prod.id,
      policyId: polCores.id,
      nowMs: now0,
    });
    const rA = ctx.machinesAndLeases.activate({
      licenseId: licCores.id,
      fingerprint: 'revive-cores-A01',
      cores: 8,
      nowMs: now0,
    });
    ctx.machinesAndLeases.reapDeadLeases(now0 + 61_000);
    const rB = ctx.machinesAndLeases.activate({
      licenseId: licCores.id,
      fingerprint: 'revive-cores-B02',
      cores: 8,
      nowMs: now0 + 62_000,
    });
    expect(rB.valid).toBe(true);
    const hbCores = ctx.machinesAndLeases.heartbeat({
      leaseToken: rA.leaseToken!,
      nowMs: now0 + 90_000,
    });
    expect(hbCores.valid).toBe(false);
    expect(hbCores.code).toBe('TOO_MANY_CORES');

    // 2. Heartbeat resurrection enforces maxProcesses
    const polProcs = ctx.policies.create({
      productId: prod.id,
      name: 'Revive Procs',
      model: 'FLOATING',
      maxMachines: 2,
      maxProcesses: 1,
      leaseTtlSeconds: 60,
      cullStrategy: 'DEACTIVATE_DEAD',
      resurrectionStrategy: '5_MINUTE_REVIVE',
    });
    const { license: licProcs } = ctx.licenses.create({
      productId: prod.id,
      policyId: polProcs.id,
      nowMs: now0,
    });
    const pA = ctx.machinesAndLeases.activate({
      licenseId: licProcs.id,
      fingerprint: 'revive-procs-A01',
      nowMs: now0,
    });
    ctx.machinesAndLeases.reapDeadLeases(now0 + 61_000);
    const pB = ctx.machinesAndLeases.activate({
      licenseId: licProcs.id,
      fingerprint: 'revive-procs-B02',
      nowMs: now0 + 62_000,
    });
    expect(pB.valid).toBe(true);
    const hbProcs = ctx.machinesAndLeases.heartbeat({
      leaseToken: pA.leaseToken!,
      nowMs: now0 + 90_000,
    });
    expect(hbProcs.valid).toBe(false);
    expect(hbProcs.code).toBe('TOO_MANY_PROCESSES');

    // 3. activate() PER_MACHINE branch enforces maxProcesses when re-issuing lease for already-active machine
    const polPerMach = ctx.policies.create({
      productId: prod.id,
      name: 'PerMachine MaxProcs',
      model: 'NODE_LOCKED',
      leasingStrategy: 'PER_MACHINE',
      maxMachines: 2,
      maxProcesses: 1,
      protected: true,
      leaseTtlSeconds: 600,
    });
    const { license: licPm } = ctx.licenses.create({
      productId: prod.id,
      policyId: polPerMach.id,
      nowMs: now0,
    });
    const pm1 = ctx.machinesAndLeases.activate({
      licenseId: licPm.id,
      fingerprint: 'pm-maxproc-mach1',
      nowMs: now0,
    });
    expect(pm1.valid).toBe(true);
    ctx.machinesAndLeases.releaseLease({ leaseToken: pm1.leaseToken!, nowMs: now0 + 1000 });
    const pm2 = ctx.machinesAndLeases.activate({
      licenseId: licPm.id,
      fingerprint: 'pm-maxproc-mach2',
      nowMs: now0 + 2000,
    });
    expect(pm2.valid).toBe(true);
    const pm1Again = ctx.machinesAndLeases.activate({
      licenseId: licPm.id,
      fingerprint: 'pm-maxproc-mach1',
      nowMs: now0 + 3000,
    });
    expect(pm1Again.valid).toBe(false);
    expect(pm1Again.code).toBe('TOO_MANY_PROCESSES');
    const activeLeaseCount = (
      ctx.db
        .prepare("SELECT COUNT(*) AS cnt FROM leases WHERE license_id = ? AND status = 'active'")
        .get(licPm.id) as { cnt: number }
    ).cnt;
    expect(activeLeaseCount).toBe(1);
  });

  it('[C9] blocks releaseLease() NODE_LOCKED + allowBorrow unbind bypass and prevents overwriting revoked leases', () => {
    const ctx = makeMemoryCtx();
    const now0 = 1_800_000_000_000;
    const prod = ctx.products.create({ slug: 'c9-prod', name: 'C9 Prod', keyPrefix: 'C9P' });

    // 1. NODE_LOCKED with protected=false, maxHwidResets=0, allowBorrow=true MUST NOT deactivate machine on releaseLease
    const polNl = ctx.policies.create({
      productId: prod.id,
      name: 'NodeLocked Borrow',
      model: 'NODE_LOCKED',
      maxMachines: 1,
      protected: false,
      maxHwidResets: 0,
      hwidResetCooldownHours: 720,
      allowBorrow: true,
      maxBorrowSeconds: 86_400,
      leaseTtlSeconds: 600,
    });
    const { license: licNl, plaintextKey: keyNl } = ctx.licenses.create({
      productId: prod.id,
      policyId: polNl.id,
      nowMs: now0,
    });
    const actA = ctx.machinesAndLeases.activate({
      licenseId: licNl.id,
      fingerprint: 'nl-borrow-mach-A',
      nowMs: now0,
    });
    expect(actA.valid).toBe(true);
    ctx.machinesAndLeases.borrow({
      leaseToken: actA.leaseToken!,
      durationSeconds: 3600,
      alg: 'aes-256-gcm+ed25519',
      canonicalLicenseKey: keyNl,
      fingerprint: 'nl-borrow-mach-A',
      nowMs: now0 + 1000,
    });

    const relNl = ctx.machinesAndLeases.releaseLease({
      leaseToken: actA.leaseToken!,
      nowMs: now0 + 2000,
    });
    expect(relNl.released).toBe(true);
    const nlMachStatus = (
      ctx.db.prepare('SELECT status FROM machines WHERE id = ?').get(actA.machine!.id) as {
        status: string;
      }
    ).status;
    expect(nlMachStatus).toBe('active');

    // Machine B MUST be blocked by TOO_MANY_MACHINES
    const actB = ctx.machinesAndLeases.activate({
      licenseId: licNl.id,
      fingerprint: 'nl-borrow-mach-B',
      nowMs: now0 + 3000,
    });
    expect(actB.valid).toBe(false);
    expect(actB.code).toBe('TOO_MANY_MACHINES');

    // 2. releaseLease() on already-revoked lease MUST return { released: false } and NOT overwrite status/reason
    const polFloat = ctx.policies.create({
      productId: prod.id,
      name: 'Float Pol',
      model: 'FLOATING',
      maxMachines: 2,
      leaseTtlSeconds: 600,
    });
    const { license: licF } = ctx.licenses.create({
      productId: prod.id,
      policyId: polFloat.id,
      nowMs: now0,
    });
    const actF = ctx.machinesAndLeases.activate({
      licenseId: licF.id,
      fingerprint: 'float-rev-mach-A',
      nowMs: now0,
    });
    ctx.machinesAndLeases.kickLease(actF.lease!.id, 'Fraud', 'admin-1');

    const relRevoked = ctx.machinesAndLeases.releaseLease({
      leaseToken: actF.leaseToken!,
      nowMs: now0 + 1000,
    });
    expect(relRevoked.released).toBe(false);
    const leaseRow = ctx.machinesAndLeases.getLeaseById(actF.lease!.id)!;
    expect(leaseRow.status).toBe('revoked');
    expect(leaseRow.revokeReason).toBe('Fraud');
  });

  it('[C10] rejects 257-space, 4096-space+BOM, and XML-comment <svg> polyglots in FileVaultService and throws 416 RANGE_NOT_SATISFIABLE on NaN/invalid ranges', async () => {
    const dir = makeTempDir('sls-c10-vault-');
    const { ctx, vaultDir } = makeFileCtx(dir);
    const prod = ctx.products.create({ slug: 'c10-vault', name: 'C10 Vault', keyPrefix: 'V10' });

    // 1. 257 leading spaces + <script>/<html>/<?php polyglot
    await expect(
      ctx.fileVault.uploadStream({
        productId: prod.id,
        fileid: 'space257',
        filename: 'notes.txt',
        stream: Readable.from([
          Buffer.from(`${' '.repeat(257)}<script>alert(1)</script><html><?php echo 1; ?>`, 'utf8'),
        ]),
      }),
    ).rejects.toMatchObject({ code: 'FILE_TYPE_FORBIDDEN', httpStatus: 400 });

    // 2. 1-byte-chunked UTF-8 BOM + 4096 spaces + <script>
    const bomSpacesPayload = Buffer.concat([
      Buffer.from([0xef, 0xbb, 0xbf]),
      Buffer.from(`${' '.repeat(4096)}<script>alert(1)</script>`, 'utf8'),
    ]);
    await expect(
      ctx.fileVault.uploadStream({
        productId: prod.id,
        fileid: 'bom4096',
        filename: 'padded.txt',
        stream: Readable.from([
          bomSpacesPayload.subarray(0, 1),
          bomSpacesPayload.subarray(1, 2),
          bomSpacesPayload.subarray(2, 3),
          bomSpacesPayload.subarray(3, 2000),
          bomSpacesPayload.subarray(2000),
        ]),
      }),
    ).rejects.toMatchObject({ code: 'FILE_TYPE_FORBIDDEN', httpStatus: 400 });

    // 3. XML comment padded <svg> polyglot across .txt, .xml, and .bin
    const xmlCommentSvg = Buffer.from(
      `<?xml version="1.0"?><!-- ${'x'.repeat(300)} --><svg onload="alert(1)"/>`,
      'utf8',
    );
    for (const [fid, fname] of [
      ['xml-svg-txt', 'doc.txt'],
      ['xml-svg-xml', 'doc.xml'],
      ['xml-svg-bin', 'doc.bin'],
    ] as const) {
      await expect(
        ctx.fileVault.uploadStream({
          productId: prod.id,
          fileid: fid,
          filename: fname,
          stream: Readable.from([xmlCommentSvg]),
        }),
      ).rejects.toMatchObject({ code: 'FILE_TYPE_FORBIDDEN', httpStatus: 400 });
    }

    // Zero orphan files left in vaultDir
    expect(fs.readdirSync(vaultDir)).toHaveLength(0);

    // 4. createDecryptStream() rejects NaN, Infinity, float, and negative ranges with 416 RANGE_NOT_SATISFIABLE
    const cleanFile = await ctx.fileVault.uploadStream({
      productId: prod.id,
      fileid: 'clean-range',
      filename: 'data.bin',
      stream: Readable.from([Buffer.alloc(256, 0x42)]),
    });

    const badRanges = [
      { start: Number.NaN, end: 10 },
      { start: 0, end: Number.NaN },
      { start: -1, end: 10 },
      { start: 0, end: -5 },
      { start: 1.5, end: 10 },
      { start: 0, end: Number.POSITIVE_INFINITY },
      { start: 300, end: 400 },
    ];
    for (const r of badRanges) {
      let caught: unknown;
      try {
        ctx.fileVault.createDecryptStream(cleanFile.id, r);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(CoreError);
      expect((caught as CoreError).code).toBe('RANGE_NOT_SATISFIABLE');
      expect((caught as CoreError).httpStatus).toBe(416);
    }
  });

  it('[C11] blocks UserService.enableTotp() re-invocation on already-enabled 2FA accounts and preserves existing backup codes', async () => {
    const ctx = makeMemoryCtx();
    const t0 = 1_800_000_000_000;
    const u = await ctx.users.create({
      username: 'totp_c11',
      email: 'totp_c11@localhost',
      password: 'ValidPassword#2026!',
    });

    // Cannot enable before setupTotp()
    expect(() => ctx.users.enableTotp(u.id, '123456', t0)).toThrow(CoreError);

    const setup = ctx.users.setupTotp(u.id);
    const code1 = generateTotp(setup.secretBase32, { timestampMs: t0 }).code;
    const enabled = ctx.users.enableTotp(u.id, code1, t0);
    expect(enabled.backupCodes).toHaveLength(10);

    // Re-calling enableTotp() on already-enabled user with a fresh later TOTP code MUST throw 409 CONFLICT
    const code2 = generateTotp(setup.secretBase32, { timestampMs: t0 + 120_000 }).code;
    let caught: unknown;
    try {
      ctx.users.enableTotp(u.id, code2, t0 + 120_000);
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(CoreError);
    expect((caught as CoreError).code).toBe('CONFLICT');
    expect((caught as CoreError).httpStatus).toBe(409);

    // Original backup code MUST still be intact and usable
    const verifyBackup = ctx.users.verifyTotpOrBackup(u.id, enabled.backupCodes[0], t0 + 150_000);
    expect(verifyBackup.valid).toBe(true);
    expect(verifyBackup.method).toBe('backup_code');
  });

  it('[C12] checks BOTH license.userId and lease.user_id on heartbeat() and borrow() after transfer to banned/blacklisted user', async () => {
    const ctx = makeMemoryCtx();
    const now0 = 1_800_000_000_000;
    const prod = ctx.products.create({ slug: 'c12-prod', name: 'C12 Prod', keyPrefix: 'C12' });
    const pol = ctx.policies.create({
      productId: prod.id,
      name: 'Transfer Pol',
      model: 'FLOATING',
      maxMachines: 2,
      allowBorrow: true,
      maxBorrowSeconds: 86_400,
      leaseTtlSeconds: 600,
    });

    const goodUser = await ctx.users.create({
      username: 'good_orig',
      email: 'good_orig@localhost',
      password: 'ValidPassword#2026!',
    });
    const bannedUser = await ctx.users.create({
      username: 'already_banned',
      email: 'already_banned@localhost',
      password: 'ValidPassword#2026!',
    });
    ctx.users.ban(bannedUser.id, 'Pre-existing fraud ban', 'root');

    const { license, plaintextKey } = ctx.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      userId: goodUser.id,
      nowMs: now0,
    });

    // goodUser activates -> leases.user_id = goodUser.id
    const act = ctx.machinesAndLeases.activate({
      licenseId: license.id,
      fingerprint: 'xfer-dual-mach-01',
      userId: goodUser.id,
      nowMs: now0,
    });
    expect(act.valid).toBe(true);
    expect(act.lease!.userId).toBe(goodUser.id);

    // Transfer license to already-banned user WITHOUT clearMachines
    ctx.licenses.transfer(license.id, { newUserId: bannedUser.id, clearMachines: false });

    // heartbeat() MUST reject with BANNED (not VALID!)
    const hb = ctx.machinesAndLeases.heartbeat({
      leaseToken: act.leaseToken!,
      nowMs: now0 + 5000,
    });
    expect(hb.valid).toBe(false);
    expect(hb.code).toBe('BANNED');

    // borrow() MUST throw 403 FORBIDDEN
    let borrowErr: unknown;
    try {
      ctx.machinesAndLeases.borrow({
        leaseToken: act.leaseToken!,
        durationSeconds: 3600,
        alg: 'aes-256-gcm+ed25519',
        canonicalLicenseKey: plaintextKey,
        fingerprint: 'xfer-dual-mach-01',
        nowMs: now0 + 5000,
      });
    } catch (err) {
      borrowErr = err;
    }
    expect(borrowErr).toBeInstanceOf(CoreError);
    expect((borrowErr as CoreError).code).toBe('FORBIDDEN');
    expect((borrowErr as CoreError).httpStatus).toBe(403);

    // Now transfer to an active user whose username is blacklisted -> BLACKLISTED on both heartbeat & borrow
    const blUser = await ctx.users.create({
      username: 'bl_new_owner',
      email: 'bl_new_owner@localhost',
      password: 'ValidPassword#2026!',
    });
    ctx.blacklists.add({ type: 'username', value: 'bl_new_owner', reason: 'Blocked owner' });
    ctx.licenses.transfer(license.id, { newUserId: blUser.id, clearMachines: false });

    expect(
      ctx.machinesAndLeases.heartbeat({ leaseToken: act.leaseToken!, nowMs: now0 + 6000 }).code,
    ).toBe('BLACKLISTED');
    expect(() =>
      ctx.machinesAndLeases.borrow({
        leaseToken: act.leaseToken!,
        durationSeconds: 3600,
        alg: 'base64+ed25519',
        nowMs: now0 + 6000,
      }),
    ).toThrow(CoreError);
  });

  it('[C13] validates raw authority strictly in ssrf.ts test-mode loopback allowlist', () => {
    const opts = { nodeEnv: 'test', allowTestLoopbackPort: 9999 } as const;

    // Exact canonical test loopback forms allowed
    expect(assertSafeWebhookUrlSyntax('http://127.0.0.1:9999/hook', opts).isAllowedTestLoopback).toBe(
      true,
    );
    expect(assertSafeWebhookUrlSyntax('http://localhost:9999/hook', opts).isAllowedTestLoopback).toBe(
      true,
    );
    expect(assertSafeWebhookUrlSyntax('http://LOCALHOST:9999?x=1', opts).isAllowedTestLoopback).toBe(
      true,
    );

    // Trailing dots, obfuscated IPs, and leading-zero ports MUST all be rejected
    for (const badUrl of [
      'http://127.0.0.1.:9999/hook',
      'http://localhost.:9999/hook',
      'http://0x7f000001:9999/hook',
      'http://127.1:9999/hook',
      'http://2130706433:9999/hook',
      'http://0177.0.0.1:9999/hook',
      'http://127.0.0.1:09999/hook',
    ]) {
      expect(() => assertSafeWebhookUrlSyntax(badUrl, opts)).toThrow(SsrfError);
    }
  });

  it('[C14] rejects commas in kid/responseNonce and enforces RFC 9421 printable ASCII & quoted string types', () => {
    const kp = generateEd25519KeyPair();
    const baseInput = {
      method: 'POST',
      url: '/api/v1/client/validate',
      host: 'license.example.com',
      statusCode: 200,
      date: 'Wed, 09 Dec 2026 07:00:00 GMT',
      serverTimeMs: 1_796_799_600_000,
      responseNonce: 'nonce_clean_12345678',
      rawBody: Buffer.from('{"valid":true}', 'utf8'),
    };

    // 1. Comma in kid or responseNonce MUST throw CryptoError('HEADER_INJECTION')
    expect(() =>
      signHttpResponse(baseInput, { kid: 'kid,with,comma', privateKey: kp.privateKey }),
    ).toThrow(CryptoError);
    expect(() =>
      signHttpResponse(
        { ...baseInput, responseNonce: 'nonce,with,comma' },
        { kid: kp.kid, privateKey: kp.privateKey },
      ),
    ).toThrow(CryptoError);

    // 2. Direct RFC 9421 verification rejects control chars (\x00, \x7f) inside quoted param values
    const { contentDigest } = computeHttpDigest(baseInput.rawBody);
    const comps =
      '("@status" "@method";req "@path";req "@query";req "@authority";req "date" "x-server-time" "x-response-nonce" "content-digest")';

    const makeDirectSigned = (sigParams: string, nonceForBase: string) => {
      const sigBase = [
        `"@status": ${baseInput.statusCode}`,
        `"@method";req: POST`,
        `"@path";req: ${baseInput.url}`,
        `"@query";req: ?`,
        `"@authority";req: ${baseInput.host}`,
        `"date": ${baseInput.date}`,
        `"x-server-time": ${baseInput.serverTimeMs}`,
        `"x-response-nonce": ${nonceForBase}`,
        `"content-digest": ${contentDigest}`,
        `"@signature-params": ${sigParams}`,
      ].join('\n');
      const sig = ed25519Sign(sigBase, kp.privateKey).toString('base64');
      return {
        signatureInputHeader: `sig1=${sigParams}`,
        signatureHeader: `sig1=:${sig}:`,
      };
    };

    const nulNonce = 'abc\x00def';
    const nulParams = `${comps};created=1796799600;keyid="${kp.kid}";alg="ed25519";nonce="${nulNonce}"`;
    const nulSigned = makeDirectSigned(nulParams, nulNonce);
    expect(
      verifyRfc9421ResponseSignature(
        {
          ...baseInput,
          responseNonce: nulNonce,
          contentDigestHeader: contentDigest,
          ...nulSigned,
        },
        () => kp.publicKey,
      ).reason,
    ).toBe('MALFORMED_SIGNATURE_HEADER');

    // 3. Direct RFC 9421 verification rejects unquoted integer ;nonce=12345 (and unquoted keyid/alg)
    const intNonceParams = `${comps};created=1796799600;keyid="${kp.kid}";alg="ed25519";nonce=12345`;
    const intNonceSigned = makeDirectSigned(intNonceParams, '12345');
    expect(
      verifyRfc9421ResponseSignature(
        {
          ...baseInput,
          responseNonce: '12345',
          contentDigestHeader: contentDigest,
          ...intNonceSigned,
        },
        () => kp.publicKey,
      ).reason,
    ).toBe('MALFORMED_SIGNATURE_HEADER');

    const intKidParams = `${comps};created=1796799600;keyid=12345;alg="ed25519";nonce="${baseInput.responseNonce}"`;
    const intKidSigned = makeDirectSigned(intKidParams, baseInput.responseNonce);
    expect(
      verifyRfc9421ResponseSignature(
        {
          ...baseInput,
          contentDigestHeader: contentDigest,
          ...intKidSigned,
        },
        () => kp.publicKey,
      ).reason,
    ).toBe('MALFORMED_SIGNATURE_HEADER');
  });

  it('[C15] wraps malformed PKCS#8 DER errors in CryptoError and tightens bracketed IPv4 & IPv6 zone ID validation', () => {
    // 1. ed25519PrivateKeyFromPkcs8Der wraps OpenSSL ASN.1 parse errors in CryptoError('INVALID_PRIVATE_KEY')
    let caught: unknown;
    try {
      ed25519PrivateKeyFromPkcs8Der(Buffer.alloc(48, 0xff));
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(CryptoError);
    expect((caught as CryptoError).code).toBe('INVALID_PRIVATE_KEY');

    // 2. Bracketed IPv4 and malformed IPv6 zone IDs MUST return null
    for (const invalidIp of [
      '[1.2.3.4]',
      '[127.0.0.1]',
      '2001:4860:4860::8888%25',
      '[fe80::1%25]',
      '2001:4860:4860::8888%foo bar',
      '2001:4860:4860::8888%a%b',
      'fe80::1%',
      '1.2.3.4%eth0',
    ]) {
      expect(parseNormalizedIp(invalidIp)).toBeNull();
    }

    // 3. Valid bracketed IPv6 & valid zone IDs still succeed
    expect(parseNormalizedIp('[::1]')?.canonical).toBe('::1');
    expect(parseNormalizedIp('fe80::1%eth0')?.canonical).toBe('fe80::1');
    expect(parseNormalizedIp('fe80::1%25eth0')?.canonical).toBe('fe80::1');
    expect(parseNormalizedIp('[fe80::1%en0.1_a-b]')?.canonical).toBe('fe80::1');
  });
});
