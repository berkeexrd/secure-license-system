import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable, Writable } from 'node:stream';
import { afterEach, describe, expect, it } from 'vitest';
import {
  addSecondsIso,
  type CoreContext,
  CoreError,
  createCoreContext,
  createLogger,
  CryptoError,
  generateEd25519KeyPair,
  generateTotp,
  hashPassword,
  InProcessPubSubAdapter,
  loadConfig,
  type PubSubAdapter,
  RevocationBus,
  type RevocationEvent,
  signHttpResponse,
  verifyHttpResponseSignature,
  verifyOfflineCert,
  verifyRfc9421ResponseSignature,
} from '../src/index.js';

describe('Iteration 4 Precision Hardening Regression Suite (D1–D7)', () => {
  const tempDirs: string[] = [];
  const contexts: CoreContext[] = [];

  function makeTempDir(prefix = 'sls-iter4-'): string {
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

  function makeClusterNodes(count: number): {
    nodes: CoreContext[];
    adapter: InProcessPubSubAdapter;
    dbPath: string;
    vaultDir: string;
  } {
    const dir = makeTempDir('sls-iter4-cluster-');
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

  const totpCode = (secret: string, timestampMs: number): string =>
    generateTotp(secret, { timestampMs }).code;

  async function createTotpUser(
    ctx: CoreContext,
    t0: number,
    username: string,
    password: string,
  ) {
    const user = await ctx.users.create({
      username,
      email: `${username}@example.com`,
      password,
      role: 'admin',
    });
    const setup = ctx.users.setupTotp(user.id);
    const enableCode = totpCode(setup.secretBase32, t0);
    const { backupCodes } = ctx.users.enableTotp(user.id, enableCode, t0);
    return { user, secret: setup.secretBase32, backupCodes };
  }

  it('[D1a] blocks disableTotp() mid-Argon2id resetPassword(), ban(), and kickAllSessions() TOCTOU races', async () => {
    const ctx = makeMemoryCtx();
    const t0 = 1_800_000_000_000;

    // 1. Mid-Argon2id admin resetPassword() MUST abort disableTotp() with 401 UNAUTHORIZED.
    // Give u1 a heavier stored Argon2id hash (~10x slower verify than default hashPassword) so
    // default resetPassword() deterministically commits to SQLite WHILE disableTotp() is mid-Argon2id.
    const u1 = await createTotpUser(ctx, t0, 'd1_reset', 'StolenOldPassword#2026!');
    const slowHash1 = await hashPassword('StolenOldPassword#2026!', {
      memoryCost: 65536,
      timeCost: 6,
      parallelism: 1,
    });
    ctx.db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(slowHash1, u1.user.id);
    const code1 = totpCode(u1.secret, t0 + 60_000);
    const p1Err = ctx.users
      .disableTotp(u1.user.id, 'StolenOldPassword#2026!', code1, t0 + 60_000)
      .then(() => null, (e: unknown) => e);
    await ctx.users.resetPassword(u1.user.id, 'AdminRotatedPass#2026!', 'super_admin');
    expect(await p1Err).toMatchObject({
      name: 'CoreError',
      code: 'UNAUTHORIZED',
      httpStatus: 401,
    });
    expect(ctx.users.getById(u1.user.id)?.totpEnabled).toBe(true);

    // 3. Mid-Argon2id ban() MUST abort disableTotp() with 403 FORBIDDEN
    const u3 = await createTotpUser(ctx, t0, 'd1_banrace', 'UserPass#2026!');
    const code3 = totpCode(u3.secret, t0 + 60_000);
    const p3Err = ctx.users
      .disableTotp(u3.user.id, 'UserPass#2026!', code3, t0 + 60_000)
      .then(() => null, (e: unknown) => e);
    ctx.users.ban(u3.user.id, 'Compromised mid-request', 'super_admin');
    expect(await p3Err).toMatchObject({
      name: 'CoreError',
      code: 'FORBIDDEN',
      httpStatus: 403,
    });
    expect(ctx.users.getById(u3.user.id)?.totpEnabled).toBe(true);

    // 4. Mid-Argon2id kickAllSessions() MUST abort disableTotp() with 401 UNAUTHORIZED
    const u4 = await createTotpUser(ctx, t0, 'd1_kickrace', 'KickRacePass#2026!');
    const code4 = totpCode(u4.secret, t0 + 60_000);
    const p4Err = ctx.users
      .disableTotp(u4.user.id, 'KickRacePass#2026!', code4, t0 + 60_000)
      .then(() => null, (e: unknown) => e);
    ctx.users.kickAllSessions(u4.user.id, 'Emergency session kick', 'super_admin');
    expect(await p4Err).toMatchObject({
      name: 'CoreError',
      code: 'UNAUTHORIZED',
      httpStatus: 401,
    });
    expect(ctx.users.getById(u4.user.id)?.totpEnabled).toBe(true);
  });

  it('[D1b] blocks disableTotp() mid-Argon2id changePassword() TOCTOU race', async () => {
    const ctx = makeMemoryCtx();
    const t0 = 1_800_000_000_000;

    // 2. Mid-Argon2id changePassword() MUST abort disableTotp() with 401 UNAUTHORIZED.
    // Give disableTotp() a ~20x slower stored Argon2id hash (64 MiB, t=12) while changePassword()
    // verifies & replaces a default-cost hash (19 MiB, t=2) of the same password — eliminating
    // wall-clock setTimeout races under parallel CI CPU contention.
    const u2 = await createTotpUser(ctx, t0, 'd1_chpw', 'OldPassword#2026!');
    const fastHash2 = (
      ctx.db.prepare('SELECT password_hash FROM users WHERE id = ?').get(u2.user.id) as {
        password_hash: string;
      }
    ).password_hash;
    const slowHash2 = await hashPassword('OldPassword#2026!', {
      memoryCost: 65536,
      timeCost: 12,
      parallelism: 1,
    });
    ctx.db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(slowHash2, u2.user.id);

    const code2 = totpCode(u2.secret, t0 + 60_000);
    // Synchronously snapshots row.password_hash = slowHash2 & token_version = 1, then yields on Argon2id
    const p2Err = ctx.users
      .disableTotp(u2.user.id, 'OldPassword#2026!', code2, t0 + 60_000)
      .then(() => null, (e: unknown) => e);

    // Swap DB row to default-cost hash of the same password (token_version still 1) so
    // changePassword() deterministically finishes verify+hash+commit well before disableTotp() wakes.
    ctx.db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(fastHash2, u2.user.id);
    await ctx.users.changePassword(u2.user.id, 'OldPassword#2026!', 'BrandNewUserPass#2026!');
    expect(ctx.users.getById(u2.user.id)?.tokenVersion).toBe(2);

    expect(await p2Err).toMatchObject({
      name: 'CoreError',
      code: 'UNAUTHORIZED',
      httpStatus: 401,
    });
    expect(ctx.users.getById(u2.user.id)?.totpEnabled).toBe(true);
  });

  it('[D1c] enforces active-status guards across all TOTP methods and validates disableTotp() round-trips', async () => {
    const ctx = makeMemoryCtx();
    const t0 = 1_800_000_000_000;

    // 5. Already-banned and already-suspended accounts rejected across ALL 4 TOTP methods
    for (const badStatus of ['banned', 'suspended'] as const) {
      // Enrolled user then banned/suspended: verifyTotpOrBackup + disableTotp MUST fail
      const enrolled = await createTotpUser(ctx, t0, `d1_enr_${badStatus}`, 'ValidPass#2026!');
      if (badStatus === 'banned') {
        ctx.users.ban(enrolled.user.id, 'Banned account', 'super_admin');
      } else {
        ctx.users.update(enrolled.user.id, { status: 'suspended' }, 'super_admin');
      }

      const freshCode = totpCode(enrolled.secret, t0 + 90_000);
      expect(ctx.users.verifyTotpOrBackup(enrolled.user.id, freshCode, t0 + 90_000)).toEqual({
        valid: false,
        reason: 'USER_INACTIVE',
      });
      expect(
        ctx.users.verifyTotpOrBackup(enrolled.user.id, enrolled.backupCodes[0], t0 + 90_000),
      ).toEqual({
        valid: false,
        reason: 'USER_INACTIVE',
      });
      await expect(
        ctx.users.disableTotp(enrolled.user.id, 'ValidPass#2026!', freshCode, t0 + 90_000),
      ).rejects.toMatchObject({
        name: 'CoreError',
        code: 'FORBIDDEN',
        httpStatus: 403,
      });
      expect(ctx.users.getById(enrolled.user.id)?.totpEnabled).toBe(true);

      // Pending-setup user then banned/suspended: enableTotp MUST throw 403 FORBIDDEN
      const pending = await ctx.users.create({
        username: `d1_pend_${badStatus}`,
        email: `d1_pend_${badStatus}@example.com`,
        password: 'ValidPass#2026!',
        role: 'admin',
      });
      const setupPending = ctx.users.setupTotp(pending.id);
      if (badStatus === 'banned') {
        ctx.users.ban(pending.id, 'Banned before enable', 'super_admin');
      } else {
        ctx.users.update(pending.id, { status: 'suspended' }, 'super_admin');
      }
      expect(() =>
        ctx.users.enableTotp(pending.id, totpCode(setupPending.secretBase32, t0), t0),
      ).toThrowError(CoreError);
      try {
        ctx.users.enableTotp(pending.id, totpCode(setupPending.secretBase32, t0), t0);
      } catch (err) {
        expect((err as CoreError).code).toBe('FORBIDDEN');
        expect((err as CoreError).httpStatus).toBe(403);
      }

      // Fresh user already banned/suspended: setupTotp MUST throw 403 FORBIDDEN
      const freshInactive = await ctx.users.create({
        username: `d1_inact_${badStatus}`,
        email: `d1_inact_${badStatus}@example.com`,
        password: 'ValidPass#2026!',
        role: 'admin',
        status: badStatus,
      });
      try {
        ctx.users.setupTotp(freshInactive.id);
        expect.unreachable('Expected FORBIDDEN');
      } catch (err) {
        expect(err).toBeInstanceOf(CoreError);
        expect((err as CoreError).code).toBe('FORBIDDEN');
        expect((err as CoreError).httpStatus).toBe(403);
      }
    }

    // 6. Calling disableTotp() when TOTP is not enabled rejects with 400 VALIDATION_ERROR
    const noTotp = await ctx.users.create({
      username: 'd1_nototp',
      email: 'd1_nototp@example.com',
      password: 'ValidPass#2026!',
      role: 'admin',
    });
    await expect(
      ctx.users.disableTotp(noTotp.id, 'ValidPass#2026!', '123456', t0),
    ).rejects.toMatchObject({
      name: 'CoreError',
      code: 'VALIDATION_ERROR',
      httpStatus: 400,
    });

    // 7. Valid disableTotp() round-trip with TOTP code AND valid disableTotp() with backup code
    const uTotp = await createTotpUser(ctx, t0, 'd1_valid_totp', 'ValidTotpPass#2026!');
    // Replaying the enable step MUST be rejected (401 UNAUTHORIZED)
    await expect(
      ctx.users.disableTotp(
        uTotp.user.id,
        'ValidTotpPass#2026!',
        totpCode(uTotp.secret, t0),
        t0,
      ),
    ).rejects.toMatchObject({ name: 'CoreError', code: 'UNAUTHORIZED', httpStatus: 401 });
    // Fresh step disables cleanly
    const disableCode = totpCode(uTotp.secret, t0 + 90_000);
    await ctx.users.disableTotp(uTotp.user.id, 'ValidTotpPass#2026!', disableCode, t0 + 90_000);
    expect(ctx.users.getById(uTotp.user.id)?.totpEnabled).toBe(false);

    const uBackup = await createTotpUser(ctx, t0, 'd1_valid_backup', 'ValidBackupPass#2026!');
    await ctx.users.disableTotp(
      uBackup.user.id,
      'ValidBackupPass#2026!',
      uBackup.backupCodes[3],
      t0 + 90_000,
    );
    expect(ctx.users.getById(uBackup.user.id)?.totpEnabled).toBe(false);
  });

  it('[D2] sanitizes logger.setBindings(), child.setBindings(), and grandchild.setBindings() across secrets, mixed-case headers, Buffers, circular refs, and redactExtra', () => {
    const lines: string[] = [];
    const dest = new Writable({
      write(chunk, _enc, cb) {
        lines.push(chunk.toString('utf8'));
        cb();
      },
    });

    const logger = createLogger({
      level: 'trace',
      destination: dest,
      redactExtra: ['myCustomSecret', 'x-custom-secret'],
    });

    const circ: Record<string, unknown> = {
      tag: 'circ',
      password: 'LEAK_CIRC_PASSWORD',
      myCustomSecret: 'LEAK_CIRC_EXTRA',
    };
    circ.self = circ;

    logger.setBindings({
      rootUser: { password: 'LEAK_ROOT_SETBINDINGS_PASS' },
      rootNested: { masterKekBuf: Buffer.from('LEAK_ROOT_KEK') },
      extraHolder: { myCustomSecret: 'LEAK_ROOT_EXTRA_SECRET' },
      circ,
    });
    logger.info('root_after_setBindings');

    const child = logger.child({ reqId: 'req-d2' });
    child.setBindings({
      user: {
        password: 'LEAK_CHILD_SETBINDINGS_PASS',
        apiKey: 'LEAK_CHILD_SETBINDINGS_APIKEY',
        token: 'LEAK_CHILD_SETBINDINGS_TOKEN',
      },
      req: {
        headers: {
          'X-Csrf-Token': 'LEAK_CHILD_SETBINDINGS_CSRF',
          'X-Lease-Token': 'LEAK_CHILD_SETBINDINGS_LEASE',
          'Set-Cookie': 'LEAK_CHILD_SETBINDINGS_COOKIE',
          Authorization: 'Bearer LEAK_CHILD_SETBINDINGS_AUTH',
          'X-Custom-Secret': 'LEAK_CHILD_SETBINDINGS_CUSTOM_HDR',
        },
      },
      nested: {
        keyPepperBuf: Buffer.from('LEAK_CHILD_KEY_PEPPER'),
        rawBytes: new Uint8Array([1, 2, 3, 4]),
        rawAb: new ArrayBuffer(12),
      },
    });
    child.info('child_after_setBindings');

    const gc = child.child({ spanId: 'span-d2' });
    gc.setBindings({
      deep: {
        secret: 'LEAK_GC_SETBINDINGS_SECRET',
        nestedExtra: { myCustomSecret: 'LEAK_GC_EXTRA_SECRET' },
      },
    });
    // Non-plain bindings directly passed to setBindings must not crash or leak bytes
    gc.setBindings(Buffer.from('LEAK_DIRECT_BUF') as unknown as Record<string, unknown>);
    gc.setBindings(
      [{ password: 'LEAK_ARRAY_PASS' }] as unknown as Record<string, unknown>,
    );
    gc.info('gc_after_setBindings');

    const combined = [
      ...lines,
      JSON.stringify(logger.bindings()),
      JSON.stringify(child.bindings()),
      JSON.stringify(gc.bindings()),
    ].join('\n');

    const forbiddenNeedles = [
      'LEAK_ROOT_SETBINDINGS_PASS',
      'LEAK_ROOT_KEK',
      'LEAK_ROOT_EXTRA_SECRET',
      'LEAK_CIRC_PASSWORD',
      'LEAK_CIRC_EXTRA',
      'LEAK_CHILD_SETBINDINGS_PASS',
      'LEAK_CHILD_SETBINDINGS_APIKEY',
      'LEAK_CHILD_SETBINDINGS_TOKEN',
      'LEAK_CHILD_SETBINDINGS_CSRF',
      'LEAK_CHILD_SETBINDINGS_LEASE',
      'LEAK_CHILD_SETBINDINGS_COOKIE',
      'LEAK_CHILD_SETBINDINGS_AUTH',
      'LEAK_CHILD_SETBINDINGS_CUSTOM_HDR',
      'LEAK_CHILD_KEY_PEPPER',
      'LEAK_GC_SETBINDINGS_SECRET',
      'LEAK_GC_EXTRA_SECRET',
      'LEAK_DIRECT_BUF',
      'LEAK_ARRAY_PASS',
      '"type":"Buffer"',
    ];
    for (const needle of forbiddenNeedles) {
      expect(combined).not.toContain(needle);
    }
    expect(combined).toContain('[Redacted]');
    expect(combined).toContain('[Circular]');
    expect(combined).toContain('[TypedArray 4B]');
    expect(combined).toContain('[ArrayBuffer 12B]');
  });

  it('[D3] enforces all security gates in LicenseService.generateOfflineCert(), rolls back refresh_seq atomically on failure, and emits LICENSE_UPDATED on refresh commit', async () => {
    const { nodes } = makeClusterNodes(2);
    const [node1, node2] = nodes;
    await node1.bus.start();
    await node2.bus.start();

    const now0 = 1_800_000_000_000;
    const prod = node2.products.create({ slug: 'offline-d3', name: 'Offline D3', keyPrefix: 'OFL' });
    const pol = node2.policies.create({
      productId: prod.id,
      name: 'Offline Policy',
      model: 'SUBSCRIPTION',
      durationSeconds: 3600,
      gracePeriodSeconds: 60,
      allowOffline: true,
      offlineCertTtlSeconds: 3600,
    });

    const activeOwner = await node2.users.create({
      username: 'd3_owner',
      email: 'd3_owner@example.com',
      password: 'OwnerPassword#2026!',
      role: 'user',
    });

    const { license: lic1, plaintextKey: key1 } = node2.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      userId: activeOwner.id,
      nowMs: now0,
    });
    const { plaintextKey: key2 } = node2.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: now0,
    });

    // 1. Wrong canonicalLicenseKey (other license key & malformed key) MUST throw 403 FORBIDDEN
    for (const badKey of [key2, 'OFL-INVALID-KEY-CHECK']) {
      for (const alg of ['aes-256-gcm+ed25519', 'base64+ed25519'] as const) {
        try {
          node2.licenses.generateOfflineCert(lic1.id, {
            domain: 'license',
            alg,
            canonicalLicenseKey: badKey,
            nowMs: now0 + 1000,
          });
          expect.unreachable('Expected 403 FORBIDDEN for mismatched canonicalLicenseKey');
        } catch (err) {
          expect(err).toBeInstanceOf(CoreError);
          expect((err as CoreError).code).toBe('FORBIDDEN');
          expect((err as CoreError).httpStatus).toBe(403);
        }
      }
    }

    // 2. Atomic refresh_seq & epoch rollback when createOfflineCert() throws (missing canonicalLicenseKey for aes-256-gcm)
    const seqBefore = node2.licenses.getById(lic1.id)!.refreshSeq;
    const epochBefore = node2.epochs.get(`license:${lic1.id}`);
    expect(() =>
      node2.licenses.generateOfflineCert(lic1.id, {
        domain: 'refresh',
        alg: 'aes-256-gcm+ed25519',
        nowMs: now0 + 1000,
      }),
    ).toThrow(CryptoError);
    expect(node2.licenses.getById(lic1.id)!.refreshSeq).toBe(seqBefore);
    expect(node2.epochs.get(`license:${lic1.id}`)).toBe(epochBefore);

    // 3. Valid refresh cert commits refresh_seq, verifies cleanly, and emits LICENSE_UPDATED to node1
    // Warm node1 cache first
    const n1Before = node1.licenses.lookupByKey(key1, now0 + 1000);
    expect(n1Before.bundle?.license.refreshSeq).toBe(0);

    const receivedEvents: RevocationEvent[] = [];
    node1.bus.on('LICENSE_UPDATED', (e) => receivedEvents.push(e));

    const refreshRes = node2.licenses.generateOfflineCert(lic1.id, {
      domain: 'refresh',
      alg: 'aes-256-gcm+ed25519',
      canonicalLicenseKey: key1.toLowerCase(), // canonicalized + verified against keyHash
      nowMs: now0 + 2000,
    });
    expect(refreshRes.payload.refresh_seq).toBe(1);
    expect(receivedEvents.length).toBe(1);
    expect(receivedEvents[0].type).toBe('LICENSE_UPDATED');
    expect(node1.licenses.lookupByKey(key1, now0 + 2000).bundle?.license.refreshSeq).toBe(1);

    const verified = verifyOfflineCert(
      refreshRes.pem,
      (kid) => node1.signingKeys.getVerificationKey(kid),
      {
        expectedDomain: 'refresh',
        canonicalLicenseKey: key1,
        nowMs: now0 + 3000,
      },
    );
    expect(verified.valid).toBe(true);
    expect(verified.payload?.refresh_seq).toBe(1);

    // 4. Grace period: still valid within 60s grace, rejected strictly at/past grace expiry
    const withinGrace = node2.licenses.generateOfflineCert(lic1.id, {
      domain: 'license',
      alg: 'base64+ed25519',
      nowMs: now0 + 3600_000 + 30_000,
    });
    expect(withinGrace.pem).toContain('BEGIN LICENSE CERTIFICATE');

    try {
      node2.licenses.generateOfflineCert(lic1.id, {
        domain: 'license',
        alg: 'base64+ed25519',
        nowMs: now0 + 3600_000 + 60_000,
      });
      expect.unreachable('Expected 403 FORBIDDEN past grace');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('FORBIDDEN');
      expect((err as CoreError).httpStatus).toBe(403);
    }

    // 5. Explicit `expired` status rejected
    node2.db.prepare("UPDATE licenses SET status = 'expired' WHERE id = ?").run(lic1.id);
    try {
      node2.licenses.generateOfflineCert(lic1.id, {
        domain: 'license',
        alg: 'base64+ed25519',
        nowMs: now0 + 2000,
      });
      expect.unreachable('Expected 403 FORBIDDEN for expired status');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('FORBIDDEN');
      expect((err as CoreError).httpStatus).toBe(403);
    }
    node2.db.prepare("UPDATE licenses SET status = 'active' WHERE id = ?").run(lic1.id);

    // 6. Future startsAt rejected
    const { license: futureLic } = node2.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      startsAt: addSecondsIso(now0, 600),
      nowMs: now0,
    });
    try {
      node2.licenses.generateOfflineCert(futureLic.id, {
        domain: 'license',
        alg: 'base64+ed25519',
        nowMs: now0 + 1000,
      });
      expect.unreachable('Expected 403 FORBIDDEN for future startsAt');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('FORBIDDEN');
      expect((err as CoreError).httpStatus).toBe(403);
    }

    // 7. Suspended & banned owner rejected
    node2.users.update(activeOwner.id, { status: 'suspended' }, 'super_admin');
    try {
      node2.licenses.generateOfflineCert(lic1.id, {
        domain: 'license',
        alg: 'base64+ed25519',
        nowMs: now0 + 2000,
      });
      expect.unreachable('Expected 403 FORBIDDEN for suspended owner');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('FORBIDDEN');
      expect((err as CoreError).httpStatus).toBe(403);
    }

    node2.users.ban(activeOwner.id, 'Fraudulent owner', 'super_admin');
    try {
      node2.licenses.generateOfflineCert(lic1.id, {
        domain: 'license',
        alg: 'base64+ed25519',
        nowMs: now0 + 2000,
      });
      expect.unreachable('Expected 403 FORBIDDEN for banned owner');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('FORBIDDEN');
      expect((err as CoreError).httpStatus).toBe(403);
    }
    node2.users.unban(activeOwner.id, 'super_admin');

    // 8. Product kill-switch active rejected with 503 KILL_SWITCH_ACTIVE
    node2.products.toggleKillSwitch(prod.id, true, 'Emergency halt D3');
    try {
      node2.licenses.generateOfflineCert(lic1.id, {
        domain: 'license',
        alg: 'base64+ed25519',
        nowMs: now0 + 2000,
      });
      expect.unreachable('Expected 503 KILL_SWITCH_ACTIVE');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('KILL_SWITCH_ACTIVE');
      expect((err as CoreError).httpStatus).toBe(503);
    }
  });

  it('[D4] enforces complete product/lease/owner/starts_at/entitlement/role authorization in FileVaultService.issueDownloadTicket() and consumeDownloadTicket()', async () => {
    const dir = makeTempDir('sls-iter4-d4-');
    const cfg = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: path.join(dir, 'vault.db'),
      VAULT_DIR: path.join(dir, 'vault'),
    });
    const ctx = createCoreContext(cfg, { sweepIntervalMs: 0 });
    contexts.push(ctx);

    const now0 = 1_800_000_000_000;
    const prodA = ctx.products.create({ slug: 'vault-a', name: 'Vault A', keyPrefix: 'VLA' });
    const prodB = ctx.products.create({ slug: 'vault-b', name: 'Vault B', keyPrefix: 'VLB' });

    const entPro = ctx.entitlements.create(prodA.id, { slug: 'pro-bin', name: 'Pro Binary' });
    const polA = ctx.policies.create({
      productId: prodA.id,
      name: 'Pol A',
      model: 'FLOATING',
      maxMachines: 2,
      leaseTtlSeconds: 600,
    });
    ctx.policies.attachEntitlement(polA.id, entPro.id, { defaultMaxUses: 1 });
    const polB = ctx.policies.create({
      productId: prodB.id,
      name: 'Pol B',
      model: 'FLOATING',
      maxMachines: 2,
      leaseTtlSeconds: 600,
    });

    const userActive = await ctx.users.create({
      username: 'd4_active',
      email: 'd4_active@example.com',
      password: 'UserPassword#2026!',
      role: 'admin',
    });
    const userBanned = await ctx.users.create({
      username: 'd4_banned',
      email: 'd4_banned@example.com',
      password: 'UserPassword#2026!',
      role: 'admin',
      status: 'banned',
    });
    const userRegular = await ctx.users.create({
      username: 'd4_regular',
      email: 'd4_regular@example.com',
      password: 'UserPassword#2026!',
      role: 'user',
    });

    const fileA = await ctx.fileVault.uploadStream({
      productId: prodA.id,
      fileid: 'pro-pkg',
      filename: 'pkg.txt',
      stream: Readable.from([Buffer.from('authorized payload A', 'utf8')]),
      requiredEntitlement: 'pro-bin',
      allowedRoles: ['admin', 'super_admin'],
    });
    const fileAAnon = await ctx.fileVault.uploadStream({
      productId: prodA.id,
      fileid: 'anon-pkg',
      filename: 'anon.txt',
      stream: Readable.from([Buffer.from('anonymous payload A', 'utf8')]),
    });
    const fileB = await ctx.fileVault.uploadStream({
      productId: prodB.id,
      fileid: 'other-pkg',
      filename: 'other.txt',
      stream: Readable.from([Buffer.from('secret payload B', 'utf8')]),
    });

    const { license: licA } = ctx.licenses.create({
      productId: prodA.id,
      policyId: polA.id,
      userId: userActive.id,
      nowMs: now0,
    });
    const { license: licA2 } = ctx.licenses.create({
      productId: prodA.id,
      policyId: polA.id,
      userId: userRegular.id,
      nowMs: now0,
    });
    const { license: licAnon } = ctx.licenses.create({
      productId: prodA.id,
      policyId: polA.id,
      userId: null,
      nowMs: now0,
    });
    const { license: licB } = ctx.licenses.create({
      productId: prodB.id,
      policyId: polB.id,
      nowMs: now0,
    });

    const actA = ctx.machinesAndLeases.activate({
      licenseId: licA.id,
      fingerprint: 'D4-MACH-AAAA-0001',
      userId: userActive.id,
      nowMs: now0,
    });
    const actA2 = ctx.machinesAndLeases.activate({
      licenseId: licA2.id,
      fingerprint: 'D4-MACH-AAAA-0002',
      userId: userRegular.id,
      nowMs: now0,
    });
    const actAnon = ctx.machinesAndLeases.activate({
      licenseId: licAnon.id,
      fingerprint: 'D4-MACH-ANON-0003',
      nowMs: now0,
    });
    const actB = ctx.machinesAndLeases.activate({
      licenseId: licB.id,
      fingerprint: 'D4-MACH-BBBB-0004',
      nowMs: now0,
    });

    // --- Issue-time guards ---
    // 1. Cross-product file rejected
    expect(() =>
      ctx.fileVault.issueDownloadTicket({
        fileId: fileB.id,
        leaseId: actA.lease!.id,
        licenseId: licA.id,
        nowMs: now0 + 1000,
      }),
    ).toThrowError(CoreError);
    try {
      ctx.fileVault.issueDownloadTicket({
        fileId: fileB.id,
        leaseId: actA.lease!.id,
        licenseId: licA.id,
        nowMs: now0 + 1000,
      });
    } catch (err) {
      expect((err as CoreError).code).toBe('FORBIDDEN');
      expect((err as CoreError).httpStatus).toBe(403);
    }

    // 2. Mismatched lease rejected
    try {
      ctx.fileVault.issueDownloadTicket({
        fileId: fileA.id,
        leaseId: actA2.lease!.id,
        licenseId: licA.id,
        nowMs: now0 + 1000,
      });
      expect.unreachable('Expected FORBIDDEN for mismatched lease');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('FORBIDDEN');
      expect((err as CoreError).httpStatus).toBe(403);
    }

    // 3. file_roles mismatch rejected (regular user & anonymous license)
    for (const [leaseId, licenseId] of [
      [actA2.lease!.id, licA2.id],
      [actAnon.lease!.id, licAnon.id],
    ] as const) {
      try {
        ctx.fileVault.issueDownloadTicket({
          fileId: fileA.id,
          leaseId,
          licenseId,
          nowMs: now0 + 1000,
        });
        expect.unreachable('Expected FORBIDDEN for file_roles restriction');
      } catch (err) {
        expect(err).toBeInstanceOf(CoreError);
        expect((err as CoreError).code).toBe('FORBIDDEN');
        expect((err as CoreError).httpStatus).toBe(403);
      }
    }

    // 4. Anonymous license on unrestricted file succeeds (both issue and single-use consume!)
    const anonTicket = ctx.fileVault.issueDownloadTicket({
      fileId: fileAAnon.id,
      leaseId: actAnon.lease!.id,
      licenseId: licAnon.id,
      nowMs: now0 + 1000,
    });
    const anonConsumed = ctx.fileVault.consumeDownloadTicket(
      anonTicket.ticket,
      fileAAnon.id,
      now0 + 2000,
    );
    expect(anonConsumed.file.id).toBe(fileAAnon.id);
    expect(anonConsumed.userId).toBeNull();
    // Single-use replay rejected
    expect(() =>
      ctx.fileVault.consumeDownloadTicket(anonTicket.ticket, fileAAnon.id, now0 + 3000),
    ).toThrow(CoreError);

    // --- Consumption-time re-verification guards ---
    // Issue multiple valid tickets while everything is valid, then mutate state before consume!
    const tTransferBanned = ctx.fileVault.issueDownloadTicket({
      fileId: fileA.id,
      leaseId: actA.lease!.id,
      licenseId: licA.id,
      ttlSeconds: 300,
      nowMs: now0 + 1000,
    });
    const tFutureStarts = ctx.fileVault.issueDownloadTicket({
      fileId: fileA.id,
      leaseId: actA.lease!.id,
      licenseId: licA.id,
      ttlSeconds: 300,
      nowMs: now0 + 1000,
    });
    const tDetachedEnt = ctx.fileVault.issueDownloadTicket({
      fileId: fileA.id,
      leaseId: actA.lease!.id,
      licenseId: licA.id,
      ttlSeconds: 300,
      nowMs: now0 + 1000,
    });
    const tExhaustedEnt = ctx.fileVault.issueDownloadTicket({
      fileId: fileA.id,
      leaseId: actA.lease!.id,
      licenseId: licA.id,
      ttlSeconds: 300,
      nowMs: now0 + 1000,
    });
    const tRoleChanged = ctx.fileVault.issueDownloadTicket({
      fileId: fileA.id,
      leaseId: actA.lease!.id,
      licenseId: licA.id,
      ttlSeconds: 300,
      nowMs: now0 + 1000,
    });
    const tValidFinal = ctx.fileVault.issueDownloadTicket({
      fileId: fileA.id,
      leaseId: actA.lease!.id,
      licenseId: licA.id,
      ttlSeconds: 300,
      nowMs: now0 + 1000,
    });

    // 5a. Transfer license to already-banned user with clearMachines: false -> consume MUST throw 403 FORBIDDEN
    ctx.licenses.transfer(licA.id, { newUserId: userBanned.id, clearMachines: false, nowMs: now0 + 2000 });
    try {
      ctx.fileVault.consumeDownloadTicket(tTransferBanned.ticket, fileA.id, now0 + 3000);
      expect.unreachable('Expected FORBIDDEN after transfer to banned owner');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('FORBIDDEN');
      expect((err as CoreError).httpStatus).toBe(403);
    }
    // Also issueDownloadTicket MUST fail while owner is banned
    expect(() =>
      ctx.fileVault.issueDownloadTicket({
        fileId: fileA.id,
        leaseId: actA.lease!.id,
        licenseId: licA.id,
        nowMs: now0 + 3000,
      }),
    ).toThrow(CoreError);
    // Restore active owner
    ctx.licenses.transfer(licA.id, { newUserId: userActive.id, clearMachines: false, nowMs: now0 + 4000 });

    // 5b. Future starts_at set before consume -> consume MUST throw 403
    ctx.licenses.update(licA.id, { startsAt: addSecondsIso(now0, 3600) });
    try {
      ctx.fileVault.consumeDownloadTicket(tFutureStarts.ticket, fileA.id, now0 + 5000);
      expect.unreachable('Expected rejection for future starts_at');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).httpStatus).toBe(403);
    }
    ctx.licenses.update(licA.id, { startsAt: null });

    // 5c. Required entitlement detached before consume -> consume MUST throw 403 ENTITLEMENT_MISSING
    ctx.policies.detachEntitlement(polA.id, entPro.id);
    try {
      ctx.fileVault.consumeDownloadTicket(tDetachedEnt.ticket, fileA.id, now0 + 5000);
      expect.unreachable('Expected ENTITLEMENT_MISSING after detach');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('ENTITLEMENT_MISSING');
      expect((err as CoreError).httpStatus).toBe(403);
    }
    ctx.policies.attachEntitlement(polA.id, entPro.id, { defaultMaxUses: 1 });

    // 5d. Required entitlement quota exhausted -> consume MUST throw 400 QUOTA_EXCEEDED
    const consumeEnt = ctx.licenses.consumeFeatureUsage(licA.id, { 'pro-bin': 1 }, now0 + 5000);
    expect(consumeEnt.ok).toBe(true);
    try {
      ctx.fileVault.consumeDownloadTicket(tExhaustedEnt.ticket, fileA.id, now0 + 6000);
      expect.unreachable('Expected QUOTA_EXCEEDED after entitlement quota exhausted');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('QUOTA_EXCEEDED');
      expect((err as CoreError).httpStatus).toBe(400);
    }
    // Raise maxUses override so entitlement is active again
    ctx.licenses.setLicenseEntitlement(licA.id, entPro.id, { maxUses: 5 });

    // 5e. file_roles updated to exclude user's role -> consume MUST throw 403 FORBIDDEN
    ctx.fileVault.updateFile(fileA.id, { allowedRoles: ['super_admin'] });
    try {
      ctx.fileVault.consumeDownloadTicket(tRoleChanged.ticket, fileA.id, now0 + 7000);
      expect.unreachable('Expected FORBIDDEN after file_roles tightened');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('FORBIDDEN');
      expect((err as CoreError).httpStatus).toBe(403);
    }
    ctx.fileVault.updateFile(fileA.id, { allowedRoles: ['admin', 'super_admin'] });

    // 5f. Cross-product forged row in download_tickets rejected at consume time
    const forgedToken = 'forged-cross-product-ticket-token-12345';
    const forgedTicketId = crypto.randomUUID();
    const forgedHash = crypto
      .createHmac('sha256', ctx.config.tokenPepperBuf)
      .update(`ticket:${forgedToken}`)
      .digest('hex');
    ctx.db
      .prepare(
        `INSERT INTO download_tickets (id, token_hash, file_id, lease_id, license_id, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        forgedTicketId,
        forgedHash,
        fileB.id,
        actA.lease!.id,
        licA.id,
        addSecondsIso(now0, 600),
        addSecondsIso(now0, 0),
      );
    try {
      ctx.fileVault.consumeDownloadTicket(forgedToken, fileB.id, now0 + 7000);
      expect.unreachable('Expected FORBIDDEN for cross-product ticket at consume');
    } catch (err) {
      expect(err).toBeInstanceOf(CoreError);
      expect((err as CoreError).code).toBe('FORBIDDEN');
      expect((err as CoreError).httpStatus).toBe(403);
    }

    // 5g. Valid ticket consumption still succeeds cleanly!
    const okConsumed = ctx.fileVault.consumeDownloadTicket(
      tValidFinal.ticket,
      fileA.id,
      now0 + 8000,
    );
    expect(okConsumed.file.id).toBe(fileA.id);
    expect(okConsumed.licenseId).toBe(licA.id);
    expect(okConsumed.userId).toBe(userActive.id);
    void actB;
  });

  it('[D5] propagates multi-node HotCache & EpochService updates for applyLazyExpiry(), adjustUsage(), consumeFeatureUsage(), commitValidationSideEffects(), ProductService.delete(), and UserService.unban()', async () => {
    const { nodes } = makeClusterNodes(2);
    const [node1, node2] = nodes;
    await node1.bus.start();
    await node2.bus.start();

    const t0 = 1_800_000_000_000;
    const prod = node2.products.create({ slug: 'mn-d5', name: 'MultiNode D5', keyPrefix: 'MND' });
    const ent = node2.entitlements.create(prod.id, { slug: 'limited-feat', name: 'Limited Feat' });
    const polAct = node2.policies.create({
      productId: prod.id,
      name: 'Trial Activation',
      model: 'TRIAL',
      durationSeconds: 5,
      expirationBasis: 'FROM_FIRST_ACTIVATION',
      maxMachines: 2,
      maxUses: 2,
    });
    node2.policies.attachEntitlement(polAct.id, ent.id, { defaultMaxUses: 1 });

    // 1. applyLazyExpiry (via activate on node2) + consumeFeatureUsage + adjustUsage
    const { license: lic1, plaintextKey: key1 } = node2.licenses.create({
      productId: prod.id,
      policyId: polAct.id,
      nowMs: t0,
    });

    // Warm node1 HotCache BEFORE mutations on node2
    const warm1 = node1.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key1,
      fingerprint: 'D5-MACH-0001',
      skipRateLimit: true,
      skipClockSkewCheck: true,
      skipReplayCheck: true,
      nowMs: t0,
    });
    expect(warm1.valid).toBe(true);
    expect(warm1.license?.expiresAt).toBeNull();

    // Node2 activates -> triggers FROM_FIRST_ACTIVATION lazy expiry (expires at t0 + 5000ms)
    const act = node2.machinesAndLeases.activate({
      licenseId: lic1.id,
      fingerprint: 'D5-MACH-0001',
      nowMs: t0,
    });
    expect(act.valid).toBe(true);

    // Node1 MUST immediately see the lazy expiry (no stale cache!) and return EXPIRED at t0 + 6000ms
    const hitsBeforeExp = node1.hotCache.stats().licenses.hits;
    const checkExp = node1.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key1,
      fingerprint: 'D5-MACH-0001',
      skipRateLimit: true,
      skipClockSkewCheck: true,
      skipReplayCheck: true,
      nowMs: t0 + 6_000,
    });
    expect(checkExp.valid).toBe(false);
    expect(checkExp.code).toBe('EXPIRED');
    expect(node1.hotCache.stats().licenses.hits).toBe(hitsBeforeExp);

    // 2. consumeFeatureUsage & adjustUsage propagation
    const { license: lic2, plaintextKey: key2 } = node2.licenses.create({
      productId: prod.id,
      policyId: polAct.id,
      nowMs: t0,
    });
    // Warm node1 HotCache
    expect(
      node1.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: key2,
        fingerprint: 'D5-MACH-0002',
        requiredEntitlements: ['limited-feat'],
        skipRateLimit: true,
        skipClockSkewCheck: true,
        skipReplayCheck: true,
        nowMs: t0 + 1000,
      }).valid,
    ).toBe(true);

    // Node2 consumes limited-feat quota (1/1)
    expect(node2.licenses.consumeFeatureUsage(lic2.id, { 'limited-feat': 1 }, t0 + 1500).ok).toBe(
      true,
    );
    const hitsBeforeFeat = node1.hotCache.stats().licenses.hits;
    const checkFeat = node1.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key2,
      fingerprint: 'D5-MACH-0002',
      requiredEntitlements: ['limited-feat'],
      skipRateLimit: true,
      skipClockSkewCheck: true,
      skipReplayCheck: true,
      nowMs: t0 + 2000,
    });
    expect(checkFeat.valid).toBe(false);
    expect(checkFeat.code).toBe('ENTITLEMENT_MISSING');
    expect(node1.hotCache.stats().licenses.hits).toBe(hitsBeforeFeat);

    const checkFeatQuota = node1.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key2,
      fingerprint: 'D5-MACH-0002',
      featureUsage: { 'limited-feat': 1 },
      skipRateLimit: true,
      skipClockSkewCheck: true,
      skipReplayCheck: true,
      nowMs: t0 + 2050,
    });
    expect(checkFeatQuota.valid).toBe(false);
    expect(checkFeatQuota.code).toBe('QUOTA_EXCEEDED');

    // Direct LicenseService.applyLazyExpiry() multi-node propagation (FROM_FIRST_DOWNLOAD)
    const polDl = node2.policies.create({
      productId: prod.id,
      name: 'First Download Trial',
      model: 'TRIAL',
      durationSeconds: 5,
      expirationBasis: 'FROM_FIRST_DOWNLOAD',
    });
    const { license: licDl, plaintextKey: keyDl } = node2.licenses.create({
      productId: prod.id,
      policyId: polDl.id,
      nowMs: t0,
    });
    expect(node1.licenses.lookupByKey(keyDl, t0).bundle?.license.expiresAt).toBeNull();
    node2.licenses.applyLazyExpiry(licDl.id, 'FROM_FIRST_DOWNLOAD', t0 + 1000);
    const n1AfterDlExpiry = node1.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: keyDl,
      skipRateLimit: true,
      skipClockSkewCheck: true,
      skipReplayCheck: true,
      nowMs: t0 + 7000,
    });
    expect(n1AfterDlExpiry.valid).toBe(false);
    expect(n1AfterDlExpiry.code).toBe('EXPIRED');

    // Re-warm node1 without requiredEntitlements, then exhaust license-level maxUses via adjustUsage on node2
    expect(
      node1.validationPipeline.evaluate({
        productIdOrSlug: prod.slug,
        licenseKey: key2,
        fingerprint: 'D5-MACH-0002',
        skipRateLimit: true,
        skipClockSkewCheck: true,
        skipReplayCheck: true,
        nowMs: t0 + 2100,
      }).valid,
    ).toBe(true);
    expect(
      node2.licenses.adjustUsage(lic2.id, { action: 'increment', amount: 2, nowMs: t0 + 2200 }).ok,
    ).toBe(true);
    const hitsBeforeUsage = node1.hotCache.stats().licenses.hits;
    const checkUsage = node1.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key2,
      fingerprint: 'D5-MACH-0002',
      incrementUsage: 1,
      skipRateLimit: true,
      skipClockSkewCheck: true,
      skipReplayCheck: true,
      nowMs: t0 + 2300,
    });
    expect(checkUsage.valid).toBe(false);
    expect(checkUsage.code).toBe('QUOTA_EXCEEDED');
    expect(node1.hotCache.stats().licenses.hits).toBe(hitsBeforeUsage);

    // 3. commitValidationSideEffects propagation (Node2 validates with incrementUsage: 2 on a fresh license)
    const polVal = node2.policies.create({
      productId: prod.id,
      name: 'First Validation Policy',
      model: 'METERED',
      durationSeconds: 10,
      expirationBasis: 'FROM_FIRST_VALIDATION',
      maxUses: 2,
    });
    const { plaintextKey: key3 } = node2.licenses.create({
      productId: prod.id,
      policyId: polVal.id,
      nowMs: t0,
    });
    // Warm node1 lookup cache
    expect(node1.licenses.lookupByKey(key3, t0).bundle?.license.uses).toBe(0);
    // Node2 commits side effects via evaluate(incrementUsage: 2)
    const n2Eval = node2.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: key3,
      incrementUsage: 2,
      skipRateLimit: true,
      skipClockSkewCheck: true,
      skipReplayCheck: true,
      nowMs: t0 + 500,
    });
    expect(n2Eval.valid).toBe(true);
    expect(n2Eval.license?.uses).toBe(2);
    expect(n2Eval.license?.expiresAt).not.toBeNull();
    // Node1 MUST see updated uses=2 & non-null expiresAt immediately without stale hit
    const n1Look3 = node1.licenses.lookupByKey(key3, t0 + 600);
    expect(n1Look3.bundle?.license.uses).toBe(2);
    expect(n1Look3.bundle?.license.expiresAt).toBe(n2Eval.license?.expiresAt);

    // 4. ProductService.delete() multi-node cache eviction
    const tempProd = node2.products.create({
      slug: 'temp-del-d5',
      name: 'Temp Delete D5',
      keyPrefix: 'TMP',
    });
    expect(node1.products.getById(tempProd.id)?.slug).toBe('temp-del-d5');
    expect(node1.products.getBySlug('temp-del-d5')?.id).toBe(tempProd.id);
    node2.products.delete(tempProd.id, 'super_admin');
    expect(node1.products.getById(tempProd.id)).toBeNull();
    expect(node1.products.getBySlug('temp-del-d5')).toBeNull();

    // 5. UserService.unban() multi-node system epoch + HotCache invalidation via USER_UPDATED
    const u = await node2.users.create({
      username: 'd5_unban_user',
      email: 'd5_unban_user@example.com',
      password: 'UnbanUserPass#2026!',
      role: 'user',
    });
    node2.users.ban(u.id, 'Temp ban', 'super_admin');
    const sysBeforeUnban = node1.epochs.get('system');
    expect(sysBeforeUnban).toBe(node2.epochs.get('system'));

    const userEvents: RevocationEvent[] = [];
    node1.bus.on('USER_UPDATED', (e) => userEvents.push(e));
    node2.users.unban(u.id, 'super_admin');
    expect(userEvents.length).toBe(1);
    expect(node1.epochs.get('system')).toBe(node2.epochs.get('system'));
    expect(node1.epochs.get('system')).toBeGreaterThan(sysBeforeUnban);
  });

  it('[D6] isolates shared InProcessPubSubAdapter teardown so closing node3 never disconnects node1 <-> node2', async () => {
    const { nodes, adapter } = makeClusterNodes(3);
    const [node1, node2, node3] = nodes;
    await node1.bus.start();
    await node2.bus.start();
    await node3.bus.start();

    const now0 = 1_800_000_000_000;
    const prod = node2.products.create({ slug: 'iso-d6', name: 'Iso D6', keyPrefix: 'ISD' });
    const pol = node2.policies.create({
      productId: prod.id,
      name: 'Perpetual',
      model: 'PERPETUAL',
    });
    const { license, plaintextKey } = node2.licenses.create({
      productId: prod.id,
      policyId: pol.id,
      nowMs: now0,
    });

    // Warm node1 HotCache and active signing key
    const warm = node1.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      skipRateLimit: true,
      skipClockSkewCheck: true,
      skipReplayCheck: true,
      nowMs: now0,
    });
    expect(warm.valid).toBe(true);
    const initialKid = node1.signingKeys.getActiveSigningKey().kid;

    const node3Received: RevocationEvent[] = [];
    node3.bus.onAny((e) => node3Received.push(e));

    // Close node3 (twice to verify idempotency never wipes the shared channel!)
    await node3.close();
    await node3.close();

    // Node2 revokes license -> Node1 MUST receive LICENSE_REVOKED instantaneously and reject as REVOKED
    const n1HitsBefore = node1.hotCache.stats().licenses.hits;
    node2.licenses.revoke(license.id, 'Fraud after node3 shutdown', 'super_admin', now0 + 1000);

    const afterRevoke = node1.validationPipeline.evaluate({
      productIdOrSlug: prod.slug,
      licenseKey: plaintextKey,
      skipRateLimit: true,
      skipClockSkewCheck: true,
      skipReplayCheck: true,
      nowMs: now0 + 2000,
    });
    expect(afterRevoke.valid).toBe(false);
    expect(afterRevoke.code).toBe('REVOKED');
    expect(node1.hotCache.stats().licenses.hits).toBe(n1HitsBefore);
    expect(node1.epochs.get(`license:${license.id}`)).toBe(node2.epochs.get(`license:${license.id}`));

    // Node2 rotates signing key -> Node1 MUST instantaneously switch to rotated key
    const rotated = node2.signingKeys.rotate({ actorId: 'super_admin' });
    expect(rotated.kid).not.toBe(initialKid);
    expect(node1.signingKeys.getActiveSigningKey().kid).toBe(rotated.kid);

    // Closed node3 received ZERO events after close()
    expect(node3Received).toHaveLength(0);

    // Verify ownsAdapter: true DOES close an owned adapter, whereas default ownsAdapter: false does NOT
    let sharedCloseCount = 0;
    const trackedSharedAdapter: PubSubAdapter = {
      publish: (ch, msg) => adapter.publish(ch, msg),
      subscribe: (ch, h) => adapter.subscribe(ch, h),
      unsubscribe: (ch, h) => adapter.unsubscribe(ch, h),
      async close() {
        sharedCloseCount++;
      },
    };
    const busBorrowed = new RevocationBus({ adapter: trackedSharedAdapter });
    await busBorrowed.start();
    await busBorrowed.close();
    expect(sharedCloseCount).toBe(0);

    const busOwned = new RevocationBus({ adapter: trackedSharedAdapter, ownsAdapter: true });
    await busOwned.start();
    await busOwned.close();
    expect(sharedCloseCount).toBe(1);
  });

  it('[D7] enforces printable-ASCII & non-empty kid/responseNonce symmetry in http-signature.ts and token_version guard in UserService.changePassword()', async () => {
    const kp = generateEd25519KeyPair();
    const baseInput = {
      method: 'POST',
      url: '/api/v1/client/validate',
      host: 'license.example.com',
      statusCode: 200,
      date: 'Wed, 09 Dec 2026 07:00:00 GMT',
      serverTimeMs: 1_796_799_600_000,
      responseNonce: 'clean-nonce-12345678',
      rawBody: Buffer.from('{"valid":true}', 'utf8'),
    };

    // 1. Non-ASCII & empty kid / responseNonce MUST be rejected by signHttpResponse()
    for (const badKid of ['', 'café', 'kid-\x7f', 'kid-\u2028', 'kid-\x00']) {
      expect(() =>
        signHttpResponse(baseInput, { kid: badKid, privateKey: kp.privateKey }, { includeRfc9421: true }),
      ).toThrow(CryptoError);
    }
    for (const badNonce of ['', 'café', 'nonce-\x7f', 'nonce-\x1f', 'nonce-é-123']) {
      expect(() =>
        signHttpResponse(
          { ...baseInput, responseNonce: badNonce },
          { kid: kp.kid, privateKey: kp.privateKey },
          { includeRfc9421: true },
        ),
      ).toThrow(CryptoError);
    }

    // Valid printable ASCII round-trip verifies under BOTH X-License-Signature & RFC 9421
    const signed = signHttpResponse(
      baseInput,
      { kid: kp.kid, privateKey: kp.privateKey },
      { includeRfc9421: true },
    );
    expect(
      verifyHttpResponseSignature(
        {
          ...baseInput,
          digestHeader: signed.digest,
          signatureHeader: signed['x-license-signature'],
          expectedNonce: baseInput.responseNonce,
        },
        (kid) => (kid === kp.kid ? kp.publicKey : null),
      ).valid,
    ).toBe(true);
    expect(
      verifyRfc9421ResponseSignature(
        {
          ...baseInput,
          contentDigestHeader: signed['content-digest']!,
          signatureInputHeader: signed['signature-input']!,
          signatureHeader: signed.signature!,
          expectedNonce: baseInput.responseNonce,
        },
        (kid) => (kid === kp.kid ? kp.publicKey : null),
      ).valid,
    ).toBe(true);

    // 2. UserService.changePassword() aborted by mid-Argon2id kickAllSessions()
    const ctx = makeMemoryCtx();
    const user = await ctx.users.create({
      username: 'd7_chpw_kick',
      email: 'd7_chpw_kick@example.com',
      password: 'InitialPassword#2026!',
      role: 'admin',
    });
    const tvBefore = ctx.users.getById(user.id)!.tokenVersion;

    const chpwErr = ctx.users
      .changePassword(user.id, 'InitialPassword#2026!', 'AttackerNewPass#2026!')
      .then(() => null, (e: unknown) => e);
    ctx.users.kickAllSessions(user.id, 'Mid-Argon2id session kick', 'super_admin');

    expect(await chpwErr).toMatchObject({
      name: 'CoreError',
      code: 'UNAUTHORIZED',
      httpStatus: 401,
    });

    // Token version incremented strictly once (by kickAllSessions) and password NOT changed
    expect(ctx.users.getById(user.id)!.tokenVersion).toBe(tvBefore + 1);
    const oldLogin = await ctx.users.authenticate('d7_chpw_kick', 'InitialPassword#2026!');
    expect(oldLogin.ok).toBe(true);
    const attackerLogin = await ctx.users.authenticate('d7_chpw_kick', 'AttackerNewPass#2026!');
    expect(attackerLogin.ok).toBe(false);
  });
});
