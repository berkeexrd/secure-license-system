import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Writable } from 'node:stream';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  type CoreContext,
  CoreError,
  createCoreContext,
  createLogger,
  type HotCacheOptions,
  InProcessPubSubAdapter,
  loadConfig,
} from '../src/index.js';

describe('Iteration 7 Precision Hardening Regression Suite (G1–G3)', () => {
  const tempDirs: string[] = [];
  const contexts: CoreContext[] = [];

  function makeTempDir(prefix = 'sls-iter7-'): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.push(dir);
    return dir;
  }

  function makeMemoryCtx(hotCacheOptions?: HotCacheOptions): CoreContext {
    const cfg = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: ':memory:',
    });
    const ctx = createCoreContext(cfg, {
      sweepIntervalMs: 0,
      hotCacheOptions,
    });
    contexts.push(ctx);
    return ctx;
  }

  function makeClusterNodes(
    count: number,
    opts: { shareBus?: boolean; hotCacheOptions?: HotCacheOptions } = {},
  ): {
    nodes: CoreContext[];
    adapter?: InProcessPubSubAdapter;
    dbPath: string;
  } {
    const dir = makeTempDir('sls-iter7-cluster-');
    const dbPath = path.join(dir, 'cluster.db');
    const vaultDir = path.join(dir, 'vault');
    const secrets = {
      MASTER_KEK: crypto.randomBytes(32).toString('hex'),
      KEY_PEPPER: crypto.randomBytes(32).toString('hex'),
      TOKEN_PEPPER: crypto.randomBytes(32).toString('hex'),
    };
    const adapter = opts.shareBus === false ? undefined : new InProcessPubSubAdapter();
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
        hotCacheOptions: opts.hotCacheOptions,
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
    vi.restoreAllMocks();
    for (const c of contexts.splice(0)) {
      await c.close();
    }
    for (const d of tempDirs.splice(0)) {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });

  // ---------------------------------------------------------------------------
  // G1 [HIGH — C6-01]: ProductService.getByIdOrSlug() strict ID-over-slug cache determinism
  // ---------------------------------------------------------------------------

  it('[G1-S1] single-node licenses.revoke() epoch bump keeps getByIdOrSlug(prodA.id), CRL, and validation isolated from prodB (slug === prodA.id)', () => {
    const ctx = makeMemoryCtx();
    const prodA = ctx.products.create({ slug: 'alpha-real', name: 'Alpha Real', keyPrefix: 'ALP' });
    const prodB = ctx.products.create({ slug: prodA.id, name: 'Beta Hijacker', keyPrefix: 'BET' });
    const polA = ctx.policies.create({ productId: prodA.id, name: 'PolA', model: 'PERPETUAL' });
    const polB = ctx.policies.create({ productId: prodB.id, name: 'PolB', model: 'PERPETUAL' });

    const { license: licA1 } = ctx.licenses.create({ productId: prodA.id, policyId: polA.id });
    const { plaintextKey: keyA2 } = ctx.licenses.create({ productId: prodA.id, policyId: polA.id });
    const { plaintextKey: keyB1 } = ctx.licenses.create({ productId: prodB.id, policyId: polB.id });

    // Warm BOTH prodA and prodB in HotCache
    expect(ctx.products.getById(prodA.id)?.id).toBe(prodA.id);
    expect(ctx.products.getById(prodB.id)?.id).toBe(prodB.id);

    // Revoking licA1 bumps product:${prodA.id} epoch -> stale-evicts prodA while prodB stays cached!
    ctx.licenses.revoke(licA1.id, 'Stolen key', 'admin-1');

    // Direct lookup MUST deterministically resolve to prodA (not prodB!)
    expect(ctx.products.getByIdOrSlug(prodA.id)?.id).toBe(prodA.id);
    // Explicit slug lookup MUST still resolve prodB cleanly
    expect(ctx.products.getBySlug(prodA.id)?.id).toBe(prodB.id);

    // Re-evict prodA via another epoch bump before buildProductCrl to verify CRL cold-ID path too
    ctx.epochs.bump(`product:${prodA.id}`);
    const crl = ctx.licenses.buildProductCrl(prodA.id);
    expect(crl.productId).toBe(prodA.id);
    expect(crl.revokedLicenseIds).toContain(licA1.id);

    // Re-evict prodA via epoch bump before validation evaluations to prove pipeline cannot be hijacked
    ctx.epochs.bump(`product:${prodA.id}`);
    const evalB1 = ctx.validationPipeline.evaluate({
      productIdOrSlug: prodA.id,
      licenseKey: keyB1,
      skipRateLimit: true,
    });
    expect(evalB1.valid).toBe(false);
    expect(evalB1.code).toBe('PRODUCT_SCOPE_MISMATCH');
    expect(evalB1.httpStatus).toBe(403);

    ctx.epochs.bump(`product:${prodA.id}`);
    const evalA2 = ctx.validationPipeline.evaluate({
      productIdOrSlug: prodA.id,
      licenseKey: keyA2,
      skipRateLimit: true,
    });
    expect(evalA2.valid).toBe(true);
    expect(evalA2.code).toBe('VALID');
    expect(evalA2.httpStatus).toBe(200);
  });

  it('[G1-S2] multi-node toggleKillSwitch(prodA.id, true) blocks prodB hijack on sibling node (both via RevocationBus and via epoch-staleness eviction)', async () => {
    for (const shareBus of [true, false]) {
      const { nodes } = makeClusterNodes(2, { shareBus });
      const [node1, node2] = nodes;
      if (shareBus) {
        await node1.bus.start();
        await node2.bus.start();
      }

      const prodA = node2.products.create({
        slug: 'alpha-kill',
        name: 'Alpha Kill',
        keyPrefix: 'AKL',
      });
      const prodB = node2.products.create({
        slug: prodA.id,
        name: 'Beta Kill Hijacker',
        keyPrefix: 'BKL',
      });
      const polA = node2.policies.create({ productId: prodA.id, name: 'PolA', model: 'PERPETUAL' });
      const polB = node2.policies.create({ productId: prodB.id, name: 'PolB', model: 'PERPETUAL' });
      const { plaintextKey: keyA2 } = node2.licenses.create({
        productId: prodA.id,
        policyId: polA.id,
      });
      const { plaintextKey: keyB1 } = node2.licenses.create({
        productId: prodB.id,
        policyId: polB.id,
      });

      // Warm BOTH prodA and prodB on Node 1
      expect(node1.products.getById(prodA.id)?.id).toBe(prodA.id);
      expect(node1.products.getById(prodB.id)?.id).toBe(prodB.id);

      // Enable kill-switch on Node 2 (bumps product:prodA epoch in SQLite + emits PRODUCT_KILL_SWITCH on bus)
      node2.products.toggleKillSwitch(prodA.id, true, 'Emergency kill', 'admin-1');
      if (!shareBus) {
        // Without PubSub, refreshing Node 1's epoch mirror makes HotCache detect the DB epoch bump
        // and stale-evict prodA mid-lookup while prodB stays warm in slug cache!
        node1.epochs.invalidateScope(`product:${prodA.id}`);
      }

      // Node 1 MUST resolve prodA.id to prodA (with killSwitchEnabled: true), NOT prodB!
      const resolved = node1.products.getByIdOrSlug(prodA.id);
      expect(resolved?.id).toBe(prodA.id);
      expect(resolved?.killSwitchEnabled).toBe(true);

      // Evict prodA from Node 1 cache while keeping prodB warm to exercise exact hijack path on evaluate()
      node1.hotCache.invalidateProduct(prodA.id);
      expect(node1.hotCache.getProductById(prodA.id, undefined, node1.epochs)).toBeUndefined();
      expect(node1.hotCache.getProductBySlug(prodA.id, undefined, node1.epochs)?.id).toBe(prodB.id);

      const evalB1 = node1.validationPipeline.evaluate({
        productIdOrSlug: prodA.id,
        licenseKey: keyB1,
        skipRateLimit: true,
      });
      expect(evalB1.valid).toBe(false);
      expect(evalB1.code).toBe('KILL_SWITCH_ACTIVE');
      expect(evalB1.httpStatus).toBe(503);

      node1.hotCache.invalidateProduct(prodA.id);
      const evalA2 = node1.validationPipeline.evaluate({
        productIdOrSlug: prodA.id,
        licenseKey: keyA2,
        skipRateLimit: true,
      });
      expect(evalA2.valid).toBe(false);
      expect(evalA2.code).toBe('KILL_SWITCH_ACTIVE');
      expect(evalA2.httpStatus).toBe(503);
    }
  });

  it('[G1-S3] maxProducts: 2 LRU eviction of prodA while prodB (slug === prodA.id) stays warm still resolves prodA.id to prodA', () => {
    const ctx = makeMemoryCtx({ maxProducts: 2 });
    const prodA = ctx.products.create({ slug: 'lru-alpha', name: 'LRU Alpha', keyPrefix: 'LRA' });
    const prodB = ctx.products.create({ slug: prodA.id, name: 'LRU Beta', keyPrefix: 'LRB' });
    const prodC = ctx.products.create({ slug: 'lru-gamma', name: 'LRU Gamma', keyPrefix: 'LRG' });

    const polB = ctx.policies.create({ productId: prodB.id, name: 'PolB', model: 'PERPETUAL' });
    const { plaintextKey: keyB1 } = ctx.licenses.create({ productId: prodB.id, policyId: polB.id });

    // Access order: prodA -> prodB -> prodC so prodA is LRU-evicted while prodB & prodC remain cached
    expect(ctx.products.getById(prodA.id)?.id).toBe(prodA.id);
    expect(ctx.products.getById(prodB.id)?.id).toBe(prodB.id);
    expect(ctx.products.getById(prodC.id)?.id).toBe(prodC.id);

    // Precondition: prodA is evicted from cache, prodB is warm under slug === prodA.id
    expect(ctx.hotCache.getProductById(prodA.id, undefined, ctx.epochs)).toBeUndefined();
    expect(ctx.hotCache.getProductBySlug(prodA.id, undefined, ctx.epochs)?.id).toBe(prodB.id);

    // Lookup MUST resolve to prodA (not prodB!)
    expect(ctx.products.getByIdOrSlug(prodA.id)?.id).toBe(prodA.id);

    // Evict prodA again and verify ValidationPipeline rejects keyB1 against prodA.id
    expect(ctx.products.getById(prodB.id)?.id).toBe(prodB.id);
    expect(ctx.products.getById(prodC.id)?.id).toBe(prodC.id);
    expect(ctx.hotCache.getProductById(prodA.id, undefined, ctx.epochs)).toBeUndefined();

    const evalB1 = ctx.validationPipeline.evaluate({
      productIdOrSlug: prodA.id,
      licenseKey: keyB1,
      skipRateLimit: true,
    });
    expect(evalB1.valid).toBe(false);
    expect(evalB1.code).toBe('PRODUCT_SCOPE_MISMATCH');
    expect(evalB1.httpStatus).toBe(403);
  });

  it('[G1-S4] cold node with only prodB (slug === prodA.id) warmed resolves prodA.id to prodA, and falls back to prodB after prodA is deleted', async () => {
    const { nodes } = makeClusterNodes(2);
    const [writer, coldReader] = nodes;
    await writer.bus.start();
    await coldReader.bus.start();

    const prodA = writer.products.create({ slug: 'cold-alpha', name: 'Cold Alpha', keyPrefix: 'CLA' });
    const prodB = writer.products.create({ slug: prodA.id, name: 'Cold Beta', keyPrefix: 'CLB' });

    // Cold node warms ONLY prodB (so prodB is in slugToProductId under prodA.id, while prodA is uncached)
    expect(coldReader.products.getById(prodB.id)?.id).toBe(prodB.id);
    expect(coldReader.hotCache.getProductById(prodA.id, undefined, coldReader.epochs)).toBeUndefined();
    expect(coldReader.hotCache.getProductBySlug(prodA.id, undefined, coldReader.epochs)?.id).toBe(
      prodB.id,
    );

    // Must resolve to prodA (strict ID priority)
    expect(coldReader.products.getByIdOrSlug(prodA.id)?.id).toBe(prodA.id);

    // Now delete license-free prodA on writer -> coldReader must fall back cleanly to prodB!
    writer.products.delete(prodA.id, 'admin-1');
    expect(coldReader.products.getById(prodA.id)).toBeNull();
    expect(coldReader.products.getByIdOrSlug(prodA.id)?.id).toBe(prodB.id);
  });

  it('[G1-S5] preserves 0 DB queries on hot-cache hits for non-UUID slugs and cached UUID IDs', () => {
    const ctx = makeMemoryCtx();
    const prodA = ctx.products.create({ slug: 'alpha-real', name: 'Alpha Real', keyPrefix: 'ALP' });

    // Warm prodA in HotCache
    expect(ctx.products.getById(prodA.id)?.id).toBe(prodA.id);

    const prepareSpy = vi.spyOn(ctx.db, 'prepare');

    // Non-UUID slug lookup hits HotCache with 0 DB queries
    expect(ctx.products.getByIdOrSlug('alpha-real')?.id).toBe(prodA.id);
    expect(ctx.products.getByIdOrSlug('  ALPHA-REAL  ')?.id).toBe(prodA.id);
    expect(prepareSpy).toHaveBeenCalledTimes(0);

    // Cached UUID ID lookup hits HotCache with 0 DB queries
    expect(ctx.products.getByIdOrSlug(prodA.id)?.id).toBe(prodA.id);
    expect(prepareSpy).toHaveBeenCalledTimes(0);

    // Even when prodB has slug === prodA.id, once prodA is re-cached after an epoch bump,
    // subsequent getByIdOrSlug(prodA.id) calls hit HotCache with 0 DB queries
    ctx.products.create({ slug: prodA.id, name: 'Beta Slugged', keyPrefix: 'BTS' });
    ctx.epochs.bump(`product:${prodA.id}`);
    prepareSpy.mockClear();

    // First call after epoch bump verifies ID in SQLite and re-warms prodA
    expect(ctx.products.getByIdOrSlug(prodA.id)?.id).toBe(prodA.id);
    expect(prepareSpy).toHaveBeenCalledTimes(1);

    // Subsequent call is a 0-DB hot-cache hit!
    prepareSpy.mockClear();
    expect(ctx.products.getByIdOrSlug(prodA.id)?.id).toBe(prodA.id);
    expect(prepareSpy).toHaveBeenCalledTimes(0);
  });

  // ---------------------------------------------------------------------------
  // G2 [POLISH]: LicenseService.create() & createBulk() clean 404 on concurrent delete / FK race
  // ---------------------------------------------------------------------------

  it('[G2] LicenseService.create() and createBulk() throw CoreError(NOT_FOUND, 404) instead of raw SqliteError when product, policy, or user disappears concurrently or FK fails', async () => {
    const ctx = makeMemoryCtx();

    // 1. Concurrent ProductService.delete() between resolveProductAndPolicy() and runImmediateTransaction() in create()
    const prod1 = ctx.products.create({ slug: 'g2-race-1', name: 'G2 Race 1', keyPrefix: 'G2A' });
    const pol1 = ctx.policies.create({ productId: prod1.id, name: 'Pol 1', model: 'PERPETUAL' });

    const origGetPolicy = ctx.policies.getById.bind(ctx.policies);
    const spyDeleteProdCreate = vi.spyOn(ctx.policies, 'getById').mockImplementationOnce((id) => {
      const pol = origGetPolicy(id);
      ctx.products.delete(prod1.id, 'admin-race');
      return pol;
    });

    const err1 = expectCoreError(
      () => ctx.licenses.create({ productId: prod1.id, policyId: pol1.id }),
      'NOT_FOUND',
      404,
    );
    expect(spyDeleteProdCreate).toHaveBeenCalledTimes(1);
    expect(err1.message).toContain(prod1.id);
    expect(
      (
        ctx.db
          .prepare('SELECT COUNT(*) AS cnt FROM licenses WHERE product_id = ?')
          .get(prod1.id) as { cnt: number }
      ).cnt,
    ).toBe(0);

    // 2. Concurrent ProductService.delete() race in createBulk()
    const prod2 = ctx.products.create({ slug: 'g2-race-2', name: 'G2 Race 2', keyPrefix: 'G2B' });
    const pol2 = ctx.policies.create({ productId: prod2.id, name: 'Pol 2', model: 'PERPETUAL' });

    vi.spyOn(ctx.policies, 'getById').mockImplementationOnce((id) => {
      const pol = origGetPolicy(id);
      ctx.products.delete(prod2.id, 'admin-race');
      return pol;
    });

    const err2 = expectCoreError(
      () => ctx.licenses.createBulk({ productId: prod2.id, policyId: pol2.id, count: 5 }),
      'NOT_FOUND',
      404,
    );
    expect(err2.message).toContain(prod2.id);
    expect(
      (
        ctx.db
          .prepare('SELECT COUNT(*) AS cnt FROM licenses WHERE product_id = ?')
          .get(prod2.id) as { cnt: number }
      ).cnt,
    ).toBe(0);

    // 3. Concurrent PolicyService.delete() race in create() & createBulk()
    const prod3 = ctx.products.create({ slug: 'g2-race-3', name: 'G2 Race 3', keyPrefix: 'G2C' });
    const pol3a = ctx.policies.create({ productId: prod3.id, name: 'Pol 3A', model: 'PERPETUAL' });
    const pol3b = ctx.policies.create({ productId: prod3.id, name: 'Pol 3B', model: 'PERPETUAL' });

    vi.spyOn(ctx.policies, 'getById').mockImplementationOnce((id) => {
      const pol = origGetPolicy(id);
      ctx.policies.delete(pol3a.id, 'admin-race');
      return pol;
    });
    const err3a = expectCoreError(
      () => ctx.licenses.create({ productId: prod3.id, policyId: pol3a.id }),
      'NOT_FOUND',
      404,
    );
    expect(err3a.message).toContain(pol3a.id);

    vi.spyOn(ctx.policies, 'getById').mockImplementationOnce((id) => {
      const pol = origGetPolicy(id);
      ctx.policies.delete(pol3b.id, 'admin-race');
      return pol;
    });
    const err3b = expectCoreError(
      () => ctx.licenses.createBulk({ productId: prod3.id, policyId: pol3b.id, count: 3 }),
      'NOT_FOUND',
      404,
    );
    expect(err3b.message).toContain(pol3b.id);

    // 4. Non-existent / concurrently deleted userId in create() & createBulk() -> clean 404 (not raw SqliteError!)
    const pol3c = ctx.policies.create({ productId: prod3.id, name: 'Pol 3C', model: 'PERPETUAL' });
    const missingUserId = crypto.randomUUID();
    const errUser1 = expectCoreError(
      () => ctx.licenses.create({ productId: prod3.id, policyId: pol3c.id, userId: missingUserId }),
      'NOT_FOUND',
      404,
    );
    expect(errUser1.message).toContain(missingUserId);

    const errUser2 = expectCoreError(
      () =>
        ctx.licenses.createBulk({
          productId: prod3.id,
          policyId: pol3c.id,
          userId: missingUserId,
          count: 2,
        }),
      'NOT_FOUND',
      404,
    );
    expect(errUser2.message).toContain(missingUserId);

    // 5. Direct SQLITE_CONSTRAINT_FOREIGNKEY catch path in BOTH create() and createBulk()
    //    (BEFORE INSERT trigger deletes parent product after verifyReferencesInTx passes, forcing real SQLite FK error)
    const fkCtx = makeMemoryCtx();
    const fkProd1 = fkCtx.products.create({ slug: 'g2-fk-1', name: 'FK 1', keyPrefix: 'FK1' });
    const fkPol1 = fkCtx.policies.create({ productId: fkProd1.id, name: 'FK Pol 1', model: 'PERPETUAL' });
    const fkProd2 = fkCtx.products.create({ slug: 'g2-fk-2', name: 'FK 2', keyPrefix: 'FK2' });
    const fkPol2 = fkCtx.policies.create({ productId: fkProd2.id, name: 'FK Pol 2', model: 'PERPETUAL' });

    fkCtx.db.exec(`
      CREATE TRIGGER test_force_fk_on_license_insert
      BEFORE INSERT ON licenses
      BEGIN
        DELETE FROM products WHERE id = NEW.product_id;
      END;
    `);

    expectCoreError(
      () => fkCtx.licenses.create({ productId: fkProd1.id, policyId: fkPol1.id }),
      'NOT_FOUND',
      404,
    );
    expectCoreError(
      () => fkCtx.licenses.createBulk({ productId: fkProd2.id, policyId: fkPol2.id, count: 3 }),
      'NOT_FOUND',
      404,
    );
  });

  // ---------------------------------------------------------------------------
  // G3 [POLISH]: Logger safe Error.name/message/stack/code/cause access
  // ---------------------------------------------------------------------------

  it('[G3] Logger never throws on Error instances with throwing getters on message/name/stack/code/cause while redacting adjacent secrets and preserving zero root/parent contamination', () => {
    const lines: string[] = [];
    const rootLogger = createLogger({
      level: 'debug',
      redactExtra: ['customSecret', 'secretCode'],
      destination: new Writable({
        write(chunk, _enc, cb) {
          lines.push(chunk.toString('utf8').trim());
          cb();
        },
      }),
    });

    const initialRootKeys = Object.keys(rootLogger.bindings()).sort();
    const childLogger = rootLogger.child({ reqId: 'req-g3-parent' });
    childLogger.setBindings({ parentMarker: 'parent-only' });
    const grandChildLogger = childLogger.child({ spanId: 'span-g3-gc' });
    grandChildLogger.setBindings({ gcMarker: 'gc-only' });

    const makeErrorWithThrowingProp = (
      prop: 'message' | 'name' | 'stack' | 'code' | 'cause',
      enumerable: boolean,
    ): Error => {
      const err = new Error(`base-${prop}`);
      Object.defineProperty(err, prop, {
        enumerable,
        configurable: true,
        get() {
          throw new Error(`getter-exploded-${prop}`);
        },
      });
      return err;
    };

    const errThrowingMsg = makeErrorWithThrowingProp('message', false);
    const errThrowingMsgEnum = makeErrorWithThrowingProp('message', true);
    const errThrowingName = makeErrorWithThrowingProp('name', false);
    const errThrowingNameEnum = makeErrorWithThrowingProp('name', true);
    const errThrowingStack = makeErrorWithThrowingProp('stack', false);
    const errThrowingCode = makeErrorWithThrowingProp('code', false);
    const errThrowingCodeEnum = makeErrorWithThrowingProp('code', true);
    const errThrowingCause = makeErrorWithThrowingProp('cause', false);

    // Pathological Error where ALL 5 standard properties throw AND sensitive own fields exist
    const errAllFiveThrowing = new Error('never-read');
    for (const prop of ['name', 'message', 'stack', 'code', 'cause'] as const) {
      Object.defineProperty(errAllFiveThrowing, prop, {
        enumerable: prop === 'code',
        configurable: true,
        get() {
          throw new Error(`all5-exploded-${prop}`);
        },
      });
    }
    Object.assign(errAllFiveThrowing, {
      password: 'ERR_OWN_PASSWORD_SECRET',
      apiKey: 'slsk_live_err_own_secret_999',
    });

    // Nested cause Error with throwing message + secret property
    const innerBrokenErr = makeErrorWithThrowingProp('message', false);
    Object.assign(innerBrokenErr, { token: 'INNER_CAUSE_TOKEN_SECRET' });
    const outerWithBrokenCause = new Error('outer-ok', { cause: innerBrokenErr });

    // Error whose message is an object containing a secret
    const errObjMsg = new Error('replaced');
    Object.defineProperty(errObjMsg, 'message', {
      enumerable: false,
      configurable: true,
      value: { password: 'SECRET_INSIDE_ERR_MESSAGE_OBJ', safeDetail: 'visible' },
    });

    const secrets = [
      'slsk_live_secret_12345',
      'super-secret-password',
      'CHILD_API_KEY_SECRET',
      'GC_CUSTOM_SECRET_VALUE',
      'ERR_OWN_PASSWORD_SECRET',
      'slsk_live_err_own_secret_999',
      'INNER_CAUSE_TOKEN_SECRET',
      'SECRET_INSIDE_ERR_MESSAGE_OBJ',
    ];

    expect(() => {
      // Direct single-arg error calls (previously crashed on args.push(errObj.message) and value.name/message/stack!)
      rootLogger.error(errThrowingMsg);
      rootLogger.error(errThrowingMsgEnum);
      rootLogger.error(errThrowingName);
      rootLogger.error(errThrowingNameEnum);
      rootLogger.error(errThrowingStack);
      rootLogger.error(errThrowingCode);
      rootLogger.error(errThrowingCodeEnum);
      rootLogger.error(errThrowingCause);
      rootLogger.error(errAllFiveThrowing);
      rootLogger.error(outerWithBrokenCause);
      rootLogger.error(errObjMsg);

      // Direct calls on child and grandchild loggers
      childLogger.error(errThrowingMsg);
      childLogger.error(errAllFiveThrowing);
      grandChildLogger.error(errAllFiveThrowing);

      // Nested calls with adjacent secrets on root, child, and grandchild
      rootLogger.error(
        {
          err: errAllFiveThrowing,
          apiKey: 'slsk_live_secret_12345',
          password: 'super-secret-password',
        },
        'root-nested-boom',
      );
      childLogger.error(
        {
          err: errThrowingMsg,
          apiKey: 'CHILD_API_KEY_SECRET',
          nested: { err: errThrowingCode },
        },
        'child-nested-boom',
      );
      grandChildLogger.error(
        {
          err: errThrowingName,
          customSecret: 'GC_CUSTOM_SECRET_VALUE',
        },
        'gc-nested-boom',
      );
    }).not.toThrow();

    expect(lines.length).toBe(17);

    // Every logged line must be valid JSON and contain ZERO leaked secrets
    const parsedLines = lines.map((line) => JSON.parse(line) as Record<string, unknown>);
    for (const rawLine of lines) {
      for (const secret of secrets) {
        expect(rawLine).not.toContain(secret);
      }
    }

    // Verify exact '[Unserializable]' markers on each individual throwing property
    expect((parsedLines[0].err as Record<string, unknown>).message).toBe('[Unserializable]');
    expect(parsedLines[0].msg).toBe('[Unserializable]');
    expect((parsedLines[1].err as Record<string, unknown>).message).toBe('[Unserializable]');
    expect((parsedLines[2].err as Record<string, unknown>).type).toBe('[Unserializable]');
    expect((parsedLines[3].err as Record<string, unknown>).type).toBe('[Unserializable]');
    expect((parsedLines[3].err as Record<string, unknown>).name).toBe('[Unserializable]');
    expect((parsedLines[4].err as Record<string, unknown>).stack).toBe('[Unserializable]');
    expect((parsedLines[5].err as Record<string, unknown>).code).toBe('[Unserializable]');
    expect((parsedLines[6].err as Record<string, unknown>).code).toBe('[Unserializable]');
    expect((parsedLines[7].err as Record<string, unknown>).cause).toBe('[Unserializable]');

    // All-5 throwing error has all 5 markers + redacted own secrets
    const all5Err = parsedLines[8].err as Record<string, unknown>;
    expect(all5Err.type).toBe('[Unserializable]');
    expect(all5Err.message).toBe('[Unserializable]');
    expect(all5Err.stack).toBe('[Unserializable]');
    expect(all5Err.code).toBe('[Unserializable]');
    expect(all5Err.cause).toBe('[Unserializable]');
    expect(all5Err.password).toBe('[Redacted]');
    expect(all5Err.apiKey).toBe('[Redacted]');
    expect(parsedLines[8].msg).toBe('[Unserializable]');

    // Nested cause error sanitized cleanly
    const nestedCause = (parsedLines[9].err as Record<string, unknown>).cause as Record<
      string,
      unknown
    >;
    expect(nestedCause.message).toBe('[Unserializable]');
    expect(nestedCause.token).toBe('[Redacted]');

    // Object message redacted cleanly
    const objMsgErr = parsedLines[10].err as Record<string, unknown>;
    expect(objMsgErr.message).toEqual({ password: '[Redacted]', safeDetail: 'visible' });

    // Root nested call redacted adjacent secrets alongside throwing Error
    expect(parsedLines[14].apiKey).toBe('[Redacted]');
    expect(parsedLines[14].password).toBe('[Redacted]');
    expect(parsedLines[14].msg).toBe('root-nested-boom');

    // Child nested call preserved parent binding, redacted secrets, and kept zero contamination
    expect(parsedLines[15].reqId).toBe('req-g3-parent');
    expect(parsedLines[15].parentMarker).toBe('parent-only');
    expect(parsedLines[15].apiKey).toBe('[Redacted]');

    // Grandchild nested call preserved parent + own bindings, redacted customSecret
    expect(parsedLines[16].reqId).toBe('req-g3-parent');
    expect(parsedLines[16].parentMarker).toBe('parent-only');
    expect(parsedLines[16].spanId).toBe('span-g3-gc');
    expect(parsedLines[16].gcMarker).toBe('gc-only');
    expect(parsedLines[16].customSecret).toBe('[Redacted]');

    // Zero root/parent bindings contamination
    expect(Object.keys(rootLogger.bindings()).sort()).toEqual(initialRootKeys);
    expect(rootLogger.bindings()).not.toHaveProperty('parentMarker');
    expect(rootLogger.bindings()).not.toHaveProperty('gcMarker');
    expect(childLogger.bindings()).not.toHaveProperty('gcMarker');

    // Also verify redactExtra on Error.code redacts without invoking the getter and does not fabricate absent code
    const codeLines: string[] = [];
    const codeRedactLogger = createLogger({
      level: 'error',
      redactExtra: ['code'],
      destination: new Writable({
        write(chunk, _enc, cb) {
          codeLines.push(chunk.toString('utf8').trim());
          cb();
        },
      }),
    });
    let sensitiveCodeGetterCalled = false;
    const errWithSensitiveCode = new Error('has-sensitive-code');
    Object.defineProperty(errWithSensitiveCode, 'code', {
      enumerable: false,
      configurable: true,
      get() {
        sensitiveCodeGetterCalled = true;
        return 'SECRET_ERR_CODE_999';
      },
    });
    const plainErr = new Error('no-code');
    codeRedactLogger.error(errWithSensitiveCode);
    codeRedactLogger.error(plainErr);

    expect(sensitiveCodeGetterCalled).toBe(false);
    expect(codeLines[0]).not.toContain('SECRET_ERR_CODE_999');
    expect((JSON.parse(codeLines[0]).err as Record<string, unknown>).code).toBe('[Redacted]');
    expect(JSON.parse(codeLines[1]).err as Record<string, unknown>).not.toHaveProperty('code');
  });
});
