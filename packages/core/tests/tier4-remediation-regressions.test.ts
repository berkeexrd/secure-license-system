import { afterEach, describe, expect, it } from 'vitest';
import {
  type CoreContext,
  createCoreContext,
  createOfflineCert,
  loadConfig,
  type OfflineCertPayload,
  verifyOfflineCert,
} from '../src/index.js';

describe('Tier 4 Remediation Regressions (@sls/core)', () => {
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

  it('T4-13: WebhookService.enqueueEvent supports bidirectional event aliases with per-hook single-delivery deduplication', () => {
    const ctx = makeCtx();
    const now = 1_900_000_000_000;
    const prod = ctx.products.create({ slug: 'wh-alias-app', name: 'WH Alias App', keyPrefix: 'WHA' });

    const hookAliasOnly = ctx.webhooks.create({
      productId: prod.id,
      name: 'Alias Only Hook',
      mode: 'outbound_event',
      url: 'https://example.com/hook-alias',
      events: ['license.activated', 'license.deactivated'],
    }).webhook;

    const hookCanonicalOnly = ctx.webhooks.create({
      productId: prod.id,
      name: 'Canonical Only Hook',
      mode: 'outbound_event',
      url: 'https://example.com/hook-canonical',
      events: ['machine.activated', 'machine.deactivated'],
    }).webhook;

    const hookWildcard = ctx.webhooks.create({
      productId: prod.id,
      name: 'Wildcard Hook',
      mode: 'outbound_event',
      url: 'https://example.com/hook-wildcard',
      events: ['*'],
    }).webhook;

    const hookBoth = ctx.webhooks.create({
      productId: prod.id,
      name: 'Both Canonical And Alias Hook',
      mode: 'outbound_event',
      url: 'https://example.com/hook-both',
      events: ['machine.activated', 'license.activated', 'machine.deactivated', 'license.deactivated'],
    }).webhook;

    const hookUnrelated = ctx.webhooks.create({
      productId: prod.id,
      name: 'Unrelated Hook',
      mode: 'outbound_event',
      url: 'https://example.com/hook-unrelated',
      events: ['license.revoked'],
    }).webhook;

    // 1. Canonical emit: machine.activated
    const actDeliveries = ctx.webhooks.enqueueEvent(
      'machine.activated',
      { licenseId: 'lic-1', machineId: 'mach-1' },
      prod.id,
      now,
    );
    expect(actDeliveries).toHaveLength(4);
    expect(actDeliveries.filter((d) => d.webhookId === hookUnrelated.id)).toHaveLength(0);

    const byHookAct = new Map(actDeliveries.map((d) => [d.webhookId, d]));
    // Alias-only subscriber receives subscribed alias event name in both event_type and payload.type
    expect(byHookAct.get(hookAliasOnly.id)?.eventType).toBe('license.activated');
    expect(JSON.parse(byHookAct.get(hookAliasOnly.id)!.payloadJson).type).toBe('license.activated');

    // Canonical subscriber receives canonical event name verbatim
    expect(byHookAct.get(hookCanonicalOnly.id)?.eventType).toBe('machine.activated');
    expect(JSON.parse(byHookAct.get(hookCanonicalOnly.id)!.payloadJson).type).toBe('machine.activated');

    // Wildcard subscriber receives canonical event name verbatim (strictly 1 delivery)
    expect(byHookAct.get(hookWildcard.id)?.eventType).toBe('machine.activated');
    expect(JSON.parse(byHookAct.get(hookWildcard.id)!.payloadJson).type).toBe('machine.activated');

    // Both-subscribed hook receives strictly 1 deduplicated delivery with canonical event name
    expect(actDeliveries.filter((d) => d.webhookId === hookBoth.id)).toHaveLength(1);
    expect(byHookAct.get(hookBoth.id)?.eventType).toBe('machine.activated');
    expect(JSON.parse(byHookAct.get(hookBoth.id)!.payloadJson).type).toBe('machine.activated');

    // 2. Canonical emit: machine.deactivated
    const deactDeliveries = ctx.webhooks.enqueueEvent(
      'machine.deactivated',
      { licenseId: 'lic-1', machineId: 'mach-1' },
      prod.id,
      now + 1000,
    );
    expect(deactDeliveries).toHaveLength(4);
    const byHookDeact = new Map(deactDeliveries.map((d) => [d.webhookId, d]));
    expect(byHookDeact.get(hookAliasOnly.id)?.eventType).toBe('license.deactivated');
    expect(JSON.parse(byHookDeact.get(hookAliasOnly.id)!.payloadJson).type).toBe('license.deactivated');
    expect(byHookDeact.get(hookCanonicalOnly.id)?.eventType).toBe('machine.deactivated');
    expect(byHookDeact.get(hookWildcard.id)?.eventType).toBe('machine.deactivated');
    expect(deactDeliveries.filter((d) => d.webhookId === hookBoth.id)).toHaveLength(1);
    expect(byHookDeact.get(hookBoth.id)?.eventType).toBe('machine.deactivated');

    // 3. Reverse direction: license.activated matches canonical machine.activated subscriber
    const revDeliveries = ctx.webhooks.enqueueEvent(
      'license.activated',
      { licenseId: 'lic-2' },
      prod.id,
      now + 2000,
    );
    expect(revDeliveries).toHaveLength(4);
    const byHookRev = new Map(revDeliveries.map((d) => [d.webhookId, d]));
    expect(byHookRev.get(hookAliasOnly.id)?.eventType).toBe('license.activated');
    expect(byHookRev.get(hookCanonicalOnly.id)?.eventType).toBe('machine.activated');
    expect(byHookRev.get(hookWildcard.id)?.eventType).toBe('license.activated');
    expect(revDeliveries.filter((d) => d.webhookId === hookBoth.id)).toHaveLength(1);
    expect(byHookRev.get(hookBoth.id)?.eventType).toBe('license.activated');
  });

  it('BLOCK-01: WebhookService.enqueueEvent is prototype-safe for Object.prototype keys and resilient to malformed events_json rows', () => {
    const ctx = makeCtx();
    const now = 1_900_000_000_000;
    const prod = ctx.products.create({
      slug: 'wh-proto-safe',
      name: 'WH Proto Safe',
      keyPrefix: 'WPS',
    });

    const activeHook = ctx.webhooks.create({
      productId: prod.id,
      name: 'Active Non-Wildcard Hook',
      mode: 'outbound_event',
      url: 'https://example.com/hook-active',
      events: ['machine.activated'],
    }).webhook;

    const protoKeys = ['constructor', 'toString', '__proto__', 'valueOf', 'hasOwnProperty'];
    for (const key of protoKeys) {
      const deliveries = ctx.webhooks.enqueueEvent(key, { probe: key }, prod.id, now);
      expect(deliveries).toEqual([]);
    }

    // Corrupt a sibling webhook row's events_json in SQLite (both invalid JSON and non-array JSON)
    const corruptSyntaxHook = ctx.webhooks.create({
      productId: prod.id,
      name: 'Corrupt Syntax Hook',
      mode: 'outbound_event',
      url: 'https://example.com/hook-corrupt-syntax',
      events: ['machine.activated'],
    }).webhook;
    const corruptShapeHook = ctx.webhooks.create({
      productId: prod.id,
      name: 'Corrupt Shape Hook',
      mode: 'outbound_event',
      url: 'https://example.com/hook-corrupt-shape',
      events: ['machine.activated'],
    }).webhook;
    const mixedTypesHook = ctx.webhooks.create({
      productId: prod.id,
      name: 'Mixed Types Hook',
      mode: 'outbound_event',
      url: 'https://example.com/hook-mixed-types',
      events: ['machine.activated'],
    }).webhook;

    // Bypass SQLite json_valid CHECK constraint temporarily to simulate a corrupted DB row
    ctx.db.pragma('ignore_check_constraints = ON');
    try {
      ctx.db
        .prepare('UPDATE webhooks SET events_json = ? WHERE id = ?')
        .run('{not-valid-json', corruptSyntaxHook.id);
    } finally {
      ctx.db.pragma('ignore_check_constraints = OFF');
    }
    ctx.db
      .prepare('UPDATE webhooks SET events_json = ? WHERE id = ?')
      .run('{"not":"an-array"}', corruptShapeHook.id);
    ctx.db
      .prepare('UPDATE webhooks SET events_json = ? WHERE id = ?')
      .run('[123, null, "machine.activated"]', mixedTypesHook.id);

    // Valid sibling active hook and string-filtered hook still receive deliveries without crashing
    const deliveries = ctx.webhooks.enqueueEvent(
      'machine.activated',
      { licenseId: 'lic-safe-1' },
      prod.id,
      now + 1000,
    );
    expect(deliveries).toHaveLength(2);
    const deliveredHookIds = new Set(deliveries.map((d) => d.webhookId));
    expect(deliveredHookIds).toEqual(new Set([activeHook.id, mixedTypesHook.id]));
    expect(deliveries.every((d) => d.eventType === 'machine.activated')).toBe(true);

    // Listing webhooks also tolerates corrupted rows cleanly
    const listed = ctx.webhooks.list({ productId: prod.id });
    const byId = new Map(listed.items.map((w) => [w.id, w]));
    expect(byId.get(corruptSyntaxHook.id)?.events).toEqual([]);
    expect(byId.get(corruptShapeHook.id)?.events).toEqual([]);
    expect(byId.get(mixedTypesHook.id)?.events).toEqual(['machine.activated']);
    expect(byId.get(activeHook.id)?.events).toEqual(['machine.activated']);
  });

  it('M6-T3 Advisory #3: verifyOfflineCert rejects non-number, float, unsafe-integer, and negative refresh_seq values', () => {
    const ctx = makeCtx();
    const now0 = 1_900_000_000_000;
    const activeKey = ctx.signingKeys.getActiveSigningKey();
    const resolveKey = (kid: string) => ctx.signingKeys.getVerificationKey(kid);

    const baseRefresh: OfflineCertPayload = {
      schema: 1,
      type: 'refresh',
      issued_at: now0 - 1000,
      expires_at: now0 + 86_400_000,
      cert_ttl_expires_at: now0 + 60_000,
      refresh_seq: 6,
      revocation_epoch: 1,
      license_id: 'lic-ref-1',
      product_id: 'prod-ref-1',
      policy_id: 'pol-ref-1',
      license_type: 'NODE_LOCKED',
      entitlements: [],
      variables: {},
      machine_fingerprint: null,
      max_uses: null,
      nonce: 'n_ref_seq_1',
    };

    const validPem = createOfflineCert(baseRefresh, activeKey, { alg: 'base64+ed25519' });
    expect(verifyOfflineCert(validPem, resolveKey, { nowMs: now0, lastRefreshSeq: 5 })).toMatchObject({
      valid: true,
      domain: 'refresh',
    });

    const badRefreshSeqCases: Array<{ value: unknown; lastRefreshSeq: number }> = [
      { value: '999', lastRefreshSeq: 5 },
      { value: 9.5, lastRefreshSeq: 5 },
      { value: 1e25, lastRefreshSeq: 5 },
      { value: -1, lastRefreshSeq: -10 },
      { value: null, lastRefreshSeq: 5 },
      { value: true, lastRefreshSeq: 5 },
      { value: undefined, lastRefreshSeq: 5 },
    ];

    for (const testCase of badRefreshSeqCases) {
      const raw: Record<string, unknown> = { ...baseRefresh, refresh_seq: testCase.value };
      if (testCase.value === undefined) {
        delete raw.refresh_seq;
      }
      const pem = createOfflineCert(raw as unknown as OfflineCertPayload, activeKey, {
        alg: 'base64+ed25519',
      });
      expect(
        verifyOfflineCert(pem, resolveKey, {
          nowMs: now0,
          lastRefreshSeq: testCase.lastRefreshSeq,
        }),
      ).toMatchObject({
        valid: false,
        reason: 'STALE_REFRESH_SEQ',
      });
    }
  });

  it('C1-I2-02 parity: verifyOfflineCert trims options.fingerprint on both plaintext and encrypted certs and rejects missing/non-string machine_fingerprint', () => {
    const ctx = makeCtx();
    const now0 = 1_900_000_000_000;
    const activeKey = ctx.signingKeys.getActiveSigningKey();
    const resolveKey = (kid: string) => ctx.signingKeys.getVerificationKey(kid);
    const canonicalKey = 'SLS-008J4-CT4AN-K7F24-SNAXW-SQFEZ-QC';
    const fp = 'fp-trimmed-parity-001';

    const boundMachine: OfflineCertPayload = {
      schema: 1,
      type: 'machine',
      issued_at: now0 - 1000,
      expires_at: now0 + 86_400_000,
      cert_ttl_expires_at: now0 + 60_000,
      revocation_epoch: 1,
      license_id: 'lic-fp-1',
      product_id: 'prod-fp-1',
      policy_id: 'pol-fp-1',
      license_type: 'NODE_LOCKED',
      entitlements: ['core'],
      variables: {},
      machine_fingerprint: fp,
      max_uses: null,
      nonce: 'n_fp_parity_1',
    };

    // 1. Plaintext base64+ed25519 cert accepts whitespace-padded caller fingerprint
    const plainPem = createOfflineCert(boundMachine, activeKey, { alg: 'base64+ed25519' });
    expect(
      verifyOfflineCert(plainPem, resolveKey, {
        expectedDomain: 'machine',
        fingerprint: `  ${fp}  `,
        nowMs: now0,
      }),
    ).toMatchObject({ valid: true, domain: 'machine' });

    // 2. Encrypted aes-256-gcm+ed25519 cert accepts whitespace-padded caller fingerprint
    const encPem = createOfflineCert(boundMachine, activeKey, {
      alg: 'aes-256-gcm+ed25519',
      canonicalLicenseKey: canonicalKey,
    });
    expect(
      verifyOfflineCert(encPem, resolveKey, {
        expectedDomain: 'machine',
        canonicalLicenseKey: canonicalKey,
        fingerprint: `  ${fp}  `,
        nowMs: now0,
      }),
    ).toMatchObject({ valid: true, domain: 'machine' });

    // Whitespace-only caller fingerprint on encrypted machine cert fails with MISSING_DECRYPTION_KEY
    expect(
      verifyOfflineCert(encPem, resolveKey, {
        expectedDomain: 'machine',
        canonicalLicenseKey: canonicalKey,
        fingerprint: '   ',
        nowMs: now0,
      }),
    ).toMatchObject({ valid: false, reason: 'MISSING_DECRYPTION_KEY' });

    // 3. Omitted / non-string machine_fingerprint fails closed with FINGERPRINT_MISMATCH, null passes
    const unboundPem = createOfflineCert(
      { ...boundMachine, type: 'license', machine_fingerprint: null },
      activeKey,
      { alg: 'base64+ed25519' },
    );
    expect(
      verifyOfflineCert(unboundPem, resolveKey, { expectedDomain: 'license', nowMs: now0 }),
    ).toMatchObject({ valid: true });

    for (const badFp of [undefined, 123, true, {}, []]) {
      const raw: Record<string, unknown> = {
        ...boundMachine,
        type: 'license',
        machine_fingerprint: badFp,
      };
      if (badFp === undefined) {
        delete raw.machine_fingerprint;
      }
      const badPem = createOfflineCert(raw as unknown as OfflineCertPayload, activeKey, {
        alg: 'base64+ed25519',
      });
      expect(
        verifyOfflineCert(badPem, resolveKey, {
          expectedDomain: 'license',
          fingerprint: fp,
          nowMs: now0,
        }),
      ).toMatchObject({ valid: false, reason: 'FINGERPRINT_MISMATCH' });
    }
  });
});
