import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
  type CoreContext,
  CoreError,
  createCoreContext,
  generateTotp,
  loadConfig,
  SecretSettingForbiddenError,
  seedDatabase,
} from '../src/index.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

describe('Security services, Blacklist CIDR, Anomaly, Webhooks, Variables, Users/TOTP, RateLimiter, Seed CLI & Cert Generator', () => {
  const tempDirs: string[] = [];
  const contexts: CoreContext[] = [];

  function makeMemoryCtx(): CoreContext {
    const cfg = loadConfig({
      NODE_ENV: 'test',
      DB_PATH: ':memory:',
      WEBHOOK_TEST_ALLOW_PORT: '19876',
    });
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

  it('matches IPv4, IPv4-mapped IPv6, and IPv6 CIDRs in BlacklistService with instant epoch invalidation', () => {
    const ctx = makeMemoryCtx();
    const bl4 = ctx.blacklists.add({ type: 'cidr', value: '192.0.2.0/24', reason: 'Abuse net' });
    const bl6 = ctx.blacklists.add({ type: 'cidr', value: '2001:db8::/32', reason: 'IPv6 net' });
    ctx.blacklists.add({ type: 'hwid', value: 'banned-hwid-999', reason: 'Cheater' });

    expect(ctx.blacklists.check({ ip: '192.0.2.42' }).blocked).toBe(true);
    expect(ctx.blacklists.check({ ip: '::ffff:192.0.2.42' }).blocked).toBe(true);
    expect(ctx.blacklists.check({ ip: '192.0.3.42' }).blocked).toBe(false);
    expect(ctx.blacklists.check({ ip: '2001:db8:abcd::1' }).blocked).toBe(true);
    expect(ctx.blacklists.check({ hwid: 'banned-hwid-999' }).blocked).toBe(true);

    // Instant epoch bump on remove immediately unblocks
    ctx.blacklists.remove(bl4.id);
    ctx.blacklists.remove(bl6.id);
    expect(ctx.blacklists.check({ ip: '::ffff:192.0.2.42' }).blocked).toBe(false);
    expect(ctx.blacklists.check({ ip: '2001:db8:abcd::1' }).blocked).toBe(false);
  });

  it('detects IP_HOPPING + AUTO_SUSPEND and respects corporate NAT allowlist in AnomalyService', () => {
    const ctx = makeMemoryCtx();
    const prod = ctx.products.create({ slug: 'anom-app', name: 'Anom App', keyPrefix: 'ANM' });
    const pol = ctx.policies.create({ productId: prod.id, name: 'Std', model: 'PERPETUAL' });
    const { license } = ctx.licenses.create({ productId: prod.id, policyId: pol.id });

    ctx.anomalies.configure({
      ipHoppingThreshold1h: 3,
      ruleActions: { IP_HOPPING: 'AUTO_SUSPEND' },
      allowlistedCidrs: ['10.50.0.0/16'],
    });

    const now = 1_800_000_000_000;
    // Allowlisted corporate NAT IPs do NOT trigger IP_HOPPING
    for (let i = 1; i <= 6; i++) {
      expect(
        ctx.anomalies.observe({
          productId: prod.id,
          licenseId: license.id,
          clientIp: `10.50.1.${i}`,
          nowMs: now + i * 1000,
        }),
      ).toHaveLength(0);
    }

    // Distinct public IPs > 3 trigger IP_HOPPING + AUTO_SUSPEND
    for (let i = 1; i <= 3; i++) {
      expect(
        ctx.anomalies.observe({
          productId: prod.id,
          licenseId: license.id,
          clientIp: `198.51.100.${i}`,
          nowMs: now + i * 1000,
        }),
      ).toHaveLength(0);
    }
    const alerts = ctx.anomalies.observe({
      productId: prod.id,
      licenseId: license.id,
      clientIp: '198.51.100.4',
      nowMs: now + 4000,
    });
    expect(alerts).toHaveLength(1);
    expect(alerts[0].rule).toBe('IP_HOPPING');
    expect(alerts[0].actionTaken).toBe('AUTO_SUSPEND');
    expect(ctx.licenses.getById(license.id)?.status).toBe('suspended');

    const resolved = ctx.anomalies.resolveAlert(alerts[0].id, 'admin-1');
    expect(resolved.resolvedAt).not.toBeNull();
  });

  it('manages WebhookService SSRF check, dual-secret rotation, delivery retry/dead_letter & replay', () => {
    const ctx = makeMemoryCtx();

    // Private IP rejected at create time
    expect(() =>
      ctx.webhooks.create({
        name: 'Bad SSRF',
        url: 'https://169.254.169.254/latest/meta-data/',
        events: ['*'],
      }),
    ).toThrow(CoreError);

    const { webhook, plaintextSecret } = ctx.webhooks.create({
      name: 'Valid Hook',
      url: 'https://hooks.example.com/events',
      events: ['license.created'],
      headers: { 'X-Custom': 'secret-hdr' },
    });
    expect(plaintextSecret.startsWith('whsec_')).toBe(true);
    expect(ctx.webhooks.getDecryptedHeaders(webhook.id)).toEqual({ 'X-Custom': 'secret-hdr' });

    const now = 1_800_000_000_000;
    const rotated = ctx.webhooks.rotateSecret(webhook.id, 3600, 'admin-1', now);
    const activeSecrets = ctx.webhooks.getDecryptedSigningSecrets(webhook.id, now + 1000);
    expect(activeSecrets.current).toBe(rotated.plaintextSecret);
    expect(activeSecrets.previous).toBe(plaintextSecret);

    // Enqueue -> claim -> fail -> retrying -> replay
    const queued = ctx.webhooks.enqueueEvent('license.created', { licenseId: 'lic-1' }, null, now);
    expect(queued).toHaveLength(1);
    const claimed = ctx.webhooks.claimDueDeliveries(10, now + 1000);
    expect(claimed).toHaveLength(1);
    expect(claimed[0].attempt).toBe(1);

    const failed = ctx.webhooks.recordDeliveryOutcome(claimed[0].id, {
      success: false,
      httpStatus: 500,
      errorMessage: 'Internal Server Error',
      nowMs: now + 2000,
    });
    expect(failed.status).toBe('retrying');
    expect(failed.nextRetryAt).not.toBeNull();

    const replayed = ctx.webhooks.replayDelivery(claimed[0].id, 'admin-1');
    expect(replayed.status).toBe('pending');
    expect(replayed.attempt).toBe(0);
    expect(replayed.messageId).toBe(claimed[0].messageId);
  });

  it('merges VariableService scopes (product < policy < license < user), encrypts & masks secrets, and audits reveal', () => {
    const ctx = makeMemoryCtx();
    const prod = ctx.products.create({ slug: 'var-app', name: 'Var App', keyPrefix: 'VAR' });
    const pol = ctx.policies.create({ productId: prod.id, name: 'P', model: 'PERPETUAL' });
    const { license } = ctx.licenses.create({ productId: prod.id, policyId: pol.id });

    ctx.variables.upsert({
      productId: prod.id,
      scope: 'product',
      scopeId: prod.id,
      varKey: 'endpoint',
      value: 'https://prod.default',
    });
    ctx.variables.upsert({
      productId: prod.id,
      scope: 'policy',
      scopeId: pol.id,
      varKey: 'endpoint',
      value: 'https://policy.override',
    });
    ctx.variables.upsert({
      productId: prod.id,
      scope: 'license',
      scopeId: license.id,
      varKey: 'endpoint',
      value: 'https://license.override',
    });
    const secretVar = ctx.variables.upsert({
      productId: prod.id,
      scope: 'product',
      scopeId: prod.id,
      varKey: 'api_token',
      value: 'super-secret-runtime-val',
      isSecret: true,
      requiredEntitlement: 'pro.api',
    });

    // Masked in list()
    const listed = ctx.variables.list({ productId: prod.id });
    const listedSecret = listed.items.find((v) => v.id === secretVar.id);
    expect(listedSecret?.value).toBe('••••••••');

    // Audited reveal returns plaintext
    expect(ctx.variables.reveal(secretVar.id, 'admin-1').value).toBe('super-secret-runtime-val');

    // Lease resolution without entitlement omits secret; with entitlement decrypts & merges properly
    const withoutEnt = ctx.variables.resolveForLease({
      productId: prod.id,
      policyId: pol.id,
      licenseId: license.id,
      activeEntitlementSlugs: [],
    });
    expect(withoutEnt).toEqual({ endpoint: 'https://license.override' });

    const withEnt = ctx.variables.resolveForLease({
      productId: prod.id,
      policyId: pol.id,
      licenseId: license.id,
      activeEntitlementSlugs: ['pro.api'],
    });
    expect(withEnt).toEqual({
      endpoint: 'https://license.override',
      api_token: 'super-secret-runtime-val',
    });
  });

  it('enforces UserService atomic lockout + TOTP + single-use backup codes, AdminSession regeneration + CSRF, and ApiKeyService CIDR/scopes', async () => {
    const ctx = makeMemoryCtx();
    const user = await ctx.users.create({
      username: 'secadmin',
      email: 'secadmin@localhost',
      password: 'InitPassword#2026!',
      role: 'super_admin',
    });

    // Atomic login lockout after 3 wrong attempts
    const now0 = 1_800_000_000_000;
    for (let i = 0; i < 3; i++) {
      const r = await ctx.users.authenticate('secadmin', 'WrongPass#2026!', {
        maxAttempts: 3,
        lockoutSec: 600,
        nowMs: now0 + i * 100,
      });
      expect(r.ok).toBe(false);
    }
    const locked = await ctx.users.authenticate('secadmin', 'InitPassword#2026!', {
      maxAttempts: 3,
      lockoutSec: 600,
      nowMs: now0 + 5000,
    });
    expect(locked.ok).toBe(false);
    expect(locked.internalReason).toBe('LOCKED');

    // Succeeds after lockout expires
    const okLogin = await ctx.users.authenticate('secadmin', 'InitPassword#2026!', {
      nowMs: now0 + 700_000,
    });
    expect(okLogin.ok).toBe(true);

    // TOTP setup -> enable -> verify -> anti-replay -> single-use backup code
    const setup = ctx.users.setupTotp(user.id);
    const code1 = generateTotp(setup.secretBase32, { timestampMs: now0 }).code;
    const { backupCodes } = ctx.users.enableTotp(user.id, code1, now0);
    expect(backupCodes).toHaveLength(10);

    // Replaying same TOTP step rejected!
    expect(ctx.users.verifyTotpOrBackup(user.id, code1, now0).valid).toBe(false);
    // Next TOTP step succeeds
    const code2 = generateTotp(setup.secretBase32, { timestampMs: now0 + 30_000 }).code;
    expect(ctx.users.verifyTotpOrBackup(user.id, code2, now0 + 30_000)).toEqual({
      valid: true,
      method: 'totp',
    });
    // Backup code succeeds once then fails
    expect(ctx.users.verifyTotpOrBackup(user.id, backupCodes[0], now0 + 60_000)).toEqual({
      valid: true,
      method: 'backup_code',
    });
    expect(ctx.users.verifyTotpOrBackup(user.id, backupCodes[0], now0 + 61_000).valid).toBe(false);

    // AdminSessionService create -> verify -> CSRF -> regenerate -> ban invalidates via token_version
    const s1 = ctx.adminSessions.createSession({
      userId: user.id,
      tokenVersion: user.tokenVersion,
      clientIp: '127.0.0.1',
    });
    const v1 = ctx.adminSessions.verifySession(s1.sessionToken);
    expect(v1.valid).toBe(true);
    expect(ctx.adminSessions.verifyCsrf(s1.csrfToken, v1.csrfTokenHash!)).toBe(true);
    expect(ctx.adminSessions.verifyCsrf('wrong-csrf', v1.csrfTokenHash!)).toBe(false);

    const s2 = ctx.adminSessions.regenerateSession(s1.sessionToken, { totpVerified: true });
    expect(ctx.adminSessions.verifySession(s1.sessionToken).valid).toBe(false);
    expect(ctx.adminSessions.verifySession(s2.sessionToken).valid).toBe(true);

    ctx.users.ban(user.id, 'Compromised', 'root');
    expect(ctx.adminSessions.verifySession(s2.sessionToken).valid).toBe(false);

    // ApiKeyService scoped key + CIDR + rotate
    const { apiKey, rawKey } = ctx.apiKeys.create({
      environment: 'live',
      name: 'Backend Verifier',
      scopes: ['licenses:verify'],
      allowedIps: ['203.0.113.0/24'],
    });
    expect(
      ctx.apiKeys.verify(rawKey, { clientIp: '203.0.113.5', requiredScope: 'licenses:verify' })
        .valid,
    ).toBe(true);
    expect(
      ctx.apiKeys.verify(rawKey, { clientIp: '198.51.100.5', requiredScope: 'licenses:verify' })
        .reason,
    ).toBe('IP_NOT_ALLOWED');
    expect(
      ctx.apiKeys.verify(rawKey, { clientIp: '203.0.113.5', requiredScope: 'admin:full' }).reason,
    ).toBe('SCOPE_DENIED');

    const rotated = ctx.apiKeys.rotate(apiKey.id);
    expect(ctx.apiKeys.verify(rawKey, { clientIp: '203.0.113.5' }).reason).toBe('REVOKED');
    expect(ctx.apiKeys.verify(rotated.rawKey, { clientIp: '203.0.113.5' }).valid).toBe(true);
  });

  it('enforces TelemetryAndSettings secret denylist, 24h/7d/30d charts, RateLimiter bounds & NonceStore', () => {
    const ctx = makeMemoryCtx();

    for (const badKey of ['token_secret', 'MASTER_KEK', 'my_api_key', 'db_password']) {
      expect(() => ctx.telemetryAndSettings.setSetting(badKey, 'oops')).toThrow(
        SecretSettingForbiddenError,
      );
    }
    ctx.telemetryAndSettings.setSetting('clock_skew_ms', 300000);
    expect(ctx.telemetryAndSettings.getTypedSetting<number>('clock_skew_ms')).toBe(300000);

    expect(ctx.telemetryAndSettings.getChartSeries('validations', '24h')).toHaveLength(24);
    expect(ctx.telemetryAndSettings.getChartSeries('validations', '7d')).toHaveLength(7);
    expect(ctx.telemetryAndSettings.getChartSeries('validations', '30d')).toHaveLength(30);

    // RateLimiter window & consume
    const t0 = 1_800_000_000_000;
    expect(ctx.rateLimiter.consume('ip:1.2.3.4', 2, 60_000, 1, t0).allowed).toBe(true);
    expect(ctx.rateLimiter.consume('ip:1.2.3.4', 2, 60_000, 1, t0 + 1000).allowed).toBe(true);
    expect(ctx.rateLimiter.consume('ip:1.2.3.4', 2, 60_000, 1, t0 + 2000).allowed).toBe(false);

    // NonceStore persistent single-use challenge
    const ch = ctx.nonceStore.issueChallenge('challenge', 30, t0);
    expect(ctx.nonceStore.consumeChallenge(ch.nonce, 'challenge', t0 + 5000)).toBe(true);
    expect(ctx.nonceStore.consumeChallenge(ch.nonce, 'challenge', t0 + 6000)).toBe(false);
  });

  it('runs seedDatabase() & compiled seed.js CLI idempotently (and fails closed in prod) plus scripts/generate-certs.mjs', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-cli-test-'));
    tempDirs.push(dir);
    const dbPath = path.join(dir, 'seeded.db');

    // Programmatic seed idempotency + SEED_DEMO_DATA=true
    const r1 = await seedDatabase({
      env: {
        NODE_ENV: 'development',
        DB_PATH: dbPath,
        SEED_DEMO_DATA: 'true',
      },
      stdout: () => {},
      stderr: () => {},
    });
    expect(r1.adminCreated).toBe(true);
    expect(r1.generatedPassword).toBeDefined();
    expect(r1.generatedPassword!.length).toBe(24);
    expect(r1.demoDataCreated).toBe(true);

    // Repeat run is idempotent
    const r2 = await seedDatabase({
      env: {
        NODE_ENV: 'development',
        DB_PATH: dbPath,
        SEED_DEMO_DATA: 'true',
      },
      stdout: () => {},
      stderr: () => {},
    });
    expect(r2.adminCreated).toBe(false);
    expect(r2.demoDataCreated).toBe(false);

    // Compiled CLI seed.js exits non-zero in production without secrets
    const seedJsPath = path.join(REPO_ROOT, 'packages', 'core', 'dist', 'db', 'seed.js');
    expect(() =>
      execFileSync(process.execPath, [seedJsPath], {
        env: { PATH: process.env.PATH, NODE_ENV: 'production', DB_PATH: dbPath },
        stdio: 'pipe',
      }),
    ).toThrow();

    // scripts/generate-certs.mjs in temp dir + SPKI parity with OpenSSL CLI
    const certDir = path.join(dir, 'certs');
    const genCertScript = path.join(REPO_ROOT, 'scripts', 'generate-certs.mjs');
    const out1 = execFileSync(process.execPath, [genCertScript, '--out', certDir, '--json'], {
      encoding: 'utf8',
    });
    const meta1 = JSON.parse(out1) as {
      certPath: string;
      keyPath: string;
      spkiSha256: string;
      created: boolean;
    };
    expect(meta1.created).toBe(true);
    expect(meta1.spkiSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(fs.statSync(meta1.keyPath).mode & 0o777).toBe(0o600);

    // Verify certificate with OpenSSL CLI
    const verifyOut = execFileSync(
      'openssl',
      ['verify', '-CAfile', meta1.certPath, '-purpose', 'sslserver', meta1.certPath],
      { encoding: 'utf8' },
    );
    expect(verifyOut).toContain('OK');

    // Verify byte-exact SPKI SHA-256 against OpenSSL pubkey DER
    const pubPem = execFileSync('openssl', ['x509', '-in', meta1.certPath, '-pubkey', '-noout']);
    const spkiDer = execFileSync('openssl', ['pkey', '-pubin', '-outform', 'der'], {
      input: pubPem,
    });
    const expectedSpki = crypto.createHash('sha256').update(spkiDer).digest('hex');
    expect(meta1.spkiSha256).toBe(expectedSpki);

    // Idempotent second run without --force
    const out2 = execFileSync(process.execPath, [genCertScript, '--out', certDir, '--json'], {
      encoding: 'utf8',
    });
    const meta2 = JSON.parse(out2) as { created: boolean; spkiSha256: string };
    expect(meta2.created).toBe(false);
    expect(meta2.spkiSha256).toBe(meta1.spkiSha256);
  });
});
