#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { type CoreConfig, loadConfig } from '../config/index.js';
import { ConfigValidationError } from '../errors.js';
import { createCoreContext } from '../services/context.js';
import type { SettingType } from '../types/domain.js';

export interface SeedOptions {
  env?: Record<string, string | undefined>;
  config?: CoreConfig;
  stdout?: (line: string) => void;
  stderr?: (line: string) => void;
}

export interface SeedResult {
  dbPath: string;
  activeKid: string;
  adminUsername: string;
  adminEmail: string;
  adminCreated: boolean;
  adminPasswordUpdated: boolean;
  generatedPassword?: string;
  demoDataCreated: boolean;
  settingsSeeded: number;
}

const DEFAULT_SETTINGS: ReadonlyArray<{
  key: string;
  value: string;
  type: SettingType;
  description: string;
}> = [
  {
    key: 'clock_skew_ms',
    value: '300000',
    type: 'number',
    description: 'Maximum accepted client-server timestamp skew in milliseconds',
  },
  {
    key: 'default_lease_ttl_seconds',
    value: '600',
    type: 'number',
    description: 'Default floating lease TTL in seconds',
  },
  {
    key: 'default_heartbeat_interval_seconds',
    value: '120',
    type: 'number',
    description: 'Recommended client heartbeat interval in seconds',
  },
  {
    key: 'max_login_attempts',
    value: '5',
    type: 'number',
    description: 'Consecutive failed logins before atomic account lockout',
  },
  {
    key: 'lockout_duration_seconds',
    value: '900',
    type: 'number',
    description: 'Account lockout duration in seconds',
  },
  {
    key: 'max_concurrent_admin_sessions',
    value: '10',
    type: 'number',
    description: 'Maximum simultaneous active admin web sessions per user',
  },
  {
    key: 'file_chunk_size_default',
    value: '65536',
    type: 'number',
    description: 'Default TLS v2 file transfer chunk size in bytes',
  },
  {
    key: 'file_chunk_size_min',
    value: '4096',
    type: 'number',
    description: 'Minimum server-clamped file chunk size in bytes',
  },
  {
    key: 'file_chunk_size_max',
    value: '262144',
    type: 'number',
    description: 'Maximum server-clamped file chunk size in bytes',
  },
  {
    key: 'audit_checkpoint_interval',
    value: '1000',
    type: 'number',
    description: 'Audit entries between automatic Ed25519 checkpoints',
  },
  {
    key: 'default_offline_cert_ttl_seconds',
    value: '259200',
    type: 'number',
    description: 'Default offline .lic certificate TTL in seconds (72h)',
  },
  {
    key: 'anomaly_ip_hopping_threshold_1h',
    value: '5',
    type: 'number',
    description: 'Distinct IPs per license within 1h triggering IP_HOPPING',
  },
  {
    key: 'anomaly_brute_force_threshold_5m',
    value: '20',
    type: 'number',
    description: 'Failed validation checks per IP within 5m triggering BRUTE_FORCE_BURST',
  },
  {
    key: 'allow_registration',
    value: 'true',
    type: 'boolean',
    description: 'Allow end-user registration via unused license key',
  },
  {
    key: 'maintenance_mode',
    value: 'false',
    type: 'boolean',
    description: 'Global non-admin maintenance mode toggle',
  },
];

/**
 * Generates a 24-character CSPRNG strong password guaranteed to satisfy password policy
 * (upper, lower, digit, symbol) using unbiased crypto.randomInt selection.
 */
function generateStrongPassword24(): string {
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const digits = '23456789';
  const symbols = '!@#$%^&*()-_=+';
  const all = lower + upper + digits + symbols;

  const chars: string[] = [
    lower[crypto.randomInt(lower.length)],
    upper[crypto.randomInt(upper.length)],
    digits[crypto.randomInt(digits.length)],
    symbols[crypto.randomInt(symbols.length)],
  ];
  while (chars.length < 24) {
    chars.push(all[crypto.randomInt(all.length)]);
  }
  // Fisher-Yates shuffle with CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join('');
}

export async function seedDatabase(options: SeedOptions = {}): Promise<SeedResult> {
  const stdout = options.stdout ?? ((line: string) => process.stdout.write(line));
  const stderr = options.stderr ?? ((line: string) => process.stderr.write(line));
  const config = options.config ?? loadConfig(options.env ?? process.env, { stderr });

  const ctx = createCoreContext(config, {
    autoMigrate: true,
    bootstrapSigningKey: true,
    sweepIntervalMs: 0,
  });

  try {
    // 1. Base epochs & active Ed25519 signing key already ensured by createCoreContext
    const activeKey = ctx.signingKeys.getActiveSigningKey();

    // 2. Idempotent default non-secret system_settings
    const insertSetting = ctx.db.prepare(
      `INSERT OR IGNORE INTO system_settings (setting_key, setting_value, setting_type, description)
       VALUES (?, ?, ?, ?)`,
    );
    let settingsSeeded = 0;
    for (const s of DEFAULT_SETTINGS) {
      const info = insertSetting.run(s.key, s.value, s.type, s.description);
      settingsSeeded += info.changes;
    }

    // 3. Bootstrap super_admin user (idempotent unless SEED_FORCE=true)
    const username = config.adminBootstrapUsername;
    const email = config.adminBootstrapEmail;
    const existingAdmin =
      ctx.users.getByUsernameOrEmail(username) ?? ctx.users.getByUsernameOrEmail(email);

    let adminCreated = false;
    let adminPasswordUpdated = false;
    let generatedPassword: string | undefined;

    if (!existingAdmin) {
      let password = config.adminBootstrapPassword;
      if (!password) {
        password = generateStrongPassword24();
        generatedPassword = password;
      }

      await ctx.users.create({
        username,
        email,
        password,
        role: 'super_admin',
        status: 'active',
        // Allow operator-supplied >=12 char password even if custom policy differs slightly
        skipPasswordPolicy: Boolean(config.adminBootstrapPassword),
        actorId: 'seed-cli',
      });
      adminCreated = true;

      if (generatedPassword) {
        stdout(
          `[SLS SEED] Bootstrap super_admin "${username}" created. One-time password: ${generatedPassword}\n`,
        );
      } else {
        stdout(`[SLS SEED] Bootstrap super_admin "${username}" created.\n`);
      }
    } else if (config.seedForce) {
      let password = config.adminBootstrapPassword;
      if (!password) {
        password = generateStrongPassword24();
        generatedPassword = password;
      }
      await ctx.users.resetPassword(existingAdmin.id, password, 'seed-cli');
      adminPasswordUpdated = true;
      if (generatedPassword) {
        stdout(
          `[SLS SEED] Forced password reset for "${existingAdmin.username}". One-time password: ${generatedPassword}\n`,
        );
      } else {
        stdout(`[SLS SEED] Forced password reset for "${existingAdmin.username}".\n`);
      }
    }

    // 4. Optional future-dated demo data (ZERO expired licenses, ZERO placeholder HWIDs)
    let demoDataCreated = false;
    if (config.seedDemoData && !ctx.products.getBySlug('demo-app')) {
      const product = ctx.products.create({
        slug: 'demo-app',
        name: 'Demo Application',
        description: 'Sample product created by SEED_DEMO_DATA=true',
        keyPrefix: 'DEMO',
        minClientVersion: '1.0.0',
        latestClientVersion: '2.0.0',
        enumerationProtection: 'STANDARD',
        actorId: 'seed-cli',
      });

      const entPro = ctx.entitlements.create(product.id, {
        slug: 'pro.features',
        name: 'Pro Features',
        description: 'Unlocks professional capabilities',
        actorId: 'seed-cli',
      });
      const entSync = ctx.entitlements.create(product.id, {
        slug: 'cloud.sync',
        name: 'Cloud Sync',
        description: 'Enables cloud synchronization',
        actorId: 'seed-cli',
      });
      const entApi = ctx.entitlements.create(product.id, {
        slug: 'api.access',
        name: 'API Access',
        description: 'Enables REST API integrations',
        actorId: 'seed-cli',
      });

      ctx.policies.create({
        productId: product.id,
        name: 'Pro Subscription',
        model: 'SUBSCRIPTION',
        durationSeconds: 365 * 86400,
        expirationBasis: 'FROM_FIRST_ACTIVATION',
        maxMachines: 3,
        allowOffline: true,
        offlineCertTtlSeconds: 259200,
        hwidMatchingStrategy: 'FUZZY_MOST',
        entitlementIds: [entPro.id, entSync.id, entApi.id],
        actorId: 'seed-cli',
      });

      ctx.policies.create({
        productId: product.id,
        name: 'Floating Team',
        model: 'FLOATING',
        durationSeconds: 365 * 86400,
        expirationBasis: 'FROM_CREATION',
        maxMachines: 10,
        leaseTtlSeconds: 600,
        heartbeatIntervalSeconds: 120,
        cullStrategy: 'DEACTIVATE_DEAD',
        resurrectionStrategy: '5_MINUTE_REVIVE',
        overageStrategy: 'ALLOW_1_25X_OVERAGE',
        allowBorrow: true,
        maxBorrowSeconds: 7 * 86400,
        entitlementIds: [entPro.id, entSync.id],
        actorId: 'seed-cli',
      });

      ctx.policies.create({
        productId: product.id,
        name: '14-Day Trial',
        model: 'TRIAL',
        durationSeconds: 14 * 86400,
        expirationBasis: 'FROM_FIRST_ACTIVATION',
        maxMachines: 1,
        hwidUniquenessStrategy: 'UNIQUE_PER_POLICY',
        blockVms: true,
        entitlementIds: [entPro.id],
        actorId: 'seed-cli',
      });

      ctx.variables.upsert({
        productId: product.id,
        scope: 'product',
        scopeId: product.id,
        varKey: 'feature.welcome_banner',
        value: 'Welcome to Secure License System v2.0',
        isSecret: false,
        actorId: 'seed-cli',
      });

      ctx.variables.upsert({
        productId: product.id,
        scope: 'product',
        scopeId: product.id,
        varKey: 'cloud.sync_endpoint_token',
        value: 'demo-encrypted-runtime-value-only',
        isSecret: true,
        requiredEntitlement: 'cloud.sync',
        actorId: 'seed-cli',
      });

      demoDataCreated = true;
    }

    // 5. Record system.seed audit entry on initial bootstrap or mutation
    if (adminCreated || adminPasswordUpdated || demoDataCreated || settingsSeeded > 0) {
      ctx.auditLogs.append({
        actorType: 'system',
        actorId: 'seed-cli',
        action: 'system.seed',
        resourceType: 'system',
        resourceId: 'bootstrap',
        severity: 'medium',
        metadata: {
          adminCreated,
          adminPasswordUpdated,
          demoDataCreated,
          settingsSeeded,
          activeKid: activeKey.kid,
        },
      });
    }

    return {
      dbPath: config.dbPath,
      activeKid: activeKey.kid,
      adminUsername: username,
      adminEmail: email,
      adminCreated,
      adminPasswordUpdated,
      generatedPassword,
      demoDataCreated,
      settingsSeeded,
    };
  } finally {
    await ctx.close();
  }
}

function isExecutedDirectly(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(entry);
  } catch {
    return path.resolve(fileURLToPath(import.meta.url)) === path.resolve(entry);
  }
}

if (isExecutedDirectly()) {
  seedDatabase()
    .then((res) => {
      process.stdout.write(
        `[SLS SEED] Complete (db=${res.dbPath}, activeKid=${res.activeKid}, demoDataCreated=${res.demoDataCreated})\n`,
      );
    })
    .catch((err: unknown) => {
      if (err instanceof ConfigValidationError) {
        process.stderr.write(`[SLS SEED] Configuration error: ${err.message}\n`);
      } else {
        const message = err instanceof Error ? err.message : String(err);
        process.stderr.write(`[SLS SEED] Failed: ${message}\n`);
      }
      process.exit(1);
    });
}
