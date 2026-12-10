import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import type { HotCache } from '../cache/hot-cache.js';
import { resolveNullableUserId, runImmediateTransaction } from '../db/connection.js';
import { CoreError, SecretSettingForbiddenError } from '../errors.js';
import { addSecondsIso, nowIso } from '../time.js';
import type {
  SettingType,
  SystemSettingRecord,
  ValidationLogInput,
} from '../types/domain.js';
import type { AuditLogService } from './audit-log.service.js';

interface SettingRow {
  setting_key: string;
  setting_value: string;
  setting_type: SettingType;
  description: string | null;
  updated_by: string | null;
  updated_at: string;
}

export type ChartType = 'validations' | 'downloads' | 'security' | 'licenses';
export type ChartRange = '24h' | '7d' | '30d';

export interface ChartBucket {
  bucket: string;
  total: number;
  success?: number;
  failed?: number;
}

export interface DashboardOverviewStats {
  totalProducts: number;
  totalLicenses: number;
  activeLicenses: number;
  revokedLicenses: number;
  expiringSoon30d: number;
  activeMachines: number;
  activeLeases: number;
  totalUsers: number;
  totalFiles: number;
  unresolvedAnomalies: number;
  validations24h: number;
  failedValidations24h: number;
  generatedAt: string;
}

const FORBIDDEN_SETTING_KEYS = new Set([
  'token_secret',
  'master_kek',
  'key_pepper',
  'token_pepper',
  'signing_key',
  'private_key',
  'jwt_secret',
  'session_secret',
  'encryption_key',
  'hmac_key',
  'password',
]);

const FORBIDDEN_SETTING_PATTERN =
  /(secret|passw(?:or)?d|private[-_]?key|signing[-_]?key|encryption[-_]?key|hmac[-_]?key|master[-_]?key|kek|pepper|api[-_]?key|bearer[-_]?token|access[-_]?token|auth[-_]?token|refresh[-_]?token|session[-_]?token|privatekey|apikey)/i;

export function assertNonSecretSettingKey(key: string): void {
  const norm = key.trim().toLowerCase();
  if (!norm || norm.length > 128) {
    throw new CoreError('VALIDATION_ERROR', `Invalid setting key "${key}"`, 400);
  }
  if (FORBIDDEN_SETTING_KEYS.has(norm) || FORBIDDEN_SETTING_PATTERN.test(norm)) {
    throw new SecretSettingForbiddenError(key);
  }
}

function mapSettingRow(row: SettingRow): SystemSettingRecord {
  return {
    settingKey: row.setting_key,
    settingValue: row.setting_value,
    settingType: row.setting_type,
    description: row.description,
    updatedBy: row.updated_by,
    updatedAt: row.updated_at,
  };
}

export class TelemetryAndSettingsService {
  private readonly db: Database.Database;
  private readonly hotCache: HotCache;
  private readonly auditLogs?: AuditLogService;

  constructor(deps: {
    db: Database.Database;
    hotCache: HotCache;
    auditLogs?: AuditLogService;
  }) {
    this.db = deps.db;
    this.hotCache = deps.hotCache;
    this.auditLogs = deps.auditLogs;
  }

  insertValidationLogsBatch(rows: readonly ValidationLogInput[]): number {
    if (rows.length === 0) return 0;

    return runImmediateTransaction(this.db, () => {
      const stmt = this.db.prepare(
        `INSERT INTO validation_logs (
          id, product_id, license_id, key_prefix, endpoint, code, valid,
          client_ip, fingerprint_hash, client_version, latency_ms, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      const fallbackTs = nowIso();
      for (const r of rows) {
        stmt.run(
          crypto.randomUUID(),
          r.productId,
          r.licenseId,
          r.keyPrefix,
          r.endpoint,
          r.code,
          r.valid ? 1 : 0,
          r.clientIp,
          r.fingerprintHash,
          r.clientVersion,
          r.latencyMs,
          r.createdAt ?? fallbackTs,
        );
      }
      return rows.length;
    });
  }

  getOverviewStats(nowMs: number = Date.now(), skipCache = false): DashboardOverviewStats {
    const cacheKey = 'overview';
    if (!skipCache) {
      const cached = this.hotCache.getDashboard<DashboardOverviewStats>(cacheKey, nowMs);
      if (cached) return cached;
    }

    const now = nowIso(nowMs);
    const in30d = addSecondsIso(nowMs, 30 * 86400);
    const ago24h = addSecondsIso(nowMs, -86400);

    const products = (this.db.prepare('SELECT COUNT(*) AS c FROM products').get() as { c: number }).c;
    const licAgg = this.db
      .prepare(
        `SELECT
           COUNT(*) AS total,
           SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_cnt,
           SUM(CASE WHEN status = 'revoked' THEN 1 ELSE 0 END) AS revoked_cnt,
           SUM(CASE WHEN status IN ('active', 'inactive') AND expires_at IS NOT NULL AND expires_at > ? AND expires_at <= ? THEN 1 ELSE 0 END) AS exp_soon
         FROM licenses`,
      )
      .get(now, in30d) as {
      total: number;
      active_cnt: number | null;
      revoked_cnt: number | null;
      exp_soon: number | null;
    };

    const activeMachines = (
      this.db.prepare("SELECT COUNT(*) AS c FROM machines WHERE status = 'active'").get() as { c: number }
    ).c;
    const activeLeases = (
      this.db
        .prepare("SELECT COUNT(*) AS c FROM leases WHERE status = 'active' AND expires_at > ?")
        .get(now) as { c: number }
    ).c;
    const totalUsers = (this.db.prepare('SELECT COUNT(*) AS c FROM users').get() as { c: number }).c;
    const totalFiles = (
      this.db.prepare('SELECT COUNT(*) AS c FROM files WHERE is_active = 1').get() as { c: number }
    ).c;
    const unresolvedAnomalies = (
      this.db
        .prepare('SELECT COUNT(*) AS c FROM anomaly_alerts WHERE resolved_at IS NULL')
        .get() as { c: number }
    ).c;
    const valAgg = this.db
      .prepare(
        `SELECT
           COUNT(*) AS total,
           SUM(CASE WHEN valid = 0 THEN 1 ELSE 0 END) AS failed
         FROM validation_logs WHERE created_at >= ?`,
      )
      .get(ago24h) as { total: number; failed: number | null };

    const stats: DashboardOverviewStats = {
      totalProducts: products,
      totalLicenses: licAgg.total,
      activeLicenses: licAgg.active_cnt ?? 0,
      revokedLicenses: licAgg.revoked_cnt ?? 0,
      expiringSoon30d: licAgg.exp_soon ?? 0,
      activeMachines,
      activeLeases,
      totalUsers,
      totalFiles,
      unresolvedAnomalies,
      validations24h: valAgg.total,
      failedValidations24h: valAgg.failed ?? 0,
      generatedAt: now,
    };

    this.hotCache.setDashboard(cacheKey, stats, 10_000, nowMs);
    return stats;
  }

  /**
   * Produces zero-filled time-series buckets for `24h` (24 hourly), `7d` (7 daily), or `30d` (30 daily).
   * Fixes legacy B22 hardcoded 24h lookback bug.
   */
  getChartSeries(
    type: ChartType,
    range: ChartRange = '7d',
    nowMs: number = Date.now(),
  ): ChartBucket[] {
    const isHourly = range === '24h';
    const bucketCount = range === '24h' ? 24 : range === '7d' ? 7 : 30;
    const stepMs = isHourly ? 3600_000 : 86_400_000;
    const sliceLen = isHourly ? 13 : 10; // 'YYYY-MM-DDTHH' or 'YYYY-MM-DD'

    const buckets = new Map<string, ChartBucket>();
    const startMs = nowMs - (bucketCount - 1) * stepMs;
    const sinceIso = new Date(
      isHourly
        ? Math.floor(startMs / 3600_000) * 3600_000
        : Math.floor(startMs / 86_400_000) * 86_400_000,
    ).toISOString();

    for (let i = 0; i < bucketCount; i++) {
      const t = startMs + i * stepMs;
      const key = new Date(t).toISOString().slice(0, sliceLen);
      buckets.set(key, {
        bucket: isHourly ? `${key}:00:00Z` : key,
        total: 0,
        success: 0,
        failed: 0,
      });
    }

    if (type === 'validations') {
      const rows = this.db
        .prepare(
          `SELECT substr(created_at, 1, ?) AS b,
                  COUNT(*) AS total,
                  SUM(CASE WHEN valid = 1 THEN 1 ELSE 0 END) AS ok_cnt,
                  SUM(CASE WHEN valid = 0 THEN 1 ELSE 0 END) AS fail_cnt
           FROM validation_logs
           WHERE created_at >= ?
           GROUP BY b`,
        )
        .all(sliceLen, sinceIso) as Array<{
        b: string;
        total: number;
        ok_cnt: number | null;
        fail_cnt: number | null;
      }>;
      for (const r of rows) {
        const entry = buckets.get(r.b);
        if (entry) {
          entry.total = r.total;
          entry.success = r.ok_cnt ?? 0;
          entry.failed = r.fail_cnt ?? 0;
        }
      }
    } else if (type === 'downloads') {
      const rows = this.db
        .prepare(
          `SELECT substr(started_at, 1, ?) AS b,
                  COUNT(*) AS total,
                  SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS ok_cnt,
                  SUM(CASE WHEN status IN ('failed', 'cancelled') THEN 1 ELSE 0 END) AS fail_cnt
           FROM download_logs
           WHERE started_at >= ?
           GROUP BY b`,
        )
        .all(sliceLen, sinceIso) as Array<{
        b: string;
        total: number;
        ok_cnt: number | null;
        fail_cnt: number | null;
      }>;
      for (const r of rows) {
        const entry = buckets.get(r.b);
        if (entry) {
          entry.total = r.total;
          entry.success = r.ok_cnt ?? 0;
          entry.failed = r.fail_cnt ?? 0;
        }
      }
    } else if (type === 'security') {
      const rows = this.db
        .prepare(
          `SELECT substr(created_at, 1, ?) AS b, COUNT(*) AS total
           FROM anomaly_alerts
           WHERE created_at >= ?
           GROUP BY b`,
        )
        .all(sliceLen, sinceIso) as Array<{ b: string; total: number }>;
      for (const r of rows) {
        const entry = buckets.get(r.b);
        if (entry) {
          entry.total = r.total;
          entry.failed = r.total;
        }
      }
    } else if (type === 'licenses') {
      const rows = this.db
        .prepare(
          `SELECT substr(created_at, 1, ?) AS b, COUNT(*) AS total
           FROM licenses
           WHERE created_at >= ?
           GROUP BY b`,
        )
        .all(sliceLen, sinceIso) as Array<{ b: string; total: number }>;
      for (const r of rows) {
        const entry = buckets.get(r.b);
        if (entry) {
          entry.total = r.total;
          entry.success = r.total;
        }
      }
    }

    return [...buckets.values()];
  }

  getAllSettings(): SystemSettingRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM system_settings ORDER BY setting_key ASC')
      .all() as SettingRow[];
    return rows.map(mapSettingRow);
  }

  getSetting(key: string): SystemSettingRecord | null {
    const row = this.db
      .prepare('SELECT * FROM system_settings WHERE setting_key = ?')
      .get(key) as SettingRow | undefined;
    return row ? mapSettingRow(row) : null;
  }

  getTypedSetting<T = unknown>(key: string, defaultValue?: T): T {
    const rec = this.getSetting(key);
    if (!rec) return defaultValue as T;
    switch (rec.settingType) {
      case 'number':
        return Number(rec.settingValue) as unknown as T;
      case 'boolean':
        return (rec.settingValue.toLowerCase() === 'true') as unknown as T;
      case 'json':
        return JSON.parse(rec.settingValue) as T;
      default:
        return rec.settingValue as unknown as T;
    }
  }

  setSetting(
    key: string,
    value: string | number | boolean | Record<string, unknown> | unknown[],
    opts?: { type?: SettingType; description?: string | null; actorId?: string },
  ): SystemSettingRecord {
    assertNonSecretSettingKey(key);

    let settingType: SettingType = opts?.type ?? 'string';
    let settingValue: string;
    if (typeof value === 'number') {
      settingType = opts?.type ?? 'number';
      settingValue = String(value);
    } else if (typeof value === 'boolean') {
      settingType = opts?.type ?? 'boolean';
      settingValue = value ? 'true' : 'false';
    } else if (typeof value === 'object' && value !== null) {
      settingType = opts?.type ?? 'json';
      settingValue = JSON.stringify(value);
    } else {
      settingValue = String(value);
    }

    const ts = nowIso();
    this.db
      .prepare(
        `INSERT INTO system_settings (setting_key, setting_value, setting_type, description, updated_by, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(setting_key) DO UPDATE SET
           setting_value = excluded.setting_value,
           setting_type = excluded.setting_type,
           description = COALESCE(excluded.description, system_settings.description),
           updated_by = excluded.updated_by,
           updated_at = excluded.updated_at`,
      )
      .run(
        key.trim(),
        settingValue,
        settingType,
        opts?.description ?? null,
        resolveNullableUserId(this.db, opts?.actorId),
        ts,
      );

    this.auditLogs?.append({
      actorType: opts?.actorId ? 'admin' : 'system',
      actorId: opts?.actorId ?? 'system',
      action: 'settings.updated',
      resourceType: 'system_setting',
      resourceId: key.trim(),
      severity: 'medium',
      metadata: { key: key.trim(), settingType },
    });

    return this.getSetting(key.trim())!;
  }

  bulkUpdateSettings(
    entries: Record<string, string | number | boolean | Record<string, unknown> | unknown[]>,
    actorId?: string,
  ): SystemSettingRecord[] {
    for (const key of Object.keys(entries)) {
      assertNonSecretSettingKey(key);
    }
    return runImmediateTransaction(this.db, () => {
      const updated: SystemSettingRecord[] = [];
      for (const [k, v] of Object.entries(entries)) {
        updated.push(this.setSetting(k, v, { actorId }));
      }
      return updated;
    });
  }
}
