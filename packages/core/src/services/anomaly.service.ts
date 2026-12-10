import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import { resolveNullableUserId } from '../db/connection.js';
import {
  ANOMALY_SORT_COLUMNS,
  normalizePagination,
  type PaginationParams,
  resolveOrderBy,
} from '../db/sql-allowlist.js';
import { CoreError } from '../errors.js';
import type { RevocationBus } from '../events/revocation-bus.js';
import { ipMatchesAny } from '../net/ip-cidr.js';
import { nowIso } from '../time.js';
import type {
  AnomalyAction,
  AnomalyAlertRecord,
  AnomalyRule,
  PaginatedResult,
  Severity,
} from '../types/domain.js';
import type { AuditLogService } from './audit-log.service.js';
import type { LicenseService } from './license.service.js';
import type { WebhookService } from './webhook.service.js';

interface AnomalyRow {
  id: string;
  product_id: string | null;
  license_id: string | null;
  rule: AnomalyRule;
  severity: Severity;
  action_taken: AnomalyAction;
  client_ip: string | null;
  details_json: string | null;
  resolved_at: string | null;
  resolved_by: string | null;
  created_at: string;
}

export interface AnomalyPolicyConfig {
  ipHoppingThreshold1h?: number; // default 5
  bruteForceThreshold5m?: number; // default 20
  replaySpikeThreshold10m?: number; // default 5
  geoAsnJumpThreshold1h?: number; // default 2
  defaultAction?: AnomalyAction; // default 'FLAG_ALERT'
  ruleActions?: Partial<Record<AnomalyRule, AnomalyAction>>;
  allowlistedCidrs?: string[];
  maxTrackedKeys?: number; // default 50_000
}

export interface AnomalyObservation {
  productId?: string | null;
  licenseId?: string | null;
  clientIp?: string | null;
  fingerprintHash?: string | null;
  asnOrGeo?: string | null;
  maxMachines?: number | null;
  failedValidation?: boolean;
  replayOrSkewError?: boolean;
  nowMs?: number;
}

function mapAnomalyRow(row: AnomalyRow): AnomalyAlertRecord {
  return {
    id: row.id,
    productId: row.product_id,
    licenseId: row.license_id,
    rule: row.rule,
    severity: row.severity,
    actionTaken: row.action_taken,
    clientIp: row.client_ip,
    details: row.details_json ? (JSON.parse(row.details_json) as Record<string, unknown>) : null,
    resolvedAt: row.resolved_at,
    resolvedBy: row.resolved_by,
    createdAt: row.created_at,
  };
}

/**
 * Bounded Map<string, Map<string, number>> sliding distinct-value window.
 */
class BoundedDistinctWindow {
  private readonly store = new Map<string, Map<string, number>>();
  private readonly maxKeys: number;

  constructor(maxKeys: number) {
    this.maxKeys = maxKeys;
  }

  record(key: string, value: string, windowMs: number, nowMs: number): number {
    let entries = this.store.get(key);
    if (!entries) {
      if (this.store.size >= this.maxKeys) {
        const oldest = this.store.keys().next().value as string | undefined;
        if (oldest !== undefined) this.store.delete(oldest);
      }
      entries = new Map();
      this.store.set(key, entries);
    } else {
      // Refresh LRU position
      this.store.delete(key);
      this.store.set(key, entries);
    }

    const cutoff = nowMs - windowMs;
    for (const [v, ts] of entries.entries()) {
      if (ts < cutoff) entries.delete(v);
    }
    entries.set(value, nowMs);
    return entries.size;
  }

  clear(): void {
    this.store.clear();
  }
}

/**
 * Bounded Map<string, number[]> sliding event-count window.
 */
class BoundedCountWindow {
  private readonly store = new Map<string, number[]>();
  private readonly maxKeys: number;

  constructor(maxKeys: number) {
    this.maxKeys = maxKeys;
  }

  record(key: string, windowMs: number, nowMs: number): number {
    let timestamps = this.store.get(key);
    if (!timestamps) {
      if (this.store.size >= this.maxKeys) {
        const oldest = this.store.keys().next().value as string | undefined;
        if (oldest !== undefined) this.store.delete(oldest);
      }
      timestamps = [];
      this.store.set(key, timestamps);
    } else {
      this.store.delete(key);
      this.store.set(key, timestamps);
    }

    const cutoff = nowMs - windowMs;
    let firstValid = 0;
    while (firstValid < timestamps.length && timestamps[firstValid] < cutoff) {
      firstValid++;
    }
    if (firstValid > 0) {
      timestamps.splice(0, firstValid);
    }
    timestamps.push(nowMs);
    return timestamps.length;
  }

  clear(): void {
    this.store.clear();
  }
}

export class AnomalyService {
  private readonly db: Database.Database;
  private readonly licenses: LicenseService;
  private readonly bus?: RevocationBus;
  private readonly auditLogs?: AuditLogService;
  private readonly webhooks?: WebhookService;
  private config: Required<Omit<AnomalyPolicyConfig, 'ruleActions'>> & {
    ruleActions: Partial<Record<AnomalyRule, AnomalyAction>>;
  };

  private readonly licenseIps: BoundedDistinctWindow;
  private readonly licenseHwids: BoundedDistinctWindow;
  private readonly licenseHwids5m: BoundedDistinctWindow;
  private readonly licenseAsns: BoundedDistinctWindow;
  private readonly ipFailures: BoundedCountWindow;
  private readonly replaySpikes: BoundedCountWindow;

  constructor(deps: {
    db: Database.Database;
    licenses: LicenseService;
    bus?: RevocationBus;
    auditLogs?: AuditLogService;
    webhooks?: WebhookService;
    config?: AnomalyPolicyConfig;
  }) {
    this.db = deps.db;
    this.licenses = deps.licenses;
    this.bus = deps.bus;
    this.auditLogs = deps.auditLogs;
    this.webhooks = deps.webhooks;

    const maxTracked = deps.config?.maxTrackedKeys ?? 50_000;
    this.config = {
      ipHoppingThreshold1h: deps.config?.ipHoppingThreshold1h ?? 5,
      bruteForceThreshold5m: deps.config?.bruteForceThreshold5m ?? 20,
      replaySpikeThreshold10m: deps.config?.replaySpikeThreshold10m ?? 5,
      geoAsnJumpThreshold1h: deps.config?.geoAsnJumpThreshold1h ?? 2,
      defaultAction: deps.config?.defaultAction ?? 'FLAG_ALERT',
      ruleActions: deps.config?.ruleActions ?? {},
      allowlistedCidrs: deps.config?.allowlistedCidrs ?? [],
      maxTrackedKeys: maxTracked,
    };

    this.licenseIps = new BoundedDistinctWindow(maxTracked);
    this.licenseHwids = new BoundedDistinctWindow(maxTracked);
    this.licenseHwids5m = new BoundedDistinctWindow(maxTracked);
    this.licenseAsns = new BoundedDistinctWindow(maxTracked);
    this.ipFailures = new BoundedCountWindow(maxTracked);
    this.replaySpikes = new BoundedCountWindow(maxTracked);
  }

  configure(patch: AnomalyPolicyConfig): void {
    this.config = {
      ...this.config,
      ...patch,
      ruleActions: patch.ruleActions
        ? { ...this.config.ruleActions, ...patch.ruleActions }
        : this.config.ruleActions,
    };
  }

  private triggerRule(
    rule: AnomalyRule,
    severity: Severity,
    obs: AnomalyObservation,
    details: Record<string, unknown>,
    nowMs: number,
  ): AnomalyAlertRecord {
    const actionTaken: AnomalyAction =
      this.config.ruleActions[rule] ?? this.config.defaultAction;
    const id = crypto.randomUUID();
    const ts = nowIso(nowMs);

    this.db
      .prepare(
        `INSERT INTO anomaly_alerts (
          id, product_id, license_id, rule, severity, action_taken,
          client_ip, details_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        obs.productId ?? null,
        obs.licenseId ?? null,
        rule,
        severity,
        actionTaken,
        obs.clientIp ?? null,
        JSON.stringify(details),
        ts,
      );

    if (obs.licenseId) {
      if (actionTaken === 'AUTO_SUSPEND') {
        try {
          this.licenses.suspend(obs.licenseId, `Anomaly detected: ${rule}`, 'anomaly-detector', nowMs);
        } catch (err) {
          if (!(err instanceof CoreError && err.code === 'INVALID_STATE_TRANSITION')) {
            throw err;
          }
        }
      } else if (actionTaken === 'AUTO_BAN') {
        try {
          this.licenses.ban(obs.licenseId, `Anomaly detected: ${rule}`, 'anomaly-detector', nowMs);
        } catch (err) {
          if (!(err instanceof CoreError && err.code === 'INVALID_STATE_TRANSITION')) {
            throw err;
          }
        }
      }
    }

    this.bus?.emit({
      type: 'ANOMALY_DETECTED',
      alertId: id,
      productId: obs.productId ?? null,
      licenseId: obs.licenseId ?? null,
      rule,
      severity,
      actionTaken,
      at: ts,
    });

    this.auditLogs?.append({
      actorType: 'system',
      actorId: 'anomaly-detector',
      action: `anomaly.${rule.toLowerCase()}`,
      resourceType: obs.licenseId ? 'license' : 'ip',
      resourceId: obs.licenseId ?? obs.clientIp ?? 'unknown',
      productId: obs.productId ?? null,
      severity,
      clientIp: obs.clientIp ?? null,
      metadata: { alertId: id, rule, actionTaken, ...details },
    });

    this.webhooks?.enqueueEvent(
      'security.anomaly.detected',
      {
        alertId: id,
        rule,
        severity,
        actionTaken,
        licenseId: obs.licenseId ?? null,
        clientIp: obs.clientIp ?? null,
        details,
      },
      obs.productId ?? null,
      nowMs,
    );

    return this.getById(id)!;
  }

  observe(obs: AnomalyObservation): AnomalyAlertRecord[] {
    const nowMs = obs.nowMs ?? Date.now();
    const triggered: AnomalyAlertRecord[] = [];

    // Corporate NAT allowlist skips IP-based rules
    const ipAllowlisted =
      Boolean(obs.clientIp) &&
      this.config.allowlistedCidrs.length > 0 &&
      ipMatchesAny(obs.clientIp!, this.config.allowlistedCidrs);

    // 1. IP_HOPPING (> threshold distinct IPs per license in 1h)
    if (obs.licenseId && obs.clientIp && !ipAllowlisted) {
      const distinctIps = this.licenseIps.record(obs.licenseId, obs.clientIp, 3600_000, nowMs);
      if (distinctIps > this.config.ipHoppingThreshold1h) {
        triggered.push(
          this.triggerRule(
            'IP_HOPPING',
            'high',
            obs,
            { distinctIps1h: distinctIps, threshold: this.config.ipHoppingThreshold1h },
            nowMs,
          ),
        );
      }
    }

    // 2. KEY_SHARING_SUSPECTED (> max(3, (maxMachines ?? 1) * 3) distinct HWIDs in 24h
    //    OR rapid burst of >= 10 distinct HWIDs on the same license within 5 minutes)
    if (obs.licenseId && obs.fingerprintHash) {
      const distinctHwids = this.licenseHwids.record(
        obs.licenseId,
        obs.fingerprintHash,
        86_400_000,
        nowMs,
      );
      const distinctHwids5m = this.licenseHwids5m.record(
        obs.licenseId,
        obs.fingerprintHash,
        300_000,
        nowMs,
      );
      const limit = Math.max(3, (obs.maxMachines ?? 1) * 3);
      const rapidBurstThreshold5m = 10;
      if (distinctHwids > limit || distinctHwids5m >= rapidBurstThreshold5m) {
        triggered.push(
          this.triggerRule(
            'KEY_SHARING_SUSPECTED',
            'high',
            obs,
            {
              distinctHwids24h: distinctHwids,
              distinctHwids5m,
              threshold: limit,
              rapidBurstThreshold5m,
            },
            nowMs,
          ),
        );
      }
    }

    // 3. BRUTE_FORCE_BURST (> threshold failed checks per IP in 5m)
    if (obs.failedValidation && obs.clientIp && !ipAllowlisted) {
      const failures = this.ipFailures.record(obs.clientIp, 300_000, nowMs);
      if (failures > this.config.bruteForceThreshold5m) {
        triggered.push(
          this.triggerRule(
            'BRUTE_FORCE_BURST',
            'critical',
            obs,
            { failedChecks5m: failures, threshold: this.config.bruteForceThreshold5m },
            nowMs,
          ),
        );
      }
    }

    // 4. REPLAY_SPIKE (> threshold replay/clock-skew errors per IP or license in 10m)
    if (obs.replayOrSkewError) {
      const key = obs.licenseId ?? obs.clientIp;
      if (key) {
        const spikes = this.replaySpikes.record(key, 600_000, nowMs);
        if (spikes > this.config.replaySpikeThreshold10m) {
          triggered.push(
            this.triggerRule(
              'REPLAY_SPIKE',
              'high',
              obs,
              { replayErrors10m: spikes, threshold: this.config.replaySpikeThreshold10m },
              nowMs,
            ),
          );
        }
      }
    }

    // 5. GEO_ASN_JUMP (> threshold distinct ASNs/countries per license in 1h)
    if (obs.licenseId && obs.asnOrGeo) {
      const distinctAsns = this.licenseAsns.record(obs.licenseId, obs.asnOrGeo, 3600_000, nowMs);
      if (distinctAsns > this.config.geoAsnJumpThreshold1h) {
        triggered.push(
          this.triggerRule(
            'GEO_ASN_JUMP',
            'medium',
            obs,
            { distinctAsns1h: distinctAsns, threshold: this.config.geoAsnJumpThreshold1h },
            nowMs,
          ),
        );
      }
    }

    return triggered;
  }

  getById(id: string): AnomalyAlertRecord | null {
    const row = this.db.prepare('SELECT * FROM anomaly_alerts WHERE id = ?').get(id) as
      | AnomalyRow
      | undefined;
    return row ? mapAnomalyRow(row) : null;
  }

  listAlerts(
    filters: {
      productId?: string;
      licenseId?: string;
      rule?: AnomalyRule;
      severity?: Severity;
      unresolvedOnly?: boolean;
      sort?: string;
      order?: string;
    } & PaginationParams = {},
  ): PaginatedResult<AnomalyAlertRecord> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      ANOMALY_SORT_COLUMNS,
      filters.sort,
      filters.order,
      'createdAt',
      'DESC',
    );

    const where: string[] = [];
    const params: unknown[] = [];
    if (filters.productId) {
      where.push('product_id = ?');
      params.push(filters.productId);
    }
    if (filters.licenseId) {
      where.push('license_id = ?');
      params.push(filters.licenseId);
    }
    if (filters.rule) {
      where.push('rule = ?');
      params.push(filters.rule);
    }
    if (filters.severity) {
      where.push('severity = ?');
      params.push(filters.severity);
    }
    if (filters.unresolvedOnly) {
      where.push('resolved_at IS NULL');
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM anomaly_alerts ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(
        `SELECT * FROM anomaly_alerts ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`,
      )
      .all(...params, limit, offset) as AnomalyRow[];

    return {
      items: rows.map(mapAnomalyRow),
      meta: {
        page,
        limit,
        total: totalRow.cnt,
        totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
      },
    };
  }

  resolveAlert(alertId: string, actorId: string): AnomalyAlertRecord {
    const existing = this.getById(alertId);
    if (!existing) throw new CoreError('NOT_FOUND', `Anomaly alert "${alertId}" not found`, 404);

    const ts = nowIso();
    this.db
      .prepare('UPDATE anomaly_alerts SET resolved_at = ?, resolved_by = ? WHERE id = ?')
      .run(ts, resolveNullableUserId(this.db, actorId), alertId);

    this.auditLogs?.append({
      actorType: 'admin',
      actorId,
      action: 'anomaly.resolved',
      resourceType: 'anomaly_alert',
      resourceId: alertId,
      productId: existing.productId,
      severity: 'low',
    });

    return this.getById(alertId)!;
  }

  resetWindows(): void {
    this.licenseIps.clear();
    this.licenseHwids.clear();
    this.licenseHwids5m.clear();
    this.licenseAsns.clear();
    this.ipFailures.clear();
    this.replaySpikes.clear();
  }
}
