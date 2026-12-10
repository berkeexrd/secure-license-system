import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import type { HotCache } from '../cache/hot-cache.js';
import {
  hashOpaqueToken,
  hmacSha256Hex,
  randomBase64Url,
  safeEqual,
  sha256Hex,
} from '../crypto/hmac.js';
import { hashLicenseKey } from '../crypto/license-key.js';
import type { OfflineCertAlg } from '../crypto/offline-cert.js';
import { runImmediateTransaction } from '../db/connection.js';
import {
  LEASE_SORT_COLUMNS,
  MACHINE_SORT_COLUMNS,
  normalizePagination,
  type PaginationParams,
  resolveOrderBy,
} from '../db/sql-allowlist.js';
import { CoreError } from '../errors.js';
import type { RevocationBus } from '../events/revocation-bus.js';
import { addSecondsIso, nowIso, parseIsoMs, toIsoUtc } from '../time.js';
import type {
  EffectiveEntitlement,
  HwidComponentType,
  HwidMatchingStrategy,
  HwidUniquenessStrategy,
  LeaseRecord,
  LeaseSessionType,
  LeaseStatus,
  MachineComponentInput,
  MachineComponentRecord,
  MachineRecord,
  MachineStatus,
  NormalizedMachineComponentInput,
  OverageStrategy,
  PaginatedResult,
  ResurrectionStrategy,
} from '../types/domain.js';
import type { ValidationCode } from '../types/validation.js';
import type { AuditLogService } from './audit-log.service.js';
import type { BlacklistService } from './blacklist.service.js';
import type { EpochService } from './epoch.service.js';
import type { LicenseService } from './license.service.js';
import type { PolicyService } from './policy.service.js';
import type { ProductService } from './product.service.js';
import type { VariableService } from './variable.service.js';
import type { WebhookService } from './webhook.service.js';

interface MachineRow {
  id: string;
  license_id: string;
  product_id: string;
  policy_id: string;
  fingerprint_hash: string;
  name: string | null;
  platform: string | null;
  os_info: string | null;
  ip_address: string | null;
  cores: number | null;
  memory_bytes: number | null;
  disk_bytes: number | null;
  is_vm: number;
  conditions_json: string | null;
  meta_json: string | null;
  status: MachineStatus;
  last_heartbeat_at: string | null;
  heartbeat_dead_at: string | null;
  activated_at: string;
  last_seen_at: string;
  deactivated_at: string | null;
}

interface MachineComponentRow {
  id: string;
  machine_id: string;
  license_id: string;
  product_id: string;
  policy_id: string;
  component_type: HwidComponentType;
  component_hash: string;
  created_at: string;
}

interface LeaseRow {
  id: string;
  token_hash: string;
  license_id: string;
  machine_id: string | null;
  product_id: string;
  user_id: string | null;
  instance_id: string | null;
  session_type: LeaseSessionType;
  client_ip: string | null;
  client_version: string | null;
  last_seq: number;
  epoch_at_issue: number;
  is_borrowed: number;
  status: LeaseStatus;
  issued_at: string;
  expires_at: string;
  last_heartbeat_at: string;
  dead_at: string | null;
  revoked_at: string | null;
  revoke_reason: string | null;
}

const FORBIDDEN_PLACEHOLDER_HWIDS = new Set([
  'placeholder_hwid',
  'admin_hwid_placeholder',
  'default_hwid',
  '00000000',
  'ffffffff',
  'unknown',
  'none',
  'null',
  'undefined',
  'n/a',
  'na',
  'placeholder',
  'unknown-stub',
  'to be filled by o.e.m.',
  'to be filled by oem',
  'default string',
  'system serial number',
  'system product name',
  'system manufacturer',
  'chassis serial number',
  'board serial number',
  'not specified',
  'not applicable',
  '03000200-0400-0500-0006-000700080009',
]);

const FORBIDDEN_PLACEHOLDER_HWIDS_STRIPPED = new Set(
  [...FORBIDDEN_PLACEHOLDER_HWIDS].map((s) => s.replace(/[-:_.\s]+/g, '')),
);

const COMPONENT_WEIGHTS: Readonly<Record<HwidComponentType, number>> = Object.freeze({
  motherboard: 35,
  disk: 25,
  os_machine_id: 20,
  cpu_id: 15,
  mac: 5,
  custom: 10,
});

const STABLE_ANTI_TRIAL_COMPONENTS: ReadonlySet<HwidComponentType> = new Set([
  'motherboard',
  'cpu_id',
  'disk',
]);

const VALID_COMPONENT_TYPES: ReadonlySet<HwidComponentType> = new Set([
  'cpu_id',
  'motherboard',
  'disk',
  'os_machine_id',
  'mac',
  'custom',
]);

export function isForbiddenHardwarePlaceholder(raw: string): boolean {
  const lower = raw.trim().toLowerCase();
  if (lower.length === 0) return true;
  if (FORBIDDEN_PLACEHOLDER_HWIDS.has(lower)) return true;

  const stripped = lower.replace(/[-:_.\s]+/g, '');
  if (stripped.length === 0) return true;
  if (FORBIDDEN_PLACEHOLDER_HWIDS_STRIPPED.has(stripped)) return true;

  const strippedHex = stripped.startsWith('0x') ? stripped.slice(2) : stripped;
  // Reject < 2 meaningful chars or any single repeated character (0000000000000000, ffffffffffffffff, 0--------, 0x0, nil UUID, 00:00:00:00:00:00, etc.)
  if (strippedHex.length < 2 || /^(.)\1+$/.test(strippedHex)) return true;
  // Reject >= 8-char strings composed exclusively of '0' and 'f' (e.g. 00000000-ffff-0000-ffff-000000000000)
  if (strippedHex.length >= 8 && /^[0f]+$/.test(strippedHex)) return true;

  return false;
}

export function isValidFingerprintInput(fingerprint: string | null | undefined): boolean {
  if (typeof fingerprint !== 'string') return false;
  const trimmed = fingerprint.trim();
  if (trimmed.length < 8 || trimmed.length > 512) return false;
  if (isForbiddenHardwarePlaceholder(trimmed)) return false;
  return true;
}

export function validateHardwareComponents(
  components: readonly MachineComponentInput[] | undefined,
): { ok: true; normalized: NormalizedMachineComponentInput[] } | { ok: false; message: string } {
  if (!components || components.length === 0) {
    return { ok: true, normalized: [] };
  }
  if (!Array.isArray(components)) {
    return { ok: false, message: 'components must be an array' };
  }
  const seenTypes = new Set<HwidComponentType>();
  const normalized: NormalizedMachineComponentInput[] = [];
  for (const comp of components) {
    if (!comp || typeof comp !== 'object') {
      return { ok: false, message: 'Each hardware component must be an object' };
    }
    if (!VALID_COMPONENT_TYPES.has(comp.type)) {
      return { ok: false, message: `Invalid hardware component type "${String(comp.type)}"` };
    }
    if (seenTypes.has(comp.type)) {
      return {
        ok: false,
        message: `Duplicate hardware component type "${comp.type}" is not allowed`,
      };
    }
    const rawVal =
      typeof comp.value === 'string'
        ? comp.value
        : typeof comp.hash === 'string'
          ? comp.hash
          : null;
    if (rawVal === null) {
      return { ok: false, message: `Hardware component "${comp.type}" value must be a string` };
    }
    const trimmed = rawVal.trim();
    if (
      trimmed.length < 2 ||
      trimmed.length > 512 ||
      isForbiddenHardwarePlaceholder(trimmed)
    ) {
      return {
        ok: false,
        message: `Hardware component "${comp.type}" value is empty, too short (< 2 chars), or a forbidden placeholder`,
      };
    }
    seenTypes.add(comp.type);
    normalized.push({ type: comp.type, value: trimmed });
  }
  return { ok: true, normalized };
}

export function validateHardwareResourceQuotas(input: {
  cores?: number | null;
  memoryBytes?: number | null;
  diskBytes?: number | null;
}): { ok: true } | { ok: false; message: string } {
  for (const [name, val] of [
    ['cores', input.cores],
    ['memoryBytes', input.memoryBytes],
    ['diskBytes', input.diskBytes],
  ] as const) {
    if (val !== undefined && val !== null) {
      if (typeof val !== 'number' || !Number.isSafeInteger(val) || val < 0) {
        return { ok: false, message: `${name} must be a non-negative safe integer` };
      }
    }
  }
  return { ok: true };
}

export function computeEffectiveMaxSeats(
  baseMax: number | null,
  overageStrategy: OverageStrategy,
): number | null {
  if (baseMax === null) return null;
  let multiplier = 1.0;
  switch (overageStrategy) {
    case 'ALLOW_1_25X_OVERAGE':
      multiplier = 1.25;
      break;
    case 'ALLOW_1_5X_OVERAGE':
      multiplier = 1.5;
      break;
    case 'ALLOW_2X_OVERAGE':
      multiplier = 2.0;
      break;
    default:
      multiplier = 1.0;
  }
  return Math.ceil(baseMax * multiplier);
}

export function getResurrectionWindowMs(strategy: ResurrectionStrategy): number {
  switch (strategy) {
    case 'NO_REVIVE':
      return 0;
    case '1_MINUTE_REVIVE':
      return 60_000;
    case '2_MINUTE_REVIVE':
      return 120_000;
    case '5_MINUTE_REVIVE':
      return 300_000;
    case '10_MINUTE_REVIVE':
      return 600_000;
    case '15_MINUTE_REVIVE':
      return 900_000;
    case 'ALWAYS_REVIVE':
      return Number.POSITIVE_INFINITY;
  }
}

export interface HwidMatchResult {
  matched: boolean;
  driftDetected: boolean;
  matchedCount: number;
  storedCount: number;
  score: number;
}

export function evaluateHwidMatch(
  strategy: HwidMatchingStrategy,
  storedFingerprintHash: string,
  incomingFingerprintHash: string,
  storedComponents: ReadonlyArray<{ componentType: HwidComponentType; componentHash: string }>,
  incomingComponents: ReadonlyArray<{ componentType: HwidComponentType; componentHash: string }>,
): HwidMatchResult {
  const exactFpMatch = safeEqual(storedFingerprintHash, incomingFingerprintHash);

  // Enforce strictly at most 1 component per componentType on BOTH stored & incoming sets
  // to defeat component-type stuffing against FUZZY_MOST / WEIGHTED_SCORE.
  const storedByType = new Map<HwidComponentType, string>();
  for (const sc of storedComponents) {
    if (!storedByType.has(sc.componentType)) {
      storedByType.set(sc.componentType, sc.componentHash);
    }
  }
  const incomingByType = new Map<HwidComponentType, string>();
  for (const ic of incomingComponents) {
    if (!incomingByType.has(ic.componentType)) {
      incomingByType.set(ic.componentType, ic.componentHash);
    }
  }

  if (storedByType.size === 0 || incomingByType.size === 0) {
    return {
      matched: exactFpMatch,
      driftDetected: false,
      matchedCount: exactFpMatch ? 1 : 0,
      storedCount: Math.max(1, storedByType.size),
      score: exactFpMatch ? 1 : 0,
    };
  }

  let matchedCount = 0;
  let matchedWeight = 0;
  let totalWeight = 0;

  for (const [compType, storedHash] of storedByType.entries()) {
    const w = COMPONENT_WEIGHTS[compType] ?? 10;
    totalWeight += w;
    const incomingHash = incomingByType.get(compType);
    if (incomingHash !== undefined && safeEqual(storedHash, incomingHash)) {
      matchedCount++;
      matchedWeight += w;
    }
  }

  const storedCount = storedByType.size;
  const score = totalWeight > 0 ? matchedWeight / totalWeight : 0;

  let matched = false;
  switch (strategy) {
    case 'EXACT':
      matched = exactFpMatch || matchedCount === storedCount;
      break;
    case 'FUZZY_MOST':
      matched = exactFpMatch || matchedCount >= Math.ceil(storedCount * 0.6);
      break;
    case 'FUZZY_TWO':
      matched = exactFpMatch || matchedCount >= Math.min(2, storedCount);
      break;
    case 'LOOSE':
      matched = exactFpMatch || matchedCount >= 1;
      break;
    case 'WEIGHTED_SCORE':
      matched = exactFpMatch || score >= 0.6;
      break;
  }

  const driftDetected = matched && matchedCount < storedCount;
  return { matched, driftDetected, matchedCount, storedCount, score };
}

export function mapMachineRow(row: MachineRow): MachineRecord {
  return {
    id: row.id,
    licenseId: row.license_id,
    productId: row.product_id,
    policyId: row.policy_id,
    fingerprintHash: row.fingerprint_hash,
    name: row.name,
    platform: row.platform,
    osInfo: row.os_info,
    ipAddress: row.ip_address,
    cores: row.cores,
    memoryBytes: row.memory_bytes,
    diskBytes: row.disk_bytes,
    isVm: row.is_vm === 1,
    conditions: row.conditions_json
      ? (JSON.parse(row.conditions_json) as Record<string, unknown>)
      : null,
    meta: row.meta_json ? (JSON.parse(row.meta_json) as Record<string, unknown>) : null,
    status: row.status,
    lastHeartbeatAt: row.last_heartbeat_at,
    heartbeatDeadAt: row.heartbeat_dead_at,
    activatedAt: row.activated_at,
    lastSeenAt: row.last_seen_at,
    deactivatedAt: row.deactivated_at,
  };
}

export function mapLeaseRow(row: LeaseRow): LeaseRecord {
  return {
    id: row.id,
    tokenHash: row.token_hash,
    licenseId: row.license_id,
    machineId: row.machine_id,
    productId: row.product_id,
    userId: row.user_id,
    instanceId: row.instance_id,
    sessionType: row.session_type,
    clientIp: row.client_ip,
    clientVersion: row.client_version,
    lastSeq: row.last_seq,
    epochAtIssue: row.epoch_at_issue,
    isBorrowed: row.is_borrowed === 1,
    status: row.status,
    issuedAt: row.issued_at,
    expiresAt: row.expires_at,
    lastHeartbeatAt: row.last_heartbeat_at,
    deadAt: row.dead_at,
    revokedAt: row.revoked_at,
    revokeReason: row.revoke_reason,
  };
}

function conditionsMatch(
  stored: Record<string, unknown> | null,
  incoming: Record<string, unknown> | undefined,
): boolean {
  if (!stored || Object.keys(stored).length === 0) return true;
  if (!incoming) return false;
  for (const [k, v] of Object.entries(stored)) {
    if (incoming[k] !== v) return false;
  }
  return true;
}

export interface ActivateMachineInput {
  licenseId: string;
  fingerprint: string;
  components?: MachineComponentInput[];
  machineName?: string | null;
  platform?: string | null;
  osInfo?: string | null;
  clientIp?: string | null;
  clientVersion?: string | null;
  cores?: number | null;
  memoryBytes?: number | null;
  diskBytes?: number | null;
  isVm?: boolean;
  instanceId?: string | null;
  sessionType?: LeaseSessionType;
  conditions?: Record<string, unknown>;
  meta?: Record<string, unknown>;
  userId?: string | null;
  nowMs?: number;
}

export interface ActivateMachineResult {
  valid: boolean;
  code: ValidationCode;
  message: string;
  leaseToken?: string;
  lease?: LeaseRecord;
  machine?: MachineRecord;
  overage?: boolean;
  driftDetected?: boolean;
  entitlements?: EffectiveEntitlement[];
  variables?: Record<string, string>;
  epoch?: number;
}

export interface HeartbeatInput {
  leaseToken: string;
  rotateToken?: boolean;
  clientIp?: string | null;
  clientVersion?: string | null;
  seq?: number;
  nowMs?: number;
}

export interface HeartbeatResult {
  valid: boolean;
  code: ValidationCode;
  message: string;
  lease?: LeaseRecord;
  leaseToken?: string;
  expiresAt?: string;
  resurrected?: boolean;
  entitlements?: EffectiveEntitlement[];
  variables?: Record<string, string>;
  epoch?: number;
}

export interface DeactivateInput {
  licenseId?: string;
  machineId?: string;
  fingerprint?: string;
  leaseToken?: string;
  clientIp?: string | null;
  isSelfService?: boolean;
  isAdminOverride?: boolean;
  reason?: string;
  actorId?: string;
  nowMs?: number;
}

export class MachineAndLeaseService {
  private readonly db: Database.Database;
  private readonly keyPepper: Buffer;
  private readonly tokenPepper: Buffer;
  private readonly epochs: EpochService;
  private readonly hotCache: HotCache;
  private readonly products: ProductService;
  private readonly policies: PolicyService;
  private readonly licenses: LicenseService;
  private readonly variables: VariableService;
  private readonly blacklists: BlacklistService;
  private readonly bus?: RevocationBus;
  private readonly auditLogs?: AuditLogService;
  private readonly webhooks?: WebhookService;

  constructor(deps: {
    db: Database.Database;
    keyPepper: Buffer;
    tokenPepper: Buffer;
    epochs: EpochService;
    hotCache: HotCache;
    products: ProductService;
    policies: PolicyService;
    licenses: LicenseService;
    variables: VariableService;
    blacklists: BlacklistService;
    bus?: RevocationBus;
    auditLogs?: AuditLogService;
    webhooks?: WebhookService;
  }) {
    this.db = deps.db;
    this.keyPepper = deps.keyPepper;
    this.tokenPepper = deps.tokenPepper;
    this.epochs = deps.epochs;
    this.hotCache = deps.hotCache;
    this.products = deps.products;
    this.policies = deps.policies;
    this.licenses = deps.licenses;
    this.variables = deps.variables;
    this.blacklists = deps.blacklists;
    this.bus = deps.bus;
    this.auditLogs = deps.auditLogs;
    this.webhooks = deps.webhooks;
  }

  hashFingerprint(rawFingerprint: string): string {
    return hmacSha256Hex(this.keyPepper, `hwid:${rawFingerprint.trim()}`);
  }

  hashComponent(type: HwidComponentType, rawValue: string): string {
    return hmacSha256Hex(this.keyPepper, `comp:${type}:${rawValue.trim()}`);
  }

  hashLeaseToken(rawToken: string): string {
    return hashOpaqueToken(rawToken, this.tokenPepper, 'lease');
  }

  private getMachineComponents(machineId: string): MachineComponentRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM machine_components WHERE machine_id = ?')
      .all(machineId) as MachineComponentRow[];
    return rows.map((r) => ({
      id: r.id,
      machineId: r.machine_id,
      licenseId: r.license_id,
      productId: r.product_id,
      policyId: r.policy_id,
      componentType: r.component_type,
      componentHash: r.component_hash,
      createdAt: r.created_at,
    }));
  }

  /**
   * Anti-trial-abuse hardware uniqueness check across machines and stable components
   * (persists even after soft-deactivation or OS reinstall).
   */
  checkHardwareUniqueness(opts: {
    strategy: HwidUniquenessStrategy;
    licenseId: string;
    policyId: string;
    productId: string;
    fingerprintHash: string;
    componentHashes: ReadonlyArray<{ componentType: HwidComponentType; componentHash: string }>;
  }): { allowed: boolean; conflictingMachineId?: string } {
    const { strategy, licenseId, policyId, productId, fingerprintHash, componentHashes } = opts;
    if (strategy === 'UNIQUE_PER_MACHINE' || strategy === 'UNIQUE_PER_LICENSE') {
      return { allowed: true };
    }

    const stableHashes = componentHashes
      .filter((c) => STABLE_ANTI_TRIAL_COMPONENTS.has(c.componentType))
      .map((c) => c.componentHash);

    if (strategy === 'UNIQUE_PER_POLICY') {
      const mHit = this.db
        .prepare(
          'SELECT id FROM machines WHERE policy_id = ? AND fingerprint_hash = ? AND license_id != ? LIMIT 1',
        )
        .get(policyId, fingerprintHash, licenseId) as { id: string } | undefined;
      if (mHit) return { allowed: false, conflictingMachineId: mHit.id };

      for (const ch of stableHashes) {
        const cHit = this.db
          .prepare(
            'SELECT machine_id FROM machine_components WHERE policy_id = ? AND component_hash = ? AND license_id != ? LIMIT 1',
          )
          .get(policyId, ch, licenseId) as { machine_id: string } | undefined;
        if (cHit) return { allowed: false, conflictingMachineId: cHit.machine_id };
      }
      return { allowed: true };
    }

    if (strategy === 'UNIQUE_PER_PRODUCT') {
      const mHit = this.db
        .prepare(
          'SELECT id FROM machines WHERE product_id = ? AND fingerprint_hash = ? AND license_id != ? LIMIT 1',
        )
        .get(productId, fingerprintHash, licenseId) as { id: string } | undefined;
      if (mHit) return { allowed: false, conflictingMachineId: mHit.id };

      for (const ch of stableHashes) {
        const cHit = this.db
          .prepare(
            'SELECT machine_id FROM machine_components WHERE product_id = ? AND component_hash = ? AND license_id != ? LIMIT 1',
          )
          .get(productId, ch, licenseId) as { machine_id: string } | undefined;
        if (cHit) return { allowed: false, conflictingMachineId: cHit.machine_id };
      }
      return { allowed: true };
    }

    // UNIQUE_PER_ACCOUNT (global across all licenses)
    const mHit = this.db
      .prepare('SELECT id FROM machines WHERE fingerprint_hash = ? AND license_id != ? LIMIT 1')
      .get(fingerprintHash, licenseId) as { id: string } | undefined;
    if (mHit) return { allowed: false, conflictingMachineId: mHit.id };

    for (const ch of stableHashes) {
      const cHit = this.db
        .prepare(
          'SELECT machine_id FROM machine_components WHERE component_hash = ? AND license_id != ? LIMIT 1',
        )
        .get(ch, licenseId) as { machine_id: string } | undefined;
      if (cHit) return { allowed: false, conflictingMachineId: cHit.machine_id };
    }
    return { allowed: true };
  }

  /**
   * Inline reap for a single license (executed inside caller's BEGIN IMMEDIATE transaction).
   * Anchors `dead_at` strictly at `min(expires_at, now)` and also sweeps any stranded
   * `'active'` machines that have 0 active leases and >= 1 dead/expired lease.
   */
  private reapDeadLeasesForLicenseInTx(
    licenseId: string,
    cullStrategy: 'DEACTIVATE_DEAD' | 'KEEP_DEAD',
    nowMs: number,
    now: string,
  ): boolean {
    let mutated = false;
    const expiredLeases = this.db
      .prepare(
        `SELECT id, machine_id, expires_at FROM leases
         WHERE license_id = ? AND status = 'active' AND expires_at <= ?`,
      )
      .all(licenseId, now) as Array<{ id: string; machine_id: string | null; expires_at: string }>;

    const affectedMachineIds = new Set<string>();

    if (expiredLeases.length > 0) {
      const markLeaseDead = this.db.prepare(
        `UPDATE leases SET status = 'dead', dead_at = ? WHERE id = ?`,
      );
      for (const l of expiredLeases) {
        const deadAtIso = toIsoUtc(Math.min(parseIsoMs(l.expires_at), nowMs));
        markLeaseDead.run(deadAtIso, l.id);
        mutated = true;
        if (l.machine_id) affectedMachineIds.add(l.machine_id);
      }
    }

    const orphanedMachines = this.db
      .prepare(
        `SELECT m.id FROM machines m
         WHERE m.license_id = ? AND m.status = 'active'
           AND NOT EXISTS (
             SELECT 1 FROM leases la WHERE la.machine_id = m.id AND la.status = 'active'
           )
           AND EXISTS (
             SELECT 1 FROM leases ld WHERE ld.machine_id = m.id AND ld.status IN ('dead', 'expired')
           )`,
      )
      .all(licenseId) as Array<{ id: string }>;
    for (const m of orphanedMachines) {
      affectedMachineIds.add(m.id);
    }

    for (const machineId of affectedMachineIds) {
      const stillActive = this.db
        .prepare("SELECT COUNT(*) AS cnt FROM leases WHERE machine_id = ? AND status = 'active'")
        .get(machineId) as { cnt: number };
      if (stillActive.cnt > 0) continue;

      if (cullStrategy === 'DEACTIVATE_DEAD') {
        const info = this.db
          .prepare(
            `UPDATE machines SET status = 'deactivated', heartbeat_dead_at = ?, deactivated_at = ?
             WHERE id = ? AND status = 'active'`,
          )
          .run(now, now, machineId);
        if (info.changes > 0) mutated = true;
      } else {
        const info = this.db
          .prepare(
            `UPDATE machines SET status = 'dead', heartbeat_dead_at = ?
             WHERE id = ? AND status = 'active'`,
          )
          .run(now, machineId);
        if (info.changes > 0) mutated = true;
      }
    }

    return mutated;
  }

  /**
   * Revokes superseded `dead`/`expired` leases on a machine right before issuing/refreshing
   * a fresh active lease so stale tokens cannot resurrect alongside the new lease.
   */
  private revokeSupersededDeadLeasesInTx(
    machineId: string,
    leasingStrategy: 'PER_MACHINE' | 'PER_INSTANCE',
    instanceId: string | null | undefined,
    now: string,
  ): void {
    if (leasingStrategy === 'PER_MACHINE') {
      this.db
        .prepare(
          `UPDATE leases
           SET status = 'revoked', revoked_at = ?, revoke_reason = 'Superseded by re-activation'
           WHERE machine_id = ? AND status IN ('dead', 'expired')`,
        )
        .run(now, machineId);
      return;
    }

    if (instanceId !== undefined && instanceId !== null) {
      this.db
        .prepare(
          `UPDATE leases
           SET status = 'revoked', revoked_at = ?, revoke_reason = 'Superseded by re-activation'
           WHERE machine_id = ? AND instance_id = ? AND status IN ('dead', 'expired')`,
        )
        .run(now, machineId, instanceId);
    } else {
      this.db
        .prepare(
          `UPDATE leases
           SET status = 'revoked', revoked_at = ?, revoke_reason = 'Superseded by re-activation'
           WHERE machine_id = ? AND instance_id IS NULL AND status IN ('dead', 'expired')`,
        )
        .run(now, machineId);
    }
  }

  /**
   * Counts leases occupying process seats for `max_processes` enforcement.
   * Under `KEEP_DEAD`, both `'active'` and `'dead'` leases occupy seats;
   * under `DEACTIVATE_DEAD`, only `'active'` leases occupy seats.
   * Customer portal sessions (`session_type = 'portal'`) never consume process seats.
   */
  private countOccupyingProcessLeasesInTx(opts: {
    licenseId: string;
    cullStrategy: 'DEACTIVATE_DEAD' | 'KEEP_DEAD';
    excludeLeaseId?: string;
    excludeSupersededDead?: {
      machineId: string;
      leasingStrategy: 'PER_MACHINE' | 'PER_INSTANCE';
      instanceId?: string | null;
    };
  }): number {
    const occupyingLeaseStatuses =
      opts.cullStrategy === 'KEEP_DEAD' ? "('active', 'dead')" : "('active')";
    const clauses: string[] = [
      'license_id = ?',
      `status IN ${occupyingLeaseStatuses}`,
      "session_type != 'portal'",
    ];
    const params: unknown[] = [opts.licenseId];

    if (opts.excludeLeaseId) {
      clauses.push('id != ?');
      params.push(opts.excludeLeaseId);
    }

    if (opts.cullStrategy === 'KEEP_DEAD' && opts.excludeSupersededDead) {
      const { machineId, leasingStrategy, instanceId } = opts.excludeSupersededDead;
      if (leasingStrategy === 'PER_MACHINE') {
        clauses.push("(status != 'dead' OR machine_id IS NULL OR machine_id != ?)");
        params.push(machineId);
      } else if (instanceId !== undefined && instanceId !== null) {
        clauses.push(
          "(status != 'dead' OR machine_id IS NULL OR machine_id != ? OR instance_id IS NULL OR instance_id != ?)",
        );
        params.push(machineId, instanceId);
      } else {
        clauses.push(
          "(status != 'dead' OR machine_id IS NULL OR machine_id != ? OR instance_id IS NOT NULL)",
        );
        params.push(machineId);
      }
    }

    const row = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM leases WHERE ${clauses.join(' AND ')}`)
      .get(...params) as { cnt: number };
    return row.cnt;
  }

  /**
   * Matches an incoming fingerprint + components against existing machines of a license.
   */
  findMatchingMachine(
    licenseId: string,
    strategy: HwidMatchingStrategy,
    fingerprintHash: string,
    incomingComponents: ReadonlyArray<{ componentType: HwidComponentType; componentHash: string }>,
    statuses?: readonly MachineStatus[],
  ): { machine: MachineRecord; match: HwidMatchResult } | null {
    const rows = this.db
      .prepare('SELECT * FROM machines WHERE license_id = ? ORDER BY activated_at ASC')
      .all(licenseId) as MachineRow[];

    const filtered = statuses
      ? rows.filter((r) => statuses.includes(r.status))
      : rows;

    // Fast path: exact fingerprint_hash match first
    for (const row of filtered) {
      if (safeEqual(row.fingerprint_hash, fingerprintHash)) {
        const storedComps = this.getMachineComponents(row.id);
        const match = evaluateHwidMatch(
          strategy,
          row.fingerprint_hash,
          fingerprintHash,
          storedComps,
          incomingComponents,
        );
        return { machine: mapMachineRow(row), match: { ...match, matched: true } };
      }
    }

    if (strategy === 'EXACT' || incomingComponents.length === 0) {
      return null;
    }

    // Fuzzy component matching across stored machines
    let best: { machine: MachineRecord; match: HwidMatchResult } | null = null;
    for (const row of filtered) {
      const storedComps = this.getMachineComponents(row.id);
      const match = evaluateHwidMatch(
        strategy,
        row.fingerprint_hash,
        fingerprintHash,
        storedComps,
        incomingComponents,
      );
      if (match.matched && (!best || match.score > best.match.score)) {
        best = { machine: mapMachineRow(row), match };
      }
    }
    return best;
  }

  /**
   * Atomic seat checkout under `BEGIN IMMEDIATE` preventing TOCTOU seat over-allocation
   * across 50+ parallel requests, while keeping same-machine retries idempotent.
   */
  activate(input: ActivateMachineInput): ActivateMachineResult {
    if (!isValidFingerprintInput(input.fingerprint)) {
      return {
        valid: false,
        code: 'MALFORMED_REQUEST',
        message: 'Valid non-placeholder hardware fingerprint (>= 8 chars) is required',
      };
    }

    const compValidation = validateHardwareComponents(input.components);
    if (!compValidation.ok) {
      return {
        valid: false,
        code: 'MALFORMED_REQUEST',
        message: compValidation.message,
      };
    }

    const hwQuotaValidation = validateHardwareResourceQuotas(input);
    if (!hwQuotaValidation.ok) {
      return {
        valid: false,
        code: 'MALFORMED_REQUEST',
        message: hwQuotaValidation.message,
      };
    }

    const nowMs = input.nowMs ?? Date.now();
    const now = nowIso(nowMs);
    const trimmedFingerprint = input.fingerprint.trim();
    const fingerprintHash = this.hashFingerprint(trimmedFingerprint);
    const incomingComponents = compValidation.normalized.map((c) => ({
      componentType: c.type,
      componentHash: this.hashComponent(c.type, c.value),
    }));

    let licenseEpochToSync: number | undefined;
    let licenseProductId: string | undefined;
    const outcome = runImmediateTransaction(this.db, (): ActivateMachineResult => {
      const license = this.licenses.getById(input.licenseId);
      if (!license) {
        return { valid: false, code: 'NOT_FOUND', message: 'License not found' };
      }
      const product = this.products.getById(license.productId);
      const policy = this.policies.getById(license.policyId);
      if (!product || !policy) {
        return { valid: false, code: 'NOT_FOUND', message: 'Product or policy not found' };
      }

      if (product.killSwitchEnabled) {
        return {
          valid: false,
          code: 'KILL_SWITCH_ACTIVE',
          message: product.killSwitchMessage ?? 'Product kill switch is active',
        };
      }

      const actUserIds: string[] = [];
      if (license.userId) actUserIds.push(license.userId);
      if (input.userId && input.userId !== license.userId) actUserIds.push(input.userId);
      const actUserRows: Array<{
        id: string;
        username: string;
        email: string;
        status: string;
        ban_reason: string | null;
      }> = [];
      for (const uid of actUserIds) {
        const uRow = this.db
          .prepare('SELECT id, username, email, status, ban_reason FROM users WHERE id = ?')
          .get(uid) as
          | { id: string; username: string; email: string; status: string; ban_reason: string | null }
          | undefined;
        if (uRow) actUserRows.push(uRow);
      }

      const primaryActUser = actUserRows[0];
      const componentHashCandidates: string[] = [];
      for (let i = 0; i < incomingComponents.length; i++) {
        componentHashCandidates.push(incomingComponents[i].componentHash);
        componentHashCandidates.push(compValidation.normalized[i].value);
      }
      const bl = this.blacklists.check({
        productId: product.id,
        ip: input.clientIp,
        hwids: [fingerprintHash, trimmedFingerprint],
        componentHashes: componentHashCandidates,
        userId: primaryActUser?.id ?? (actUserIds[0] ?? null),
        username: primaryActUser?.username ?? null,
        emailHash: primaryActUser ? sha256Hex(primaryActUser.email.toLowerCase()) : null,
        keyPrefix: license.keyPrefix,
        nowMs,
      });
      if (bl.blocked) {
        return {
          valid: false,
          code: 'BLACKLISTED',
          message: bl.reason ?? 'Activation blocked by blacklist',
        };
      }
      for (let i = 1; i < actUserRows.length; i++) {
        const extraUser = actUserRows[i];
        const extraBl = this.blacklists.check({
          productId: product.id,
          userId: extraUser.id,
          username: extraUser.username,
          emailHash: sha256Hex(extraUser.email.toLowerCase()),
          nowMs,
        });
        if (extraBl.blocked) {
          return {
            valid: false,
            code: 'BLACKLISTED',
            message: extraBl.reason ?? 'Activation blocked by blacklist',
          };
        }
      }

      if (license.status === 'banned') return { valid: false, code: 'BANNED', message: 'License is banned' };
      const bannedUser = actUserRows.find((u) => u.status === 'banned');
      if (bannedUser) {
        return {
          valid: false,
          code: 'BANNED',
          message: bannedUser.ban_reason ?? 'License owner account is banned',
        };
      }
      if (license.status === 'revoked') return { valid: false, code: 'REVOKED', message: 'License is revoked' };
      if (license.status === 'suspended') return { valid: false, code: 'SUSPENDED', message: 'License is suspended' };
      const suspendedUser = actUserRows.find((u) => u.status === 'suspended');
      if (suspendedUser) {
        return { valid: false, code: 'SUSPENDED', message: 'License owner account is suspended' };
      }
      if (license.status === 'frozen') return { valid: false, code: 'FROZEN', message: 'License is frozen' };
      if (license.startsAt && parseIsoMs(license.startsAt) > nowMs) {
        return {
          valid: false,
          code: 'EXPIRED',
          message: 'License validity window has not started yet',
        };
      }
      if (
        license.status === 'expired' ||
        (license.expiresAt !== null &&
          parseIsoMs(license.expiresAt) + policy.gracePeriodSeconds * 1000 <= nowMs)
      ) {
        return { valid: false, code: 'EXPIRED', message: 'License has expired' };
      }

      if (policy.blockVms && input.isVm) {
        return {
          valid: false,
          code: 'VM_NOT_ALLOWED',
          message: 'Virtual machines are disallowed by this policy',
        };
      }

      // Inline reap expired leases & stranded active machines for this license
      const reapMutated = this.reapDeadLeasesForLicenseInTx(
        license.id,
        policy.cullStrategy,
        nowMs,
        now,
      );
      if (reapMutated) {
        licenseEpochToSync = this.epochs.bumpInTx(`license:${license.id}`, nowMs);
        licenseProductId = product.id;
      }

      const baseMaxMachines = license.maxMachinesOverride ?? policy.maxMachines;
      const effectiveMaxMachines = computeEffectiveMaxSeats(
        baseMaxMachines,
        policy.overageStrategy,
      );

      // Search existing machines on this license
      const existingMatch = this.findMatchingMachine(
        license.id,
        policy.hwidMatchingStrategy,
        fingerprintHash,
        incomingComponents,
      );

      let machine: MachineRecord;
      let driftDetected = false;
      let overage = false;

      if (existingMatch && existingMatch.machine.status === 'revoked') {
        return {
          valid: false,
          code: 'REVOKED',
          message: 'This machine has been revoked for this license',
        };
      }

      if (existingMatch && existingMatch.machine.status === 'active') {
        // Active machine already holds a seat
        if (!conditionsMatch(existingMatch.machine.conditions, input.conditions)) {
          return {
            valid: false,
            code: 'CONDITION_MISMATCH',
            message: 'Activation conditions do not match registered machine',
          };
        }

        driftDetected = existingMatch.match.driftDetected;
        machine = existingMatch.machine;

        const touchActiveMachine = (): void => {
          this.db
            .prepare(
              `UPDATE machines
               SET last_seen_at = ?, last_heartbeat_at = ?, ip_address = COALESCE(?, ip_address),
                   meta_json = COALESCE(?, meta_json)
               WHERE id = ?`,
            )
            .run(
              now,
              now,
              input.clientIp ?? null,
              input.meta ? JSON.stringify(input.meta) : null,
              machine.id,
            );
        };

        if (policy.leasingStrategy === 'PER_INSTANCE') {
          // Check idempotent instanceId first
          if (input.instanceId) {
            const existingLease = this.db
              .prepare(
                `SELECT * FROM leases
                 WHERE license_id = ? AND machine_id = ? AND instance_id = ? AND status = 'active'
                 LIMIT 1`,
              )
              .get(license.id, machine.id, input.instanceId) as LeaseRow | undefined;

            if (existingLease) {
              touchActiveMachine();
              this.revokeSupersededDeadLeasesInTx(
                machine.id,
                policy.leasingStrategy,
                input.instanceId,
                now,
              );
              const rawToken = randomBase64Url(32);
              const tokenHash = this.hashLeaseToken(rawToken);
              const expiresAt = addSecondsIso(nowMs, policy.leaseTtlSeconds);
              this.db
                .prepare(
                  `UPDATE leases
                   SET token_hash = ?, expires_at = ?, last_heartbeat_at = ?, client_ip = COALESCE(?, client_ip)
                   WHERE id = ?`,
                )
                .run(tokenHash, expiresAt, now, input.clientIp ?? null, existingLease.id);

              const refreshedLease = mapLeaseRow(
                this.db.prepare('SELECT * FROM leases WHERE id = ?').get(existingLease.id) as LeaseRow,
              );
              const entitlements = this.licenses.getEffectiveEntitlements(license.id, policy.id, nowMs);
              const variables = this.variables.resolveForLease({
                productId: product.id,
                policyId: policy.id,
                licenseId: license.id,
                userId: input.userId ?? license.userId,
                activeEntitlementSlugs: entitlements.filter((e) => e.active).map((e) => e.slug),
              });
              return {
                valid: true,
                code: 'VALID',
                message: 'Instance lease refreshed',
                leaseToken: rawToken,
                lease: refreshedLease,
                machine: mapMachineRow(
                  this.db.prepare('SELECT * FROM machines WHERE id = ?').get(machine.id) as MachineRow,
                ),
                overage: false,
                driftDetected,
                entitlements,
                variables,
                epoch: this.epochs.get(`license:${license.id}`),
              };
            }
          }

          // New process/instance: check max_processes cap
          const maxProcs = policy.maxProcesses ?? effectiveMaxMachines;
          if (maxProcs !== null) {
            const occupyingLeasesCnt = this.countOccupyingProcessLeasesInTx({
              licenseId: license.id,
              cullStrategy: policy.cullStrategy,
              excludeSupersededDead: {
                machineId: machine.id,
                leasingStrategy: 'PER_INSTANCE',
                instanceId: input.instanceId,
              },
            });
            if (occupyingLeasesCnt >= maxProcs) {
              return {
                valid: false,
                code: 'TOO_MANY_PROCESSES',
                message: `Maximum concurrent processes (${maxProcs}) reached`,
              };
            }
          }
          touchActiveMachine();
          this.revokeSupersededDeadLeasesInTx(
            machine.id,
            policy.leasingStrategy,
            input.instanceId,
            now,
          );
        } else {
          // PER_MACHINE idempotent re-activation: refresh existing active lease or issue fresh one without consuming extra seat
          const existingLease = this.db
            .prepare(
              `SELECT * FROM leases
               WHERE license_id = ? AND machine_id = ? AND status = 'active'
               ORDER BY issued_at DESC LIMIT 1`,
            )
            .get(license.id, machine.id) as LeaseRow | undefined;

          if (!existingLease && policy.maxProcesses !== null) {
            const occupyingLeasesCnt = this.countOccupyingProcessLeasesInTx({
              licenseId: license.id,
              cullStrategy: policy.cullStrategy,
              excludeSupersededDead: {
                machineId: machine.id,
                leasingStrategy: 'PER_MACHINE',
              },
            });
            if (occupyingLeasesCnt >= policy.maxProcesses) {
              return {
                valid: false,
                code: 'TOO_MANY_PROCESSES',
                message: `Maximum concurrent processes (${policy.maxProcesses}) reached`,
              };
            }
          }

          touchActiveMachine();
          this.revokeSupersededDeadLeasesInTx(
            machine.id,
            policy.leasingStrategy,
            input.instanceId,
            now,
          );

          const rawToken = randomBase64Url(32);
          const tokenHash = this.hashLeaseToken(rawToken);
          const expiresAt = addSecondsIso(nowMs, policy.leaseTtlSeconds);
          const currentEpoch = this.epochs.get(`license:${license.id}`);

          let leaseRow: LeaseRow;
          if (existingLease) {
            this.db
              .prepare(
                `UPDATE leases
                 SET token_hash = ?, expires_at = ?, last_heartbeat_at = ?,
                     client_ip = COALESCE(?, client_ip), client_version = COALESCE(?, client_version),
                     epoch_at_issue = ?
                 WHERE id = ?`,
              )
              .run(
                tokenHash,
                expiresAt,
                now,
                input.clientIp ?? null,
                input.clientVersion ?? null,
                currentEpoch,
                existingLease.id,
              );
            leaseRow = this.db
              .prepare('SELECT * FROM leases WHERE id = ?')
              .get(existingLease.id) as LeaseRow;
          } else {
            const leaseId = crypto.randomUUID();
            this.db
              .prepare(
                `INSERT INTO leases (
                  id, token_hash, license_id, machine_id, product_id, user_id, instance_id,
                  session_type, client_ip, client_version, last_seq, epoch_at_issue,
                  is_borrowed, status, issued_at, expires_at, last_heartbeat_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, 'active', ?, ?, ?)`,
              )
              .run(
                leaseId,
                tokenHash,
                license.id,
                machine.id,
                product.id,
                input.userId ?? license.userId,
                input.instanceId ?? null,
                input.sessionType ?? 'client_http',
                input.clientIp ?? null,
                input.clientVersion ?? null,
                currentEpoch,
                now,
                expiresAt,
                now,
              );
            leaseRow = this.db
              .prepare('SELECT * FROM leases WHERE id = ?')
              .get(leaseId) as LeaseRow;
          }

          const entitlements = this.licenses.getEffectiveEntitlements(license.id, policy.id, nowMs);
          const variables = this.variables.resolveForLease({
            productId: product.id,
            policyId: policy.id,
            licenseId: license.id,
            userId: input.userId ?? license.userId,
            activeEntitlementSlugs: entitlements.filter((e) => e.active).map((e) => e.slug),
          });

          return {
            valid: true,
            code: 'VALID',
            message: 'Machine already active; lease refreshed',
            leaseToken: rawToken,
            lease: mapLeaseRow(leaseRow),
            machine: mapMachineRow(
              this.db.prepare('SELECT * FROM machines WHERE id = ?').get(machine.id) as MachineRow,
            ),
            overage: false,
            driftDetected,
            entitlements,
            variables,
            epoch: currentEpoch,
          };
        }
      } else {
        // New machine OR re-activating a dead/deactivated machine -> enforce uniqueness, seats & HW quotas
        const uniqueness = this.checkHardwareUniqueness({
          strategy: policy.hwidUniquenessStrategy,
          licenseId: license.id,
          policyId: policy.id,
          productId: product.id,
          fingerprintHash,
          componentHashes: incomingComponents,
        });
        if (!uniqueness.allowed) {
          return {
            valid: false,
            code: 'TRIAL_ALREADY_USED',
            message: 'Hardware fingerprint has already been used under this uniqueness scope',
          };
        }

        // Count active machines (and dead machines kept under KEEP_DEAD)
        const occupyingStatuses =
          policy.cullStrategy === 'KEEP_DEAD' ? "('active', 'dead')" : "('active')";
        const activeRows = this.db
          .prepare(
            `SELECT id, cores, memory_bytes, disk_bytes FROM machines
             WHERE license_id = ? AND status IN ${occupyingStatuses}`,
          )
          .all(license.id) as Array<{
          id: string;
          cores: number | null;
          memory_bytes: number | null;
          disk_bytes: number | null;
        }>;

        // Exclude existing machine itself if it is currently 'dead' and being reactivated
        const otherOccupying = existingMatch
          ? activeRows.filter((r) => r.id !== existingMatch.machine.id)
          : activeRows;

        if (effectiveMaxMachines !== null && otherOccupying.length >= effectiveMaxMachines) {
          return {
            valid: false,
            code: 'TOO_MANY_MACHINES',
            message: `Maximum machine limit (${effectiveMaxMachines}) reached`,
          };
        }
        if (baseMaxMachines !== null && otherOccupying.length >= baseMaxMachines) {
          overage = true;
        }

        // Enforce stored conditions on dead/deactivated machine re-activation (never overwrite!)
        if (
          existingMatch &&
          existingMatch.machine.conditions &&
          Object.keys(existingMatch.machine.conditions).length > 0 &&
          !conditionsMatch(existingMatch.machine.conditions, input.conditions)
        ) {
          return {
            valid: false,
            code: 'CONDITION_MISMATCH',
            message: 'Activation conditions do not match registered machine',
          };
        }

        // Aggregate hardware quotas (account for SQL COALESCE restoring stored values when input omits them)
        const effectiveCores = input.cores ?? existingMatch?.machine.cores ?? 0;
        const totalCores =
          otherOccupying.reduce((acc, r) => acc + (r.cores ?? 0), 0) + effectiveCores;
        if (policy.maxCores !== null && totalCores > policy.maxCores) {
          return {
            valid: false,
            code: 'TOO_MANY_CORES',
            message: `Aggregate CPU cores (${totalCores}) exceeds policy limit (${policy.maxCores})`,
          };
        }
        const effectiveMemoryBytes = input.memoryBytes ?? existingMatch?.machine.memoryBytes ?? 0;
        const totalMem =
          otherOccupying.reduce((acc, r) => acc + (r.memory_bytes ?? 0), 0) +
          effectiveMemoryBytes;
        if (policy.maxMemoryBytes !== null && totalMem > policy.maxMemoryBytes) {
          return {
            valid: false,
            code: 'TOO_MUCH_MEMORY',
            message: `Aggregate memory (${totalMem}) exceeds policy limit (${policy.maxMemoryBytes})`,
          };
        }
        const effectiveDiskBytes = input.diskBytes ?? existingMatch?.machine.diskBytes ?? 0;
        const totalDisk =
          otherOccupying.reduce((acc, r) => acc + (r.disk_bytes ?? 0), 0) +
          effectiveDiskBytes;
        if (policy.maxDiskBytes !== null && totalDisk > policy.maxDiskBytes) {
          return {
            valid: false,
            code: 'TOO_MUCH_DISK',
            message: `Aggregate disk (${totalDisk}) exceeds policy limit (${policy.maxDiskBytes})`,
          };
        }

        const maxProcs =
          policy.leasingStrategy === 'PER_INSTANCE'
            ? (policy.maxProcesses ?? effectiveMaxMachines)
            : policy.maxProcesses;
        if (maxProcs !== null) {
          const occupyingLeasesCnt = this.countOccupyingProcessLeasesInTx({
            licenseId: license.id,
            cullStrategy: policy.cullStrategy,
            excludeSupersededDead: existingMatch
              ? {
                  machineId: existingMatch.machine.id,
                  leasingStrategy: policy.leasingStrategy,
                  instanceId: input.instanceId,
                }
              : undefined,
          });
          if (occupyingLeasesCnt >= maxProcs) {
            return {
              valid: false,
              code: 'TOO_MANY_PROCESSES',
              message: `Maximum concurrent processes (${maxProcs}) reached`,
            };
          }
        }

        if (existingMatch) {
          // Restore deactivated/dead machine while preserving any stored enforced conditions_json
          const hasStoredConditions =
            existingMatch.machine.conditions !== null &&
            Object.keys(existingMatch.machine.conditions).length > 0;
          driftDetected = existingMatch.match.driftDetected;
          this.db
            .prepare(
              `UPDATE machines
               SET status = 'active', name = COALESCE(?, name), platform = COALESCE(?, platform),
                   os_info = COALESCE(?, os_info), ip_address = COALESCE(?, ip_address),
                   cores = COALESCE(?, cores), memory_bytes = COALESCE(?, memory_bytes),
                   disk_bytes = COALESCE(?, disk_bytes), is_vm = ?,
                   conditions_json = CASE
                     WHEN conditions_json IS NOT NULL AND conditions_json != '{}' THEN conditions_json
                     ELSE COALESCE(?, conditions_json)
                   END,
                   meta_json = COALESCE(?, meta_json),
                   last_heartbeat_at = ?, heartbeat_dead_at = NULL,
                   last_seen_at = ?, deactivated_at = NULL
               WHERE id = ?`,
            )
            .run(
              input.machineName ?? null,
              input.platform ?? null,
              input.osInfo ?? null,
              input.clientIp ?? null,
              input.cores ?? null,
              input.memoryBytes ?? null,
              input.diskBytes ?? null,
              input.isVm ? 1 : 0,
              hasStoredConditions
                ? null
                : input.conditions
                  ? JSON.stringify(input.conditions)
                  : null,
              input.meta ? JSON.stringify(input.meta) : null,
              now,
              now,
              existingMatch.machine.id,
            );
          if (incomingComponents.length > 0) {
            const compStmt = this.db.prepare(
              `INSERT INTO machine_components (
                id, machine_id, license_id, product_id, policy_id,
                component_type, component_hash, created_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT(machine_id, component_type) DO UPDATE SET
                component_hash = excluded.component_hash,
                created_at = excluded.created_at`,
            );
            for (const comp of incomingComponents) {
              compStmt.run(
                crypto.randomUUID(),
                existingMatch.machine.id,
                license.id,
                product.id,
                policy.id,
                comp.componentType,
                comp.componentHash,
                now,
              );
            }
          }
          machine = mapMachineRow(
            this.db
              .prepare('SELECT * FROM machines WHERE id = ?')
              .get(existingMatch.machine.id) as MachineRow,
          );
          this.revokeSupersededDeadLeasesInTx(
            existingMatch.machine.id,
            policy.leasingStrategy,
            input.instanceId,
            now,
          );
        } else {
          // Insert brand-new machine + components
          const machineId = crypto.randomUUID();
          this.db
            .prepare(
              `INSERT INTO machines (
                id, license_id, product_id, policy_id, fingerprint_hash,
                name, platform, os_info, ip_address, cores, memory_bytes, disk_bytes,
                is_vm, conditions_json, meta_json, status,
                last_heartbeat_at, activated_at, last_seen_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)`,
            )
            .run(
              machineId,
              license.id,
              product.id,
              policy.id,
              fingerprintHash,
              input.machineName ?? null,
              input.platform ?? null,
              input.osInfo ?? null,
              input.clientIp ?? null,
              input.cores ?? null,
              input.memoryBytes ?? null,
              input.diskBytes ?? null,
              input.isVm ? 1 : 0,
              input.conditions ? JSON.stringify(input.conditions) : null,
              input.meta ? JSON.stringify(input.meta) : null,
              now,
              now,
              now,
            );

          if (incomingComponents.length > 0) {
            const compStmt = this.db.prepare(
              `INSERT INTO machine_components (
                id, machine_id, license_id, product_id, policy_id,
                component_type, component_hash, created_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT(machine_id, component_type) DO UPDATE SET
                component_hash = excluded.component_hash,
                created_at = excluded.created_at`,
            );
            for (const comp of incomingComponents) {
              compStmt.run(
                crypto.randomUUID(),
                machineId,
                license.id,
                product.id,
                policy.id,
                comp.componentType,
                comp.componentHash,
                now,
              );
            }
          }

          machine = mapMachineRow(
            this.db.prepare('SELECT * FROM machines WHERE id = ?').get(machineId) as MachineRow,
          );
        }
      }

      // Apply lazy expiration for FROM_FIRST_ACTIVATION / transition inactive -> active inside this tx
      const lazyOutcome = this.licenses.applyLazyExpiryInTx(
        license.id,
        'FROM_FIRST_ACTIVATION',
        nowMs,
      );
      if (lazyOutcome.mutated && lazyOutcome.epoch !== undefined) {
        licenseEpochToSync = lazyOutcome.epoch;
        licenseProductId = product.id;
      }

      const rawToken = randomBase64Url(32);
      const tokenHash = this.hashLeaseToken(rawToken);
      const leaseId = crypto.randomUUID();
      const expiresAt = addSecondsIso(nowMs, policy.leaseTtlSeconds);
      const currentEpoch =
        lazyOutcome.epoch ?? licenseEpochToSync ?? this.epochs.get(`license:${license.id}`);

      this.db
        .prepare(
          `INSERT INTO leases (
            id, token_hash, license_id, machine_id, product_id, user_id, instance_id,
            session_type, client_ip, client_version, last_seq, epoch_at_issue,
            is_borrowed, status, issued_at, expires_at, last_heartbeat_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, 'active', ?, ?, ?)`,
        )
        .run(
          leaseId,
          tokenHash,
          license.id,
          machine.id,
          product.id,
          input.userId ?? license.userId,
          input.instanceId ?? null,
          input.sessionType ?? 'client_http',
          input.clientIp ?? null,
          input.clientVersion ?? null,
          currentEpoch,
          now,
          expiresAt,
          now,
        );

      const lease = mapLeaseRow(
        this.db.prepare('SELECT * FROM leases WHERE id = ?').get(leaseId) as LeaseRow,
      );
      const entitlements = this.licenses.getEffectiveEntitlements(license.id, policy.id, nowMs);
      const variables = this.variables.resolveForLease({
        productId: product.id,
        policyId: policy.id,
        licenseId: license.id,
        userId: input.userId ?? license.userId,
        activeEntitlementSlugs: entitlements.filter((e) => e.active).map((e) => e.slug),
      });

      return {
        valid: true,
        code: 'VALID',
        message: 'License activated',
        leaseToken: rawToken,
        lease,
        machine,
        overage,
        driftDetected,
        entitlements,
        variables,
        epoch: currentEpoch,
      };
    });

    if (licenseEpochToSync !== undefined) {
      this.epochs.syncCache(`license:${input.licenseId}`, licenseEpochToSync);
      this.hotCache.invalidateLicense(input.licenseId);
      if (outcome.machine?.productId ?? licenseProductId) {
        this.bus?.emit({
          type: 'LICENSE_UPDATED',
          licenseId: input.licenseId,
          productId: outcome.machine?.productId ?? licenseProductId!,
          epoch: licenseEpochToSync,
          at: now,
        });
      }
    }

    if (outcome.valid && outcome.machine && outcome.lease) {
      if (licenseEpochToSync === undefined) {
        this.hotCache.invalidateLicense(input.licenseId);
      }
      this.auditLogs?.append({
        actorType: 'client',
        actorId: outcome.machine.id,
        action: 'machine.activated',
        resourceType: 'machine',
        resourceId: outcome.machine.id,
        productId: outcome.machine.productId,
        severity: 'low',
        clientIp: input.clientIp ?? null,
        metadata: {
          licenseId: input.licenseId,
          leaseId: outcome.lease.id,
          sessionType: input.sessionType ?? 'client_http',
        },
      });
      if (outcome.driftDetected) {
        this.auditLogs?.append({
          actorType: 'client',
          actorId: outcome.machine.id,
          action: 'machine.hwid_drift_detected',
          resourceType: 'machine',
          resourceId: outcome.machine.id,
          productId: outcome.machine.productId,
          severity: 'medium',
          clientIp: input.clientIp ?? null,
          metadata: { licenseId: input.licenseId },
        });
      }
      this.webhooks?.enqueueEvent(
        'machine.activated',
        {
          licenseId: input.licenseId,
          machineId: outcome.machine.id,
          leaseId: outcome.lease.id,
          overage: Boolean(outcome.overage),
        },
        outcome.machine.productId,
        nowMs,
      );
    }

    return outcome;
  }

  /**
   * Heartbeat renewal & optional token rotation with live security re-checks and
   * resurrection window enforcement (`NO_REVIVE`, `1..15_MINUTE_REVIVE`, `ALWAYS_REVIVE`).
   */
  heartbeat(input: HeartbeatInput): HeartbeatResult {
    const nowMs = input.nowMs ?? Date.now();
    const now = nowIso(nowMs);
    const tokenHash = this.hashLeaseToken(input.leaseToken);

    let mutatedLicense: { licenseId: string; productId: string; epoch: number } | undefined;

    const outcome = runImmediateTransaction(this.db, (): HeartbeatResult => {
      const leaseRow = this.db
        .prepare('SELECT * FROM leases WHERE token_hash = ?')
        .get(tokenHash) as LeaseRow | undefined;

      if (!leaseRow) {
        return { valid: false, code: 'HEARTBEAT_NOT_STARTED', message: 'Unknown lease token' };
      }
      if (leaseRow.status === 'revoked' || leaseRow.status === 'released') {
        return {
          valid: false,
          code: 'REVOKED',
          message: leaseRow.revoke_reason ?? 'Lease has been revoked or released',
        };
      }

      const license = this.licenses.getById(leaseRow.license_id);
      if (!license) return { valid: false, code: 'NOT_FOUND', message: 'License not found' };
      const product = this.products.getById(license.productId);
      const policy = this.policies.getById(license.policyId);
      if (!product || !policy) {
        return { valid: false, code: 'NOT_FOUND', message: 'Product or policy not found' };
      }

      // Live security re-checks on every heartbeat (fixes legacy S9)
      if (product.killSwitchEnabled) {
        return {
          valid: false,
          code: 'KILL_SWITCH_ACTIVE',
          message: product.killSwitchMessage ?? 'Product kill switch is active',
        };
      }
      if (license.status === 'banned') return { valid: false, code: 'BANNED', message: 'License is banned' };
      if (license.status === 'revoked') return { valid: false, code: 'REVOKED', message: 'License is revoked' };
      if (license.status === 'suspended') return { valid: false, code: 'SUSPENDED', message: 'License is suspended' };
      if (license.status === 'frozen') return { valid: false, code: 'FROZEN', message: 'License is frozen' };
      if (license.startsAt && parseIsoMs(license.startsAt) > nowMs) {
        return {
          valid: false,
          code: 'EXPIRED',
          message: 'License validity window has not started yet',
        };
      }
      if (
        license.status === 'expired' ||
        (license.expiresAt !== null &&
          parseIsoMs(license.expiresAt) + policy.gracePeriodSeconds * 1000 <= nowMs)
      ) {
        return { valid: false, code: 'EXPIRED', message: 'License has expired' };
      }

      // Check BOTH authoritative current license owner AND lease user (if distinct after transfer)
      const hbUserIds: string[] = [];
      if (license.userId) hbUserIds.push(license.userId);
      if (leaseRow.user_id && leaseRow.user_id !== license.userId) {
        hbUserIds.push(leaseRow.user_id);
      }
      const hbUserRows: Array<{
        id: string;
        username: string;
        email: string;
        status: string;
        ban_reason: string | null;
      }> = [];
      for (const uid of hbUserIds) {
        const uRow = this.db
          .prepare('SELECT id, username, email, status, ban_reason FROM users WHERE id = ?')
          .get(uid) as
          | { id: string; username: string; email: string; status: string; ban_reason: string | null }
          | undefined;
        if (uRow) {
          if (uRow.status !== 'active') {
            return {
              valid: false,
              code: uRow.status === 'suspended' ? 'SUSPENDED' : 'BANNED',
              message: uRow.ban_reason ?? 'User account is not active',
            };
          }
          hbUserRows.push(uRow);
        }
      }

      let machineFpHash: string | null = null;
      let machineCompHashes: string[] = [];
      if (leaseRow.machine_id) {
        const mRow = this.db
          .prepare('SELECT status, fingerprint_hash FROM machines WHERE id = ?')
          .get(leaseRow.machine_id) as
          | { status: MachineStatus; fingerprint_hash: string }
          | undefined;
        if (mRow && mRow.status === 'revoked') {
          return { valid: false, code: 'REVOKED', message: 'Machine has been revoked' };
        }
        if (mRow) {
          machineFpHash = mRow.fingerprint_hash;
          machineCompHashes = this.getMachineComponents(leaseRow.machine_id).map(
            (c) => c.componentHash,
          );
        }
      }

      const primaryHbUser = hbUserRows[0];
      const bl = this.blacklists.check({
        productId: product.id,
        ip: input.clientIp ?? leaseRow.client_ip,
        hwid: machineFpHash,
        componentHashes: machineCompHashes,
        userId: primaryHbUser?.id ?? (hbUserIds[0] ?? null),
        username: primaryHbUser?.username ?? null,
        emailHash: primaryHbUser ? sha256Hex(primaryHbUser.email.toLowerCase()) : null,
        keyPrefix: license.keyPrefix,
        nowMs,
      });
      if (bl.blocked) {
        return { valid: false, code: 'BLACKLISTED', message: bl.reason ?? 'Blacklisted' };
      }
      for (let i = 1; i < hbUserRows.length; i++) {
        const extraUser = hbUserRows[i];
        const extraBl = this.blacklists.check({
          productId: product.id,
          userId: extraUser.id,
          username: extraUser.username,
          emailHash: sha256Hex(extraUser.email.toLowerCase()),
          nowMs,
        });
        if (extraBl.blocked) {
          return { valid: false, code: 'BLACKLISTED', message: extraBl.reason ?? 'Blacklisted' };
        }
      }

      let resurrected = false;
      const expiresAtMs = parseIsoMs(leaseRow.expires_at);
      const isExpiredNow = expiresAtMs <= nowMs;
      if (leaseRow.status === 'dead' || leaseRow.status === 'expired' || isExpiredNow) {
        const deadSinceMs = leaseRow.dead_at
          ? Math.min(parseIsoMs(leaseRow.dead_at), expiresAtMs)
          : expiresAtMs;
        const reviveWindowMs = getResurrectionWindowMs(policy.resurrectionStrategy);
        const withinWindow =
          reviveWindowMs === Number.POSITIVE_INFINITY ||
          (reviveWindowMs > 0 && nowMs - deadSinceMs <= reviveWindowMs);

        if (!withinWindow) {
          const deadAtIso = toIsoUtc(Math.min(expiresAtMs, nowMs));
          let didMutate = false;

          if (
            leaseRow.status === 'active' ||
            leaseRow.status === 'expired' ||
            !leaseRow.dead_at ||
            parseIsoMs(leaseRow.dead_at) > expiresAtMs
          ) {
            this.db
              .prepare("UPDATE leases SET status = 'dead', dead_at = ? WHERE id = ?")
              .run(deadAtIso, leaseRow.id);
            didMutate = true;
          }

          if (leaseRow.machine_id) {
            const remainingActive = (
              this.db
                .prepare("SELECT COUNT(*) AS cnt FROM leases WHERE machine_id = ? AND status = 'active'")
                .get(leaseRow.machine_id) as { cnt: number }
            ).cnt;
            if (remainingActive === 0) {
              if (policy.cullStrategy === 'DEACTIVATE_DEAD') {
                const mUpd = this.db
                  .prepare(
                    `UPDATE machines SET status = 'deactivated', deactivated_at = ?, heartbeat_dead_at = ?
                     WHERE id = ? AND status = 'active'`,
                  )
                  .run(now, now, leaseRow.machine_id);
                if (mUpd.changes > 0) didMutate = true;
              } else {
                const mUpd = this.db
                  .prepare(
                    `UPDATE machines SET status = 'dead', heartbeat_dead_at = ?
                     WHERE id = ? AND status = 'active'`,
                  )
                  .run(now, leaseRow.machine_id);
                if (mUpd.changes > 0) didMutate = true;
              }
            }
          }

          if (didMutate) {
            const epoch = this.epochs.bumpInTx(`license:${license.id}`, nowMs);
            mutatedLicense = { licenseId: license.id, productId: product.id, epoch };
          }

          return {
            valid: false,
            code: 'HEARTBEAT_DEAD',
            message: 'Lease expired beyond resurrection window',
          };
        }

        const effMax = computeEffectiveMaxSeats(
          license.maxMachinesOverride ?? policy.maxMachines,
          policy.overageStrategy,
        );
        const maxProcs =
          policy.leasingStrategy === 'PER_INSTANCE'
            ? (policy.maxProcesses ?? effMax)
            : policy.maxProcesses;

        // Verify machine seat & aggregate hardware quotas BEFORE reviving a dead/deactivated machine
        if (leaseRow.machine_id) {
          const mRow = this.db
            .prepare('SELECT status, cores, memory_bytes, disk_bytes FROM machines WHERE id = ?')
            .get(leaseRow.machine_id) as
            | {
                status: MachineStatus;
                cores: number | null;
                memory_bytes: number | null;
                disk_bytes: number | null;
              }
            | undefined;
          if (!mRow || mRow.status === 'revoked') {
            return { valid: false, code: 'REVOKED', message: 'Machine revoked' };
          }
          if (mRow.status === 'deactivated' || mRow.status === 'dead') {
            const occupyingStatuses =
              policy.cullStrategy === 'KEEP_DEAD' ? "('active', 'dead')" : "('active')";
            const otherOccupying = this.db
              .prepare(
                `SELECT cores, memory_bytes, disk_bytes FROM machines
                 WHERE license_id = ? AND status IN ${occupyingStatuses} AND id != ?`,
              )
              .all(license.id, leaseRow.machine_id) as Array<{
              cores: number | null;
              memory_bytes: number | null;
              disk_bytes: number | null;
            }>;

            if (effMax !== null && otherOccupying.length >= effMax) {
              return {
                valid: false,
                code: 'TOO_MANY_MACHINES',
                message: 'No free seat available to resurrect lease',
              };
            }

            if (maxProcs !== null) {
              const otherOccupyingLeases = this.countOccupyingProcessLeasesInTx({
                licenseId: license.id,
                cullStrategy: policy.cullStrategy,
                excludeLeaseId: leaseRow.id,
              });
              if (otherOccupyingLeases >= maxProcs) {
                return {
                  valid: false,
                  code: 'TOO_MANY_PROCESSES',
                  message: `Maximum concurrent processes (${maxProcs}) reached`,
                };
              }
            }

            const totalCores =
              otherOccupying.reduce((acc, r) => acc + (r.cores ?? 0), 0) + (mRow.cores ?? 0);
            if (policy.maxCores !== null && totalCores > policy.maxCores) {
              return {
                valid: false,
                code: 'TOO_MANY_CORES',
                message: `Aggregate CPU cores (${totalCores}) exceeds policy limit (${policy.maxCores})`,
              };
            }
            const totalMem =
              otherOccupying.reduce((acc, r) => acc + (r.memory_bytes ?? 0), 0) +
              (mRow.memory_bytes ?? 0);
            if (policy.maxMemoryBytes !== null && totalMem > policy.maxMemoryBytes) {
              return {
                valid: false,
                code: 'TOO_MUCH_MEMORY',
                message: `Aggregate memory (${totalMem}) exceeds policy limit (${policy.maxMemoryBytes})`,
              };
            }
            const totalDisk =
              otherOccupying.reduce((acc, r) => acc + (r.disk_bytes ?? 0), 0) +
              (mRow.disk_bytes ?? 0);
            if (policy.maxDiskBytes !== null && totalDisk > policy.maxDiskBytes) {
              return {
                valid: false,
                code: 'TOO_MUCH_DISK',
                message: `Aggregate disk (${totalDisk}) exceeds policy limit (${policy.maxDiskBytes})`,
              };
            }
          } else if (maxProcs !== null) {
            const otherOccupyingLeases = this.countOccupyingProcessLeasesInTx({
              licenseId: license.id,
              cullStrategy: policy.cullStrategy,
              excludeLeaseId: leaseRow.id,
            });
            if (otherOccupyingLeases >= maxProcs) {
              return {
                valid: false,
                code: 'TOO_MANY_PROCESSES',
                message: `Maximum concurrent processes (${maxProcs}) reached`,
              };
            }
          }

          this.db
            .prepare(
              `UPDATE machines
               SET status = 'active', last_heartbeat_at = ?, heartbeat_dead_at = NULL,
                   last_seen_at = ?, deactivated_at = NULL
               WHERE id = ?`,
            )
            .run(now, now, leaseRow.machine_id);
        } else if (maxProcs !== null) {
          const otherOccupyingLeases = this.countOccupyingProcessLeasesInTx({
            licenseId: license.id,
            cullStrategy: policy.cullStrategy,
            excludeLeaseId: leaseRow.id,
          });
          if (otherOccupyingLeases >= maxProcs) {
            return {
              valid: false,
              code: 'TOO_MANY_PROCESSES',
              message: `Maximum concurrent processes (${maxProcs}) reached`,
            };
          }
        }
        resurrected = true;
      }

      const nextExpiresAt = addSecondsIso(nowMs, policy.leaseTtlSeconds);
      let returnedToken = input.leaseToken;
      let nextTokenHash = leaseRow.token_hash;
      if (input.rotateToken) {
        returnedToken = randomBase64Url(32);
        nextTokenHash = this.hashLeaseToken(returnedToken);
      }

      const currentEpoch = this.epochs.get(`license:${license.id}`);
      const nextSeq =
        input.seq !== undefined ? Math.max(leaseRow.last_seq, input.seq) : leaseRow.last_seq;

      this.db
        .prepare(
          `UPDATE leases
           SET status = 'active', token_hash = ?, expires_at = ?, last_heartbeat_at = ?,
               dead_at = NULL, last_seq = ?, epoch_at_issue = ?,
               client_ip = COALESCE(?, client_ip), client_version = COALESCE(?, client_version)
           WHERE id = ?`,
        )
        .run(
          nextTokenHash,
          nextExpiresAt,
          now,
          nextSeq,
          currentEpoch,
          input.clientIp ?? null,
          input.clientVersion ?? null,
          leaseRow.id,
        );

      if (leaseRow.machine_id && !resurrected) {
        this.db
          .prepare('UPDATE machines SET last_heartbeat_at = ?, last_seen_at = ? WHERE id = ?')
          .run(now, now, leaseRow.machine_id);
      }

      const updatedLease = mapLeaseRow(
        this.db.prepare('SELECT * FROM leases WHERE id = ?').get(leaseRow.id) as LeaseRow,
      );
      const entitlements = this.licenses.getEffectiveEntitlements(license.id, policy.id, nowMs);
      const variables = this.variables.resolveForLease({
        productId: product.id,
        policyId: policy.id,
        licenseId: license.id,
        userId: license.userId ?? leaseRow.user_id,
        activeEntitlementSlugs: entitlements.filter((e) => e.active).map((e) => e.slug),
      });

      return {
        valid: true,
        code: 'VALID',
        message: resurrected ? 'Lease resurrected' : 'Heartbeat acknowledged',
        lease: updatedLease,
        leaseToken: returnedToken,
        expiresAt: nextExpiresAt,
        resurrected,
        entitlements,
        variables,
        epoch: currentEpoch,
      };
    });

    if (mutatedLicense) {
      this.epochs.syncCache(`license:${mutatedLicense.licenseId}`, mutatedLicense.epoch);
      this.hotCache.invalidateLicense(mutatedLicense.licenseId);
      this.bus?.emit({
        type: 'LICENSE_UPDATED',
        licenseId: mutatedLicense.licenseId,
        productId: mutatedLicense.productId,
        epoch: mutatedLicense.epoch,
        at: now,
      });
    }

    if (outcome.valid && outcome.resurrected && outcome.lease) {
      this.webhooks?.enqueueEvent(
        'lease.resurrected',
        { leaseId: outcome.lease.id, licenseId: outcome.lease.licenseId },
        outcome.lease.productId,
        nowMs,
      );
    }

    return outcome;
  }

  /**
   * Batch dead-lease reaper using partial index `idx_leases_active_expires`.
   * Anchors `dead_at` strictly at `min(expires_at, now)`, sweeps any stranded
   * `'active'` machines with 0 active leases and >= 1 dead/expired lease, and
   * broadcasts license epoch updates across cluster nodes.
   */
  reapDeadLeases(nowMs: number = Date.now()): {
    reapedLeases: number;
    deactivatedMachines: number;
    markedDeadMachines: number;
  } {
    const now = nowIso(nowMs);
    const txResult = runImmediateTransaction(this.db, () => {
      const expired = this.db
        .prepare(
          `SELECT l.id, l.machine_id, l.license_id, l.product_id, l.expires_at, p.cull_strategy
           FROM leases l
           JOIN licenses lic ON lic.id = l.license_id
           JOIN policies p ON p.id = lic.policy_id
           WHERE l.status = 'active' AND l.expires_at <= ?`,
        )
        .all(now) as Array<{
        id: string;
        machine_id: string | null;
        license_id: string;
        product_id: string;
        expires_at: string;
        cull_strategy: 'DEACTIVATE_DEAD' | 'KEEP_DEAD';
      }>;

      const markDeadStmt = this.db.prepare(
        "UPDATE leases SET status = 'dead', dead_at = ? WHERE id = ?",
      );
      const machinesById = new Map<
        string,
        {
          cullStrategy: 'DEACTIVATE_DEAD' | 'KEEP_DEAD';
          licenseId: string;
          productId: string;
        }
      >();
      const mutatedLicenses = new Map<string, string>();

      for (const row of expired) {
        const deadAtIso = toIsoUtc(Math.min(parseIsoMs(row.expires_at), nowMs));
        markDeadStmt.run(deadAtIso, row.id);
        mutatedLicenses.set(row.license_id, row.product_id);
        if (row.machine_id) {
          machinesById.set(row.machine_id, {
            cullStrategy: row.cull_strategy,
            licenseId: row.license_id,
            productId: row.product_id,
          });
        }
      }

      const orphanedMachines = this.db
        .prepare(
          `SELECT m.id, m.license_id, m.product_id, p.cull_strategy
           FROM machines m
           JOIN licenses lic ON lic.id = m.license_id
           JOIN policies p ON p.id = lic.policy_id
           WHERE m.status = 'active'
             AND NOT EXISTS (
               SELECT 1 FROM leases la WHERE la.machine_id = m.id AND la.status = 'active'
             )
             AND EXISTS (
               SELECT 1 FROM leases ld WHERE ld.machine_id = m.id AND ld.status IN ('dead', 'expired')
             )`,
        )
        .all() as Array<{
        id: string;
        license_id: string;
        product_id: string;
        cull_strategy: 'DEACTIVATE_DEAD' | 'KEEP_DEAD';
      }>;

      for (const m of orphanedMachines) {
        if (!machinesById.has(m.id)) {
          machinesById.set(m.id, {
            cullStrategy: m.cull_strategy,
            licenseId: m.license_id,
            productId: m.product_id,
          });
        }
      }

      if (expired.length === 0 && machinesById.size === 0) {
        return {
          reapedLeases: 0,
          deactivatedMachines: 0,
          markedDeadMachines: 0,
          licenseEpochs: [] as Array<{ licenseId: string; productId: string; epoch: number }>,
        };
      }

      let deactivatedMachines = 0;
      let markedDeadMachines = 0;

      for (const [machineId, meta] of machinesById.entries()) {
        const remaining = (
          this.db
            .prepare("SELECT COUNT(*) AS cnt FROM leases WHERE machine_id = ? AND status = 'active'")
            .get(machineId) as { cnt: number }
        ).cnt;
        if (remaining > 0) continue;

        if (meta.cullStrategy === 'DEACTIVATE_DEAD') {
          const info = this.db
            .prepare(
              `UPDATE machines SET status = 'deactivated', heartbeat_dead_at = ?, deactivated_at = ?
               WHERE id = ? AND status = 'active'`,
            )
            .run(now, now, machineId);
          if (info.changes > 0) {
            deactivatedMachines += info.changes;
            mutatedLicenses.set(meta.licenseId, meta.productId);
          }
        } else {
          const info = this.db
            .prepare(
              `UPDATE machines SET status = 'dead', heartbeat_dead_at = ?
               WHERE id = ? AND status = 'active'`,
            )
            .run(now, machineId);
          if (info.changes > 0) {
            markedDeadMachines += info.changes;
            mutatedLicenses.set(meta.licenseId, meta.productId);
          }
        }
      }

      const licenseEpochs: Array<{ licenseId: string; productId: string; epoch: number }> = [];
      for (const [licenseId, productId] of mutatedLicenses.entries()) {
        const epoch = this.epochs.bumpInTx(`license:${licenseId}`, nowMs);
        licenseEpochs.push({ licenseId, productId, epoch });
      }

      return {
        reapedLeases: expired.length,
        deactivatedMachines,
        markedDeadMachines,
        licenseEpochs,
      };
    });

    for (const item of txResult.licenseEpochs) {
      this.epochs.syncCache(`license:${item.licenseId}`, item.epoch);
      this.hotCache.invalidateLicense(item.licenseId);
      this.bus?.emit({
        type: 'LICENSE_UPDATED',
        licenseId: item.licenseId,
        productId: item.productId,
        epoch: item.epoch,
        at: now,
      });
    }

    return {
      reapedLeases: txResult.reapedLeases,
      deactivatedMachines: txResult.deactivatedMachines,
      markedDeadMachines: txResult.markedDeadMachines,
    };
  }

  /**
   * Offline floating license borrowing: extends lease up to `max_borrow_seconds` and
   * issues a signed `borrow/` offline `.lic` certificate.
   */
  borrow(input: {
    leaseToken: string;
    durationSeconds: number;
    alg?: OfflineCertAlg;
    canonicalLicenseKey?: string;
    fingerprint?: string;
    nowMs?: number;
  }): { lease: LeaseRecord; borrowCertPem: string; expiresAt: string } {
    const nowMs = input.nowMs ?? Date.now();
    const now = nowIso(nowMs);
    const tokenHash = this.hashLeaseToken(input.leaseToken);

    const committed = runImmediateTransaction(this.db, () => {
      const leaseRow = this.db
        .prepare('SELECT * FROM leases WHERE token_hash = ?')
        .get(tokenHash) as LeaseRow | undefined;
      if (!leaseRow || leaseRow.status !== 'active' || parseIsoMs(leaseRow.expires_at) <= nowMs) {
        throw new CoreError('UNAUTHORIZED', 'Active lease is required to borrow offline', 401);
      }

      const license = this.licenses.getById(leaseRow.license_id);
      if (!license) throw new CoreError('NOT_FOUND', 'License not found', 404);
      const product = this.products.getById(license.productId);
      const policy = this.policies.getById(license.policyId);
      if (!product || !policy) throw new CoreError('NOT_FOUND', 'Product or policy not found', 404);

      if (product.killSwitchEnabled) {
        throw new CoreError(
          'KILL_SWITCH_ACTIVE',
          product.killSwitchMessage ?? 'Product kill switch is active',
          503,
        );
      }

      if (['revoked', 'banned', 'suspended', 'frozen', 'expired'].includes(license.status)) {
        throw new CoreError(
          'FORBIDDEN',
          `Cannot borrow license in status "${license.status}"`,
          403,
        );
      }
      if (license.startsAt && parseIsoMs(license.startsAt) > nowMs) {
        throw new CoreError('FORBIDDEN', 'License validity window has not started yet', 403);
      }
      if (!policy.allowBorrow) {
        throw new CoreError('FORBIDDEN', 'Offline floating borrow is disabled by policy', 403);
      }
      if (!Number.isSafeInteger(input.durationSeconds) || input.durationSeconds < 60) {
        throw new CoreError('VALIDATION_ERROR', 'durationSeconds must be at least 60', 400);
      }
      if (input.durationSeconds > policy.maxBorrowSeconds) {
        throw new CoreError(
          'VALIDATION_ERROR',
          `durationSeconds (${input.durationSeconds}) exceeds policy maxBorrowSeconds (${policy.maxBorrowSeconds})`,
          400,
        );
      }

      // Check BOTH authoritative current license owner AND lease user (if distinct after transfer)
      const borrowUserIds: string[] = [];
      if (license.userId) borrowUserIds.push(license.userId);
      if (leaseRow.user_id && leaseRow.user_id !== license.userId) {
        borrowUserIds.push(leaseRow.user_id);
      }
      const borrowUserRows: Array<{
        id: string;
        username: string;
        email: string;
        status: string;
        ban_reason: string | null;
      }> = [];
      for (const uid of borrowUserIds) {
        const uRow = this.db
          .prepare('SELECT id, username, email, status, ban_reason FROM users WHERE id = ?')
          .get(uid) as
          | { id: string; username: string; email: string; status: string; ban_reason: string | null }
          | undefined;
        if (uRow) {
          if (uRow.status !== 'active') {
            throw new CoreError('FORBIDDEN', uRow.ban_reason ?? 'User account is not active', 403);
          }
          borrowUserRows.push(uRow);
        }
      }

      const machine = leaseRow.machine_id
        ? (this.db.prepare('SELECT * FROM machines WHERE id = ?').get(leaseRow.machine_id) as
            | MachineRow
            | undefined)
        : undefined;
      if (machine && machine.status === 'revoked') {
        throw new CoreError('FORBIDDEN', 'Machine has been revoked', 403);
      }

      let trimmedFp: string | undefined;
      if (input.fingerprint !== undefined) {
        trimmedFp = input.fingerprint.trim();
        if (trimmedFp.length === 0) {
          throw new CoreError('VALIDATION_ERROR', 'Fingerprint cannot be empty', 400);
        }
        // Prevent cross-machine offline borrow cert forgery: supplied fingerprint MUST match leased machine
        if (machine && !safeEqual(this.hashFingerprint(trimmedFp), machine.fingerprint_hash)) {
          throw new CoreError('FORBIDDEN', 'Fingerprint does not match leased machine', 403);
        }
      }

      const hwidCandidates: string[] = [];
      if (machine?.fingerprint_hash) hwidCandidates.push(machine.fingerprint_hash);
      if (trimmedFp) {
        hwidCandidates.push(trimmedFp);
        hwidCandidates.push(this.hashFingerprint(trimmedFp));
      }
      const machineCompHashes = leaseRow.machine_id
        ? this.getMachineComponents(leaseRow.machine_id).map((c) => c.componentHash)
        : [];

      const primaryBorrowUser = borrowUserRows[0];
      const bl = this.blacklists.check({
        productId: product.id,
        ip: leaseRow.client_ip,
        hwids: hwidCandidates,
        componentHashes: machineCompHashes,
        userId: primaryBorrowUser?.id ?? (borrowUserIds[0] ?? null),
        username: primaryBorrowUser?.username ?? null,
        emailHash: primaryBorrowUser ? sha256Hex(primaryBorrowUser.email.toLowerCase()) : null,
        keyPrefix: license.keyPrefix,
        nowMs,
      });
      if (bl.blocked) {
        throw new CoreError('BLACKLISTED', bl.reason ?? 'Borrow blocked by blacklist', 403);
      }
      for (let i = 1; i < borrowUserRows.length; i++) {
        const extraUser = borrowUserRows[i];
        const extraBl = this.blacklists.check({
          productId: product.id,
          userId: extraUser.id,
          username: extraUser.username,
          emailHash: sha256Hex(extraUser.email.toLowerCase()),
          nowMs,
        });
        if (extraBl.blocked) {
          throw new CoreError('BLACKLISTED', extraBl.reason ?? 'Borrow blocked by blacklist', 403);
        }
      }

      let effectiveSec = Math.min(input.durationSeconds, policy.maxBorrowSeconds);
      if (license.expiresAt) {
        const remainingLicSec = Math.floor((parseIsoMs(license.expiresAt) - nowMs) / 1000);
        if (remainingLicSec <= 0) {
          throw new CoreError('FORBIDDEN', 'License has already expired', 403);
        }
        effectiveSec = Math.min(effectiveSec, remainingLicSec);
      }

      const alg: OfflineCertAlg =
        input.alg ?? (input.canonicalLicenseKey ? 'aes-256-gcm+ed25519' : 'base64+ed25519');
      if (alg === 'aes-256-gcm+ed25519') {
        if (!input.canonicalLicenseKey) {
          throw new CoreError(
            'VALIDATION_ERROR',
            'canonicalLicenseKey is required for encrypted aes-256-gcm+ed25519 borrow certificates',
            400,
          );
        }
        if (!trimmedFp || !isValidFingerprintInput(trimmedFp)) {
          throw new CoreError(
            'VALIDATION_ERROR',
            'Raw hardware fingerprint is required for encrypted aes-256-gcm+ed25519 borrow certificates',
            400,
          );
        }
      }

      // Whenever canonicalLicenseKey is supplied, verify it matches the leased license's key_hash
      if (input.canonicalLicenseKey !== undefined) {
        if (!safeEqual(hashLicenseKey(input.canonicalLicenseKey, this.keyPepper), license.keyHash)) {
          throw new CoreError('FORBIDDEN', 'License key does not match leased license', 403);
        }
      }

      const fp = trimmedFp ?? machine?.fingerprint_hash ?? null;

      // Generate offline cert BEFORE mutating the lease so ANY failure leaves the lease untouched!
      const { pem } = this.licenses.generateOfflineCert(license.id, {
        domain: 'borrow',
        alg,
        canonicalLicenseKey: input.canonicalLicenseKey,
        fingerprint: fp,
        ttlSeconds: effectiveSec,
        nowMs,
      });

      const borrowUntil = addSecondsIso(nowMs, effectiveSec);
      this.db
        .prepare(
          `UPDATE leases
           SET is_borrowed = 1, session_type = 'borrow', expires_at = ?, last_heartbeat_at = ?
           WHERE id = ? AND status = 'active'`,
        )
        .run(borrowUntil, now, leaseRow.id);

      const updatedLease = mapLeaseRow(
        this.db.prepare('SELECT * FROM leases WHERE id = ?').get(leaseRow.id) as LeaseRow,
      );

      return {
        lease: updatedLease,
        borrowCertPem: pem,
        expiresAt: borrowUntil,
        effectiveSec,
        licenseId: license.id,
      };
    });

    this.auditLogs?.append({
      actorType: 'client',
      actorId: committed.lease.id,
      action: 'lease.borrowed',
      resourceType: 'lease',
      resourceId: committed.lease.id,
      productId: committed.lease.productId,
      severity: 'low',
      metadata: {
        licenseId: committed.licenseId,
        durationSeconds: committed.effectiveSec,
        expiresAt: committed.expiresAt,
      },
    });

    return {
      lease: committed.lease,
      borrowCertPem: committed.borrowCertPem,
      expiresAt: committed.expiresAt,
    };
  }

  releaseLease(input: { leaseToken: string; nowMs?: number }): {
    released: boolean;
    lease?: LeaseRecord;
  } {
    const nowMs = input.nowMs ?? Date.now();
    const now = nowIso(nowMs);
    const tokenHash = this.hashLeaseToken(input.leaseToken);

    const lease = runImmediateTransaction(this.db, () => {
      const row = this.db
        .prepare('SELECT * FROM leases WHERE token_hash = ?')
        .get(tokenHash) as LeaseRow | undefined;
      if (!row || !['active', 'dead', 'expired'].includes(row.status)) return null;

      const upd = this.db
        .prepare(
          "UPDATE leases SET status = 'released', revoked_at = ? WHERE id = ? AND status IN ('active', 'dead', 'expired')",
        )
        .run(now, row.id);
      if (upd.changes === 0) return null;

      if (row.machine_id) {
        const license = this.licenses.getById(row.license_id);
        const policy = license ? this.policies.getById(license.policyId) : null;
        const isProtected =
          license && policy
            ? license.protected !== null
              ? license.protected
              : policy.protected
            : true;

        // Only auto-deactivate the machine for unprotected FLOATING policies;
        // NODE_LOCKED or non-floating/protected licenses MUST unbind strictly via deactivate()
        // with HWID reset quota and cooldown checks (never via borrow + releaseLease)!
        const allowAutoDeactivate =
          policy !== null && policy.model === 'FLOATING' && !isProtected;

        if (allowAutoDeactivate) {
          const remaining = (
            this.db
              .prepare("SELECT COUNT(*) AS cnt FROM leases WHERE machine_id = ? AND status = 'active'")
              .get(row.machine_id) as { cnt: number }
          ).cnt;
          if (remaining === 0) {
            this.db
              .prepare(
                `UPDATE machines SET status = 'deactivated', deactivated_at = ?
                 WHERE id = ? AND status IN ('active', 'dead')`,
              )
              .run(now, row.machine_id);
          }
        }
      }

      return mapLeaseRow(this.db.prepare('SELECT * FROM leases WHERE id = ?').get(row.id) as LeaseRow);
    });

    if (!lease) return { released: false };
    this.hotCache.invalidateLicense(lease.licenseId);
    return { released: true, lease };
  }

  deactivate(input: DeactivateInput): {
    deactivated: boolean;
    machineId?: string;
    revokedLeases: number;
  } {
    const nowMs = input.nowMs ?? Date.now();
    const now = nowIso(nowMs);

    const result = runImmediateTransaction(this.db, () => {
      let machineRow: MachineRow | undefined;
      let authLease: LeaseRow | undefined;

      if (input.leaseToken !== undefined) {
        const lease = this.db
          .prepare('SELECT * FROM leases WHERE token_hash = ?')
          .get(this.hashLeaseToken(input.leaseToken)) as LeaseRow | undefined;
        if (!lease) {
          throw new CoreError('UNAUTHORIZED', 'Invalid lease token', 401);
        }
        if (lease.status !== 'active' || parseIsoMs(lease.expires_at) <= nowMs) {
          throw new CoreError('UNAUTHORIZED', 'Lease is not active', 401);
        }
        if (!lease.machine_id) {
          throw new CoreError('NOT_FOUND', 'Machine not found for lease', 404);
        }
        if (input.machineId && lease.machine_id !== input.machineId) {
          throw new CoreError('FORBIDDEN', 'Lease does not belong to specified machine', 403);
        }
        if (input.licenseId && lease.license_id !== input.licenseId) {
          throw new CoreError('FORBIDDEN', 'Lease does not belong to specified license', 403);
        }
        authLease = lease;
        machineRow = this.db
          .prepare('SELECT * FROM machines WHERE id = ?')
          .get(lease.machine_id) as MachineRow | undefined;
      } else if (input.machineId) {
        machineRow = this.db
          .prepare('SELECT * FROM machines WHERE id = ?')
          .get(input.machineId) as MachineRow | undefined;
      } else if (input.licenseId && input.fingerprint) {
        const fpHash = this.hashFingerprint(input.fingerprint);
        machineRow = this.db
          .prepare('SELECT * FROM machines WHERE license_id = ? AND fingerprint_hash = ?')
          .get(input.licenseId, fpHash) as MachineRow | undefined;
      }

      if (!machineRow) {
        throw new CoreError('NOT_FOUND', 'Machine not found for deactivation', 404);
      }

      if (input.licenseId && machineRow.license_id !== input.licenseId) {
        throw new CoreError('FORBIDDEN', 'Machine does not belong to specified license', 403);
      }

      if (
        input.fingerprint !== undefined &&
        !safeEqual(this.hashFingerprint(input.fingerprint), machineRow.fingerprint_hash)
      ) {
        throw new CoreError('FORBIDDEN', 'Fingerprint does not match specified machine', 403);
      }

      if (machineRow.status === 'revoked') {
        throw new CoreError('FORBIDDEN', 'Cannot deactivate a revoked machine', 403);
      }

      const license = this.licenses.getById(machineRow.license_id);
      const policy = license ? this.policies.getById(license.policyId) : null;
      const product = license ? this.products.getById(license.productId) : null;
      if (!license || !policy || !product) {
        throw new CoreError('NOT_FOUND', 'Product, license, or policy not found', 404);
      }

      if (input.isSelfService && !input.isAdminOverride) {
        if (product.killSwitchEnabled) {
          throw new CoreError(
            'KILL_SWITCH_ACTIVE',
            product.killSwitchMessage || 'Product kill-switch is active',
            503,
          );
        }

        if (['revoked', 'banned', 'suspended', 'frozen', 'expired'].includes(license.status)) {
          throw new CoreError(
            'FORBIDDEN',
            `Cannot deactivate machine for license in status "${license.status}"`,
            403,
          );
        }
        if (license.startsAt && parseIsoMs(license.startsAt) > nowMs) {
          throw new CoreError('FORBIDDEN', 'License validity window has not started yet', 403);
        }
        if (
          license.expiresAt !== null &&
          parseIsoMs(license.expiresAt) + policy.gracePeriodSeconds * 1000 <= nowMs
        ) {
          throw new CoreError('FORBIDDEN', 'License has expired', 403);
        }

        const userIdsToCheck: string[] = [];
        if (license.userId) userIdsToCheck.push(license.userId);
        if (authLease?.user_id && authLease.user_id !== license.userId) {
          userIdsToCheck.push(authLease.user_id);
        }
        const activeUserRows: Array<{ id: string; username: string; email: string }> = [];
        for (const uid of userIdsToCheck) {
          const uRow = this.db
            .prepare('SELECT id, username, email, status, ban_reason FROM users WHERE id = ?')
            .get(uid) as
            | {
                id: string;
                username: string;
                email: string;
                status: string;
                ban_reason: string | null;
              }
            | undefined;
          if (!uRow || uRow.status !== 'active') {
            throw new CoreError('FORBIDDEN', uRow?.ban_reason || 'Account is not active', 403);
          }
          activeUserRows.push({ id: uRow.id, username: uRow.username, email: uRow.email });
        }

        // Enforce multi-dimensional blacklist rules centrally on all self-service deactivations
        // (covers HTTP client, Server-to-Server RPC, TLS v2, and Customer Portal uniformly).
        const hwidCandidates: string[] = [machineRow.fingerprint_hash];
        if (input.fingerprint) {
          const trimmedFp = input.fingerprint.trim();
          if (trimmedFp.length > 0 && !hwidCandidates.includes(trimmedFp)) {
            hwidCandidates.push(trimmedFp);
          }
        }
        const componentHashes = this.getMachineComponents(machineRow.id).map(
          (c) => c.componentHash,
        );
        const primaryUser = activeUserRows[0];
        const bl = this.blacklists.check({
          productId: product.id,
          ip: input.clientIp ?? authLease?.client_ip ?? null,
          hwids: hwidCandidates,
          componentHashes,
          userId: primaryUser?.id ?? null,
          username: primaryUser?.username ?? null,
          emailHash: primaryUser ? sha256Hex(primaryUser.email.trim().toLowerCase()) : null,
          keyPrefix: license.keyPrefix,
          nowMs,
        });
        if (bl.blocked) {
          throw new CoreError('BLACKLISTED', bl.reason ?? 'Access blocked by blacklist', 403);
        }
        for (let i = 1; i < activeUserRows.length; i++) {
          const extraUser = activeUserRows[i];
          const extraBl = this.blacklists.check({
            productId: product.id,
            userId: extraUser.id,
            username: extraUser.username,
            emailHash: sha256Hex(extraUser.email.trim().toLowerCase()),
            nowMs,
          });
          if (extraBl.blocked) {
            throw new CoreError(
              'BLACKLISTED',
              extraBl.reason ?? 'Access blocked by blacklist',
              403,
            );
          }
        }
      }

      // Already deactivated (including via reapDeadLeases under DEACTIVATE_DEAD):
      // still revoke any lingering active/dead/expired leases without burning hwid_resets_used!
      if (machineRow.status === 'deactivated') {
        if (input.isSelfService && !input.isAdminOverride) {
          const isProtected = license.protected !== null ? license.protected : policy.protected;
          if (isProtected) {
            throw new CoreError(
              'PROTECTED_LICENSE',
              'Self-service deactivation is disabled for this protected license',
              403,
            );
          }
        } else if (input.isAdminOverride && (!input.reason || input.reason.trim() === '')) {
          throw new CoreError(
            'VALIDATION_ERROR',
            'Admin hardware reset override requires a reason',
            400,
          );
        }

        const lingeringLeaseRes = this.db
          .prepare(
            `UPDATE leases
             SET status = 'revoked', revoked_at = ?, revoke_reason = ?
             WHERE machine_id = ? AND status IN ('active', 'dead', 'expired')`,
          )
          .run(now, input.reason ?? 'Machine deactivated', machineRow.id);

        const epoch =
          lingeringLeaseRes.changes > 0
            ? this.epochs.bumpInTx(`license:${license.id}`, nowMs)
            : undefined;

        return {
          alreadyDeactivated: true as const,
          licenseId: license.id,
          productId: license.productId,
          machineId: machineRow.id,
          revokedLeases: lingeringLeaseRes.changes,
          epoch,
        };
      }

      if (input.isSelfService && !input.isAdminOverride) {
        const isProtected = license.protected !== null ? license.protected : policy.protected;
        if (isProtected) {
          throw new CoreError(
            'PROTECTED_LICENSE',
            'Self-service deactivation is disabled for this protected license',
            403,
          );
        }

        if (
          policy.maxHwidResets !== null &&
          license.hwidResetsUsed >= policy.maxHwidResets
        ) {
          throw new CoreError(
            'HWID_RESET_COOLDOWN',
            `Maximum hardware reset quota (${policy.maxHwidResets}) exceeded`,
            429,
            { maxHwidResets: policy.maxHwidResets, hwidResetsUsed: license.hwidResetsUsed },
          );
        }

        if (license.lastHwidResetAt && policy.hwidResetCooldownHours > 0) {
          const nextAllowedMs =
            parseIsoMs(license.lastHwidResetAt) + policy.hwidResetCooldownHours * 3600_000;
          if (nowMs < nextAllowedMs) {
            throw new CoreError(
              'HWID_RESET_COOLDOWN',
              'Hardware reset cooldown period is still active',
              429,
              { nextResetAt: nowIso(nextAllowedMs) },
            );
          }
        }

        this.db
          .prepare(
            `UPDATE licenses
             SET hwid_resets_used = hwid_resets_used + 1, last_hwid_reset_at = ?, updated_at = ?
             WHERE id = ?`,
          )
          .run(now, now, license.id);
      } else if (input.isAdminOverride && (!input.reason || input.reason.trim() === '')) {
        throw new CoreError('VALIDATION_ERROR', 'Admin hardware reset override requires a reason', 400);
      }

      // Soft-deactivate machine strictly from ('active', 'dead') — NEVER un-revoke!
      const upd = this.db
        .prepare(
          `UPDATE machines SET status = 'deactivated', deactivated_at = ?
           WHERE id = ? AND status IN ('active', 'dead')`,
        )
        .run(now, machineRow.id);
      if (upd.changes !== 1) {
        throw new CoreError('FORBIDDEN', 'Machine cannot be deactivated from its current status', 403);
      }

      const leaseRes = this.db
        .prepare(
          `UPDATE leases
           SET status = 'revoked', revoked_at = ?, revoke_reason = ?
           WHERE machine_id = ? AND status IN ('active', 'dead', 'expired')`,
        )
        .run(now, input.reason ?? 'Machine deactivated', machineRow.id);

      const epoch = this.epochs.bumpInTx(`license:${license.id}`, nowMs);

      return {
        alreadyDeactivated: false as const,
        licenseId: license.id,
        productId: license.productId,
        machineId: machineRow.id,
        revokedLeases: leaseRes.changes,
        epoch,
      };
    });

    if (result.alreadyDeactivated) {
      if (result.revokedLeases > 0 && result.epoch !== undefined) {
        this.epochs.syncCache(`license:${result.licenseId}`, result.epoch);
        this.hotCache.invalidateLicense(result.licenseId);
        this.bus?.emit({
          type: input.isAdminOverride ? 'HWID_RESET' : 'MACHINE_DEACTIVATED',
          licenseId: result.licenseId,
          productId: result.productId,
          machineId: result.machineId,
          reason: input.reason,
          epoch: result.epoch,
          at: now,
        });
        this.auditLogs?.append({
          actorType: input.isAdminOverride ? 'admin' : 'client',
          actorId: input.actorId ?? result.machineId,
          action: input.isAdminOverride ? 'machine.hwid_reset_admin' : 'machine.deactivated',
          resourceType: 'machine',
          resourceId: result.machineId,
          productId: result.productId,
          severity: input.isAdminOverride ? 'high' : 'low',
          metadata: {
            licenseId: result.licenseId,
            reason: input.reason ?? null,
            revokedLeases: result.revokedLeases,
            alreadyDeactivated: true,
          },
        });
      }
      return {
        deactivated: false,
        machineId: result.machineId,
        revokedLeases: result.revokedLeases,
      };
    }

    this.epochs.syncCache(`license:${result.licenseId}`, result.epoch);
    this.hotCache.invalidateLicense(result.licenseId);

    this.bus?.emit({
      type: input.isAdminOverride ? 'HWID_RESET' : 'MACHINE_DEACTIVATED',
      licenseId: result.licenseId,
      productId: result.productId,
      machineId: result.machineId,
      reason: input.reason,
      epoch: result.epoch,
      at: now,
    });

    this.auditLogs?.append({
      actorType: input.isAdminOverride ? 'admin' : 'client',
      actorId: input.actorId ?? result.machineId,
      action: input.isAdminOverride ? 'machine.hwid_reset_admin' : 'machine.deactivated',
      resourceType: 'machine',
      resourceId: result.machineId,
      productId: result.productId,
      severity: input.isAdminOverride ? 'high' : 'low',
      metadata: {
        licenseId: result.licenseId,
        reason: input.reason ?? null,
        revokedLeases: result.revokedLeases,
      },
    });

    this.webhooks?.enqueueEvent(
      'machine.deactivated',
      {
        licenseId: result.licenseId,
        productId: result.productId,
        machineId: result.machineId,
        revokedLeases: result.revokedLeases,
        reason: input.reason ?? null,
        isAdminOverride: Boolean(input.isAdminOverride),
      },
      result.productId,
      nowMs,
    );

    return {
      deactivated: true,
      machineId: result.machineId,
      revokedLeases: result.revokedLeases,
    };
  }

  getLeaseByToken(rawToken: string): LeaseRecord | null {
    const hash = this.hashLeaseToken(rawToken);
    const row = this.db.prepare('SELECT * FROM leases WHERE token_hash = ?').get(hash) as
      | LeaseRow
      | undefined;
    return row ? mapLeaseRow(row) : null;
  }

  getLeaseById(id: string): LeaseRecord | null {
    const row = this.db.prepare('SELECT * FROM leases WHERE id = ?').get(id) as
      | LeaseRow
      | undefined;
    return row ? mapLeaseRow(row) : null;
  }

  kickLease(leaseId: string, reason = 'Kicked by administrator', actorId?: string): LeaseRecord {
    const ts = nowIso();
    const updated = runImmediateTransaction(this.db, () => {
      const row = this.db.prepare('SELECT * FROM leases WHERE id = ?').get(leaseId) as
        | LeaseRow
        | undefined;
      if (!row) throw new CoreError('NOT_FOUND', `Lease "${leaseId}" not found`, 404);

      this.db
        .prepare(
          `UPDATE leases SET status = 'revoked', revoked_at = ?, revoke_reason = ? WHERE id = ?`,
        )
        .run(ts, reason, leaseId);

      return mapLeaseRow(this.db.prepare('SELECT * FROM leases WHERE id = ?').get(leaseId) as LeaseRow);
    });

    const epoch = this.epochs.bump(`license:${updated.licenseId}`);
    this.hotCache.invalidateLicense(updated.licenseId);
    this.bus?.emit({
      type: 'SESSION_KICKED',
      leaseId: updated.id,
      licenseId: updated.licenseId,
      productId: updated.productId,
      userId: updated.userId ?? undefined,
      reason,
      epoch,
      at: ts,
    });

    this.auditLogs?.append({
      actorType: actorId ? 'admin' : 'system',
      actorId: actorId ?? 'system',
      action: 'lease.kicked',
      resourceType: 'lease',
      resourceId: leaseId,
      productId: updated.productId,
      severity: 'high',
      metadata: { licenseId: updated.licenseId, reason },
    });

    return updated;
  }

  listMachines(
    filters: {
      licenseId?: string;
      productId?: string;
      status?: MachineStatus;
      sort?: string;
      order?: string;
    } & PaginationParams = {},
  ): PaginatedResult<MachineRecord> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      MACHINE_SORT_COLUMNS,
      filters.sort,
      filters.order,
      'activatedAt',
      'DESC',
    );

    const where: string[] = [];
    const params: unknown[] = [];
    if (filters.licenseId) {
      where.push('license_id = ?');
      params.push(filters.licenseId);
    }
    if (filters.productId) {
      where.push('product_id = ?');
      params.push(filters.productId);
    }
    if (filters.status) {
      where.push('status = ?');
      params.push(filters.status);
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM machines ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(`SELECT * FROM machines ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`)
      .all(...params, limit, offset) as MachineRow[];

    return {
      items: rows.map(mapMachineRow),
      meta: {
        page,
        limit,
        total: totalRow.cnt,
        totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
      },
    };
  }

  listLeases(
    filters: {
      licenseId?: string;
      productId?: string;
      userId?: string;
      status?: LeaseStatus;
      sessionType?: LeaseSessionType;
      sort?: string;
      order?: string;
    } & PaginationParams = {},
  ): PaginatedResult<LeaseRecord> {
    const { page, limit, offset } = normalizePagination(filters);
    const { sql: orderBySql } = resolveOrderBy(
      LEASE_SORT_COLUMNS,
      filters.sort,
      filters.order,
      'issuedAt',
      'DESC',
    );

    const where: string[] = [];
    const params: unknown[] = [];
    if (filters.licenseId) {
      where.push('license_id = ?');
      params.push(filters.licenseId);
    }
    if (filters.productId) {
      where.push('product_id = ?');
      params.push(filters.productId);
    }
    if (filters.userId) {
      where.push('user_id = ?');
      params.push(filters.userId);
    }
    if (filters.status) {
      where.push('status = ?');
      params.push(filters.status);
    }
    if (filters.sessionType) {
      where.push('session_type = ?');
      params.push(filters.sessionType);
    }

    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const totalRow = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM leases ${whereClause}`)
      .get(...params) as { cnt: number };

    const rows = this.db
      .prepare(`SELECT * FROM leases ${whereClause} ORDER BY ${orderBySql} LIMIT ? OFFSET ?`)
      .all(...params, limit, offset) as LeaseRow[];

    return {
      items: rows.map(mapLeaseRow),
      meta: {
        page,
        limit,
        total: totalRow.cnt,
        totalPages: Math.max(1, Math.ceil(totalRow.cnt / limit)),
      },
    };
  }
}
