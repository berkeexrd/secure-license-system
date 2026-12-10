import type Database from 'better-sqlite3';
import { sha256Hex } from '../crypto/hmac.js';
import type { NonceStore } from '../rate-limit/nonce-store.js';
import type { SlidingWindowRateLimiter } from '../rate-limit/rate-limiter.js';
import { parseIsoMs } from '../time.js';
import {
  VALIDATION_HTTP_STATUS,
  type ValidationCode,
  type ValidationPipelineInput,
  type ValidationPipelineResult,
} from '../types/validation.js';
import type { BlacklistService } from './blacklist.service.js';
import type { LicenseService } from './license.service.js';
import {
  computeEffectiveMaxSeats,
  isValidFingerprintInput,
  type MachineAndLeaseService,
  validateHardwareComponents,
  validateHardwareResourceQuotas,
} from './machine-lease.service.js';
import {
  checkBinaryHashGate,
  checkClientVersionGate,
  type ProductService,
} from './product.service.js';
import type { WebhookService } from './webhook.service.js';

export interface ValidationPipelineConfig {
  clockSkewMs: number;
  rateLimitEnabled: boolean;
  rateLimitValidateRpm: number;
}

function fail(
  code: ValidationCode,
  message: string,
  extra?: Partial<ValidationPipelineResult>,
): ValidationPipelineResult {
  return {
    valid: false,
    code,
    httpStatus: VALIDATION_HTTP_STATUS[code],
    message,
    ...extra,
  };
}

/**
 * Authoritative 30-step (0..29) short-circuit validation pipeline from PROJECT.md §5.
 * Zero side effects occur on steps 0..28 — usage and lazy expiry commit atomically ONLY on step 29 VALID.
 */
export class ValidationPipelineService {
  private readonly db: Database.Database;
  private readonly config: ValidationPipelineConfig;
  private readonly rateLimiter: SlidingWindowRateLimiter;
  private readonly nonceStore: NonceStore;
  private readonly products: ProductService;
  private readonly licenses: LicenseService;
  private readonly machinesAndLeases: MachineAndLeaseService;
  private readonly blacklists: BlacklistService;
  private readonly webhooks?: WebhookService;

  constructor(deps: {
    db: Database.Database;
    config: ValidationPipelineConfig;
    rateLimiter: SlidingWindowRateLimiter;
    nonceStore: NonceStore;
    products: ProductService;
    licenses: LicenseService;
    machinesAndLeases: MachineAndLeaseService;
    blacklists: BlacklistService;
    webhooks?: WebhookService;
  }) {
    this.db = deps.db;
    this.config = deps.config;
    this.rateLimiter = deps.rateLimiter;
    this.nonceStore = deps.nonceStore;
    this.products = deps.products;
    this.licenses = deps.licenses;
    this.machinesAndLeases = deps.machinesAndLeases;
    this.blacklists = deps.blacklists;
    this.webhooks = deps.webhooks;
  }

  evaluate(input: ValidationPipelineInput): ValidationPipelineResult {
    const nowMs = input.nowMs ?? Date.now();

    // 0. MALFORMED_REQUEST
    if (
      !input ||
      typeof input.productIdOrSlug !== 'string' ||
      input.productIdOrSlug.trim() === '' ||
      typeof input.licenseKey !== 'string' ||
      input.licenseKey.trim() === ''
    ) {
      return fail('MALFORMED_REQUEST', 'productIdOrSlug and licenseKey are required');
    }

    if (
      input.incrementUsage !== undefined &&
      (!Number.isSafeInteger(input.incrementUsage) || input.incrementUsage < 0)
    ) {
      return fail('MALFORMED_REQUEST', 'incrementUsage must be a non-negative integer');
    }

    if (input.featureUsage !== undefined) {
      if (
        typeof input.featureUsage !== 'object' ||
        input.featureUsage === null ||
        Array.isArray(input.featureUsage)
      ) {
        return fail('MALFORMED_REQUEST', 'featureUsage must be a plain object');
      }
      for (const [slug, delta] of Object.entries(input.featureUsage)) {
        if (
          slug.trim() === '' ||
          typeof delta !== 'number' ||
          !Number.isSafeInteger(delta) ||
          delta < 1
        ) {
          return fail(
            'MALFORMED_REQUEST',
            `featureUsage["${slug}"] must be a positive safe integer`,
          );
        }
      }
    }

    const hwResCheck = validateHardwareResourceQuotas(input);
    if (!hwResCheck.ok) {
      return fail('MALFORMED_REQUEST', hwResCheck.message);
    }

    const compCheck = validateHardwareComponents(input.components);
    if (!compCheck.ok) {
      return fail('MALFORMED_REQUEST', compCheck.message);
    }

    // 1. RATE_LIMITED
    if (this.config.rateLimitEnabled && !input.skipRateLimit) {
      const rateKey = `validate:ip:${input.clientIp ?? 'unknown'}`;
      const rl = this.rateLimiter.consume(
        rateKey,
        this.config.rateLimitValidateRpm,
        60_000,
        1,
        nowMs,
      );
      if (!rl.allowed) {
        return fail('RATE_LIMITED', 'Validation rate limit exceeded', {
          details: { retryAfterMs: rl.retryAfterMs },
        });
      }
    }

    // 2. CLOCK_SKEW
    if (!input.skipClockSkewCheck && input.timestampMs !== undefined && input.timestampMs !== null) {
      if (!Number.isFinite(input.timestampMs)) {
        return fail('MALFORMED_REQUEST', 'Invalid request timestamp');
      }
      if (Math.abs(nowMs - input.timestampMs) > this.config.clockSkewMs) {
        return fail('CLOCK_SKEW', 'Request timestamp outside acceptable clock skew window', {
          details: { serverTime: nowMs, maxSkewMs: this.config.clockSkewMs },
        });
      }
    }

    // 3. REPLAY_DETECTED
    if (!input.skipReplayCheck) {
      if (input.challengeNonce !== undefined && input.challengeNonce !== null) {
        const consumed = this.nonceStore.consumeChallenge(
          input.challengeNonce,
          'challenge',
          nowMs,
        );
        if (!consumed) {
          return fail(
            'REPLAY_DETECTED',
            'Challenge nonce is invalid, expired, or already consumed',
          );
        }
      }
      if (
        input.nonce !== undefined &&
        input.nonce !== null &&
        input.nonce !== input.challengeNonce
      ) {
        if (typeof input.nonce !== 'string' || input.nonce.length < 16 || input.nonce.length > 128) {
          return fail('MALFORMED_REQUEST', 'Request nonce must be 16..128 characters');
        }
        const fresh = this.nonceStore.checkAndRecord(
          `validate:${input.productIdOrSlug}`,
          input.nonce,
          this.config.clockSkewMs * 2 + 60_000,
          nowMs,
        );
        if (!fresh) {
          return fail('REPLAY_DETECTED', 'Request nonce has already been used');
        }
      }
    }

    // Resolve requested product before kill-switch check
    const requestedProduct = this.products.getByIdOrSlug(input.productIdOrSlug);

    // 4. KILL_SWITCH_ACTIVE
    if (requestedProduct?.killSwitchEnabled) {
      return fail(
        'KILL_SWITCH_ACTIVE',
        requestedProduct.killSwitchMessage ?? 'Product kill switch is currently active',
        { product: requestedProduct },
      );
    }

    // 5. KEY_FORMAT_INVALID (pre-DB Crockford Base32 check-digit validation)
    const lookup = this.licenses.lookupByKey(input.licenseKey, nowMs);
    if (!lookup.formatValid) {
      return fail('KEY_FORMAT_INVALID', 'License key format or check digits are invalid', {
        product: requestedProduct ?? undefined,
      });
    }

    // 6. NOT_FOUND
    if (!requestedProduct || !lookup.bundle) {
      return fail('NOT_FOUND', 'License or product not found', {
        product: requestedProduct ?? undefined,
      });
    }

    const { license, policy, product, entitlements } = lookup.bundle;

    // 7. PRODUCT_SCOPE_MISMATCH — strictly BEFORE per-license rate limit to prevent
    // cross-product STRICT oracle, foreign product/license data leaks, and cross-product DoS!
    if (license.productId !== requestedProduct.id) {
      return fail('PRODUCT_SCOPE_MISMATCH', 'License does not belong to requested product', {
        product: requestedProduct,
      });
    }

    // Defensive kill-switch check against bundle's product snapshot as well
    if (product.killSwitchEnabled) {
      return fail(
        'KILL_SWITCH_ACTIVE',
        product.killSwitchMessage ?? 'Product kill switch is currently active',
        { product },
      );
    }

    // Policy-specific per-license rate limit check (runs ONLY after product match confirmed)
    if (
      this.config.rateLimitEnabled &&
      !input.skipRateLimit &&
      policy.rateLimitRpm !== null &&
      policy.rateLimitRpm > 0
    ) {
      const licRl = this.rateLimiter.consume(
        `validate:lic:${license.id}`,
        policy.rateLimitRpm,
        60_000,
        1,
        nowMs,
      );
      if (!licRl.allowed) {
        return fail('RATE_LIMITED', 'License policy rate limit exceeded', {
          product,
          policy,
          license,
          details: { retryAfterMs: licRl.retryAfterMs },
        });
      }
    }

    // 8. BLACKLISTED (checks BOTH hashed fpHash & raw fingerprint, component hashes, and owner username/emailHash)
    const fpHash =
      input.fingerprint && isValidFingerprintInput(input.fingerprint)
        ? this.machinesAndLeases.hashFingerprint(input.fingerprint)
        : null;
    const incomingComponents = compCheck.normalized.map((c) => ({
      componentType: c.type,
      componentHash: this.machinesAndLeases.hashComponent(c.type, c.value),
    }));

    let ownerRow:
      | { username: string; email: string; status: string; ban_reason: string | null }
      | undefined;
    if (license.userId) {
      ownerRow = this.db
        .prepare('SELECT username, email, status, ban_reason FROM users WHERE id = ?')
        .get(license.userId) as
        | { username: string; email: string; status: string; ban_reason: string | null }
        | undefined;
    }

    const hwidCandidates: string[] = [];
    if (fpHash) hwidCandidates.push(fpHash);
    if (input.fingerprint && input.fingerprint.trim().length > 0) {
      hwidCandidates.push(input.fingerprint.trim());
    }

    const componentHashCandidates: string[] = [];
    for (let i = 0; i < incomingComponents.length; i++) {
      componentHashCandidates.push(incomingComponents[i].componentHash);
      componentHashCandidates.push(compCheck.normalized[i].value);
    }

    const bl = this.blacklists.check({
      productId: product.id,
      ip: input.clientIp,
      asn: input.asn,
      hwids: hwidCandidates,
      componentHashes: componentHashCandidates,
      userId: license.userId,
      username: ownerRow?.username ?? null,
      emailHash: ownerRow ? sha256Hex(ownerRow.email.toLowerCase()) : null,
      keyPrefix: license.keyPrefix,
      nowMs,
    });
    if (bl.blocked) {
      return fail('BLACKLISTED', bl.reason ?? 'Request matched blacklist rule', {
        product,
        policy,
        license,
      });
    }

    // 9. BANNED (license OR owning user banned)
    if (license.status === 'banned') {
      return fail('BANNED', license.revokeReason ?? 'License is banned', {
        product,
        policy,
        license,
      });
    }
    if (ownerRow && ownerRow.status === 'banned') {
      return fail('BANNED', ownerRow.ban_reason ?? 'License owner account is banned', {
        product,
        policy,
        license,
      });
    }

    // 10. REVOKED
    if (license.status === 'revoked') {
      return fail('REVOKED', license.revokeReason ?? 'License has been revoked', {
        product,
        policy,
        license,
      });
    }

    // 11. SUSPENDED (license OR owning user suspended)
    if (license.status === 'suspended') {
      return fail('SUSPENDED', 'License is suspended', { product, policy, license });
    }
    if (ownerRow && ownerRow.status === 'suspended') {
      return fail('SUSPENDED', 'License owner account is suspended', {
        product,
        policy,
        license,
      });
    }

    // 12. FROZEN
    if (license.status === 'frozen') {
      return fail('FROZEN', 'License is currently frozen', { product, policy, license });
    }

    // 13. EXPIRED (honors starts_at and grace_period_seconds)
    if (license.startsAt && parseIsoMs(license.startsAt) > nowMs) {
      return fail('EXPIRED', 'License validity window has not started yet', {
        product,
        policy,
        license,
      });
    }
    if (
      license.status === 'expired' ||
      (license.expiresAt !== null &&
        parseIsoMs(license.expiresAt) + policy.gracePeriodSeconds * 1000 <= nowMs)
    ) {
      return fail('EXPIRED', 'License has expired', { product, policy, license });
    }

    // 14. VERSION_OUTDATED
    const versionCheck = checkClientVersionGate(product, input.clientVersion);
    if (!versionCheck.ok) {
      return fail('VERSION_OUTDATED', versionCheck.reason ?? 'Client version outdated', {
        product,
        policy,
        license,
        details: {
          minClientVersion: product.minClientVersion,
          latestClientVersion: product.latestClientVersion,
          updateUrl: product.updateUrl,
        },
      });
    }

    // 15. CHECKSUM_MISMATCH
    const binCheck = checkBinaryHashGate(product, input.binarySha256);
    if (!binCheck.ok) {
      return fail('CHECKSUM_MISMATCH', binCheck.reason ?? 'Client binary checksum mismatch', {
        product,
        policy,
        license,
      });
    }

    // 16. VM_NOT_ALLOWED
    if (policy.blockVms && input.isVm) {
      return fail('VM_NOT_ALLOWED', 'Virtual machines are not allowed for this policy', {
        product,
        policy,
        license,
      });
    }

    // 17. FINGERPRINT_SCOPE_REQUIRED
    const effectiveMaxMachines = license.maxMachinesOverride ?? policy.maxMachines;
    const effectiveSeatCap = computeEffectiveMaxSeats(
      effectiveMaxMachines,
      policy.overageStrategy,
    );

    // Always reject explicitly supplied malformed/placeholder fingerprints strictly BEFORE Step 18
    if (
      input.fingerprint !== undefined &&
      input.fingerprint !== null &&
      !isValidFingerprintInput(input.fingerprint)
    ) {
      return fail(
        'FINGERPRINT_SCOPE_REQUIRED',
        'A valid non-placeholder hardware fingerprint is required',
        { product, policy, license },
      );
    }

    let requiresFingerprint =
      policy.model === 'NODE_LOCKED' ||
      input.checkActivationCapacity === true;

    if (!requiresFingerprint && !input.fingerprint) {
      // Single indexed probe on idx_machines_license_status(license_id, status):
      // close BOTH Step 18 (machine-lock cap reached on non-METERED) AND Step 19 (stored activation conditions).
      const boundSummary = this.db
        .prepare(
          `SELECT
             COUNT(*) AS active_cnt,
             SUM(
               CASE
                 WHEN conditions_json IS NOT NULL
                   AND TRIM(conditions_json) != ''
                   AND TRIM(conditions_json) != '{}'
                 THEN 1
                 ELSE 0
               END
             ) AS cond_cnt
           FROM machines
           WHERE license_id = ? AND status = 'active'`,
        )
        .get(license.id) as { active_cnt: number; cond_cnt: number | null };

      const activeMachinesCount = boundSummary.active_cnt;
      const conditionedMachinesCount = boundSummary.cond_cnt ?? 0;

      if (
        conditionedMachinesCount > 0 ||
        (policy.model !== 'METERED' &&
          effectiveSeatCap !== null &&
          activeMachinesCount > 0 &&
          activeMachinesCount >= effectiveSeatCap)
      ) {
        requiresFingerprint = true;
      }
    }

    if (requiresFingerprint && (!input.fingerprint || !isValidFingerprintInput(input.fingerprint))) {
      return fail(
        'FINGERPRINT_SCOPE_REQUIRED',
        'A valid non-placeholder hardware fingerprint is required',
        { product, policy, license },
      );
    }

    // 18. FINGERPRINT_MISMATCH & 19. CONDITION_MISMATCH
    let matchedMachine = null;
    let driftDetected = false;

    if (fpHash) {
      const found = this.machinesAndLeases.findMatchingMachine(
        license.id,
        policy.hwidMatchingStrategy,
        fpHash,
        incomingComponents,
        ['active', 'dead', 'revoked'],
      );

      if (found) {
        if (found.machine.status === 'revoked') {
          return fail('REVOKED', 'This machine has been revoked for this license', {
            product,
            policy,
            license,
            machine: found.machine,
          });
        }
        matchedMachine = found.machine;
        driftDetected = found.match.driftDetected;

        // 19. CONDITION_MISMATCH
        if (matchedMachine.conditions && Object.keys(matchedMachine.conditions).length > 0) {
          const incomingCond = input.conditions;
          for (const [k, v] of Object.entries(matchedMachine.conditions)) {
            if (
              !incomingCond ||
              !Object.prototype.hasOwnProperty.call(incomingCond, k) ||
              incomingCond[k] !== v
            ) {
              return fail('CONDITION_MISMATCH', `Machine condition "${k}" did not match`, {
                product,
                policy,
                license,
                machine: matchedMachine,
              });
            }
          }
        }
      } else if (!input.checkActivationCapacity) {
        // On validate (non-activate): if license already has active machines bound on a node-locked/capped policy,
        // an unrecognized fingerprint fails FINGERPRINT_MISMATCH
        const activeMachinesCount = (
          this.db
            .prepare("SELECT COUNT(*) AS cnt FROM machines WHERE license_id = ? AND status = 'active'")
            .get(license.id) as { cnt: number }
        ).cnt;

        if (
          activeMachinesCount > 0 &&
          (policy.model === 'NODE_LOCKED' ||
            (effectiveSeatCap !== null && activeMachinesCount >= effectiveSeatCap))
        ) {
          return fail(
            'FINGERPRINT_MISMATCH',
            'Hardware fingerprint does not match any activated machine for this license',
            { product, policy, license },
          );
        }
      }

      // 20. TRIAL_ALREADY_USED
      if (!matchedMachine) {
        const uniq = this.machinesAndLeases.checkHardwareUniqueness({
          strategy: policy.hwidUniquenessStrategy,
          licenseId: license.id,
          policyId: policy.id,
          productId: product.id,
          fingerprintHash: fpHash,
          componentHashes: incomingComponents,
        });
        if (!uniq.allowed) {
          return fail(
            'TRIAL_ALREADY_USED',
            'Hardware fingerprint already consumed a license under this uniqueness scope',
            { product, policy, license },
          );
        }
      }
    }

    // 21..23 Capacity checks (when validating for new activation or hardware check)
    if (input.checkActivationCapacity && !matchedMachine) {
      const baseMax = license.maxMachinesOverride ?? policy.maxMachines;
      const effMax = computeEffectiveMaxSeats(baseMax, policy.overageStrategy);
      const occupyingStatuses =
        policy.cullStrategy === 'KEEP_DEAD' ? "('active', 'dead')" : "('active')";
      const activeRows = this.db
        .prepare(
          `SELECT cores, memory_bytes, disk_bytes FROM machines
           WHERE license_id = ? AND status IN ${occupyingStatuses}`,
        )
        .all(license.id) as Array<{
        cores: number | null;
        memory_bytes: number | null;
        disk_bytes: number | null;
      }>;

      // 21. TOO_MANY_MACHINES
      if (effMax !== null && activeRows.length >= effMax) {
        return fail('TOO_MANY_MACHINES', `Maximum machines (${effMax}) reached`, {
          product,
          policy,
          license,
        });
      }

      // 22. TOO_MANY_PROCESSES
      const maxProcs =
        policy.leasingStrategy === 'PER_INSTANCE'
          ? (policy.maxProcesses ?? effMax)
          : policy.maxProcesses;
      if (maxProcs !== null) {
        const occupyingLeases = (
          this.db
            .prepare(
              `SELECT COUNT(*) AS cnt FROM leases
               WHERE license_id = ? AND status IN ${occupyingStatuses} AND session_type != 'portal'`,
            )
            .get(license.id) as { cnt: number }
        ).cnt;
        if (occupyingLeases >= maxProcs) {
          return fail(
            'TOO_MANY_PROCESSES',
            `Maximum concurrent processes (${maxProcs}) reached`,
            { product, policy, license },
          );
        }
      }

      // 23. TOO_MANY_CORES / TOO_MUCH_MEMORY / TOO_MUCH_DISK
      const coresSum = activeRows.reduce((s, r) => s + (r.cores ?? 0), 0) + (input.cores ?? 0);
      if (policy.maxCores !== null && coresSum > policy.maxCores) {
        return fail('TOO_MANY_CORES', 'CPU core quota exceeded', { product, policy, license });
      }
      const memSum =
        activeRows.reduce((s, r) => s + (r.memory_bytes ?? 0), 0) + (input.memoryBytes ?? 0);
      if (policy.maxMemoryBytes !== null && memSum > policy.maxMemoryBytes) {
        return fail('TOO_MUCH_MEMORY', 'Memory quota exceeded', { product, policy, license });
      }
      const diskSum =
        activeRows.reduce((s, r) => s + (r.disk_bytes ?? 0), 0) + (input.diskBytes ?? 0);
      if (policy.maxDiskBytes !== null && diskSum > policy.maxDiskBytes) {
        return fail('TOO_MUCH_DISK', 'Disk quota exceeded', { product, policy, license });
      }
    } else if (
      input.checkActivationCapacity &&
      matchedMachine &&
      (matchedMachine.status === 'active' || matchedMachine.status === 'dead')
    ) {
      const baseMax = license.maxMachinesOverride ?? policy.maxMachines;
      const effMax = computeEffectiveMaxSeats(baseMax, policy.overageStrategy);
      const occupyingStatuses =
        policy.cullStrategy === 'KEEP_DEAD' ? "('active', 'dead')" : "('active')";

      let otherOccupyingMachines: Array<{
        id: string;
        cores: number | null;
        memory_bytes: number | null;
        disk_bytes: number | null;
      }> = [];

      if (matchedMachine.status === 'dead') {
        const machineRows = this.db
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
        otherOccupyingMachines = machineRows.filter((r) => r.id !== matchedMachine.id);

        // 21. TOO_MANY_MACHINES (reactivating a dead machine when other occupying machines fill capacity)
        if (effMax !== null && otherOccupyingMachines.length >= effMax) {
          return fail('TOO_MANY_MACHINES', `Maximum machines (${effMax}) reached`, {
            product,
            policy,
            license,
            machine: matchedMachine,
          });
        }
      }

      // 22. TOO_MANY_PROCESSES (existing active/dead machine across PER_INSTANCE & PER_MACHINE)
      if (policy.leasingStrategy === 'PER_INSTANCE') {
        const existingActiveInstanceLease = input.instanceId
          ? (this.db
              .prepare(
                `SELECT id FROM leases
                 WHERE license_id = ? AND machine_id = ? AND instance_id = ? AND status = 'active'
                   AND session_type != 'portal'
                 LIMIT 1`,
              )
              .get(license.id, matchedMachine.id, input.instanceId) as { id: string } | undefined)
          : undefined;

        if (!existingActiveInstanceLease) {
          const maxProcs = policy.maxProcesses ?? effMax;
          if (maxProcs !== null) {
            const clauses = [
              'license_id = ?',
              `status IN ${occupyingStatuses}`,
              "session_type != 'portal'",
            ];
            const params: unknown[] = [license.id];
            if (policy.cullStrategy === 'KEEP_DEAD') {
              if (input.instanceId !== undefined && input.instanceId !== null) {
                clauses.push(
                  "(status != 'dead' OR machine_id IS NULL OR machine_id != ? OR instance_id IS NULL OR instance_id != ?)",
                );
                params.push(matchedMachine.id, input.instanceId);
              } else {
                clauses.push(
                  "(status != 'dead' OR machine_id IS NULL OR machine_id != ? OR instance_id IS NOT NULL)",
                );
                params.push(matchedMachine.id);
              }
            }
            const occupyingLeases = (
              this.db
                .prepare(`SELECT COUNT(*) AS cnt FROM leases WHERE ${clauses.join(' AND ')}`)
                .get(...params) as { cnt: number }
            ).cnt;
            if (occupyingLeases >= maxProcs) {
              return fail(
                'TOO_MANY_PROCESSES',
                `Maximum concurrent processes (${maxProcs}) reached`,
                { product, policy, license, machine: matchedMachine },
              );
            }
          }
        }
      } else if (policy.maxProcesses !== null) {
        const existingActiveMachineLease = this.db
          .prepare(
            `SELECT id FROM leases
             WHERE license_id = ? AND machine_id = ? AND status = 'active'
               AND session_type != 'portal'
             LIMIT 1`,
          )
          .get(license.id, matchedMachine.id) as { id: string } | undefined;

        if (!existingActiveMachineLease) {
          const clauses = [
            'license_id = ?',
            `status IN ${occupyingStatuses}`,
            "session_type != 'portal'",
          ];
          const params: unknown[] = [license.id];
          if (policy.cullStrategy === 'KEEP_DEAD') {
            clauses.push("(status != 'dead' OR machine_id IS NULL OR machine_id != ?)");
            params.push(matchedMachine.id);
          }
          const occupyingLeases = (
            this.db
              .prepare(`SELECT COUNT(*) AS cnt FROM leases WHERE ${clauses.join(' AND ')}`)
              .get(...params) as { cnt: number }
          ).cnt;
          if (occupyingLeases >= policy.maxProcesses) {
            return fail(
              'TOO_MANY_PROCESSES',
              `Maximum concurrent processes (${policy.maxProcesses}) reached`,
              { product, policy, license, machine: matchedMachine },
            );
          }
        }
      }

      // 23. TOO_MANY_CORES / TOO_MUCH_MEMORY / TOO_MUCH_DISK (reactivating a dead machine)
      if (matchedMachine.status === 'dead') {
        const effectiveCores = input.cores ?? matchedMachine.cores ?? 0;
        const coresSum =
          otherOccupyingMachines.reduce((s, r) => s + (r.cores ?? 0), 0) + effectiveCores;
        if (policy.maxCores !== null && coresSum > policy.maxCores) {
          return fail('TOO_MANY_CORES', 'CPU core quota exceeded', {
            product,
            policy,
            license,
            machine: matchedMachine,
          });
        }
        const effectiveMemoryBytes = input.memoryBytes ?? matchedMachine.memoryBytes ?? 0;
        const memSum =
          otherOccupyingMachines.reduce((s, r) => s + (r.memory_bytes ?? 0), 0) +
          effectiveMemoryBytes;
        if (policy.maxMemoryBytes !== null && memSum > policy.maxMemoryBytes) {
          return fail('TOO_MUCH_MEMORY', 'Memory quota exceeded', {
            product,
            policy,
            license,
            machine: matchedMachine,
          });
        }
        const effectiveDiskBytes = input.diskBytes ?? matchedMachine.diskBytes ?? 0;
        const diskSum =
          otherOccupyingMachines.reduce((s, r) => s + (r.disk_bytes ?? 0), 0) + effectiveDiskBytes;
        if (policy.maxDiskBytes !== null && diskSum > policy.maxDiskBytes) {
          return fail('TOO_MUCH_DISK', 'Disk quota exceeded', {
            product,
            policy,
            license,
            machine: matchedMachine,
          });
        }
      }
    }

    // 24. HEARTBEAT_NOT_STARTED & 25. HEARTBEAT_DEAD
    const enforceHeartbeat =
      input.requireHeartbeatActive === true ||
      (policy.model === 'FLOATING' &&
        !input.checkActivationCapacity &&
        fpHash !== null &&
        input.requireHeartbeatActive !== false);

    if (enforceHeartbeat) {
      if (!matchedMachine) {
        return fail('HEARTBEAT_NOT_STARTED', 'No heartbeat lease started for machine', {
          product,
          policy,
          license,
        });
      }
      if (matchedMachine.status === 'dead') {
        return fail('HEARTBEAT_DEAD', 'Machine heartbeat lease has expired', {
          product,
          policy,
          license,
          machine: matchedMachine,
        });
      }
      const latestLease =
        policy.leasingStrategy === 'PER_INSTANCE' && input.instanceId
          ? (this.db
              .prepare(
                `SELECT status, expires_at FROM leases
                 WHERE machine_id = ? AND instance_id = ?
                 ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, expires_at DESC
                 LIMIT 1`,
              )
              .get(matchedMachine.id, input.instanceId) as
              | { status: string; expires_at: string }
              | undefined)
          : (this.db
              .prepare(
                `SELECT status, expires_at FROM leases
                 WHERE machine_id = ?
                 ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, expires_at DESC
                 LIMIT 1`,
              )
              .get(matchedMachine.id) as { status: string; expires_at: string } | undefined);

      if (!latestLease) {
        return fail('HEARTBEAT_NOT_STARTED', 'No heartbeat lease started for machine', {
          product,
          policy,
          license,
          machine: matchedMachine,
        });
      }
      if (
        latestLease.status !== 'active' ||
        parseIsoMs(latestLease.expires_at) <= nowMs
      ) {
        return fail('HEARTBEAT_DEAD', 'Machine heartbeat lease has expired', {
          product,
          policy,
          license,
          machine: matchedMachine,
        });
      }
    }

    // 27. ENTITLEMENT_MISSING (check ALL missing/expired required & featureUsage entitlements BEFORE Step 28 quotas!)
    const allEntMap = new Map(entitlements.map((e) => [e.slug, e]));
    const hasFeatureUsageSlug = (slug: string): boolean =>
      input.featureUsage !== undefined &&
      Object.prototype.hasOwnProperty.call(input.featureUsage, slug);

    if (input.requiredEntitlements && input.requiredEntitlements.length > 0) {
      for (const reqSlug of input.requiredEntitlements) {
        const ent = allEntMap.get(reqSlug);
        if (!ent || (ent.expiresAt !== null && parseIsoMs(ent.expiresAt) <= nowMs)) {
          return fail('ENTITLEMENT_MISSING', `Required entitlement "${reqSlug}" is missing or expired`, {
            product,
            policy,
            license,
            machine: matchedMachine,
            entitlements,
          });
        }
        if (ent.maxUses !== null && ent.uses >= ent.maxUses && !hasFeatureUsageSlug(reqSlug)) {
          return fail('ENTITLEMENT_MISSING', `Required entitlement "${reqSlug}" is missing or expired`, {
            product,
            policy,
            license,
            machine: matchedMachine,
            entitlements,
          });
        }
      }
    }

    if (input.featureUsage && Object.keys(input.featureUsage).length > 0) {
      for (const slug of Object.keys(input.featureUsage)) {
        const ent = allEntMap.get(slug);
        if (!ent || (ent.expiresAt !== null && parseIsoMs(ent.expiresAt) <= nowMs)) {
          return fail('ENTITLEMENT_MISSING', `Feature entitlement "${slug}" is missing or expired`, {
            product,
            policy,
            license,
            machine: matchedMachine,
            entitlements,
          });
        }
      }
    }

    // 28. QUOTA_EXCEEDED pre-check (read-only) before atomic commit on step 29
    const maxUses = license.maxUsesOverride ?? policy.maxUses;
    if (input.incrementUsage && input.incrementUsage > 0) {
      if (maxUses !== null && license.uses + input.incrementUsage > maxUses) {
        this.webhooks?.enqueueEvent(
          'quota.exceeded',
          {
            licenseId: license.id,
            productId: product.id,
            policyId: policy.id,
            uses: license.uses,
            maxUses,
            requestedDelta: input.incrementUsage,
            featureSlug: null,
          },
          product.id,
          nowMs,
        );
        return fail('QUOTA_EXCEEDED', 'License metered usage quota exceeded', {
          product,
          policy,
          license,
          machine: matchedMachine,
          entitlements,
        });
      }
    }

    if (input.featureUsage && Object.keys(input.featureUsage).length > 0) {
      for (const [slug, delta] of Object.entries(input.featureUsage)) {
        const ent = allEntMap.get(slug)!;
        if (ent.maxUses !== null && ent.uses + delta > ent.maxUses) {
          this.webhooks?.enqueueEvent(
            'quota.exceeded',
            {
              licenseId: license.id,
              productId: product.id,
              policyId: policy.id,
              uses: ent.uses,
              maxUses: ent.maxUses,
              requestedDelta: delta,
              featureSlug: slug,
            },
            product.id,
            nowMs,
          );
          return fail('QUOTA_EXCEEDED', `Feature "${slug}" usage quota exceeded`, {
            product,
            policy,
            license,
            machine: matchedMachine,
            entitlements,
          });
        }
      }
    }

    // 29. VALID — Commit ALL side effects atomically inside ONE single BEGIN IMMEDIATE transaction!
    const needsLazyExpiry =
      !license.firstValidatedAt ||
      (license.status === 'inactive' && policy.expirationBasis !== 'FROM_FIRST_ACTIVATION') ||
      (license.expiresAt === null && policy.expirationBasis === 'FROM_FIRST_VALIDATION');
    const hasIncrementUsage = input.incrementUsage !== undefined && input.incrementUsage > 0;
    const hasFeatureUsage =
      input.featureUsage !== undefined && Object.keys(input.featureUsage).length > 0;

    let finalLicense = license;
    let finalEntitlements = entitlements;

    if (needsLazyExpiry || hasIncrementUsage || hasFeatureUsage) {
      const committed = this.licenses.commitValidationSideEffects(license.id, {
        applyLazyExpiryTrigger: needsLazyExpiry ? 'FROM_FIRST_VALIDATION' : undefined,
        incrementUsage: hasIncrementUsage ? input.incrementUsage : undefined,
        featureUsage: hasFeatureUsage ? input.featureUsage : undefined,
        nowMs,
      });
      if (!committed.ok) {
        if (committed.code === 'QUOTA_EXCEEDED') {
          const failedEnt = committed.failedSlug
            ? committed.entitlements.find((e) => e.slug === committed.failedSlug)
            : undefined;
          this.webhooks?.enqueueEvent(
            'quota.exceeded',
            {
              licenseId: committed.license.id,
              productId: product.id,
              policyId: policy.id,
              uses: failedEnt ? failedEnt.uses : committed.license.uses,
              maxUses: failedEnt
                ? failedEnt.maxUses
                : (committed.license.maxUsesOverride ?? policy.maxUses),
              requestedDelta:
                committed.failedSlug && input.featureUsage
                  ? (input.featureUsage[committed.failedSlug] ?? null)
                  : (input.incrementUsage ?? null),
              featureSlug: committed.failedSlug ?? null,
            },
            product.id,
            nowMs,
          );
        }
        const failMessages: Record<Exclude<typeof committed.code, 'VALID'>, string> = {
          ENTITLEMENT_MISSING: committed.failedSlug
            ? `Feature entitlement "${committed.failedSlug}" is missing or expired`
            : 'Required entitlement is missing or expired',
          QUOTA_EXCEEDED: committed.failedSlug
            ? `Feature "${committed.failedSlug}" usage quota exceeded`
            : 'License metered usage quota exceeded',
          REVOKED: 'License has been revoked',
          BANNED: 'License is banned',
          SUSPENDED: 'License is suspended',
          FROZEN: 'License is currently frozen',
          EXPIRED: 'License has expired',
        };
        return fail(committed.code, failMessages[committed.code], {
          product,
          policy,
          license: committed.license,
          machine: matchedMachine,
          entitlements: committed.entitlements,
        });
      }
      finalLicense = committed.license;
      finalEntitlements = committed.entitlements;
    }

    return {
      valid: true,
      code: 'VALID',
      httpStatus: 200,
      message: 'License is valid',
      product,
      policy,
      license: finalLicense,
      machine: matchedMachine,
      entitlements: finalEntitlements,
      driftDetected,
    };
  }
}
