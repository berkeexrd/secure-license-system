import type {
  EffectiveEntitlement,
  EnumerationProtection,
  LicenseRecord,
  MachineComponentInput,
  MachineRecord,
  PolicyRecord,
  ProductRecord,
} from './domain.js';

export type ValidationCode =
  | 'MALFORMED_REQUEST'
  | 'RATE_LIMITED'
  | 'CLOCK_SKEW'
  | 'REPLAY_DETECTED'
  | 'KILL_SWITCH_ACTIVE'
  | 'KEY_FORMAT_INVALID'
  | 'NOT_FOUND'
  | 'PRODUCT_SCOPE_MISMATCH'
  | 'BLACKLISTED'
  | 'BANNED'
  | 'REVOKED'
  | 'SUSPENDED'
  | 'FROZEN'
  | 'EXPIRED'
  | 'VERSION_OUTDATED'
  | 'CHECKSUM_MISMATCH'
  | 'VM_NOT_ALLOWED'
  | 'FINGERPRINT_SCOPE_REQUIRED'
  | 'FINGERPRINT_MISMATCH'
  | 'CONDITION_MISMATCH'
  | 'TRIAL_ALREADY_USED'
  | 'TOO_MANY_MACHINES'
  | 'TOO_MANY_PROCESSES'
  | 'TOO_MANY_CORES'
  | 'TOO_MUCH_MEMORY'
  | 'TOO_MUCH_DISK'
  | 'HEARTBEAT_NOT_STARTED'
  | 'HEARTBEAT_DEAD'
  | 'HWID_RESET_COOLDOWN'
  | 'ENTITLEMENT_MISSING'
  | 'QUOTA_EXCEEDED'
  | 'VALID';

export const VALIDATION_HTTP_STATUS: Readonly<Record<ValidationCode, number>> = Object.freeze({
  MALFORMED_REQUEST: 400,
  RATE_LIMITED: 429,
  CLOCK_SKEW: 400,
  REPLAY_DETECTED: 409,
  KILL_SWITCH_ACTIVE: 503,
  KEY_FORMAT_INVALID: 400,
  NOT_FOUND: 404,
  PRODUCT_SCOPE_MISMATCH: 403,
  BLACKLISTED: 403,
  BANNED: 403,
  REVOKED: 403,
  SUSPENDED: 403,
  FROZEN: 403,
  EXPIRED: 403,
  VERSION_OUTDATED: 426,
  CHECKSUM_MISMATCH: 403,
  VM_NOT_ALLOWED: 403,
  FINGERPRINT_SCOPE_REQUIRED: 400,
  FINGERPRINT_MISMATCH: 403,
  CONDITION_MISMATCH: 403,
  TRIAL_ALREADY_USED: 403,
  TOO_MANY_MACHINES: 409,
  TOO_MANY_PROCESSES: 409,
  TOO_MANY_CORES: 409,
  TOO_MUCH_MEMORY: 409,
  TOO_MUCH_DISK: 409,
  HEARTBEAT_NOT_STARTED: 403,
  HEARTBEAT_DEAD: 403,
  HWID_RESET_COOLDOWN: 429,
  ENTITLEMENT_MISSING: 403,
  QUOTA_EXCEEDED: 400,
  VALID: 200,
});

export const STRICT_COLLAPSE_CODES: ReadonlySet<ValidationCode> = new Set<ValidationCode>([
  'KEY_FORMAT_INVALID',
  'NOT_FOUND',
  'PRODUCT_SCOPE_MISMATCH',
  'BLACKLISTED',
  'BANNED',
  'REVOKED',
  'SUSPENDED',
  'FROZEN',
  'EXPIRED',
  'CONDITION_MISMATCH',
]);

export interface ValidationPipelineInput {
  productIdOrSlug: string;
  licenseKey: string;
  fingerprint?: string | null;
  components?: MachineComponentInput[];
  clientVersion?: string | null;
  binarySha256?: string | null;
  isVm?: boolean;
  requiredEntitlements?: string[];
  conditions?: Record<string, unknown>;
  incrementUsage?: number;
  featureUsage?: Record<string, number>;
  clientIp?: string | null;
  asn?: string | null;
  nonce?: string | null;
  challengeNonce?: string | null;
  timestampMs?: number | null;
  requireHeartbeatActive?: boolean;
  checkActivationCapacity?: boolean;
  cores?: number | null;
  memoryBytes?: number | null;
  diskBytes?: number | null;
  instanceId?: string | null;
  skipRateLimit?: boolean;
  skipReplayCheck?: boolean;
  skipClockSkewCheck?: boolean;
  nowMs?: number;
}

export interface ValidationPipelineResult {
  valid: boolean;
  code: ValidationCode;
  httpStatus: number;
  message: string;
  product?: ProductRecord;
  policy?: PolicyRecord;
  license?: LicenseRecord;
  machine?: MachineRecord | null;
  entitlements?: EffectiveEntitlement[];
  driftDetected?: boolean;
  details?: Record<string, unknown>;
}

export interface ExternalValidationFormat {
  httpStatus: number;
  externalCode: string;
  externalMessage: string;
  internalCode: ValidationCode;
}

export function formatExternalValidationResponse(
  result: ValidationPipelineResult,
  opts: {
    mode: 'public' | 'server_rpc';
    enumerationProtection: EnumerationProtection;
  },
): ExternalValidationFormat {
  if (opts.mode === 'server_rpc') {
    // Steps 0..3 stay transport HTTP codes; steps 4..29 return HTTP 200 with deterministic code
    const transportCodes = new Set<ValidationCode>([
      'MALFORMED_REQUEST',
      'RATE_LIMITED',
      'CLOCK_SKEW',
      'REPLAY_DETECTED',
    ]);
    return {
      httpStatus: transportCodes.has(result.code) ? result.httpStatus : 200,
      externalCode: result.code,
      externalMessage: result.message,
      internalCode: result.code,
    };
  }

  if (
    opts.enumerationProtection === 'STRICT' &&
    !result.valid &&
    STRICT_COLLAPSE_CODES.has(result.code)
  ) {
    return {
      httpStatus: 404,
      externalCode: 'INVALID_LICENSE',
      externalMessage: 'License is invalid or unavailable',
      internalCode: result.code,
    };
  }

  return {
    httpStatus: result.httpStatus,
    externalCode: result.code,
    externalMessage: result.message,
    internalCode: result.code,
  };
}
