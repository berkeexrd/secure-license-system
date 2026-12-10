import { rbac } from '@/lib/rbac';
import type { OfflineCertAlg, UserRole } from '@/types/api';

export interface VariablePatchDraft {
  value: string;
  isSecret: boolean;
  requiredEntitlement: string;
}

export interface VariablePatchExisting {
  value: string;
  isSecret: boolean;
  requiredEntitlement: string | null;
}

export type VariablePatchResult =
  | { ok: true; payload: Record<string, unknown> }
  | { ok: false; errorKey: 'secretDowngradeRequiresValue' | 'noChanges' };

/**
 * Builds a strict PATCH /api/v1/admin/variables/:id body complying with M3-B14:
 * - Never sends an empty `{}` body.
 * - For an existing secret variable, omits `value` when blank (preserves encrypted ciphertext).
 * - Blocks toggling `isSecret` from true -> false unless a replacement `value` is provided.
 */
export function buildVariablePatchPayload(
  existing: VariablePatchExisting,
  draft: VariablePatchDraft,
): VariablePatchResult {
  if (existing.isSecret && !draft.isSecret && draft.value.length === 0) {
    return { ok: false, errorKey: 'secretDowngradeRequiresValue' };
  }

  const payload: Record<string, unknown> = {};

  if (existing.isSecret) {
    if (draft.value.length > 0) {
      payload.value = draft.value;
    }
  } else if (draft.value !== existing.value) {
    payload.value = draft.value;
  }

  if (draft.isSecret !== existing.isSecret) {
    payload.isSecret = draft.isSecret;
  }

  const nextEnt = draft.requiredEntitlement.trim() || null;
  const prevEnt = existing.requiredEntitlement ?? null;
  if (nextEnt !== prevEnt) {
    payload.requiredEntitlement = nextEnt;
  }

  if (Object.keys(payload).length === 0) {
    return { ok: false, errorKey: 'noChanges' };
  }

  return { ok: true, payload };
}

export type ParsedHeadersResult =
  | { ok: true; headers: Record<string, string> | undefined }
  | { ok: false; error: 'invalid_json' | 'must_be_object' | 'invalid_entry' };

/**
 * Parses and validates optional webhook custom headers JSON (`Record<string, string>`).
 * Blank input returns `{ ok: true, headers: undefined }` so existing headers are untouched on PATCH
 * and omitted on POST.
 */
export function parseCustomHeadersJson(raw: string): ParsedHeadersResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: true, headers: undefined };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { ok: false, error: 'invalid_json' };
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, error: 'must_be_object' };
  }
  const result: Record<string, string> = {};
  for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
    const key = k.trim();
    if (!key || typeof v !== 'string' || v.length > 1024) {
      return { ok: false, error: 'invalid_entry' };
    }
    result[key] = v;
  }
  return { ok: true, headers: result };
}

/**
 * Strips immutable creation-only fields (`productId`, `model`) from a policy payload
 * before sending `PATCH /api/v1/admin/policies/:id`.
 */
export function buildPolicyPatchPayload<
  T extends { productId?: unknown; model?: unknown },
>(payload: T): Omit<T, 'productId' | 'model'> {
  const { productId: _ignoredProduct, model: _ignoredModel, ...patchBody } = payload;
  return patchBody;
}

/**
 * Guarantees `includeSecrets` is only true when the algorithm is `aes-256-gcm+ed25519`
 * and the caller role has permission to embed secret variables.
 */
export function resolveOfflineCertIncludeSecrets(
  alg: OfflineCertAlg,
  checked: boolean,
  role: UserRole | undefined | null,
): boolean {
  return alg === 'aes-256-gcm+ed25519' && checked && rbac.canIncludeOfflineCertSecrets(role);
}

export type SecurityTab = 'audit' | 'anomalies' | 'blacklists';

/**
 * Validates `?tab=` for SecurityPage against the caller's RBAC capability so `support`
 * deep-linking to `/security?tab=audit` falls back cleanly instead of rendering 0 panels.
 */
export function resolveSecurityTab(
  requestedTab: string | null | undefined,
  canViewAudit: boolean,
): SecurityTab {
  const allowed: SecurityTab[] = canViewAudit
    ? ['audit', 'anomalies', 'blacklists']
    : ['anomalies', 'blacklists'];
  if (requestedTab && (allowed as string[]).includes(requestedTab)) {
    return requestedTab as SecurityTab;
  }
  return canViewAudit ? 'audit' : 'anomalies';
}

/**
 * Detects expected server-initiated SSE stream disconnects caused by TOTP 2FA enable rotation
 * so the UI reconnects cleanly without displaying an alarming amber warning toast.
 */
export function isExpectedTotpRotationDisconnect(reason: string): boolean {
  return /two-factor|totp/i.test(reason);
}

/**
 * Detects exact server-initiated SSE stream disconnects caused by intentional admin logout
 * (`'Admin logged out'`) so sibling tabs sign out cleanly without firing a 401 session probe
 * or warning toast, while custom SOC kick reasons containing "logged out" still trigger warnings.
 */
export function isExpectedLogoutDisconnect(reason: string): boolean {
  return reason.trim().toLowerCase() === 'admin logged out';
}
