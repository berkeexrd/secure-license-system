import type { TranslationKey } from '@/i18n/en';

export type StatusVariant = 'success' | 'warning' | 'danger' | 'info' | 'neutral';

const DOMAIN_STATUS_KEYS: Record<string, TranslationKey> = {
  active: 'status.active',
  inactive: 'status.inactive',
  suspended: 'status.suspended',
  frozen: 'status.frozen',
  expired: 'status.expired',
  revoked: 'status.revoked',
  banned: 'status.banned',
  archived: 'status.archived',
  dead: 'status.dead',
  deactivated: 'status.deactivated',
  released: 'status.released',
  retiring: 'status.retiring',
  healthy: 'status.healthy',
  degraded: 'status.degraded',
  valid: 'status.valid',
  tampered: 'status.tampered',
  unavailable: 'status.unavailable',
  low: 'status.low',
  medium: 'status.medium',
  high: 'status.high',
  critical: 'status.critical',
  pending: 'status.pending',
  delivered: 'status.delivered',
  retrying: 'status.retrying',
  dead_letter: 'status.dead_letter',
  failed: 'status.failed',
  started: 'status.started',
  completed: 'status.completed',
  cancelled: 'status.cancelled',
  resolved: 'status.resolved',
  unresolved: 'status.unresolved',
};

export function translateDomainStatus(
  rawStatus: string | null | undefined,
  t: (key: TranslationKey) => string,
): string {
  if (!rawStatus) return '—';
  const normalized = rawStatus.toLowerCase();
  const key = DOMAIN_STATUS_KEYS[normalized];
  return key ? t(key) : rawStatus;
}

export function mapDomainStatusToVariant(rawStatus: string | null | undefined): StatusVariant {
  if (!rawStatus) return 'neutral';
  const normalized = rawStatus.toLowerCase();

  if (
    normalized === 'active' ||
    normalized === 'valid' ||
    normalized === 'healthy' ||
    normalized === 'delivered' ||
    normalized === 'completed' ||
    normalized === 'resolved' ||
    normalized === 'connected' ||
    normalized === 'low'
  ) {
    return 'success';
  }

  if (
    normalized === 'suspended' ||
    normalized === 'frozen' ||
    normalized === 'retiring' ||
    normalized === 'retrying' ||
    normalized === 'pending' ||
    normalized === 'degraded' ||
    normalized === 'medium' ||
    normalized === 'warning' ||
    normalized === 'connecting' ||
    normalized === 'expiring'
  ) {
    return 'warning';
  }

  if (
    normalized === 'revoked' ||
    normalized === 'banned' ||
    normalized === 'expired' ||
    normalized === 'dead' ||
    normalized === 'failed' ||
    normalized === 'dead_letter' ||
    normalized === 'tampered' ||
    normalized === 'critical' ||
    normalized === 'high' ||
    normalized === 'disconnected' ||
    normalized === 'unresolved'
  ) {
    return 'danger';
  }

  if (
    normalized === 'started' ||
    normalized === 'info' ||
    normalized === 'trial' ||
    normalized === 'floating' ||
    normalized === 'borrowed'
  ) {
    return 'info';
  }

  return 'neutral';
}
