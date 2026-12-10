import type { UserRole } from '@/types/api';

export function isSuperAdmin(role: UserRole | undefined | null): boolean {
  return role === 'super_admin';
}

export function isAdmin(role: UserRole | undefined | null): boolean {
  return role === 'super_admin' || role === 'admin';
}

export function isAdminOrAuditor(role: UserRole | undefined | null): boolean {
  return role === 'super_admin' || role === 'admin' || role === 'auditor';
}

export function isAdminSupportAuditor(role: UserRole | undefined | null): boolean {
  return role === 'super_admin' || role === 'admin' || role === 'support' || role === 'auditor';
}

export function isAdminOrReseller(role: UserRole | undefined | null): boolean {
  return role === 'super_admin' || role === 'admin' || role === 'reseller';
}

export function isAdminResellerSupport(role: UserRole | undefined | null): boolean {
  return role === 'super_admin' || role === 'admin' || role === 'reseller' || role === 'support';
}

export function isAdminOrSupport(role: UserRole | undefined | null): boolean {
  return role === 'super_admin' || role === 'admin' || role === 'support';
}

export type AppRouteKey =
  | 'overview'
  | 'licenses'
  | 'machines'
  | 'products'
  | 'users'
  | 'files'
  | 'variables'
  | 'security'
  | 'integrations'
  | 'playground'
  | 'settings';

export function canAccessRoute(role: UserRole | undefined | null, route: AppRouteKey): boolean {
  if (!role || role === 'user') return false;
  switch (route) {
    case 'overview':
    case 'licenses':
    case 'machines':
    case 'products':
    case 'files':
    case 'variables':
    case 'playground':
    case 'settings':
      return true;
    case 'users':
    case 'security':
      return isAdminSupportAuditor(role);
    case 'integrations':
      return isAdminOrAuditor(role);
  }
}

export const rbac = {
  isSuperAdmin,
  isAdmin,
  isAdminOrAuditor,
  isAdminSupportAuditor,
  isAdminOrReseller,
  isAdminResellerSupport,
  isAdminOrSupport,
  canAccessRoute,
  canManageProducts: isAdmin,
  canCreateLicenses: isAdminOrReseller,
  canBulkRevokeLicenses: isAdmin,
  canPatchLicenseOwnerOrPolicy: isAdmin,
  canMutateLicenseOperational: isAdminResellerSupport,
  canMutateLicenseAdmin: isAdmin,
  canIssueOfflineCert: isAdminOrReseller,
  canIncludeOfflineCertSecrets: isAdmin,
  canDeactivateMachines: isAdminResellerSupport,
  canViewAdminSessions: isAdminOrAuditor,
  canKickClientSession: isAdminOrSupport,
  canKickAdminSession: isAdmin,
  canViewUsers: isAdminSupportAuditor,
  canManageUsers: isAdmin,
  canKickUserSessions: isAdminOrSupport,
  canManageFiles: isAdmin,
  canManageVariables: isAdmin,
  canRevealVariables: isAdmin,
  canViewBlacklists: isAdminSupportAuditor,
  canManageBlacklists: isAdmin,
  canViewAnomalies: isAdminSupportAuditor,
  canResolveAnomalies: isAdminOrSupport,
  canViewAuditLogs: isAdminOrAuditor,
  canCreateAuditCheckpoint: isAdmin,
  canViewIntegrations: isAdminOrAuditor,
  canManageWebhooks: isAdmin,
  canManageApiKeys: isAdmin,
  canManageSigningKeys: isAdmin,
  canViewSystemSettings: isAdminOrAuditor,
  canEditSystemSettings: isAdmin,
  canCreateBackup: isAdmin,
};
