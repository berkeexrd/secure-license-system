import {
  Activity,
  Box,
  FolderLock,
  KeyRound,
  LayoutDashboard,
  MonitorSmartphone,
  Settings,
  ShieldAlert,
  SlidersHorizontal,
  Terminal,
  Users,
  Webhook,
  type LucideIcon,
} from 'lucide-react';
import type { TranslationKey } from '@/i18n/en';
import { canAccessRoute, type AppRouteKey } from '@/lib/rbac';
import type { UserRole } from '@/types/api';

export interface NavItemConfig {
  key: AppRouteKey;
  path: string;
  labelKey: TranslationKey;
  groupKey: TranslationKey;
  icon: LucideIcon;
}

export const NAV_ITEMS: NavItemConfig[] = [
  {
    key: 'overview',
    path: '/',
    labelKey: 'nav.overview',
    groupKey: 'nav.group.core',
    icon: LayoutDashboard,
  },
  {
    key: 'licenses',
    path: '/licenses',
    labelKey: 'nav.licenses',
    groupKey: 'nav.group.licensing',
    icon: KeyRound,
  },
  {
    key: 'machines',
    path: '/machines',
    labelKey: 'nav.machines',
    groupKey: 'nav.group.licensing',
    icon: MonitorSmartphone,
  },
  {
    key: 'products',
    path: '/products',
    labelKey: 'nav.products',
    groupKey: 'nav.group.catalog',
    icon: Box,
  },
  {
    key: 'users',
    path: '/users',
    labelKey: 'nav.users',
    groupKey: 'nav.group.access',
    icon: Users,
  },
  {
    key: 'files',
    path: '/files',
    labelKey: 'nav.files',
    groupKey: 'nav.group.protection',
    icon: FolderLock,
  },
  {
    key: 'variables',
    path: '/variables',
    labelKey: 'nav.variables',
    groupKey: 'nav.group.protection',
    icon: SlidersHorizontal,
  },
  {
    key: 'security',
    path: '/security',
    labelKey: 'nav.security',
    groupKey: 'nav.group.security',
    icon: ShieldAlert,
  },
  {
    key: 'integrations',
    path: '/integrations',
    labelKey: 'nav.integrations',
    groupKey: 'nav.group.security',
    icon: Webhook,
  },
  {
    key: 'playground',
    path: '/playground',
    labelKey: 'nav.playground',
    groupKey: 'nav.group.developer',
    icon: Terminal,
  },
  {
    key: 'settings',
    path: '/settings',
    labelKey: 'nav.settings',
    groupKey: 'nav.group.system',
    icon: Settings,
  },
];

export const BRAND_ICON = Activity;

/**
 * Segment-boundary route matcher: `/licenses` matches `/licenses` and `/licenses/123`,
 * never `/licenses-v2`.
 */
export function isNavPathActive(currentPathname: string, itemPath: string): boolean {
  if (itemPath === '/') {
    return currentPathname === '/';
  }
  return currentPathname === itemPath || currentPathname.startsWith(`${itemPath}/`);
}

export function getVisibleNavItems(role: UserRole | undefined | null): NavItemConfig[] {
  return NAV_ITEMS.filter((item) => canAccessRoute(role, item.key));
}
