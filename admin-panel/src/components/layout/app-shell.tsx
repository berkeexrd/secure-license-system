import { useCallback, useEffect, useState, type ReactNode } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import * as DialogPrimitive from '@radix-ui/react-dialog';
import * as DropdownMenu from '@radix-ui/react-dropdown-menu';
import * as Tooltip from '@radix-ui/react-tooltip';
import {
  ChevronDown,
  Languages,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Settings,
  Shield,
  Sun,
  X,
} from 'lucide-react';
import { cn } from '@/lib/cn';
import { useAuth } from '@/contexts/auth-context';
import { useTheme } from '@/contexts/theme-context';
import { useSse } from '@/contexts/sse-context';
import { useI18n } from '@/i18n';
import {
  getStoredSidebarCollapsed,
  setStoredSidebarCollapsed,
} from '@/lib/storage';
import {
  getVisibleNavItems,
  isNavPathActive,
  type NavItemConfig,
} from '@/components/layout/nav-config';
import { CommandPalette } from '@/components/layout/command-palette';
import { StatusBadge } from '@/components/ui/status-badge';

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName.toLowerCase();
  if (tag === 'input' || tag === 'textarea' || tag === 'select') return true;
  return target.isContentEditable;
}

export function AppShell({ children }: { children: ReactNode }) {
  const location = useLocation();
  const navigate = useNavigate();
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const { connectionState } = useSse();
  const { locale, toggleLocale, t } = useI18n();

  const [collapsed, setCollapsed] = useState<boolean>(() => getStoredSidebarCollapsed());
  const [mobileOpen, setMobileOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);

  const toggleSidebar = useCallback(() => {
    setCollapsed((prev) => {
      const next = !prev;
      setStoredSidebarCollapsed(next);
      return next;
    });
  }, []);

  // Desktop Cmd/Ctrl+B toggles sidebar ONLY when focus is NOT in an editable element
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'b') {
        if (isEditableElement(e.target)) return;
        e.preventDefault();
        toggleSidebar();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [toggleSidebar]);

  // Close mobile drawer on route change
  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  const navItems = getVisibleNavItems(user?.role);

  const groupedNav = navItems.reduce<Array<{ groupKey: NavItemConfig['groupKey']; items: NavItemConfig[] }>>(
    (acc, item) => {
      const existing = acc.find((g) => g.groupKey === item.groupKey);
      if (existing) {
        existing.items.push(item);
      } else {
        acc.push({ groupKey: item.groupKey, items: [item] });
      }
      return acc;
    },
    [],
  );

  const activeItem = navItems.find((item) => isNavPathActive(location.pathname, item.path));

  const sseVariant =
    connectionState === 'connected'
      ? 'success'
      : connectionState === 'connecting'
        ? 'warning'
        : 'neutral';

  const sseLabel =
    connectionState === 'connected'
      ? t('auth.sseConnected')
      : connectionState === 'connecting'
        ? t('auth.sseConnecting')
        : t('auth.sseDisconnected');

  const renderNavLinks = (isCollapsed: boolean, onLinkClick?: () => void) => (
    <nav aria-label={t('nav.main')} className="flex-1 space-y-4 overflow-y-auto px-2.5 py-3">
      {groupedNav.map((group) => (
        <div key={group.groupKey} className="space-y-1">
          {!isCollapsed ? (
            <div className="px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider text-subtle-foreground">
              {t(group.groupKey)}
            </div>
          ) : null}
          {group.items.map((item) => {
            const Icon = item.icon;
            const active = isNavPathActive(location.pathname, item.path);
            const linkEl = (
              <Link
                key={item.key}
                to={item.path}
                onClick={onLinkClick}
                aria-current={active ? 'page' : undefined}
                className={cn(
                  'group flex items-center gap-2.5 rounded-md px-2.5 py-2 text-sm font-medium transition-colors',
                  isCollapsed && 'justify-center px-0',
                  active
                    ? 'bg-accent text-foreground'
                    : 'text-muted-foreground hover:bg-accent/60 hover:text-foreground',
                )}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                {!isCollapsed ? <span className="truncate">{t(item.labelKey)}</span> : null}
              </Link>
            );

            if (!isCollapsed) return linkEl;

            return (
              <Tooltip.Root key={item.key} delayDuration={150}>
                <Tooltip.Trigger asChild>{linkEl}</Tooltip.Trigger>
                <Tooltip.Portal>
                  <Tooltip.Content
                    side="right"
                    sideOffset={8}
                    className="z-50 rounded-md border border-border-strong bg-popover px-2.5 py-1 text-xs font-medium text-popover-foreground shadow-lg"
                  >
                    {t(item.labelKey)}
                  </Tooltip.Content>
                </Tooltip.Portal>
              </Tooltip.Root>
            );
          })}
        </div>
      ))}
    </nav>
  );

  return (
    <Tooltip.Provider>
      <div className="flex min-h-screen w-full max-w-full bg-background text-foreground">
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-md focus:bg-primary focus:px-3 focus:py-2 focus:text-xs focus:font-medium focus:text-primary-foreground"
        >
          {t('nav.skipToContent')}
        </a>

        {/* Desktop Sidebar (>= 1024px) — NO focus trap */}
        <aside
          className={cn(
            'hidden shrink-0 flex-col border-r border-border bg-sidebar transition-[width] duration-200 lg:flex',
            collapsed ? 'w-[64px]' : 'w-[248px]',
          )}
        >
          <div
            className={cn(
              'flex h-14 items-center border-b border-border px-3',
              collapsed ? 'justify-center' : 'justify-between',
            )}
          >
            <Link
              to="/"
              className="flex min-w-0 items-center gap-2 font-semibold tracking-tight text-foreground"
            >
              <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border-strong bg-card">
                <Shield className="h-4 w-4 text-foreground" aria-hidden="true" />
              </span>
              {!collapsed ? <span className="truncate text-sm">{t('common.appName')}</span> : null}
            </Link>
            {!collapsed ? (
              <button
                type="button"
                onClick={toggleSidebar}
                aria-label={t('nav.collapseSidebar')}
                title={`${t('nav.collapseSidebar')} (Ctrl+B)`}
                className="rounded-md p-1.5 text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
              >
                <PanelLeftClose className="h-4 w-4" aria-hidden="true" />
              </button>
            ) : null}
          </div>

          {renderNavLinks(collapsed)}

          <div className="border-t border-border p-2.5">
            {collapsed ? (
              <button
                type="button"
                onClick={toggleSidebar}
                aria-label={t('nav.expandSidebar')}
                title={`${t('nav.expandSidebar')} (Ctrl+B)`}
                className="flex w-full items-center justify-center rounded-md p-2 text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
              >
                <PanelLeftOpen className="h-4 w-4" aria-hidden="true" />
              </button>
            ) : (
              <div className="flex items-center justify-between gap-2 rounded-md border border-border bg-card px-2.5 py-2 text-xs">
                <div className="min-w-0">
                  <div className="truncate font-medium text-foreground">{user?.username}</div>
                  <div className="truncate font-mono text-[11px] text-subtle-foreground">
                    {user?.role}
                  </div>
                </div>
                <kbd className="rounded border border-border bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                  ⌘B
                </kbd>
              </div>
            )}
          </div>
        </aside>

        {/* Mobile Radix Sheet (< 1024px) */}
        <DialogPrimitive.Root open={mobileOpen} onOpenChange={setMobileOpen}>
          <DialogPrimitive.Portal>
            <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs lg:hidden" />
            <DialogPrimitive.Content className="fixed inset-y-0 left-0 z-50 flex h-[100dvh] w-[280px] max-w-[85vw] flex-col border-r border-border-strong bg-sidebar text-foreground shadow-2xl focus:outline-none lg:hidden">
              <div className="flex h-14 items-center justify-between border-b border-border px-4">
                <DialogPrimitive.Title className="flex items-center gap-2 text-sm font-semibold">
                  <Shield className="h-4 w-4" aria-hidden="true" />
                  <span>{t('common.appName')}</span>
                </DialogPrimitive.Title>
                <DialogPrimitive.Description className="sr-only">
                  {t('nav.main')}
                </DialogPrimitive.Description>
                <DialogPrimitive.Close asChild>
                  <button
                    type="button"
                    aria-label={t('common.close')}
                    className="rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground"
                  >
                    <X className="h-4 w-4" aria-hidden="true" />
                  </button>
                </DialogPrimitive.Close>
              </div>
              {renderNavLinks(false, () => setMobileOpen(false))}
            </DialogPrimitive.Content>
          </DialogPrimitive.Portal>
        </DialogPrimitive.Root>

        {/* Main Content Column */}
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-2 border-b border-border bg-background/85 px-3 backdrop-blur sm:px-6">
            <div className="flex min-w-0 items-center gap-2">
              <button
                type="button"
                onClick={() => setMobileOpen(true)}
                aria-label={t('nav.openMenu')}
                className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-border bg-card text-foreground hover:bg-accent lg:hidden"
              >
                <Menu className="h-4 w-4" aria-hidden="true" />
              </button>
              <span className="truncate text-sm font-semibold tracking-tight text-foreground">
                {activeItem ? t(activeItem.labelKey) : t('common.appName')}
              </span>
            </div>

            <div className="flex shrink-0 items-center gap-1.5 sm:gap-2">
              {/* Command Palette Trigger */}
              <button
                type="button"
                onClick={() => setCommandOpen(true)}
                aria-label={t('nav.openCommandPalette')}
                className="inline-flex h-8 items-center gap-2 rounded-md border border-border bg-card px-2 text-xs text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground sm:px-2.5"
              >
                <Search className="h-3.5 w-3.5" aria-hidden="true" />
                <span className="hidden md:inline">{t('common.search')}…</span>
                <kbd className="hidden rounded border border-border bg-muted px-1 py-0.5 font-mono text-[10px] sm:inline">
                  ⌘K
                </kbd>
              </button>

              {/* Live SSE Status */}
              <div className="hidden sm:block">
                <StatusBadge
                  variant={sseVariant}
                  label={sseLabel}
                  pulse={connectionState === 'connected'}
                  live
                />
              </div>

              {/* Locale Toggle */}
              <button
                type="button"
                onClick={toggleLocale}
                aria-label={t('common.switchLocale')}
                title={t('common.switchLocale')}
                className="inline-flex h-8 items-center gap-1 rounded-md border border-border bg-card px-2 font-mono text-xs font-medium text-foreground transition-colors hover:border-border-strong hover:bg-accent"
              >
                <Languages className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                <span>{locale.toUpperCase()}</span>
              </button>

              {/* Theme Toggle */}
              <button
                type="button"
                onClick={toggleTheme}
                aria-label={t('common.switchTheme')}
                title={theme === 'dark' ? t('common.themeLight') : t('common.themeDark')}
                className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-border bg-card text-foreground transition-colors hover:border-border-strong hover:bg-accent"
              >
                {theme === 'dark' ? (
                  <Sun className="h-4 w-4" aria-hidden="true" />
                ) : (
                  <Moon className="h-4 w-4" aria-hidden="true" />
                )}
              </button>

              {/* User Menu */}
              <DropdownMenu.Root>
                <DropdownMenu.Trigger asChild>
                  <button
                    type="button"
                    aria-label={t('nav.userMenu')}
                    title={user?.username ?? t('nav.userMenu')}
                    className="inline-flex h-8 items-center gap-1.5 rounded-md border border-border bg-card px-2 text-xs font-medium text-foreground transition-colors hover:border-border-strong hover:bg-accent"
                  >
                    <span className="flex h-5 w-5 items-center justify-center rounded-full bg-primary font-mono text-[10px] font-semibold uppercase text-primary-foreground">
                      {(user?.username ?? 'A').slice(0, 1)}
                    </span>
                    <span className="hidden max-w-[110px] truncate md:inline">
                      {user?.username}
                    </span>
                    <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                  </button>
                </DropdownMenu.Trigger>
                <DropdownMenu.Portal>
                  <DropdownMenu.Content
                    align="end"
                    sideOffset={6}
                    className="z-50 min-w-[200px] rounded-lg border border-border-strong bg-popover p-1.5 text-popover-foreground shadow-xl"
                  >
                    <div className="border-b border-border px-2.5 py-2">
                      <div className="truncate text-xs font-semibold text-foreground">
                        {user?.username}
                      </div>
                      <div className="truncate text-[11px] text-muted-foreground">
                        {user?.email}
                      </div>
                      <div className="mt-1 font-mono text-[10px] uppercase tracking-wider text-subtle-foreground">
                        {user?.role}
                      </div>
                    </div>
                    <DropdownMenu.Item
                      onSelect={() => navigate('/settings')}
                      className="mt-1 flex cursor-pointer items-center gap-2 rounded-md px-2.5 py-1.5 text-xs text-foreground outline-none hover:bg-accent focus:bg-accent"
                    >
                      <Settings className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
                      <span>{t('nav.settings')}</span>
                    </DropdownMenu.Item>
                    <DropdownMenu.Separator className="my-1 h-px bg-border" />
                    <DropdownMenu.Item
                      onSelect={() => void logout()}
                      className="flex cursor-pointer items-center gap-2 rounded-md px-2.5 py-1.5 text-xs text-status-danger-fg outline-none hover:bg-accent focus:bg-accent"
                    >
                      <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                      <span>{t('auth.signOut')}</span>
                    </DropdownMenu.Item>
                  </DropdownMenu.Content>
                </DropdownMenu.Portal>
              </DropdownMenu.Root>
            </div>
          </header>

          <main
            id="main-content"
            className="mx-auto w-full max-w-[1440px] flex-1 min-w-0 px-3 py-5 sm:px-6 sm:py-6"
          >
            {children}
          </main>
        </div>

        <CommandPalette
          open={commandOpen}
          onOpenChange={setCommandOpen}
          onToggleSidebar={toggleSidebar}
        />
      </div>
    </Tooltip.Provider>
  );
}
