import { useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import * as DialogPrimitive from '@radix-ui/react-dialog';
import { Command } from 'cmdk';
import {
  KeyRound,
  Languages,
  LogOut,
  Moon,
  PanelLeft,
  Search,
  ShieldCheck,
  Sun,
  Terminal,
} from 'lucide-react';
import { useAuth } from '@/contexts/auth-context';
import { useTheme } from '@/contexts/theme-context';
import { useI18n } from '@/i18n';
import { getVisibleNavItems } from '@/components/layout/nav-config';
import { rbac } from '@/lib/rbac';

export interface CommandPaletteProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onToggleSidebar: () => void;
}

export function CommandPalette({ open, onOpenChange, onToggleSidebar }: CommandPaletteProps) {
  const navigate = useNavigate();
  const { user, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const { t, toggleLocale } = useI18n();

  // Global Cmd/Ctrl+K works EVEN inside text inputs
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        onOpenChange(!open);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, onOpenChange]);

  const navItems = getVisibleNavItems(user?.role);

  const runAction = (fn: () => void) => {
    onOpenChange(false);
    fn();
  };

  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs" />
        <DialogPrimitive.Content className="fixed left-1/2 top-[15vh] z-50 w-[calc(100vw-2rem)] max-w-[560px] -translate-x-1/2 overflow-hidden rounded-xl border border-border-strong bg-popover text-popover-foreground shadow-2xl focus:outline-none">
          <DialogPrimitive.Title className="sr-only">
            {t('nav.openCommandPalette')}
          </DialogPrimitive.Title>
          <DialogPrimitive.Description className="sr-only">
            {t('command.placeholder')}
          </DialogPrimitive.Description>
          <Command label={t('nav.openCommandPalette')} className="flex flex-col">
            <div className="flex items-center gap-2 border-b border-border px-3.5 py-2.5">
              <Search className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              <Command.Input
                autoFocus
                placeholder={t('command.placeholder')}
                className="h-7 w-full bg-transparent text-sm text-foreground placeholder:text-subtle-foreground focus:outline-none"
              />
              <kbd className="hidden rounded border border-border bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground sm:inline">
                ESC
              </kbd>
            </div>
            <Command.List className="max-h-[360px] overflow-y-auto p-2">
              <Command.Empty className="py-8 text-center text-xs text-muted-foreground">
                {t('command.empty')}
              </Command.Empty>

              <Command.Group
                heading={t('command.groupNav')}
                className="mb-2 text-[11px] font-medium text-subtle-foreground [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5"
              >
                {navItems.map((item) => {
                  const Icon = item.icon;
                  return (
                    <Command.Item
                      key={item.key}
                      value={`${t(item.labelKey)} ${item.path}`}
                      onSelect={() => runAction(() => navigate(item.path))}
                      className="flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-foreground aria-selected:bg-accent"
                    >
                      <Icon className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                      <span className="flex-1 truncate">{t(item.labelKey)}</span>
                      <span className="font-mono text-[11px] text-subtle-foreground">
                        {item.path}
                      </span>
                    </Command.Item>
                  );
                })}
              </Command.Group>

              <Command.Group
                heading={t('command.groupActions')}
                className="mb-2 text-[11px] font-medium text-subtle-foreground [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5"
              >
                {rbac.canCreateLicenses(user?.role) ? (
                  <Command.Item
                    value={`${t('command.actionGenerateLicense')} license create`}
                    onSelect={() => runAction(() => navigate('/licenses?action=create'))}
                    className="flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-foreground aria-selected:bg-accent"
                  >
                    <KeyRound className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                    <span>{t('command.actionGenerateLicense')}</span>
                  </Command.Item>
                ) : null}

                {rbac.canViewAuditLogs(user?.role) ? (
                  <Command.Item
                    value={`${t('command.actionVerifyAudit')} audit verify`}
                    onSelect={() => runAction(() => navigate('/security?tab=audit&verify=1'))}
                    className="flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-foreground aria-selected:bg-accent"
                  >
                    <ShieldCheck className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                    <span>{t('command.actionVerifyAudit')}</span>
                  </Command.Item>
                ) : null}

                <Command.Item
                  value={`${t('command.actionOpenPlayground')} ed25519 crypto`}
                  onSelect={() => runAction(() => navigate('/playground'))}
                  className="flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-foreground aria-selected:bg-accent"
                >
                  <Terminal className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                  <span>{t('command.actionOpenPlayground')}</span>
                </Command.Item>
              </Command.Group>

              <Command.Group
                heading={t('command.groupPrefs')}
                className="text-[11px] font-medium text-subtle-foreground [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5"
              >
                <Command.Item
                  value={`${t('command.actionToggleTheme')} dark light`}
                  onSelect={() => runAction(toggleTheme)}
                  className="flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-foreground aria-selected:bg-accent"
                >
                  {theme === 'dark' ? (
                    <Sun className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                  ) : (
                    <Moon className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                  )}
                  <span>{t('command.actionToggleTheme')}</span>
                </Command.Item>

                <Command.Item
                  value={`${t('command.actionSwitchLocale')} turkish english tr en`}
                  onSelect={() => runAction(toggleLocale)}
                  className="flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-foreground aria-selected:bg-accent"
                >
                  <Languages className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                  <span>{t('command.actionSwitchLocale')}</span>
                </Command.Item>

                <Command.Item
                  value={`${t('command.actionToggleSidebar')} sidebar`}
                  onSelect={() => runAction(onToggleSidebar)}
                  className="flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-foreground aria-selected:bg-accent"
                >
                  <PanelLeft className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
                  <span>{t('command.actionToggleSidebar')}</span>
                </Command.Item>

                <Command.Item
                  value={`${t('command.actionSignOut')} logout`}
                  onSelect={() => runAction(() => void logout())}
                  className="flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-sm text-status-danger-fg aria-selected:bg-accent"
                >
                  <LogOut className="h-4 w-4" aria-hidden="true" />
                  <span>{t('command.actionSignOut')}</span>
                </Command.Item>
              </Command.Group>
            </Command.List>
          </Command>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}
