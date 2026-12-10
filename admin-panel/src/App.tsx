import { BrowserRouter, Link, Navigate, Route, Routes } from 'react-router-dom';
import { MotionConfig } from 'framer-motion';
import { ShieldAlert } from 'lucide-react';
import { Toaster } from 'sonner';
import type { ReactNode } from 'react';
import { ThemeProvider, useTheme } from '@/contexts/theme-context';
import { I18nProvider, useI18n } from '@/i18n';
import { AuthProvider, useAuth } from '@/contexts/auth-context';
import { SseProvider } from '@/contexts/sse-context';
import { AppShell } from '@/components/layout/app-shell';
import { SpotlightCard } from '@/components/21st/spotlight-card';
import { StatusBadge } from '@/components/ui/status-badge';
import { Button } from '@/components/ui/button';
import { canAccessRoute, type AppRouteKey } from '@/lib/rbac';
import { LoginPage } from '@/pages/login-page';
import { OverviewPage } from '@/pages/overview-page';
import { LicensesPage } from '@/pages/licenses-page';
import { MachinesPage } from '@/pages/machines-page';
import { ProductsPage } from '@/pages/products-page';
import { UsersPage } from '@/pages/users-page';
import { FilesPage } from '@/pages/files-page';
import { VariablesPage } from '@/pages/variables-page';
import { SecurityPage } from '@/pages/security-page';
import { IntegrationsPage } from '@/pages/integrations-page';
import { PlaygroundPage } from '@/pages/playground-page';
import { SettingsPage } from '@/pages/settings-page';

function ProtectedRoute({
  routeKey,
  children,
}: {
  routeKey: AppRouteKey;
  children: ReactNode;
}) {
  const { status, user } = useAuth();
  const { t } = useI18n();

  if (status === 'loading') {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background text-xs text-muted-foreground">
        {t('common.loading')}
      </div>
    );
  }

  if (status !== 'authenticated' || !user) {
    return <Navigate to="/login" replace />;
  }

  if (!canAccessRoute(user.role, routeKey)) {
    return (
      <AppShell>
        <div className="flex min-h-[50vh] items-center justify-center px-2 py-10">
          <SpotlightCard
            data-testid="access-denied-card"
            className="w-full max-w-md space-y-4 p-6 text-center"
          >
            <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-lg border border-status-danger-border bg-status-danger-bg text-status-danger-fg">
              <ShieldAlert className="h-5 w-5" aria-hidden="true" />
            </div>
            <div className="space-y-1.5">
              <h1 className="text-base font-semibold tracking-tight text-foreground">
                {t('common.accessDeniedTitle')}
              </h1>
              <p className="text-xs text-muted-foreground">{t('common.accessDeniedDesc')}</p>
            </div>
            <div className="flex items-center justify-center gap-2 text-xs text-muted-foreground">
              <span>{t('common.currentRole')}:</span>
              <StatusBadge variant="neutral" label={user.role} />
            </div>
            <div className="pt-1">
              <Button asChild size="sm">
                <Link to="/">{t('common.returnToOverview')}</Link>
              </Button>
            </div>
          </SpotlightCard>
        </div>
      </AppShell>
    );
  }

  return <AppShell>{children}</AppShell>;
}

function ThemedToaster() {
  const { theme } = useTheme();
  return <Toaster theme={theme} position="bottom-right" richColors closeButton />;
}

export function App() {
  return (
    <MotionConfig reducedMotion="user">
      <ThemeProvider>
        <I18nProvider>
          <AuthProvider>
            <SseProvider>
              <BrowserRouter>
                <Routes>
                  <Route path="/login" element={<LoginPage />} />
                  <Route
                    path="/"
                    element={
                      <ProtectedRoute routeKey="overview">
                        <OverviewPage />
                      </ProtectedRoute>
                    }
                  />
                  <Route
                    path="/licenses"
                    element={
                      <ProtectedRoute routeKey="licenses">
                        <LicensesPage />
                      </ProtectedRoute>
                    }
                  />
                  <Route
                    path="/machines"
                    element={
                      <ProtectedRoute routeKey="machines">
                        <MachinesPage />
                      </ProtectedRoute>
                    }
                  />
                  <Route
                    path="/products"
                    element={
                      <ProtectedRoute routeKey="products">
                        <ProductsPage />
                      </ProtectedRoute>
                    }
                  />
                  <Route
                    path="/users"
                    element={
                      <ProtectedRoute routeKey="users">
                        <UsersPage />
                      </ProtectedRoute>
                    }
                  />
                  <Route
                    path="/files"
                    element={
                      <ProtectedRoute routeKey="files">
                        <FilesPage />
                      </ProtectedRoute>
                    }
                  />
                  <Route
                    path="/variables"
                    element={
                      <ProtectedRoute routeKey="variables">
                        <VariablesPage />
                      </ProtectedRoute>
                    }
                  />
                  <Route
                    path="/security"
                    element={
                      <ProtectedRoute routeKey="security">
                        <SecurityPage />
                      </ProtectedRoute>
                    }
                  />
                  <Route
                    path="/integrations"
                    element={
                      <ProtectedRoute routeKey="integrations">
                        <IntegrationsPage />
                      </ProtectedRoute>
                    }
                  />
                  <Route
                    path="/playground"
                    element={
                      <ProtectedRoute routeKey="playground">
                        <PlaygroundPage />
                      </ProtectedRoute>
                    }
                  />
                  <Route
                    path="/settings"
                    element={
                      <ProtectedRoute routeKey="settings">
                        <SettingsPage />
                      </ProtectedRoute>
                    }
                  />
                  <Route path="*" element={<Navigate to="/" replace />} />
                </Routes>
              </BrowserRouter>
              <ThemedToaster />
            </SseProvider>
          </AuthProvider>
        </I18nProvider>
      </ThemeProvider>
    </MotionConfig>
  );
}

export default App;
