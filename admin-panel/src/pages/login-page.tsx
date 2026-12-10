import { useEffect, useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  KeyRound,
  Languages,
  Lock,
  Moon,
  Sun,
} from 'lucide-react';
import { useAuth } from '@/contexts/auth-context';
import { useTheme } from '@/contexts/theme-context';
import { useI18n } from '@/i18n';
import { ApiError, apiRequest, buildApiUrl } from '@/lib/api';
import type { AuthSessionData } from '@/types/api';
import { BorderBeam } from '@/components/21st/border-beam';
import { ShimmerButton } from '@/components/21st/shimmer-button';
import { BrandLogo } from '@/components/brand/brand-logo';
import { Button } from '@/components/ui/button';
import { Input, Label } from '@/components/ui/input';
import { StatusBadge } from '@/components/ui/status-badge';

export function LoginPage() {
  const navigate = useNavigate();
  const { status, user, login, verifyTotp, logout, forceUnauthenticated } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const { locale, toggleLocale, t } = useI18n();

  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [cooldownSec, setCooldownSec] = useState(0);
  const [serverHealthy, setServerHealthy] = useState<boolean | null>(null);

  useEffect(() => {
    if (status === 'authenticated') {
      navigate('/', { replace: true });
    }
  }, [status, navigate]);

  useEffect(() => {
    let active = true;
    fetch(buildApiUrl('/health'), { credentials: 'include' })
      .then((r) => {
        if (active) setServerHealthy(r.ok);
      })
      .catch(() => {
        if (active) setServerHealthy(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (cooldownSec <= 0) return;
    const timer = window.setInterval(() => {
      setCooldownSec((prev) => (prev > 1 ? prev - 1 : 0));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [cooldownSec]);

  const handleLoginSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSubmitting(true);
    try {
      const res = await login(identifier.trim(), password);
      setPassword('');
      if (!res.requiresTotp) {
        navigate('/', { replace: true });
      }
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 429) {
          const wait = err.retryAfter ?? 60;
          setCooldownSec(wait);
          setErrorMsg(t('auth.rateLimited', { seconds: wait }));
        } else if (err.status === 401) {
          setErrorMsg(t('auth.invalidCredentials'));
        } else {
          setErrorMsg(err.message);
        }
      } else {
        setErrorMsg(t('errors.network'));
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleTotpSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSubmitting(true);
    try {
      await verifyTotp(totpCode.trim());
      setTotpCode('');
      navigate('/', { replace: true });
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 429) {
          const wait = err.retryAfter ?? 60;
          setCooldownSec(wait);
          setErrorMsg(t('auth.rateLimited', { seconds: wait }));
        } else if (err.status === 401) {
          setErrorMsg(err.message || t('auth.invalidCredentials'));
          try {
            const probe = await apiRequest<AuthSessionData>('/api/v1/admin/auth/session', {
              skipAuthHandlers: true,
            });
            if (!probe.data.requiresTotp) {
              setTotpCode('');
              forceUnauthenticated();
            }
          } catch (probeErr) {
            if (
              probeErr instanceof ApiError &&
              probeErr.status === 403 &&
              probeErr.code === 'TOTP_REQUIRED'
            ) {
              // Pending TOTP session is still alive (attempts 1..4) — stay on TOTP prompt
            } else {
              // Pending TOTP session revoked (e.g. 5 failed attempts) or expired — return to login form
              setTotpCode('');
              forceUnauthenticated();
            }
          }
        } else {
          setErrorMsg(err.message || t('auth.invalidCredentials'));
        }
      } else {
        setErrorMsg(t('errors.network'));
      }
    } finally {
      setSubmitting(false);
    }
  };

  const isLoadingSession = status === 'loading';
  const isPendingTotp = status === 'pending_totp';

  return (
    <div className="bg-dot-grid relative flex min-h-screen w-full flex-col items-center justify-center bg-background px-4 py-10 text-foreground">
      {/* Top right utility bar */}
      <div className="fixed right-4 top-4 z-20 flex items-center gap-2">
        {serverHealthy !== null ? (
          <StatusBadge
            variant={serverHealthy ? 'success' : 'danger'}
            label={serverHealthy ? t('auth.serverOnline') : t('auth.serverOffline')}
            pulse={serverHealthy}
          />
        ) : null}
        <button
          type="button"
          onClick={toggleLocale}
          aria-label={t('common.switchLocale')}
          className="inline-flex h-8 items-center gap-1 rounded-md border border-border bg-card px-2 font-mono text-xs font-medium text-foreground hover:border-border-strong hover:bg-accent"
        >
          <Languages className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
          <span>{locale.toUpperCase()}</span>
        </button>
        <button
          type="button"
          onClick={toggleTheme}
          aria-label={t('common.switchTheme')}
          className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-border bg-card text-foreground hover:border-border-strong hover:bg-accent"
        >
          {theme === 'dark' ? (
            <Sun className="h-4 w-4" aria-hidden="true" />
          ) : (
            <Moon className="h-4 w-4" aria-hidden="true" />
          )}
        </button>
      </div>

      {/* Centered BorderBeam Auth Card */}
      <div className="relative w-full max-w-[400px] overflow-hidden rounded-xl border border-border bg-card p-6 shadow-2xl sm:p-7">
        <BorderBeam />

        <div className="relative z-10">
          <div className="mb-6 flex items-center gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-border-strong bg-background">
              {isPendingTotp ? (
                <KeyRound className="h-5 w-5 text-foreground" aria-hidden="true" />
              ) : (
                <BrandLogo className="h-5 w-5 text-foreground" />
              )}
            </div>
            <div className="min-w-0">
              <h1 className="text-lg font-semibold tracking-tight text-foreground">
                {isPendingTotp ? t('auth.totpTitle') : t('auth.title')}
              </h1>
              <p className="text-xs text-muted-foreground">
                {isPendingTotp ? t('auth.totpSubtitle') : t('auth.subtitle')}
              </p>
            </div>
          </div>

          {errorMsg ? (
            <div
              role="alert"
              className="mb-4 rounded-md border border-status-danger-border bg-status-danger-bg px-3 py-2.5 text-xs text-status-danger-fg"
            >
              {errorMsg}
            </div>
          ) : null}

          {isLoadingSession ? (
            <div className="py-10 text-center text-xs text-muted-foreground">
              {t('common.loading')}
            </div>
          ) : isPendingTotp ? (
            <form onSubmit={(e) => void handleTotpSubmit(e)} className="space-y-4">
              {user ? (
                <div className="rounded-md border border-border bg-background px-3 py-2 font-mono text-xs text-muted-foreground">
                  {user.username} ({user.email})
                </div>
              ) : null}
              <div className="space-y-1.5">
                <Label htmlFor="totp-code">{t('auth.totpCode')}</Label>
                <Input
                  id="totp-code"
                  name="code"
                  type="text"
                  inputMode="text"
                  autoComplete="one-time-code"
                  autoFocus
                  required
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  placeholder={t('auth.totpPlaceholder')}
                  className="font-mono tracking-widest"
                />
              </div>

              <ShimmerButton
                type="submit"
                loading={submitting}
                disabled={cooldownSec > 0 || totpCode.trim().length < 4}
                className="w-full"
              >
                <Lock className="h-4 w-4" aria-hidden="true" />
                <span>{submitting ? t('auth.verifyingTotp') : t('auth.verifyTotp')}</span>
              </ShimmerButton>

              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="w-full text-muted-foreground"
                onClick={() => {
                  setErrorMsg(null);
                  setTotpCode('');
                  void logout();
                }}
              >
                {t('auth.backToLogin')}
              </Button>
            </form>
          ) : (
            <form onSubmit={(e) => void handleLoginSubmit(e)} className="space-y-4">
              <div className="space-y-1.5">
                <Label htmlFor="login-identifier">{t('auth.identifier')}</Label>
                <Input
                  id="login-identifier"
                  name="identifier"
                  type="text"
                  autoComplete="username"
                  autoFocus
                  required
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  placeholder={t('auth.identifierPlaceholder')}
                />
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="login-password">{t('auth.password')}</Label>
                <Input
                  id="login-password"
                  name="password"
                  type="password"
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={t('auth.passwordPlaceholder')}
                />
              </div>

              <ShimmerButton
                type="submit"
                loading={submitting}
                disabled={cooldownSec > 0 || !identifier.trim() || !password}
                className="w-full"
              >
                <Lock className="h-4 w-4" aria-hidden="true" />
                <span>{submitting ? t('auth.signingIn') : t('auth.signIn')}</span>
              </ShimmerButton>
            </form>
          )}

          <div className="mt-6 flex items-center justify-between border-t border-border pt-4 font-mono text-[11px] text-subtle-foreground">
            <span>Ed25519 · TLS 1.3</span>
            <span>v2.0</span>
          </div>
        </div>
      </div>
    </div>
  );
}
