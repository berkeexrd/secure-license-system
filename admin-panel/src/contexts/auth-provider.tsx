import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { toast } from 'sonner';
import {
  ApiError,
  apiRequest,
  clearCsrfToken,
  getCsrfToken,
  setApiHooks,
  setCsrfToken,
} from '@/lib/api';
import { AuthContext, type AuthStatus } from '@/contexts/auth-store';
import { beginSseLogoutTeardown, finishSseLogoutTeardown } from '@/contexts/sse-store';
import type {
  AuthLoginData,
  AuthSessionData,
  UserPublicDto,
  VerifyTotpData,
} from '@/types/api';

const SESSION_HINT_COOKIE_NAME = 'sls_session_hint';

function isLoginPathname(): boolean {
  if (typeof window === 'undefined') return false;
  return window.location.pathname.replace(/\/+$/, '') === '/login';
}

function hasSessionHintCookie(): boolean {
  if (typeof document === 'undefined') return false;
  return document.cookie.split(';').some((part) => {
    const trimmed = part.trim();
    return (
      trimmed === `${SESSION_HINT_COOKIE_NAME}=active` ||
      trimmed === `${SESSION_HINT_COOKIE_NAME}=pending`
    );
  });
}

function clearSessionHintCookie(): void {
  if (typeof document === 'undefined') return;
  const secureAttr =
    typeof window !== 'undefined' && window.location.protocol === 'https:' ? '; Secure' : '';
  document.cookie = `${SESSION_HINT_COOKIE_NAME}=; Path=/; Max-Age=0; SameSite=Strict${secureAttr}`;
}

function shouldSkipInitialSessionProbe(): boolean {
  return isLoginPathname() && !hasSessionHintCookie();
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>(() =>
    shouldSkipInitialSessionProbe() ? 'unauthenticated' : 'loading',
  );
  const [user, setUser] = useState<UserPublicDto | null>(null);
  const [session, setSession] = useState<AuthSessionData['session'] | null>(null);

  const forceUnauthenticated = useCallback(() => {
    clearCsrfToken();
    clearSessionHintCookie();
    setUser(null);
    setSession(null);
    setStatus('unauthenticated');
  }, []);

  const refreshSession = useCallback(async () => {
    try {
      const res = await apiRequest<AuthSessionData>('/api/v1/admin/auth/session', {
        skipAuthHandlers: true,
      });
      setCsrfToken(res.data.csrfToken);
      setUser(res.data.user);
      setSession(res.data.session);
      if (res.data.requiresTotp) {
        setStatus('pending_totp');
      } else if (res.data.authenticated) {
        setStatus('authenticated');
      } else {
        forceUnauthenticated();
      }
    } catch (err) {
      if (
        err instanceof ApiError &&
        err.status === 403 &&
        err.code === 'TOTP_REQUIRED' &&
        getCsrfToken() !== null
      ) {
        setStatus('pending_totp');
        return;
      }
      forceUnauthenticated();
    }
  }, [forceUnauthenticated]);

  useEffect(() => {
    setApiHooks({
      onUnauthorized: () => {
        forceUnauthenticated();
      },
      onTotpRequired: () => {
        setStatus('pending_totp');
      },
      onForbidden: (msg) => {
        toast.error(msg || 'Permission denied');
      },
    });
  }, [forceUnauthenticated]);

  useEffect(() => {
    if (shouldSkipInitialSessionProbe()) {
      setStatus('unauthenticated');
      return;
    }
    void refreshSession();
  }, [refreshSession]);

  const login = useCallback(async (identifier: string, password: string): Promise<AuthLoginData> => {
    finishSseLogoutTeardown();
    const res = await apiRequest<AuthLoginData>('/api/v1/admin/auth/login', {
      method: 'POST',
      body: { identifier, password },
      skipCsrf: true,
      skipAuthHandlers: true,
    });
    setCsrfToken(res.data.csrfToken);
    setUser(res.data.user);
    if (res.data.requiresTotp) {
      setStatus('pending_totp');
    } else {
      setStatus('authenticated');
      void apiRequest<AuthSessionData>('/api/v1/admin/auth/session', { skipAuthHandlers: true })
        .then((s) => {
          setCsrfToken(s.data.csrfToken);
          setSession(s.data.session);
        })
        .catch(() => undefined);
    }
    return res.data;
  }, []);

  const verifyTotp = useCallback(async (code: string): Promise<VerifyTotpData> => {
    finishSseLogoutTeardown();
    const res = await apiRequest<VerifyTotpData>('/api/v1/admin/auth/verify-totp', {
      method: 'POST',
      body: { code },
      skipAuthHandlers: true,
    });
    setCsrfToken(res.data.csrfToken);
    setUser(res.data.user);
    setStatus('authenticated');
    void apiRequest<AuthSessionData>('/api/v1/admin/auth/session', { skipAuthHandlers: true })
      .then((s) => {
        setCsrfToken(s.data.csrfToken);
        setSession(s.data.session);
      })
      .catch(() => undefined);
    return res.data;
  }, []);

  const logout = useCallback(async () => {
    // Synchronously close EventSource BEFORE POST /logout so server's SSE disconnect
    // cannot trigger a post-revocation /auth/session probe (401 console error).
    // Keep forceUnauthenticated() in finally so navigation waits until DB revocation commits.
    beginSseLogoutTeardown();
    try {
      await apiRequest('/api/v1/admin/auth/logout', {
        method: 'POST',
        body: {},
        skipAuthHandlers: true,
      });
    } catch {
      // Clear local state regardless of server error
    } finally {
      forceUnauthenticated();
      finishSseLogoutTeardown();
    }
  }, [forceUnauthenticated]);

  const updateUser = useCallback(
    (updater: (prev: UserPublicDto | null) => UserPublicDto | null) => {
      setUser((prev) => updater(prev));
    },
    [],
  );

  const value = useMemo(
    () => ({
      status,
      user,
      session,
      refreshSession,
      login,
      verifyTotp,
      logout,
      updateUser,
      forceUnauthenticated,
    }),
    [
      status,
      user,
      session,
      refreshSession,
      login,
      verifyTotp,
      logout,
      updateUser,
      forceUnauthenticated,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
