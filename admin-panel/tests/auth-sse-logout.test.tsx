import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { toast } from 'sonner';
import { AuthProvider } from '@/contexts/auth-provider';
import { useAuth } from '@/contexts/auth-context';
import { SseProvider } from '@/contexts/sse-provider';
import { clearCsrfToken, setCsrfToken } from '@/lib/api';

class MockEventSource {
  static instances: MockEventSource[] = [];
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSED = 2;

  readonly url: string;
  readyState = MockEventSource.OPEN;
  closed = false;
  onerror: ((ev: Event) => void) | null = null;
  private readonly listeners = new Map<string, Array<(ev: Event) => void>>();

  constructor(url: string) {
    this.url = url;
    MockEventSource.instances.push(this);
  }

  addEventListener(type: string, listener: (ev: Event) => void): void {
    const existing = this.listeners.get(type) ?? [];
    existing.push(listener);
    this.listeners.set(type, existing);
  }

  emit(type: string, data: string): void {
    const handlers = this.listeners.get(type) ?? [];
    const ev = new MessageEvent(type, { data });
    for (const h of handlers) {
      h(ev);
    }
  }

  close(): void {
    this.closed = true;
    this.readyState = MockEventSource.CLOSED;
  }
}

function AuthProbeHarness() {
  const { status, logout, refreshSession } = useAuth();
  return (
    <div>
      <span data-testid="auth-status">{status}</span>
      <button type="button" onClick={() => void logout()}>
        Sign Out
      </button>
      <button type="button" onClick={() => void refreshSession()}>
        Refresh Session
      </button>
    </div>
  );
}

describe('AuthProvider & SseProvider C1 (pre-2FA 403) and C5 (logout SSE teardown) regressions', () => {
  beforeEach(() => {
    MockEventSource.instances = [];
    clearCsrfToken();
    document.cookie = 'sls_session_hint=active; Path=/';
    vi.stubGlobal('EventSource', MockEventSource);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    clearCsrfToken();
    document.cookie = 'sls_session_hint=; Path=/; Max-Age=0';
  });

  it('C5 (T3-28): closes EventSource synchronously BEFORE POST /logout and emits zero 401 /auth/session probes', async () => {
    const user = userEvent.setup();
    const callOrder: string[] = [];

    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith('/api/v1/admin/auth/session')) {
        callOrder.push('GET /session');
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              authenticated: true,
              requiresTotp: false,
              csrfToken: 'csrf-active',
              user: {
                id: 'u1',
                username: 'admin',
                email: 'admin@localhost',
                role: 'super_admin',
                status: 'active',
                totpEnabled: false,
              },
              session: {
                id: 's1',
                issuedAt: '2026-12-09T00:00:00.000Z',
                expiresAt: '2026-12-10T00:00:00.000Z',
                lastActivityAt: '2026-12-09T00:00:00.000Z',
                totpVerified: true,
              },
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/api/v1/admin/auth/logout')) {
        // Verify EventSource was ALREADY closed synchronously before POST /logout ran
        const activeEs = MockEventSource.instances[0];
        callOrder.push(activeEs?.closed ? 'POST /logout (SSE already closed)' : 'POST /logout (SSE STILL OPEN)');
        // Even if server fires a late disconnected event on the stream, SseProvider MUST ignore it
        activeEs?.emit('disconnected', JSON.stringify({ reason: 'Admin logged out' }));
        return new Response(JSON.stringify({ success: true, data: { loggedOut: true } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('{}', { status: 404, headers: { 'Content-Type': 'application/json' } });
    });
    vi.stubGlobal('fetch', fetchMock);

    render(
      <AuthProvider>
        <SseProvider>
          <AuthProbeHarness />
        </SseProvider>
      </AuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('auth-status')).toHaveTextContent('authenticated');
      expect(MockEventSource.instances).toHaveLength(1);
    });
    expect(MockEventSource.instances[0]?.closed).toBe(false);

    await user.click(screen.getByRole('button', { name: 'Sign Out' }));

    await waitFor(() => {
      expect(screen.getByTestId('auth-status')).toHaveTextContent('unauthenticated');
    });

    expect(callOrder).toEqual(['GET /session', 'POST /logout (SSE already closed)']);
    // Only the initial GET /session + POST /logout occurred — ZERO post-logout 401 session probes!
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('C1 (T3-01): handles 403 TOTP_REQUIRED on /auth/session by keeping pending_totp when memory CSRF exists and forcing re-login when CSRF is absent', async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async () => {
      return new Response(
        JSON.stringify({
          success: false,
          error: { code: 'TOTP_REQUIRED', message: 'TOTP 2FA verification is required' },
        }),
        { status: 403, headers: { 'Content-Type': 'application/json' } },
      );
    });
    vi.stubGlobal('fetch', fetchMock);

    // Case 1: Hard reload mid-2FA (memory CSRF token is null) -> cleanly unauthenticated
    render(
      <AuthProvider>
        <AuthProbeHarness />
      </AuthProvider>,
    );
    await waitFor(() => {
      expect(screen.getByTestId('auth-status')).toHaveTextContent('unauthenticated');
    });

    // Case 2: Active pending 2FA session with in-memory CSRF token -> stays pending_totp
    setCsrfToken('pending-csrf-token');
    await user.click(screen.getByRole('button', { name: 'Refresh Session' }));
    await waitFor(() => {
      expect(screen.getByTestId('auth-status')).toHaveTextContent('pending_totp');
    });
  });

  it('C5 (C2-DEFECT-D1): sibling-tab "Admin logged out" SSE disconnect immediately signs out via forceUnauthenticated() with 0 /auth/session probes', async () => {
    const warnSpy = vi.spyOn(toast, 'warning').mockImplementation(() => '');
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith('/api/v1/admin/auth/session')) {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              authenticated: true,
              requiresTotp: false,
              csrfToken: 'csrf-sibling',
              user: {
                id: 'u1',
                username: 'admin',
                email: 'admin@localhost',
                role: 'super_admin',
                status: 'active',
                totpEnabled: false,
              },
              session: {
                id: 's1',
                issuedAt: '2026-12-09T00:00:00.000Z',
                expiresAt: '2026-12-10T00:00:00.000Z',
                lastActivityAt: '2026-12-09T00:00:00.000Z',
                totpVerified: true,
              },
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404, headers: { 'Content-Type': 'application/json' } });
    });
    vi.stubGlobal('fetch', fetchMock);

    render(
      <AuthProvider>
        <SseProvider>
          <AuthProbeHarness />
        </SseProvider>
      </AuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('auth-status')).toHaveTextContent('authenticated');
      expect(MockEventSource.instances).toHaveLength(1);
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Another tab clicked Sign Out -> server pushes exact "Admin logged out" SSE disconnect
    act(() => {
      MockEventSource.instances[0]?.emit(
        'disconnected',
        JSON.stringify({ reason: 'Admin logged out' }),
      );
    });

    await waitFor(() => {
      expect(screen.getByTestId('auth-status')).toHaveTextContent('unauthenticated');
    });
    // Zero extra /auth/session probes and zero alarming warning toasts
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(warnSpy).not.toHaveBeenCalled();
  });

  it('C5 (C2-DEFECT-D1): custom SOC kick reason containing "logged out" shows warning toast and runs refreshSession() to sign out', async () => {
    const warnSpy = vi.spyOn(toast, 'warning').mockImplementation(() => '');
    let sessionCallCount = 0;
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith('/api/v1/admin/auth/session')) {
        sessionCallCount += 1;
        if (sessionCallCount === 1) {
          return new Response(
            JSON.stringify({
              success: true,
              data: {
                authenticated: true,
                requiresTotp: false,
                csrfToken: 'csrf-victim',
                user: {
                  id: 'u2',
                  username: 'victim',
                  email: 'victim@localhost',
                  role: 'admin',
                  status: 'active',
                  totpEnabled: false,
                },
                session: {
                  id: 's2',
                  issuedAt: '2026-12-09T00:00:00.000Z',
                  expiresAt: '2026-12-10T00:00:00.000Z',
                  lastActivityAt: '2026-12-09T00:00:00.000Z',
                  totpVerified: true,
                },
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
        }
        return new Response(
          JSON.stringify({
            success: false,
            error: { code: 'UNAUTHORIZED', message: 'Session revoked' },
          }),
          { status: 401, headers: { 'Content-Type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404, headers: { 'Content-Type': 'application/json' } });
    });
    vi.stubGlobal('fetch', fetchMock);

    render(
      <AuthProvider>
        <SseProvider>
          <AuthProbeHarness />
        </SseProvider>
      </AuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('auth-status')).toHaveTextContent('authenticated');
      expect(MockEventSource.instances).toHaveLength(1);
    });

    act(() => {
      MockEventSource.instances[0]?.emit(
        'disconnected',
        JSON.stringify({ reason: 'Force logged out by SOC' }),
      );
    });

    await waitFor(() => {
      expect(screen.getByTestId('auth-status')).toHaveTextContent('unauthenticated');
    });
    expect(warnSpy).toHaveBeenCalledWith('Force logged out by SOC');
    expect(sessionCallCount).toBe(2);
  });
});
