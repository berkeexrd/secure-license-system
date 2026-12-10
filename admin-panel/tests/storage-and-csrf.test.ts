import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ALLOWED_STORAGE_KEYS,
  getStoredLocale,
  getStoredSidebarCollapsed,
  getStoredTableDensity,
  getStoredTheme,
  setStoredLocale,
  setStoredSidebarCollapsed,
  setStoredTableDensity,
  setStoredTheme,
} from '@/lib/storage';
import {
  apiRequest,
  clearCsrfToken,
  getCsrfToken,
  setCsrfToken,
} from '@/lib/api';

describe('Storage hygiene & memory-only CSRF rotation', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    clearCsrfToken();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('stores ONLY allowlisted non-sensitive UI keys in localStorage and ZERO keys in sessionStorage', () => {
    setStoredTheme('light');
    setStoredLocale('tr');
    setStoredSidebarCollapsed(true);
    setStoredTableDensity('compact');

    expect(getStoredTheme()).toBe('light');
    expect(getStoredLocale()).toBe('tr');
    expect(getStoredSidebarCollapsed()).toBe(true);
    expect(getStoredTableDensity()).toBe('compact');

    const keys = Object.keys(window.localStorage);
    for (const k of keys) {
      expect(ALLOWED_STORAGE_KEYS).toContain(k);
    }
    expect(window.sessionStorage.length).toBe(0);
  });

  it('keeps csrfToken strictly in memory and rotates across all 5 auth lifecycle endpoints', async () => {
    const fetchMock = vi.fn<typeof fetch>();
    vi.stubGlobal('fetch', fetchMock);

    const jsonRes = (data: unknown, status = 200) =>
      new Response(JSON.stringify({ success: true, data }), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    // 1. Login sets memory token without sending X-CSRF-Token
    fetchMock.mockResolvedValueOnce(jsonRes({ requiresTotp: true, csrfToken: 'csrf-1' }));
    await apiRequest('/api/v1/admin/auth/login', {
      method: 'POST',
      body: { identifier: 'admin', password: 'secret' },
      skipCsrf: true,
    });
    expect(getCsrfToken()).toBe('csrf-1');
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);

    // 2. Verify TOTP sends csrf-1 and rotates to csrf-2
    fetchMock.mockResolvedValueOnce(jsonRes({ verified: true, csrfToken: 'csrf-2' }));
    await apiRequest('/api/v1/admin/auth/verify-totp', {
      method: 'POST',
      body: { code: '123456' },
    });
    const secondHeaders = new Headers(fetchMock.mock.calls[1]?.[1]?.headers);
    expect(secondHeaders.get('x-csrf-token')).toBe('csrf-1');
    expect(getCsrfToken()).toBe('csrf-2');

    // 3. Session hydration updates to csrf-3
    fetchMock.mockResolvedValueOnce(jsonRes({ authenticated: true, csrfToken: 'csrf-3' }));
    await apiRequest('/api/v1/admin/auth/session');
    expect(getCsrfToken()).toBe('csrf-3');

    // 4. Change password with keepCurrentSession rotates to csrf-4
    fetchMock.mockResolvedValueOnce(jsonRes({ passwordChanged: true, csrfToken: 'csrf-4' }));
    await apiRequest('/api/v1/admin/auth/change-password', {
      method: 'POST',
      body: { currentPassword: 'a', newPassword: 'b', keepCurrentSession: true },
    });
    expect(getCsrfToken()).toBe('csrf-4');

    // 5. TOTP enable rotates to csrf-5
    fetchMock.mockResolvedValueOnce(jsonRes({ enabled: true, backupCodes: [], csrfToken: 'csrf-5' }));
    await apiRequest('/api/v1/admin/auth/totp/enable', {
      method: 'POST',
      body: { code: '654321' },
    });
    expect(getCsrfToken()).toBe('csrf-5');

    // Confirm ZERO leakage to storage
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it('auto-resyncs CSRF token once on 403 CSRF_INVALID and retries mutation', async () => {
    setCsrfToken('stale-csrf');
    const fetchMock = vi.fn<typeof fetch>();
    vi.stubGlobal('fetch', fetchMock);

    fetchMock
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            success: false,
            error: { code: 'CSRF_INVALID', message: 'Invalid CSRF token' },
          }),
          { status: 403, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            success: true,
            data: { authenticated: true, csrfToken: 'fresh-csrf' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ success: true, data: { ok: true } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      );

    const res = await apiRequest<{ ok: boolean }>('/api/v1/admin/products', {
      method: 'POST',
      body: { name: 'Demo' },
    });
    expect(res.data.ok).toBe(true);
    expect(getCsrfToken()).toBe('fresh-csrf');
    const retriedHeaders = new Headers(fetchMock.mock.calls[2]?.[1]?.headers);
    expect(retriedHeaders.get('x-csrf-token')).toBe('fresh-csrf');
  });
});
