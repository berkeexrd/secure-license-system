/**
 * Strict Storage Hygiene Module
 *
 * Exhaustive allowlist of non-sensitive UI preference keys permitted in localStorage.
 * ZERO auth tokens, session IDs, CSRF tokens, license keys, API keys, or secrets
 * may ever be written to localStorage or sessionStorage.
 */

export type ThemeMode = 'dark' | 'light';
export type LocaleCode = 'en' | 'tr';
export type TableDensity = 'compact' | 'comfortable';

export const ALLOWED_STORAGE_KEYS = [
  'sls_theme',
  'sls_locale',
  'sls_sidebar_collapsed',
  'sls_table_density',
] as const;

export type AllowedStorageKey = (typeof ALLOWED_STORAGE_KEYS)[number];

function safeRead(key: AllowedStorageKey): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function safeWrite(key: AllowedStorageKey, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Ignore privacy-mode / quota storage errors gracefully
  }
}

export function getStoredTheme(): ThemeMode {
  return safeRead('sls_theme') === 'light' ? 'light' : 'dark';
}

export function setStoredTheme(theme: ThemeMode): void {
  safeWrite('sls_theme', theme);
}

export function applyThemeToDom(theme: ThemeMode): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  if (theme === 'dark') {
    root.classList.add('dark');
  } else {
    root.classList.remove('dark');
  }
}

export function getStoredLocale(): LocaleCode {
  return safeRead('sls_locale') === 'tr' ? 'tr' : 'en';
}

export function setStoredLocale(locale: LocaleCode): void {
  safeWrite('sls_locale', locale);
}

export function applyLocaleToDom(locale: LocaleCode): void {
  if (typeof document === 'undefined') return;
  document.documentElement.lang = locale;
}

export function getStoredSidebarCollapsed(): boolean {
  return safeRead('sls_sidebar_collapsed') === 'true';
}

export function setStoredSidebarCollapsed(collapsed: boolean): void {
  safeWrite('sls_sidebar_collapsed', collapsed ? 'true' : 'false');
}

export function getStoredTableDensity(): TableDensity {
  return safeRead('sls_table_density') === 'compact' ? 'compact' : 'comfortable';
}

export function setStoredTableDensity(density: TableDensity): void {
  safeWrite('sls_table_density', density);
}
