import { useCallback, useMemo, useState, type ReactNode } from 'react';
import {
  applyThemeToDom,
  getStoredTheme,
  setStoredTheme,
  type ThemeMode,
} from '@/lib/storage';
import { ThemeContext } from '@/contexts/theme-store';

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<ThemeMode>(() => getStoredTheme());

  const setTheme = useCallback((next: ThemeMode) => {
    setThemeState(next);
    setStoredTheme(next);
    applyThemeToDom(next);
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme(theme === 'dark' ? 'light' : 'dark');
  }, [theme, setTheme]);

  const value = useMemo(
    () => ({ theme, setTheme, toggleTheme }),
    [theme, setTheme, toggleTheme],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}
