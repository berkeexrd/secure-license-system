import { useCallback, useMemo, useState, type ReactNode } from 'react';
import {
  applyLocaleToDom,
  getStoredLocale,
  setStoredLocale,
  type LocaleCode,
} from '@/lib/storage';
import { I18nContext, translateKey, type TranslationKey } from '@/i18n/i18n-context';

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<LocaleCode>(() => getStoredLocale());

  const setLocale = useCallback((next: LocaleCode) => {
    setLocaleState(next);
    setStoredLocale(next);
    applyLocaleToDom(next);
  }, []);

  const toggleLocale = useCallback(() => {
    setLocale(locale === 'en' ? 'tr' : 'en');
  }, [locale, setLocale]);

  const t = useCallback(
    (key: TranslationKey, params?: Record<string, string | number>) =>
      translateKey(locale, key, params),
    [locale],
  );

  const value = useMemo(
    () => ({ locale, setLocale, toggleLocale, t }),
    [locale, setLocale, toggleLocale, t],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}
