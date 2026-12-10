import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '@fontsource-variable/geist';
import '@fontsource-variable/geist-mono';
import '@/styles/globals.css';
import {
  applyLocaleToDom,
  applyThemeToDom,
  getStoredLocale,
  getStoredTheme,
} from '@/lib/storage';
import { App } from '@/App';

// Synchronously hydrate saved non-sensitive UI theme & locale before first React render (zero inline script, CSP safe)
applyThemeToDom(getStoredTheme());
applyLocaleToDom(getStoredLocale());

const rootEl = document.getElementById('root');
if (!rootEl) {
  throw new Error('Root mount element #root not found');
}

createRoot(rootEl).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
