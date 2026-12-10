import { createContext, useContext } from 'react';
import type { LiveEventItem } from '@/types/api';

export type SseConnectionState = 'idle' | 'connecting' | 'connected' | 'disconnected';

export interface SseContextValue {
  connectionState: SseConnectionState;
  events: LiveEventItem[];
  paused: boolean;
  setPaused: (paused: boolean) => void;
  clearEvents: () => void;
  lastEventAt: string | null;
}

export const SseContext = createContext<SseContextValue | null>(null);

export function useSse(): SseContextValue {
  const ctx = useContext(SseContext);
  if (!ctx) {
    throw new Error('useSse must be used within SseProvider');
  }
  return ctx;
}

let activeSseTeardown: (() => void) | null = null;
let sseLogoutInProgress = false;

export function registerActiveSseTeardown(fn: () => void): void {
  activeSseTeardown = fn;
}

export function unregisterActiveSseTeardown(fn: () => void): void {
  if (activeSseTeardown === fn) {
    activeSseTeardown = null;
  }
}

export function isSseLogoutInProgress(): boolean {
  return sseLogoutInProgress;
}

export function beginSseLogoutTeardown(): void {
  sseLogoutInProgress = true;
  const teardown = activeSseTeardown;
  activeSseTeardown = null;
  teardown?.();
}

export function finishSseLogoutTeardown(): void {
  sseLogoutInProgress = false;
}
