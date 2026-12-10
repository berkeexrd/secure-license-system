import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { toast } from 'sonner';
import { buildApiUrl } from '@/lib/api';
import { useAuth } from '@/contexts/auth-context';
import {
  isSseLogoutInProgress,
  registerActiveSseTeardown,
  SseContext,
  type SseConnectionState,
  unregisterActiveSseTeardown,
} from '@/contexts/sse-store';
import {
  isExpectedLogoutDisconnect,
  isExpectedTotpRotationDisconnect,
} from '@/lib/form-guards';
import type { LiveEventItem, SseEventName } from '@/types/api';

const SSE_EVENTS: SseEventName[] = [
  'connected',
  'disconnected',
  'audit',
  'validation',
  'anomaly',
  'kill_switch',
  'blacklist',
  'session',
  'signing_key',
  'revocation',
];

const MAX_EVENTS = 100;

export function SseProvider({ children }: { children: ReactNode }) {
  const { status, refreshSession, forceUnauthenticated } = useAuth();
  const [connectionState, setConnectionState] = useState<SseConnectionState>('idle');
  const [events, setEvents] = useState<LiveEventItem[]>([]);
  const [paused, setPaused] = useState(false);
  const [lastEventAt, setLastEventAt] = useState<string | null>(null);
  const pausedRef = useRef(paused);
  pausedRef.current = paused;

  const clearEvents = useCallback(() => {
    setEvents([]);
  }, []);

  useEffect(() => {
    if (status !== 'authenticated') {
      setConnectionState('idle');
      return;
    }

    let cancelled = false;
    let reconnectTimer: number | null = null;
    let es: EventSource | null = null;
    let backoffMs = 1500;
    let closedCheckAttempted = false;

    const teardown = () => {
      cancelled = true;
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (es) {
        es.close();
        es = null;
      }
      setConnectionState('idle');
    };

    registerActiveSseTeardown(teardown);
    window.addEventListener('pagehide', teardown);

    const connect = () => {
      if (cancelled || isSseLogoutInProgress()) return;
      setConnectionState('connecting');
      const streamUrl = buildApiUrl('/api/v1/admin/realtime/stream');
      es = new EventSource(streamUrl, { withCredentials: true });

      const pushItem = (event: SseEventName, rawData: string, lastEventId?: string) => {
        let parsed: Record<string, unknown> = {};
        try {
          parsed = JSON.parse(rawData) as Record<string, unknown>;
        } catch {
          parsed = { raw: rawData };
        }
        const nowIso = new Date().toISOString();
        setLastEventAt(nowIso);
        if (pausedRef.current) return;
        const item: LiveEventItem = {
          id: lastEventId || `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
          event,
          receivedAt: nowIso,
          payload: parsed,
        };
        setEvents((prev) => [item, ...prev].slice(0, MAX_EVENTS));
      };

      for (const evtName of SSE_EVENTS) {
        es.addEventListener(evtName, (ev: Event) => {
          if (cancelled || isSseLogoutInProgress()) {
            es?.close();
            es = null;
            return;
          }
          const msgEv = ev as MessageEvent<string>;
          if (evtName === 'connected') {
            backoffMs = 1500;
            closedCheckAttempted = false;
            setConnectionState('connected');
            pushItem('connected', msgEv.data, msgEv.lastEventId);
            return;
          }
          if (evtName === 'disconnected') {
            es?.close();
            es = null;
            let reason = 'Stream disconnected';
            try {
              const payload = JSON.parse(msgEv.data) as { reason?: string };
              if (payload.reason) reason = payload.reason;
            } catch {
              // ignore
            }
            if (isExpectedLogoutDisconnect(reason)) {
              setConnectionState('idle');
              forceUnauthenticated();
              return;
            }
            setConnectionState('disconnected');
            pushItem('disconnected', msgEv.data, msgEv.lastEventId);
            const expectedRotation = isExpectedTotpRotationDisconnect(reason);
            if (!expectedRotation) {
              toast.warning(reason);
            }
            const runRefreshAndReconnect = () => {
              if (cancelled || isSseLogoutInProgress()) return;
              void refreshSession().then(() => {
                if (!cancelled && !isSseLogoutInProgress()) {
                  reconnectTimer = window.setTimeout(() => {
                    backoffMs = Math.min(backoffMs * 2, 15_000);
                    connect();
                  }, expectedRotation ? 250 : backoffMs);
                }
              });
            };
            if (expectedRotation) {
              // Allow concurrent POST /totp/enable HTTP 200 Set-Cookie header to commit first
              reconnectTimer = window.setTimeout(runRefreshAndReconnect, 500);
            } else {
              runRefreshAndReconnect();
            }
            return;
          }
          pushItem(evtName, msgEv.data, msgEv.lastEventId);
        });
      }

      es.onerror = () => {
        if (cancelled || !es || isSseLogoutInProgress()) {
          es?.close();
          es = null;
          return;
        }
        if (es.readyState === EventSource.CLOSED) {
          es.close();
          es = null;
          setConnectionState('disconnected');
          if (!closedCheckAttempted) {
            closedCheckAttempted = true;
            void refreshSession();
          }
          return;
        }
        if (es.readyState === EventSource.CONNECTING) {
          setConnectionState('connecting');
        }
      };
    };

    connect();

    return () => {
      unregisterActiveSseTeardown(teardown);
      window.removeEventListener('pagehide', teardown);
      teardown();
    };
  }, [status, refreshSession, forceUnauthenticated]);

  const value = useMemo(
    () => ({
      connectionState,
      events,
      paused,
      setPaused,
      clearEvents,
      lastEventAt,
    }),
    [connectionState, events, paused, clearEvents, lastEventAt],
  );

  return <SseContext.Provider value={value}>{children}</SseContext.Provider>;
}
