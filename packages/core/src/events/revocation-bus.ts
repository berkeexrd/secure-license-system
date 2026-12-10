import crypto from 'node:crypto';
import type { AnomalyAction, AnomalyRule, BlacklistType, Severity } from '../types/domain.js';

export interface PubSubAdapter {
  publish(channel: string, message: string): Promise<void>;
  subscribe(channel: string, handler: (message: string) => void): Promise<void>;
  unsubscribe(channel: string, handler?: (message: string) => void): Promise<void> | void;
  close(): Promise<void>;
}

export type RevocationEvent =
  | {
      type:
        | 'LICENSE_REVOKED'
        | 'LICENSE_SUSPENDED'
        | 'LICENSE_BANNED'
        | 'LICENSE_FROZEN'
        | 'LICENSE_UPDATED'
        | 'LICENSE_ROTATED';
      licenseId: string;
      productId: string;
      reason?: string;
      epoch: number;
      at: string;
    }
  | {
      type: 'MACHINE_DEACTIVATED' | 'HWID_RESET';
      licenseId: string;
      productId: string;
      machineId?: string;
      reason?: string;
      epoch: number;
      at: string;
    }
  | {
      type: 'LEASE_REVOKED' | 'SESSION_KICKED';
      leaseId: string;
      licenseId?: string;
      productId?: string;
      userId?: string;
      reason?: string;
      epoch: number;
      at: string;
    }
  | {
      type: 'USER_BANNED' | 'USER_SESSIONS_KICKED' | 'USER_PASSWORD_RESET';
      userId: string;
      reason?: string;
      epoch: number;
      at: string;
    }
  | {
      type: 'USER_UPDATED';
      userId: string;
      epoch?: number;
      at: string;
    }
  | {
      type: 'PRODUCT_KILL_SWITCH' | 'PRODUCT_UPDATED';
      productId: string;
      enabled?: boolean;
      message?: string | null;
      epoch: number;
      at: string;
    }
  | {
      type: 'BLACKLIST_UPDATED';
      productId: string | null;
      blacklistType: BlacklistType;
      epoch: number;
      at: string;
    }
  | {
      type: 'SIGNING_KEY_ROTATED' | 'SIGNING_KEY_REVOKED';
      kid: string;
      reason?: string;
      epoch: number;
      at: string;
    }
  | {
      type: 'ANOMALY_DETECTED';
      alertId: string;
      productId: string | null;
      licenseId: string | null;
      rule: AnomalyRule;
      severity: Severity;
      actionTaken: AnomalyAction;
      at: string;
    }
  | {
      type: 'AUDIT_EVENT' | 'VALIDATION_EVENT';
      summary: Record<string, unknown>;
      at: string;
    };

interface PubSubEnvelope {
  instanceId: string;
  event: RevocationEvent;
}

export class InProcessPubSubAdapter implements PubSubAdapter {
  private readonly channels = new Map<string, Set<(msg: string) => void>>();

  async publish(channel: string, message: string): Promise<void> {
    const subs = this.channels.get(channel);
    if (!subs) return;
    for (const handler of [...subs]) {
      handler(message);
    }
  }

  async subscribe(channel: string, handler: (message: string) => void): Promise<void> {
    let subs = this.channels.get(channel);
    if (!subs) {
      subs = new Set();
      this.channels.set(channel, subs);
    }
    subs.add(handler);
  }

  async unsubscribe(channel: string, handler?: (message: string) => void): Promise<void> {
    if (handler) {
      const subs = this.channels.get(channel);
      if (!subs) return;
      subs.delete(handler);
      if (subs.size === 0) {
        this.channels.delete(channel);
      }
      return;
    }
    this.channels.delete(channel);
  }

  async close(): Promise<void> {
    this.channels.clear();
  }
}

export interface RevocationBusOptions {
  adapter?: PubSubAdapter;
  ownsAdapter?: boolean;
  channel?: string;
  onError?: (err: unknown) => void;
}

/**
 * Low-latency revocation & security event bus.
 * Local subscribers execute synchronously (<1ms) on `emit()`; optional external PubSubAdapter
 * fans out across cluster nodes while deduplicating by `instanceId`.
 */
export class RevocationBus {
  readonly instanceId: string;
  private readonly channel: string;
  private readonly adapter?: PubSubAdapter;
  private readonly ownsAdapter: boolean;
  private readonly onError?: (err: unknown) => void;
  private readonly typedListeners = new Map<string, Set<(e: RevocationEvent) => void>>();
  private readonly anyListeners = new Set<(e: RevocationEvent) => void>();
  private messageHandler: ((raw: string) => void) | null = null;
  private started = false;

  constructor(options: RevocationBusOptions = {}) {
    this.instanceId = crypto.randomUUID();
    this.channel = options.channel ?? 'sls:revocations';
    this.adapter = options.adapter;
    this.ownsAdapter = options.ownsAdapter ?? false;
    this.onError = options.onError;
  }

  async start(): Promise<void> {
    if (this.started || !this.adapter) return;
    this.started = true;
    const handler = (raw: string): void => {
      if (!this.started || this.messageHandler !== handler) {
        return;
      }
      try {
        const env = JSON.parse(raw) as PubSubEnvelope;
        if (!env || env.instanceId === this.instanceId || !env.event) {
          return;
        }
        this.dispatchLocal(env.event);
      } catch (err) {
        this.onError?.(err);
      }
    };
    this.messageHandler = handler;
    try {
      await this.adapter.subscribe(this.channel, handler);
    } catch (err) {
      if (this.messageHandler === handler) {
        this.started = false;
        this.messageHandler = null;
      }
      throw err;
    }
    if (!this.started || this.messageHandler !== handler) {
      try {
        await this.adapter.unsubscribe(this.channel, handler);
      } catch {
        // ignore teardown errors
      }
    }
  }

  private dispatchLocal(event: RevocationEvent): void {
    const specific = this.typedListeners.get(event.type);
    if (specific) {
      for (const listener of [...specific]) {
        try {
          listener(event);
        } catch (err) {
          this.onError?.(err);
        }
      }
    }
    for (const listener of [...this.anyListeners]) {
      try {
        listener(event);
      } catch (err) {
        this.onError?.(err);
      }
    }
  }

  emit(event: RevocationEvent): void {
    this.dispatchLocal(event);

    if (this.adapter) {
      const envelope: PubSubEnvelope = { instanceId: this.instanceId, event };
      void this.adapter.publish(this.channel, JSON.stringify(envelope)).catch((err) => {
        this.onError?.(err);
      });
    }
  }

  on<T extends RevocationEvent['type']>(
    type: T,
    listener: (e: Extract<RevocationEvent, { type: T }>) => void,
  ): () => void {
    let set = this.typedListeners.get(type);
    if (!set) {
      set = new Set();
      this.typedListeners.set(type, set);
    }
    const wrapped = listener as (e: RevocationEvent) => void;
    set.add(wrapped);
    return () => {
      set?.delete(wrapped);
      if (set && set.size === 0) {
        this.typedListeners.delete(type);
      }
    };
  }

  onAny(listener: (event: RevocationEvent) => void): () => void {
    this.anyListeners.add(listener);
    return () => {
      this.anyListeners.delete(listener);
    };
  }

  async close(): Promise<void> {
    this.typedListeners.clear();
    this.anyListeners.clear();
    const handler = this.messageHandler;
    this.messageHandler = null;
    const wasStarted = this.started;
    this.started = false;
    if (this.adapter) {
      if (wasStarted && handler) {
        try {
          await this.adapter.unsubscribe(this.channel, handler);
        } catch {
          // ignore teardown errors
        }
      }
      if (this.ownsAdapter) {
        try {
          await this.adapter.close();
        } catch {
          // ignore teardown errors
        }
      }
    }
  }
}
