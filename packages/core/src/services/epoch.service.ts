import type Database from 'better-sqlite3';
import type { EpochReader } from '../cache/hot-cache.js';
import type { RevocationBus } from '../events/revocation-bus.js';
import { nowIso } from '../time.js';
import type { EpochScope } from '../types/domain.js';

export interface EpochSnapshot {
  system: number;
  blacklist: number;
  product: number;
  license: number;
}

/**
 * Manages monotonic revocation epochs persisted in SQLite `epochs` table
 * with a synchronous RAM mirror for sub-millisecond hot-path checks and
 * RevocationBus-driven multi-node invalidation.
 */
export class EpochService implements EpochReader {
  private readonly db: Database.Database;
  private readonly cache = new Map<string, number>();
  private unsubscribeBus: (() => void) | null = null;

  private readonly selectStmt: Database.Statement;
  private readonly insertIgnoreStmt: Database.Statement;
  private readonly bumpStmt: Database.Statement;

  constructor(db: Database.Database, bus?: RevocationBus) {
    this.db = db;
    this.selectStmt = this.db.prepare('SELECT epoch FROM epochs WHERE scope = ?');
    this.insertIgnoreStmt = this.db.prepare(
      'INSERT OR IGNORE INTO epochs (scope, epoch, updated_at) VALUES (?, 1, ?)',
    );
    this.bumpStmt = this.db.prepare(
      `INSERT INTO epochs (scope, epoch, updated_at)
       VALUES (?, 2, ?)
       ON CONFLICT(scope) DO UPDATE SET epoch = epoch + 1, updated_at = excluded.updated_at
       RETURNING epoch`,
    );
    if (bus) {
      this.attachBus(bus);
    }
  }

  attachBus(bus: RevocationBus): void {
    if (this.unsubscribeBus) {
      this.unsubscribeBus();
    }
    this.unsubscribeBus = bus.onAny((event) => {
      switch (event.type) {
        case 'LICENSE_REVOKED':
        case 'LICENSE_SUSPENDED':
        case 'LICENSE_BANNED':
        case 'LICENSE_FROZEN':
        case 'LICENSE_UPDATED':
        case 'LICENSE_ROTATED':
        case 'MACHINE_DEACTIVATED':
        case 'HWID_RESET':
          this.cache.delete(`license:${event.licenseId}`);
          this.cache.delete(`product:${event.productId}`);
          break;
        case 'PRODUCT_KILL_SWITCH':
        case 'PRODUCT_UPDATED':
          this.cache.delete(`product:${event.productId}`);
          break;
        case 'BLACKLIST_UPDATED':
          this.cache.delete('blacklist');
          if (event.productId) {
            this.cache.delete(`product:${event.productId}`);
          }
          break;
        case 'USER_BANNED':
        case 'USER_SESSIONS_KICKED':
        case 'USER_PASSWORD_RESET':
        case 'USER_UPDATED':
        case 'SIGNING_KEY_ROTATED':
        case 'SIGNING_KEY_REVOKED':
          this.cache.clear();
          break;
        case 'LEASE_REVOKED':
        case 'SESSION_KICKED':
          if (event.licenseId) this.cache.delete(`license:${event.licenseId}`);
          if (event.productId) this.cache.delete(`product:${event.productId}`);
          if (event.userId) this.cache.delete('system');
          break;
        default:
          break;
      }
    });
  }

  ensureBaseEpochs(nowMs: number = Date.now()): void {
    const ts = nowIso(nowMs);
    this.insertIgnoreStmt.run('system', ts);
    this.insertIgnoreStmt.run('blacklist', ts);
    if (!this.cache.has('system')) {
      const row = this.selectStmt.get('system') as { epoch: number } | undefined;
      this.cache.set('system', row?.epoch ?? 1);
    }
    if (!this.cache.has('blacklist')) {
      const row = this.selectStmt.get('blacklist') as { epoch: number } | undefined;
      this.cache.set('blacklist', row?.epoch ?? 1);
    }
  }

  get(scope: EpochScope): number {
    if (this.db.inTransaction) {
      const row = this.selectStmt.get(scope) as { epoch: number } | undefined;
      return row?.epoch ?? 1;
    }
    const cached = this.cache.get(scope);
    if (cached !== undefined) return cached;
    const row = this.selectStmt.get(scope) as { epoch: number } | undefined;
    const val = row?.epoch ?? 1;
    this.cache.set(scope, val);
    return val;
  }

  bump(scope: EpochScope, nowMs: number = Date.now()): number {
    const row = this.bumpStmt.get(scope, nowIso(nowMs)) as { epoch: number };
    const nextEpoch = row.epoch;
    if (this.db.inTransaction) {
      this.cache.delete(scope);
    } else {
      this.cache.set(scope, nextEpoch);
    }
    return nextEpoch;
  }

  /**
   * Increments the persistent monotonic epoch inside an active SQLite transaction without
   * caching the uncommitted value in RAM, so transaction rollbacks never poison the mirror.
   */
  bumpInTx(scope: EpochScope, nowMs: number = Date.now()): number {
    const row = this.bumpStmt.get(scope, nowIso(nowMs)) as { epoch: number };
    this.cache.delete(scope);
    return row.epoch;
  }

  /**
   * Synchronizes a committed epoch value into the local RAM mirror after transaction commit.
   */
  syncCache(scope: EpochScope, epoch: number): void {
    const existing = this.cache.get(scope);
    if (existing === undefined || epoch > existing) {
      this.cache.set(scope, epoch);
    }
  }

  getSnapshot(productId?: string, licenseId?: string): EpochSnapshot {
    return {
      system: this.get('system'),
      blacklist: this.get('blacklist'),
      product: productId ? this.get(`product:${productId}`) : 1,
      license: licenseId ? this.get(`license:${licenseId}`) : 1,
    };
  }

  invalidateScope(scope: EpochScope): void {
    this.cache.delete(scope);
  }

  clearCache(): void {
    this.cache.clear();
  }

  close(): void {
    if (this.unsubscribeBus) {
      this.unsubscribeBus();
      this.unsubscribeBus = null;
    }
    this.cache.clear();
  }
}
