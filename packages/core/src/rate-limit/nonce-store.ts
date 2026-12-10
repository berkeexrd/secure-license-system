import type Database from 'better-sqlite3';
import { randomBase64Url, sha256Hex } from '../crypto/hmac.js';
import { runImmediateTransaction } from '../db/connection.js';
import { addSecondsIso, nowIso } from '../time.js';

export const CHALLENGE_NONCE_PREFIX = 'chl_';

export function isChallengeNonce(nonce: string): boolean {
  return nonce.startsWith(CHALLENGE_NONCE_PREFIX);
}

export type ChallengePurpose = 'challenge' | 'tls_hello' | 'offline_req' | 'totp_step';

export interface NonceStoreOptions {
  maxHotEntries?: number; // default 200_000
  defaultHotTtlMs?: number; // default 660_000 (2 * 300s skew + 60s)
  sweepIntervalMs?: number; // default 60_000
}

export interface IssuedChallenge {
  nonce: string;
  expiresAt: string;
  issuedAtMs: number;
}

/**
 * Two-layer anti-replay nonce store:
 * 1) Bounded in-memory SHA-256 TTL map for hot-path request nonces (<0.1ms)
 * 2) Persistent atomic SQLite `nonces` table for single-use 2-step challenges & TOTP step guards
 */
export class NonceStore {
  private readonly db: Database.Database;
  private readonly hotMap = new Map<string, number>(); // sha256(scope:nonce) -> expiresAtMs
  private readonly maxHotEntries: number;
  private readonly defaultHotTtlMs: number;
  private readonly sweepTimer: NodeJS.Timeout | null;

  constructor(db: Database.Database, options: NonceStoreOptions = {}) {
    this.db = db;
    this.maxHotEntries = options.maxHotEntries ?? 200_000;
    this.defaultHotTtlMs = options.defaultHotTtlMs ?? 660_000;

    const sweepIntervalMs = options.sweepIntervalMs ?? 60_000;
    if (sweepIntervalMs > 0) {
      this.sweepTimer = setInterval(() => {
        this.sweepHotExpired(Date.now());
      }, sweepIntervalMs);
      this.sweepTimer.unref();
    } else {
      this.sweepTimer = null;
    }
  }

  /**
   * Checks and records a hot-path request nonce.
   * Server-issued 2-step challenge nonces (`chl_...`) are atomically verified & consumed
   * against the persistent single-use `nonces` table so expired, replayed, or forged
   * challenge nonces are uniformly rejected with `false` (`409 REPLAY_DETECTED`).
   * Returns `true` if fresh (accepted), `false` if replayed/expired/forged.
   */
  checkAndRecord(
    scope: string,
    nonce: string,
    ttlMs: number = this.defaultHotTtlMs,
    nowMs: number = Date.now(),
  ): boolean {
    if (isChallengeNonce(nonce)) {
      return this.consumeChallenge(nonce, 'challenge', nowMs);
    }

    const hash = sha256Hex(`${scope}:${nonce}`);
    const existingExp = this.hotMap.get(hash);
    if (existingExp !== undefined) {
      if (existingExp > nowMs) {
        return false; // replay detected
      }
      this.hotMap.delete(hash);
    }

    if (this.hotMap.size >= this.maxHotEntries) {
      // Prune a small batch of oldest entries (FIFO/LRU approximation in O(1))
      let removed = 0;
      for (const [k, exp] of this.hotMap.entries()) {
        if (exp <= nowMs || removed < 1) {
          this.hotMap.delete(k);
          removed++;
          if (removed >= 16 && this.hotMap.size < this.maxHotEntries) break;
        } else {
          break;
        }
      }
    }

    this.hotMap.set(hash, nowMs + ttlMs);
    return true;
  }

  sweepHotExpired(nowMs: number = Date.now()): number {
    let removed = 0;
    for (const [k, exp] of this.hotMap.entries()) {
      if (exp <= nowMs) {
        this.hotMap.delete(k);
        removed++;
      }
    }
    return removed;
  }

  issueChallenge(
    purpose: ChallengePurpose = 'challenge',
    ttlSeconds = 30,
    nowMs: number = Date.now(),
  ): IssuedChallenge {
    const nonce =
      purpose === 'challenge'
        ? `${CHALLENGE_NONCE_PREFIX}${randomBase64Url(32)}`
        : randomBase64Url(32);
    const nonceHash = sha256Hex(nonce);
    const expiresAt = addSecondsIso(nowMs, ttlSeconds);

    this.db
      .prepare('INSERT INTO nonces (nonce_hash, purpose, expires_at) VALUES (?, ?, ?)')
      .run(nonceHash, purpose, expiresAt);

    return { nonce, expiresAt, issuedAtMs: nowMs };
  }

  /**
   * Atomically consumes a persistent single-use challenge nonce.
   * Returns `true` strictly once while unexpired.
   */
  consumeChallenge(
    nonce: string,
    purpose: ChallengePurpose = 'challenge',
    nowMs: number = Date.now(),
  ): boolean {
    const nonceHash = sha256Hex(nonce);
    const now = nowIso(nowMs);
    return runImmediateTransaction(this.db, () => {
      const info = this.db
        .prepare('DELETE FROM nonces WHERE nonce_hash = ? AND purpose = ? AND expires_at > ?')
        .run(nonceHash, purpose, now);
      return info.changes === 1;
    });
  }

  /**
   * Atomically records a unique persistent replay marker (e.g., TOTP step anti-replay).
   * Returns `true` if newly inserted (fresh), `false` if already present and unexpired.
   */
  recordPersistentOnce(
    key: string,
    purpose: ChallengePurpose,
    ttlSeconds: number,
    nowMs: number = Date.now(),
  ): boolean {
    const hash = sha256Hex(`${purpose}:${key}`);
    const now = nowIso(nowMs);
    const expiresAt = addSecondsIso(nowMs, ttlSeconds);

    return runImmediateTransaction(this.db, () => {
      this.db
        .prepare('DELETE FROM nonces WHERE nonce_hash = ? AND expires_at <= ?')
        .run(hash, now);
      const info = this.db
        .prepare('INSERT OR IGNORE INTO nonces (nonce_hash, purpose, expires_at) VALUES (?, ?, ?)')
        .run(hash, purpose, expiresAt);
      return info.changes === 1;
    });
  }

  purgeExpired(nowMs: number = Date.now()): number {
    const now = nowIso(nowMs);
    const info = this.db.prepare('DELETE FROM nonces WHERE expires_at <= ?').run(now);
    return info.changes;
  }

  hotSize(): number {
    return this.hotMap.size;
  }

  close(): void {
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
    }
    this.hotMap.clear();
  }
}
