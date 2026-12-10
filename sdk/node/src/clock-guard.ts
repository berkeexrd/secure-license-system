import fs from 'node:fs';
import path from 'node:path';
import { hmacSha256Hex, safeEqual, sha256Hex } from './crypto.js';
import { ClockRollbackError } from './errors.js';

export interface ClockStateStore {
  loadLastSeenMs(): number | null;
  saveLastSeenMs(utcMs: number): void;
}

export class MemoryClockStateStore implements ClockStateStore {
  private lastSeenMs: number | null;

  constructor(initialMs: number | null = null) {
    this.lastSeenMs = initialMs;
  }

  loadLastSeenMs(): number | null {
    return this.lastSeenMs;
  }

  saveLastSeenMs(utcMs: number): void {
    this.lastSeenMs = utcMs;
  }
}

/**
 * Mode-0600 HMAC-authenticated persistent watermark store for monotonic clock rollback protection.
 */
export class FileClockStateStore implements ClockStateStore {
  private readonly filePath: string;
  private readonly macKey: string;

  constructor(filePath: string, bindingSalt = 'sls-node-sdk') {
    this.filePath = path.resolve(filePath);
    this.macKey = sha256Hex(`sls-clock-wm-v1:${bindingSalt}:${this.filePath}`);
  }

  private signTimestamp(utcMs: number): string {
    return hmacSha256Hex(this.macKey, `wm:v1:${String(utcMs)}`);
  }

  loadLastSeenMs(): number | null {
    let raw: string;
    try {
      raw = fs.readFileSync(this.filePath, 'utf8');
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        return null;
      }
      throw new ClockRollbackError('Unable to read clock watermark state file', Date.now(), Number.MAX_SAFE_INTEGER);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new ClockRollbackError('Clock watermark file is corrupted or tampered', Date.now(), Number.MAX_SAFE_INTEGER);
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new ClockRollbackError('Clock watermark file has invalid structure', Date.now(), Number.MAX_SAFE_INTEGER);
    }
    const rec = parsed as Record<string, unknown>;
    if (
      typeof rec.last_utc_ms !== 'number' ||
      !Number.isFinite(rec.last_utc_ms) ||
      rec.last_utc_ms <= 0 ||
      typeof rec.hmac !== 'string'
    ) {
      throw new ClockRollbackError('Clock watermark file missing required fields', Date.now(), Number.MAX_SAFE_INTEGER);
    }
    const expected = this.signTimestamp(rec.last_utc_ms);
    if (!safeEqual(rec.hmac, expected)) {
      throw new ClockRollbackError('Clock watermark HMAC authentication failed (tampering detected)', Date.now(), rec.last_utc_ms);
    }
    return rec.last_utc_ms;
  }

  saveLastSeenMs(utcMs: number): void {
    if (!Number.isFinite(utcMs) || utcMs <= 0) {
      throw new ClockRollbackError(
        `Refusing to persist invalid non-positive clock watermark (${String(utcMs)})`,
        utcMs,
        1,
      );
    }
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmpPath = `${this.filePath}.tmp`;
    const body = `${JSON.stringify({ last_utc_ms: utcMs, hmac: this.signTimestamp(utcMs) })}\n`;
    const fd = fs.openSync(tmpPath, 'w', 0o600);
    try {
      fs.fchmodSync(fd, 0o600);
      fs.writeFileSync(fd, body, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmpPath, this.filePath);
    try {
      fs.chmodSync(this.filePath, 0o600);
    } catch {
      // Ignore chmod error on platforms without POSIX permissions
    }
  }
}

export class ClockGuard {
  private readonly store: ClockStateStore;
  private readonly maxSkewMs: number;
  private readonly anchorWallMs: number;
  private readonly anchorMonoNs: bigint;
  private lastSeenMs: number | null = null;
  private loaded = false;
  private tampered = false;

  constructor(options?: {
    store?: ClockStateStore;
    maxSkewMs?: number;
    nowMs?: number;
  }) {
    this.store = options?.store ?? new MemoryClockStateStore();
    this.maxSkewMs = options?.maxSkewMs ?? 300_000;
    this.anchorWallMs = options?.nowMs ?? Date.now();
    this.anchorMonoNs = process.hrtime.bigint();
  }

  private ensureLoaded(): void {
    if (this.tampered) {
      throw new ClockRollbackError(
        'Clock watermark previously failed integrity verification',
        Date.now(),
        Number.MAX_SAFE_INTEGER,
      );
    }
    if (!this.loaded) {
      try {
        this.lastSeenMs = this.store.loadLastSeenMs();
        this.loaded = true;
      } catch (err) {
        this.tampered = true;
        throw err;
      }
    }
  }

  getLastSeenMs(): number | null {
    this.ensureLoaded();
    return this.lastSeenMs;
  }

  /**
   * Verifies local wall clock against in-process hrtime monotonic progression & persisted watermark.
   */
  checkAndAdvanceLocalWallClock(wallNowMs: number = Date.now()): void {
    if (!Number.isFinite(wallNowMs) || wallNowMs <= 0) {
      throw new ClockRollbackError(
        `Invalid non-positive wall clock timestamp (${String(wallNowMs)})`,
        wallNowMs,
        this.lastSeenMs ?? 1,
      );
    }
    this.ensureLoaded();

    const monoElapsedMs = Number(process.hrtime.bigint() - this.anchorMonoNs) / 1e6;
    const minExpectedWall = this.anchorWallMs + monoElapsedMs - this.maxSkewMs;
    if (wallNowMs < minExpectedWall) {
      throw new ClockRollbackError(
        `Local wall clock rolled back relative to monotonic clock (${wallNowMs} < ${Math.floor(minExpectedWall)})`,
        wallNowMs,
        Math.floor(minExpectedWall),
      );
    }

    if (this.lastSeenMs !== null && wallNowMs + this.maxSkewMs < this.lastSeenMs) {
      throw new ClockRollbackError(
        `Local wall clock (${wallNowMs}) rolled back behind persisted watermark (${this.lastSeenMs})`,
        wallNowMs,
        this.lastSeenMs,
      );
    }

    const next = this.lastSeenMs === null ? wallNowMs : Math.max(this.lastSeenMs, wallNowMs);
    this.lastSeenMs = next;
    this.store.saveLastSeenMs(next);
  }

  /**
   * Verifies & records an authenticated server timestamp (strictly non-decreasing).
   * Callers MUST invoke this ONLY AFTER Ed25519 signature verification passes!
   */
  observeServerTime(serverTimeMs: number, allowSkewAgainstLocal = true, localNowMs: number = Date.now()): void {
    if (!Number.isFinite(serverTimeMs) || serverTimeMs <= 0) {
      throw new ClockRollbackError(
        `Invalid non-positive server timestamp (${String(serverTimeMs)})`,
        serverTimeMs,
        this.lastSeenMs ?? 1,
      );
    }
    this.ensureLoaded();
    if (
      allowSkewAgainstLocal &&
      (!Number.isFinite(localNowMs) || Math.abs(localNowMs - serverTimeMs) > this.maxSkewMs)
    ) {
      throw new ClockRollbackError(
        `Server timestamp ${serverTimeMs} exceeds clock skew window (${this.maxSkewMs}ms)`,
        serverTimeMs,
        localNowMs,
      );
    }
    if (this.lastSeenMs !== null && serverTimeMs < this.lastSeenMs) {
      throw new ClockRollbackError(
        `Authenticated server timestamp rolled back (${serverTimeMs} < ${this.lastSeenMs})`,
        serverTimeMs,
        this.lastSeenMs,
      );
    }
    this.lastSeenMs = serverTimeMs;
    this.store.saveLastSeenMs(serverTimeMs);
  }
}
