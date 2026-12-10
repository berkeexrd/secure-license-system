interface BucketState {
  windowStartMs: number;
  prevCount: number;
  currCount: number;
  windowMs: number;
  lastTouchedMs: number;
}

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterMs: number;
  resetAtMs: number;
  currentCount: number;
}

export interface SlidingWindowRateLimiterOptions {
  maxKeys?: number; // default 100_000 (prevents memory exhaustion under distributed floods)
  sweepIntervalMs?: number; // default 60_000 (.unref() timer)
}

/**
 * Bounded two-bucket sliding-window rate limiter with O(1) LRU eviction and `.unref()` cleanup sweep.
 */
export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, BucketState>();
  private readonly maxKeys: number;
  private readonly sweepTimer: NodeJS.Timeout | null;
  private evictions = 0;

  constructor(options: SlidingWindowRateLimiterOptions = {}) {
    this.maxKeys = options.maxKeys ?? 100_000;
    const sweepIntervalMs = options.sweepIntervalMs ?? 60_000;

    if (sweepIntervalMs > 0) {
      this.sweepTimer = setInterval(() => {
        this.sweepExpired(Date.now());
      }, sweepIntervalMs);
      this.sweepTimer.unref();
    } else {
      this.sweepTimer = null;
    }
  }

  private computeWeighted(state: BucketState, windowMs: number, nowMs: number): number {
    const currentWindowStart = Math.floor(nowMs / windowMs) * windowMs;
    const elapsed = nowMs - currentWindowStart;
    const prevWeight = Math.max(0, (windowMs - elapsed) / windowMs);

    if (state.windowStartMs === currentWindowStart) {
      return state.prevCount * prevWeight + state.currCount;
    }
    if (state.windowStartMs === currentWindowStart - windowMs) {
      return state.currCount * prevWeight;
    }
    return 0;
  }

  consume(
    key: string,
    limit: number,
    windowMs: number,
    cost = 1,
    nowMs: number = Date.now(),
  ): RateLimitResult {
    const currentWindowStart = Math.floor(nowMs / windowMs) * windowMs;
    let state = this.buckets.get(key);

    if (state) {
      // Refresh LRU order
      this.buckets.delete(key);
      if (state.windowStartMs === currentWindowStart) {
        // same window
      } else if (state.windowStartMs === currentWindowStart - windowMs) {
        state.prevCount = state.currCount;
        state.currCount = 0;
        state.windowStartMs = currentWindowStart;
      } else {
        state.prevCount = 0;
        state.currCount = 0;
        state.windowStartMs = currentWindowStart;
      }
      state.windowMs = windowMs;
      state.lastTouchedMs = nowMs;
    } else {
      if (this.buckets.size >= this.maxKeys) {
        const oldestKey = this.buckets.keys().next().value as string | undefined;
        if (oldestKey !== undefined) {
          this.buckets.delete(oldestKey);
          this.evictions++;
        }
      }
      state = {
        windowStartMs: currentWindowStart,
        prevCount: 0,
        currCount: 0,
        windowMs,
        lastTouchedMs: nowMs,
      };
    }

    const elapsed = nowMs - currentWindowStart;
    const prevWeight = Math.max(0, (windowMs - elapsed) / windowMs);
    const weightedBefore = state.prevCount * prevWeight + state.currCount;
    const resetAtMs = currentWindowStart + windowMs;

    if (weightedBefore + cost > limit) {
      this.buckets.set(key, state);
      const retryAfterMs = Math.max(1, resetAtMs - nowMs);
      return {
        allowed: false,
        limit,
        remaining: 0,
        retryAfterMs,
        resetAtMs,
        currentCount: Math.ceil(weightedBefore),
      };
    }

    state.currCount += cost;
    this.buckets.set(key, state);
    const weightedAfter = state.prevCount * prevWeight + state.currCount;

    return {
      allowed: true,
      limit,
      remaining: Math.max(0, Math.floor(limit - weightedAfter)),
      retryAfterMs: 0,
      resetAtMs,
      currentCount: Math.ceil(weightedAfter),
    };
  }

  peek(
    key: string,
    limit: number,
    windowMs: number,
    nowMs: number = Date.now(),
  ): RateLimitResult {
    const currentWindowStart = Math.floor(nowMs / windowMs) * windowMs;
    const resetAtMs = currentWindowStart + windowMs;
    const state = this.buckets.get(key);
    const weighted = state ? this.computeWeighted(state, windowMs, nowMs) : 0;
    const allowed = weighted < limit;

    return {
      allowed,
      limit,
      remaining: Math.max(0, Math.floor(limit - weighted)),
      retryAfterMs: allowed ? 0 : Math.max(1, resetAtMs - nowMs),
      resetAtMs,
      currentCount: Math.ceil(weighted),
    };
  }

  reset(key: string): void {
    this.buckets.delete(key);
  }

  clear(): void {
    this.buckets.clear();
  }

  sweepExpired(nowMs: number = Date.now()): number {
    let removed = 0;
    for (const [k, state] of this.buckets.entries()) {
      if (nowMs - state.lastTouchedMs > state.windowMs * 2) {
        this.buckets.delete(k);
        removed++;
      }
    }
    return removed;
  }

  stats(): { size: number; maxKeys: number; evictions: number } {
    return {
      size: this.buckets.size,
      maxKeys: this.maxKeys,
      evictions: this.evictions,
    };
  }

  close(): void {
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
    }
    this.buckets.clear();
  }
}
