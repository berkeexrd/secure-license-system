export interface LruCacheOptions<K, V> {
  maxEntries: number;
  defaultTtlMs: number;
  onEvict?: (key: K, value: V, reason: 'capacity' | 'expired' | 'delete' | 'clear') => void;
}

export interface LruCacheStats {
  size: number;
  maxEntries: number;
  hits: number;
  misses: number;
  evictions: number;
  hitRate: number;
}

interface CacheEntry<V> {
  value: V;
  expiresAt: number;
}

/**
 * Bounded O(1) LRU cache backed by ES Map insertion order with per-entry TTL and eviction hook.
 */
export class LruCache<K, V> {
  private readonly map = new Map<K, CacheEntry<V>>();
  private readonly maxEntries: number;
  private readonly defaultTtlMs: number;
  private readonly onEvict?: LruCacheOptions<K, V>['onEvict'];

  private hits = 0;
  private misses = 0;
  private evictions = 0;

  constructor(options: LruCacheOptions<K, V>) {
    if (!Number.isSafeInteger(options.maxEntries) || options.maxEntries < 1) {
      throw new RangeError('LruCache maxEntries must be a positive integer');
    }
    this.maxEntries = options.maxEntries;
    this.defaultTtlMs = options.defaultTtlMs;
    this.onEvict = options.onEvict;
  }

  get(key: K, nowMs: number = Date.now()): V | undefined {
    const entry = this.map.get(key);
    if (!entry) {
      this.misses++;
      return undefined;
    }

    if (entry.expiresAt <= nowMs) {
      this.map.delete(key);
      this.misses++;
      this.onEvict?.(key, entry.value, 'expired');
      return undefined;
    }

    // Move to MRU tail
    this.map.delete(key);
    this.map.set(key, entry);
    this.hits++;
    return entry.value;
  }

  /**
   * Non-mutating lookup that does not alter LRU order or hit/miss statistics.
   */
  peek(key: K): V | undefined {
    return this.map.get(key)?.value;
  }

  set(key: K, value: V, ttlMs: number = this.defaultTtlMs, nowMs: number = Date.now()): void {
    const existing = this.map.get(key);
    if (existing) {
      this.map.delete(key);
    } else if (this.map.size >= this.maxEntries) {
      const oldestKey = this.map.keys().next().value as K | undefined;
      if (oldestKey !== undefined) {
        const oldestEntry = this.map.get(oldestKey);
        this.map.delete(oldestKey);
        this.evictions++;
        if (oldestEntry) {
          this.onEvict?.(oldestKey, oldestEntry.value, 'capacity');
        }
      }
    }

    this.map.set(key, {
      value,
      expiresAt: nowMs + ttlMs,
    });
  }

  delete(key: K): boolean {
    const entry = this.map.get(key);
    if (!entry) return false;
    this.map.delete(key);
    this.onEvict?.(key, entry.value, 'delete');
    return true;
  }

  has(key: K, nowMs: number = Date.now()): boolean {
    const entry = this.map.get(key);
    if (!entry) return false;
    if (entry.expiresAt <= nowMs) {
      this.map.delete(key);
      this.onEvict?.(key, entry.value, 'expired');
      return false;
    }
    return true;
  }

  clear(): void {
    if (this.onEvict) {
      for (const [k, entry] of this.map.entries()) {
        this.onEvict(k, entry.value, 'clear');
      }
    }
    this.map.clear();
  }

  get size(): number {
    return this.map.size;
  }

  stats(): LruCacheStats {
    const total = this.hits + this.misses;
    return {
      size: this.map.size,
      maxEntries: this.maxEntries,
      hits: this.hits,
      misses: this.misses,
      evictions: this.evictions,
      hitRate: total === 0 ? 0 : this.hits / total,
    };
  }
}
