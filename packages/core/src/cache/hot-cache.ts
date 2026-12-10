import type {
  EffectiveEntitlement,
  EpochScope,
  LicenseRecord,
  PolicyRecord,
  ProductRecord,
} from '../types/domain.js';
import type { RevocationBus } from '../events/revocation-bus.js';
import { LruCache, type LruCacheStats } from './lru-cache.js';

export interface CachedLicenseBundle {
  license: LicenseRecord;
  policy: PolicyRecord;
  product: ProductRecord;
  entitlements: EffectiveEntitlement[];
  systemEpoch: number;
  productEpoch: number;
  licenseEpoch: number;
}

export interface CachedProductEntry {
  product: ProductRecord;
  productEpoch: number;
  systemEpoch: number;
}

export interface EpochReader {
  get(scope: EpochScope): number;
}

export interface HotCacheOptions {
  maxLicenses?: number;
  licenseTtlMs?: number;
  maxProducts?: number;
  productTtlMs?: number;
  maxDashboard?: number;
  dashboardTtlMs?: number;
  epochReader?: EpochReader;
}

/**
 * Epoch-verified hot cache for sub-10ms license validation with synchronous eviction
 * wired directly to RevocationBus.
 */
export class HotCache {
  private readonly licenses: LruCache<string, CachedLicenseBundle>;
  private readonly products: LruCache<string, CachedProductEntry>;
  private readonly dashboard: LruCache<string, unknown>;

  private readonly licenseIdToKeyHashes = new Map<string, Set<string>>();
  private readonly productIdToKeyHashes = new Map<string, Set<string>>();
  private readonly productIdToSlug = new Map<string, string>();
  private readonly slugToProductId = new Map<string, string>();
  private epochReader?: EpochReader;
  private unsubscribeBus: (() => void) | null = null;

  constructor(bus?: RevocationBus, options: HotCacheOptions = {}) {
    this.epochReader = options.epochReader;

    this.licenses = new LruCache<string, CachedLicenseBundle>({
      maxEntries: options.maxLicenses ?? 50_000,
      defaultTtlMs: options.licenseTtlMs ?? 60_000,
      onEvict: (keyHash, bundle) => {
        this.removeReverseIndex(keyHash, bundle.license.id, bundle.product.id);
      },
    });

    // Store ONE canonical LRU entry per product keyed strictly by `product.id`
    // so `id` and `slug` lookups can NEVER split or orphan across capacity eviction.
    this.products = new LruCache<string, CachedProductEntry>({
      maxEntries: options.maxProducts ?? 2_000,
      defaultTtlMs: options.productTtlMs ?? 60_000,
      onEvict: (productId, entry) => {
        if (this.productIdToSlug.get(productId) === entry.product.slug) {
          this.productIdToSlug.delete(productId);
        }
        if (this.slugToProductId.get(entry.product.slug) === productId) {
          this.slugToProductId.delete(entry.product.slug);
        }
      },
    });

    this.dashboard = new LruCache<string, unknown>({
      maxEntries: options.maxDashboard ?? 100,
      defaultTtlMs: options.dashboardTtlMs ?? 10_000,
    });

    if (bus) {
      this.attachBus(bus);
    }
  }

  attachEpochReader(epochReader: EpochReader): void {
    this.epochReader = epochReader;
  }

  private removeReverseIndex(keyHash: string, licenseId: string, productId: string): void {
    const licSet = this.licenseIdToKeyHashes.get(licenseId);
    if (licSet) {
      licSet.delete(keyHash);
      if (licSet.size === 0) this.licenseIdToKeyHashes.delete(licenseId);
    }
    const prodSet = this.productIdToKeyHashes.get(productId);
    if (prodSet) {
      prodSet.delete(keyHash);
      if (prodSet.size === 0) this.productIdToKeyHashes.delete(productId);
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
          this.invalidateLicense(event.licenseId);
          break;
        case 'PRODUCT_KILL_SWITCH':
        case 'PRODUCT_UPDATED':
          this.invalidateProduct(event.productId);
          break;
        case 'USER_BANNED':
        case 'USER_SESSIONS_KICKED':
        case 'USER_PASSWORD_RESET':
        case 'USER_UPDATED':
        case 'SIGNING_KEY_ROTATED':
        case 'SIGNING_KEY_REVOKED':
          this.invalidateAll();
          break;
        case 'LEASE_REVOKED':
        case 'SESSION_KICKED':
          if (event.licenseId) {
            this.invalidateLicense(event.licenseId);
          } else {
            this.dashboard.clear();
          }
          break;
        case 'BLACKLIST_UPDATED':
          this.dashboard.clear();
          break;
        default:
          break;
      }
    });
  }

  getLicenseBundle(
    keyHash: string,
    epochReader: EpochReader,
    nowMs?: number,
  ): CachedLicenseBundle | undefined {
    const entry = this.licenses.get(keyHash, nowMs);
    if (!entry) return undefined;

    if (
      entry.systemEpoch !== epochReader.get('system') ||
      entry.productEpoch !== epochReader.get(`product:${entry.product.id}`) ||
      entry.licenseEpoch !== epochReader.get(`license:${entry.license.id}`)
    ) {
      this.licenses.delete(keyHash);
      return undefined;
    }

    return entry;
  }

  setLicenseBundle(keyHash: string, bundle: CachedLicenseBundle, nowMs?: number): void {
    // Clean old index entry if replacing same keyHash without mutating hit/miss stats
    const existing = this.licenses.peek(keyHash);
    if (existing) {
      this.removeReverseIndex(keyHash, existing.license.id, existing.product.id);
    }

    this.licenses.set(keyHash, bundle, undefined, nowMs);

    let licSet = this.licenseIdToKeyHashes.get(bundle.license.id);
    if (!licSet) {
      licSet = new Set<string>();
      this.licenseIdToKeyHashes.set(bundle.license.id, licSet);
    }
    licSet.add(keyHash);

    let prodSet = this.productIdToKeyHashes.get(bundle.product.id);
    if (!prodSet) {
      prodSet = new Set<string>();
      this.productIdToKeyHashes.set(bundle.product.id, prodSet);
    }
    prodSet.add(keyHash);
  }

  getProductById(
    id: string,
    nowMs?: number,
    epochReader?: EpochReader,
  ): ProductRecord | undefined {
    const entry = this.products.get(id, nowMs);
    if (!entry) {
      return undefined;
    }

    const reader = epochReader ?? this.epochReader;
    if (
      reader &&
      (entry.productEpoch !== reader.get(`product:${entry.product.id}`) ||
        entry.systemEpoch !== reader.get('system'))
    ) {
      this.products.delete(id);
      return undefined;
    }

    return entry.product;
  }

  getProductBySlug(
    slug: string,
    nowMs?: number,
    epochReader?: EpochReader,
  ): ProductRecord | undefined {
    const productId = this.slugToProductId.get(slug);
    if (!productId) {
      return undefined;
    }

    const entry = this.products.get(productId, nowMs);
    if (!entry) {
      if (this.slugToProductId.get(slug) === productId) {
        this.slugToProductId.delete(slug);
      }
      return undefined;
    }

    const reader = epochReader ?? this.epochReader;
    if (
      reader &&
      (entry.productEpoch !== reader.get(`product:${entry.product.id}`) ||
        entry.systemEpoch !== reader.get('system'))
    ) {
      this.products.delete(productId);
      return undefined;
    }

    if (entry.product.slug !== slug) {
      if (this.slugToProductId.get(slug) === productId) {
        this.slugToProductId.delete(slug);
      }
      return undefined;
    }

    return entry.product;
  }

  getProduct(
    idOrSlug: string,
    nowMs?: number,
    epochReader?: EpochReader,
  ): ProductRecord | undefined {
    const hasId = this.products.peek(idOrSlug) !== undefined;
    if (hasId) {
      const byId = this.getProductById(idOrSlug, nowMs, epochReader);
      if (byId) return byId;
    }

    const bySlug = this.getProductBySlug(idOrSlug, nowMs, epochReader);
    if (bySlug) return bySlug;

    if (!hasId) {
      this.products.get(idOrSlug, nowMs);
    }
    return undefined;
  }

  setProduct(product: ProductRecord, nowMs?: number, epochReader?: EpochReader): void {
    const oldSlug = this.productIdToSlug.get(product.id);
    if (oldSlug && oldSlug !== product.slug && this.slugToProductId.get(oldSlug) === product.id) {
      this.slugToProductId.delete(oldSlug);
    }

    const previousSlugOwner = this.slugToProductId.get(product.slug);
    if (previousSlugOwner && previousSlugOwner !== product.id) {
      this.products.delete(previousSlugOwner);
      this.productIdToSlug.delete(previousSlugOwner);
      this.slugToProductId.delete(product.slug);
    }

    const reader = epochReader ?? this.epochReader;
    const entry: CachedProductEntry = {
      product,
      productEpoch: reader ? reader.get(`product:${product.id}`) : 0,
      systemEpoch: reader ? reader.get('system') : 0,
    };

    this.products.set(product.id, entry, undefined, nowMs);
    this.productIdToSlug.set(product.id, product.slug);
    this.slugToProductId.set(product.slug, product.id);
  }

  getDashboard<T>(key: string, nowMs?: number): T | undefined {
    return this.dashboard.get(key, nowMs) as T | undefined;
  }

  setDashboard(key: string, value: unknown, ttlMs?: number, nowMs?: number): void {
    this.dashboard.set(key, value, ttlMs, nowMs);
  }

  invalidateLicense(licenseId: string): void {
    const hashes = this.licenseIdToKeyHashes.get(licenseId);
    if (hashes) {
      for (const h of [...hashes]) {
        this.licenses.delete(h);
      }
    }
    this.dashboard.clear();
  }

  invalidateLicenseKeyHash(keyHash: string): void {
    this.licenses.delete(keyHash);
    this.dashboard.clear();
  }

  invalidateProduct(productId: string): void {
    const slug = this.productIdToSlug.get(productId);
    this.products.delete(productId);
    this.productIdToSlug.delete(productId);
    if (slug && this.slugToProductId.get(slug) === productId) {
      this.slugToProductId.delete(slug);
    }

    const hashes = this.productIdToKeyHashes.get(productId);
    if (hashes) {
      for (const h of [...hashes]) {
        this.licenses.delete(h);
      }
    }
    this.dashboard.clear();
  }

  invalidateDashboard(): void {
    this.dashboard.clear();
  }

  invalidateAll(): void {
    this.licenses.clear();
    this.products.clear();
    this.dashboard.clear();
    this.licenseIdToKeyHashes.clear();
    this.productIdToKeyHashes.clear();
    this.productIdToSlug.clear();
    this.slugToProductId.clear();
  }

  stats(): {
    licenses: LruCacheStats;
    products: LruCacheStats;
    dashboard: LruCacheStats;
  } {
    return {
      licenses: this.licenses.stats(),
      products: this.products.stats(),
      dashboard: this.dashboard.stats(),
    };
  }

  close(): void {
    if (this.unsubscribeBus) {
      this.unsubscribeBus();
      this.unsubscribeBus = null;
    }
    this.invalidateAll();
  }
}
