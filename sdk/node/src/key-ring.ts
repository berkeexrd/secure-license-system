import crypto from 'node:crypto';
import {
  computeEd25519Kid,
  decodeCanonicalBase64UrlStrict,
  ed25519PublicKeyFromInput,
  ed25519PublicKeyToRaw,
} from './crypto.js';
import { SignatureVerificationError } from './errors.js';
import type { Ed25519Jwk, JwksDocument, PublicKeyInput } from './types.js';

function isJwksDocument(val: unknown): val is JwksDocument {
  return (
    val !== null &&
    typeof val === 'object' &&
    !Buffer.isBuffer(val) &&
    !(val instanceof crypto.KeyObject) &&
    Array.isArray((val as { keys?: unknown }).keys)
  );
}

export class Ed25519KeyRing {
  private readonly keys = new Map<string, crypto.KeyObject>();
  private lastRefreshAtMs = 0;
  private inFlightRefresh: Promise<number> | null = null;
  private readonly refreshCooldownMs: number;

  constructor(options?: {
    publicKey?: PublicKeyInput;
    jwks?: JwksDocument;
    refreshCooldownMs?: number;
  }) {
    this.refreshCooldownMs = options?.refreshCooldownMs ?? 5_000;
    if (options?.publicKey !== undefined) {
      this.addPublicKey(options.publicKey);
    }
    if (options?.jwks !== undefined) {
      this.loadJwks(options.jwks);
    }
  }

  addPublicKey(input: PublicKeyInput): string[] {
    if (isJwksDocument(input)) {
      return this.loadJwks(input);
    }
    if (typeof input === 'string' && input.trim().startsWith('{')) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(input);
      } catch (err) {
        throw new SignatureVerificationError('INVALID_JWKS', 'Invalid JWKS JSON string', undefined, {
          cause: err,
        });
      }
      if (!isJwksDocument(parsed)) {
        throw new SignatureVerificationError('INVALID_JWKS', 'JWKS JSON must contain a keys array');
      }
      return this.loadJwks(parsed);
    }
    const keyObj = ed25519PublicKeyFromInput(input);
    const kid = computeEd25519Kid(keyObj);
    this.keys.set(kid, keyObj);
    return [kid];
  }

  loadJwks(
    doc: JwksDocument,
    options?: { replace?: boolean; nowMs?: number },
  ): string[] {
    if (!doc || !Array.isArray(doc.keys)) {
      throw new SignatureVerificationError('INVALID_JWKS', 'JWKS document must contain a keys array');
    }

    const nowMs = options?.nowMs ?? Date.now();
    const nextKeys = new Map<string, crypto.KeyObject>();
    const loadedKids: string[] = [];

    for (const rawEntry of doc.keys) {
      const entry = rawEntry as Partial<Ed25519Jwk>;
      if (!entry || typeof entry !== 'object') continue;
      if (entry.status === 'revoked') {
        continue; // Always skip revoked keys
      }
      if (
        entry.status === 'retiring' &&
        entry.expires_at !== undefined &&
        entry.expires_at !== null
      ) {
        const expMs =
          typeof entry.expires_at === 'string' ? Date.parse(entry.expires_at) : Number.NaN;
        if (!Number.isFinite(expMs) || expMs <= nowMs) {
          continue; // Skip expired or malformed retiring keys
        }
      }
      if (entry.kty !== 'OKP' || entry.crv !== 'Ed25519' || typeof entry.x !== 'string') {
        continue;
      }
      const rawBytes = decodeCanonicalBase64UrlStrict(entry.x);
      if (!rawBytes || rawBytes.byteLength !== 32) {
        throw new SignatureVerificationError('INVALID_JWKS', 'Malformed Ed25519 JWK x parameter');
      }
      const keyObj = ed25519PublicKeyFromInput(rawBytes);
      const computedKid = computeEd25519Kid(keyObj);
      if (typeof entry.kid === 'string' && entry.kid !== computedKid) {
        throw new SignatureVerificationError(
          'FORGED_KID',
          `JWK kid "${entry.kid}" does not match RFC 7638 thumbprint "${computedKid}"`,
          entry.kid,
        );
      }
      nextKeys.set(computedKid, keyObj);
      loadedKids.push(computedKid);
    }

    if (options?.replace) {
      this.keys.clear();
    }
    for (const [k, v] of nextKeys.entries()) {
      this.keys.set(k, v);
    }
    return loadedKids;
  }

  resolve(kid: string): crypto.KeyObject | null {
    return this.keys.get(kid) ?? null;
  }

  has(kid: string): boolean {
    return this.keys.has(kid);
  }

  kids(): string[] {
    return [...this.keys.keys()];
  }

  size(): number {
    return this.keys.size;
  }

  toJwks(): JwksDocument {
    const keys: Ed25519Jwk[] = [];
    for (const [kid, keyObj] of this.keys.entries()) {
      keys.push({
        kty: 'OKP',
        crv: 'Ed25519',
        use: 'sig',
        alg: 'EdDSA',
        kid,
        x: ed25519PublicKeyToRaw(keyObj).toString('base64url'),
      });
    }
    return { keys };
  }

  /**
   * Rate-limited, deduplicated JWKS refresh helper for seamless zero-downtime key rotation.
   */
  async refreshIfAllowed(
    fetcher: () => Promise<JwksDocument>,
    force = false,
  ): Promise<number> {
    if (this.inFlightRefresh) {
      return this.inFlightRefresh;
    }
    const now = Date.now();
    if (!force && now - this.lastRefreshAtMs < this.refreshCooldownMs) {
      return 0;
    }

    this.inFlightRefresh = (async () => {
      try {
        const doc = await fetcher();
        const kids = this.loadJwks(doc, { replace: true });
        return kids.length;
      } finally {
        this.lastRefreshAtMs = Date.now();
        this.inFlightRefresh = null;
      }
    })();

    return this.inFlightRefresh;
  }
}
