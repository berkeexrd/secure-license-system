# Secure License System v2.0 — System Architecture

## 1. High-Level Topology

```text
+--------------------+      HTTPS / REST (Ed25519 + RFC 9421)       +-----------------------------------+
|  C++17 / Node SDK  | -------------------------------------------> |   Unified Server (server/)        |
|  & Custom Clients  |      TLS 1.3 Protocol v2 (uint32be JSON)     |   - Fastify 5 HTTP (port 3000)    |
|                    | ===========================================> |   - TLS 1.3 Socket (port 8443)    |
+--------------------+      < 50ms Async SESSION_REVOKED push       |   - Static SPA (admin-panel/dist) |
                                                                    |   - Background Workers            |
+--------------------+      HttpOnly Cookie + X-CSRF-Token + SSE    |     * LeaseReaperWorker           |
|   Admin Console    | -------------------------------------------> |     * WebhookDeliveryWorker(SSRF) |
|  (admin-panel/)    |                                              |     * TelemetryBatcher            |
+--------------------+                                              +-----------------+-----------------+
                                                                                      |
                                                                                      v
                                                                    +-----------------------------------+
                                                                    |   Shared Core (packages/core/)    |
                                                                    |   - Native node:crypto + Argon2id |
                                                                    |   - ValidationPipeline (29 steps) |
                                                                    |   - HotCache (bounded LRU+epoch)  |
                                                                    |   - RevocationBus (mem / Redis)   |
                                                                    |   - SQLite WAL (29 tables)        |
                                                                    |   - AES-256-GCM FileVault         |
                                                                    |   - Hash-Chained AuditLogs        |
                                                                    +-----------------------------------+
```

---

## 2. Monorepo Modules

### `packages/core` (`@sls/core`)
Single source of truth for cryptography, configuration, persistence, caching, events, and domain services:
- **Zero Duplicate Crypto**: All Ed25519, X25519, HKDF-SHA256, AES-256-GCM, HMAC-SHA256, RFC 8785 JCS, HTTP/RFC 9421 signing, Crockford Base32 license keys, offline `.lic` certificates, TOTP, and Standard Webhooks primitives live here.
- **SQLite WAL Engine** (`better-sqlite3`): Tuned on every open with `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `cache_size=-64000`, `temp_store=MEMORY`, `mmap_size=268435456`, `busy_timeout=5000`. Atomic mutations execute under `BEGIN IMMEDIATE`. Reference MySQL 8 (`database/schema.sql`) and PostgreSQL 16 (`database/schema.postgres.sql`) DDLs mirror all 29 tables.
- **Bounded LRU `HotCache`**: Caches product/policy/license/entitlement bundles and active blacklists with synchronous invalidation on epoch bumps (`system`, `product:<id>`, `license:<id>`, `blacklist`).
- **`RevocationBus`**: Typed pub/sub event bus with in-process dispatch and an optional Redis pub/sub adapter interface for horizontal multi-node deployments.

### `server/`
Unified Node.js 22 runtime combining:
- **Fastify 5 HTTP Server**: Serves `/api/v1/client/*`, `/api/v1/licenses/*`, `/api/v1/portal/*`, `/api/v1/admin/*`, `/.well-known/jwks.json`, `/api/v1/products/:id/crl`, `/health`, `/ready`, `/metrics`, SSE `/api/v1/admin/realtime/stream`, and static SPA assets from `admin-panel/dist/`.
- **TLS 1.3 Socket Server**: Maintains `TlsConnectionRegistry` indexed by `connectionId`, `leaseId`, `licenseId`, `productId`, `userId`, `fingerprintHash`, `componentHash`, `keyPrefix`, and `clientIp`. Subscribes to `RevocationBus` so admin bans, license revocations, machine deactivations, kill-switches, and signing key revocations push signed `SESSION_REVOKED` frames and disconnect affected sockets immediately.
- **Background Workers**:
  - `LeaseReaperWorker`: Periodically marks timed-out heartbeats dead/deactivated per policy cull strategy.
  - `WebhookDeliveryWorker`: Processes queued Standard Webhooks deliveries with exponential backoff + jitter over SSRF-hardened DNS-pinned sockets.
  - `TelemetryBatcher`: Batches non-critical `validation_logs` inserts off the hot path while flushing on graceful shutdown.

### `client/` (C++17 SDK & CLI)
Cross-platform CMake + OpenSSL 3.0+ library (`liblicense_sdk`) and binary (`license_cli`) providing native hardware fingerprinting, strict bounded JSON + RFC 8785 JCS, offline `.lic` verification with `CLOCK_MONOTONIC` + HMAC watermark rollback protection, and full Protocol v2 TLS 1.3 client with SPKI pinning and streaming O(1) RAM vault downloads.

### `sdk/node/` (`@sls/sdk-node`)
Zero-runtime-dependency ESM TypeScript SDK using Node 22 built-ins exclusively. Provides `LicenseHttpClient`, `LicenseTlsClient`, `verifyOfflineLicenseCert`, `createOfflineActivationRequest`, `ClockGuard` / `FileClockStateStore`, `Ed25519KeyRing`, and `collectHwid`.

---

## 3. Data & Execution Flows

### Hot-Path Validation (`< 10 ms` p95)
1. Client sends `POST /api/v1/client/validate` with `X-Request-Nonce` & `X-Request-Timestamp`.
2. Fastify routes request (`compress: false`), checks sliding-window rate limiter, clock skew, and in-memory TTL `NonceStore`.
3. `ValidationPipelineService` resolves product/policy/license/entitlements from `HotCache` (SQLite WAL fallback on cache miss), evaluates the strict 29-step short-circuit checklist, and enqueues telemetry asynchronously.
4. Fastify `onSend` hook computes `Digest` over raw response bytes and signs with pre-parsed Ed25519 `KeyObject` (`0.27 ms` verify mean).
5. **Measured Result (`node scripts/bench.mjs --json`)**: `p50 = 1.40 ms`, **`p95 = 1.90 ms`**, `p99 = 5.82 ms`, `546.09 req/s` single-stream keep-alive; encrypted vault streaming **`105.47 MiB/s`** with SHA-256 verification.

### Live Revocation Flow (`< 50 ms` target)
1. Admin calls `POST /api/v1/admin/licenses/:id/revoke`, `DELETE /api/v1/admin/sessions/:id`, or toggles product kill-switch.
2. Core commits DB state transition, bumps `epochs`, appends hash-chained `audit_logs` entry, and emits event on `RevocationBus`.
3. `HotCache` synchronously evicts stale entries AND `TlsConnectionRegistry` looks up matching live TLS sockets in O(1), writes signed `SESSION_REVOKED`, and closes the socket.
4. Connected C++17 `license_cli` (`poll()`/`SSL_pending()`) or Node `LicenseTlsClient` (`'revoked'` event) receives, verifies, and acts on `SESSION_REVOKED` within milliseconds.
