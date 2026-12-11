# Architecture

## Topology

```text
+--------------------+     HTTPS / REST (Ed25519 + RFC 9421)      +-----------------------------------+
|  C++17 / Rust /    | -----------------------------------------> |  server/                          |
|  Node Clients      |     TLS 1.3 Protocol v2 (uint32be JSON)    |  - Fastify 5 HTTP (port 3000)     |
|                    | =========================================> |  - TLS 1.3 socket (port 8443)     |
+--------------------+     async SESSION_REVOKED push             |  - Static SPA (admin-panel/dist)  |
                                                                  |  - Workers:                       |
+--------------------+     HttpOnly cookie + CSRF + SSE           |      LeaseReaperWorker          |
|  Admin Console     | -----------------------------------------> |      WebhookDeliveryWorker      |
|  (admin-panel/)    |                                            |      TelemetryBatcher           |
+--------------------+                                            +-----------------+-----------------+
                                                                                    |
                                                                                    v
                                                                  +-----------------------------------+
                                                                  |  packages/core/ (@sls/core)       |
                                                                  |  - node:crypto + Argon2id         |
                                                                  |  - ValidationPipeline             |
                                                                  |  - HotCache (LRU + epochs)        |
                                                                  |  - RevocationBus (in-proc/Redis)  |
                                                                  |  - SQLite WAL (better-sqlite3)    |
                                                                  |  - AES-256-GCM FileVault          |
                                                                  |  - Hash-chained audit_logs        |
                                                                  +-----------------------------------+
```

## Modules

### `packages/core` (`@sls/core`)

Holds all domain logic, persistence, cryptography, caching, and event dispatch so the HTTP layer, socket server, and scripts share the same implementation:

- Cryptography: Ed25519, X25519, HKDF-SHA256, AES-256-GCM, HMAC-SHA256, RFC 8785 JCS, HTTP/RFC 9421 signing, Crockford Base32 license keys, offline `.lic` certs, TOTP, and webhook signatures.
- Storage: `better-sqlite3` configured on open with `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `cache_size=-64000`, `temp_store=MEMORY`, `mmap_size=268435456`, and `busy_timeout=5000`. Multi-step state changes run inside `BEGIN IMMEDIATE` transactions. Equivalent MySQL 8 and PostgreSQL 16 schemas live in `database/`.
- `HotCache`: Bounded LRU cache for product, policy, license, entitlement, and blacklist lookups. Entries are dropped synchronously whenever an epoch (`system`, `product:<id>`, `license:<id>`, `blacklist`) advances.
- `RevocationBus`: Typed event emitter with an in-process default and a `PubSubAdapter` interface for multi-node Redis setups.

### `server`

Runs the Fastify 5 HTTP server and the TLS 1.3 socket listener inside one Node 22 process (`SERVER_MODE` can also isolate `http` or `socket`):

- HTTP routes: `/api/v1/client/*`, `/api/v1/licenses/*`, `/api/v1/portal/*`, `/api/v1/admin/*`, `/.well-known/jwks.json`, `/api/v1/products/:id/crl`, `/health`, `/ready`, `/metrics`, SSE at `/api/v1/admin/realtime/stream`, and static SPA serving from `admin-panel/dist/`.
- TLS socket server: `TlsConnectionRegistry` indexes active connections by connection ID, lease, license, product, user, fingerprint hash, component hash, key prefix, and client IP. Revocation events push signed `SESSION_REVOKED` frames and close matching sockets immediately.
- Workers: `LeaseReaperWorker` handles expired heartbeats according to policy cull settings; `WebhookDeliveryWorker` dispatches queued webhooks with exponential backoff and jitter over DNS-pinned sockets; `TelemetryBatcher` writes `validation_logs` in batches off the request path and flushes on shutdown.

### `client` and `sdk/node`

- `client/`: CMake + OpenSSL 3 C++17 static library (`liblicense_sdk`) and CLI (`license_cli`) implementing hardware fingerprinting, bounded JSON + JCS, Protocol v2 over TLS 1.3 with SPKI pinning, streaming file downloads, and offline cert verification with monotonic clock watermarks.
- `sdk/node/`: Zero-dependency ESM TypeScript SDK built on Node 22 stdlib (`LicenseHttpClient`, `LicenseTlsClient`, `ClockGuard`, `Ed25519KeyRing`, `collectHwid`, offline cert helpers).

## Request flows

### Validation hot path

1. Client sends `POST /api/v1/client/validate` with `X-Request-Nonce` and `X-Request-Timestamp`.
2. Fastify checks rate limits, clock skew, and the TTL nonce store (`compress: false` on signed routes).
3. `ValidationPipelineService` loads product/policy/license state from `HotCache` (falling back to SQLite WAL on miss), runs the ordered short-circuit checks, and queues validation telemetry asynchronously.
4. The `onSend` hook hashes the exact response buffer (`Digest`) and signs the headers with a pre-parsed Ed25519 `KeyObject`.

### Live revocation

1. An admin revokes a license, kills a session, bans a user/HWID, or flips a product kill-switch.
2. Core commits the DB update, bumps the relevant epoch, appends an `audit_logs` row, and publishes on `RevocationBus`.
3. `HotCache` evicts the affected keys synchronously, and `TlsConnectionRegistry` locates active sockets in O(1), writes a signed `SESSION_REVOKED` frame, and closes them.
4. Connected clients (`poll()`/`SSL_pending()` in C++/Rust or the `'revoked'` event in Node) verify the frame, wipe the session key, and terminate the session.
