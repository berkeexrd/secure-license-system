# Project: secure-license-system

> Single source of truth for architecture, feature inventory, milestones, exclusive code layout, and cross-module interface contracts. Derived from Step 0 Survey (`explorer_survey_1`, `explorer_survey_2`, `spec_miner_survey_3`) and `.agents/teamwork/ORIGINAL_REQUEST.md`.

- **Repository**: `/home/antigravity/berkeexrd/secure-license-system` (branch `main`, base commit `08dbf94`)
- **Last Updated**: `2026-12-10T02:32:00Z`
- **Owner**: `orchestrator_1_gen4` (`b33ff252759e6368299daa27fdfb7f61`, resumed from `orchestrator_1_gen3`)
- **Primary Goals (from `ORIGINAL_REQUEST.md`)**:
  1. Complete ground-up overhaul of legacy broken/insecure/incomplete repo (32 verified runtime/compile defects, 28 verified security vulnerabilities + `node-forge` CVE-2026-33895).
  2. Serious **server-side protection** focus (zero client secrets, Ed25519 asymmetric response signing, challenge-response anti-replay, atomic floating seat leases, server-held dynamic variables & entitlements, encrypted streaming file vault, instant live revocation, anomaly detection, SSRF-hardened webhooks, tamper-evident hash-chained audit logs).
  3. **High performance** (`p95 < 10 ms` cached hot-path validation, Fastify 5, SQLite WAL + prepared statements + covering indexes, O(1) RAM streaming file encryption/transfer, bounded LRU cache with synchronous epoch eviction).
  4. **21st.dev-caliber UI** (dark obsidian monochrome aesthetic, React 19 + TS + Vite + Tailwind v4 + shadcn/ui Radix + TanStack Table v8 + Recharts + Framer Motion + Lucide + `cmdk` + `sonner`; note `21st.dev/r/*` returns HTTP 403 without `API_KEY_21ST`, so build clean-room + anonymous `ui.shadcn.com` / `magicui.design` / `coss.com/origin` MIT-compatible components implementing exact 21st.dev visual tokens and a11y contracts).

---

## Architecture

- **Monorepo**: `npm` workspaces (`Node v22.23.5`, TypeScript strict mode, ESM/CJS cleanly configured with `tsc` compilation).
- **Zero Duplication (`packages/core`)**: Single shared domain, cryptography (100% native `node:crypto` + `argon2` — **NO `node-forge`**, **NO `aes-js`**, **NO fake `tls`/`net`/`crypto` npm stubs**), SQLite WAL default repository (`better-sqlite3` with `BEGIN IMMEDIATE` atomic transactions + tuned pragmas), reference MySQL 8 & PostgreSQL 16 DDL, `RevocationBus` (in-process + Redis pub/sub adapter interface), bounded LRU hot cache with synchronous epoch eviction, sliding-window rate limiter, SSRF validator, hash-chained audit logger, and Pino redacted structured logger.
- **Unified High-Performance Server (`server/`)**:
  - **Fastify 5 HTTP Server** (default `127.0.0.1:3000`):
    - Public Client License API (`/api/v1/client/*`) — Ed25519 signed responses, dual `STANDARD` vs `STRICT` anti-enumeration mode
    - Authenticated Server-to-Server License RPC (`/api/v1/licenses/*`) — scoped API key auth, HTTP 200 + deterministic code
    - Public Discovery & CRL (`/.well-known/jwks.json`, `/api/v1/products/:id/crl`)
    - Customer Self-Service Portal API (`/api/v1/portal/*`)
    - Admin Control Plane API (`/api/v1/admin/*`) — `HttpOnly; SameSite=Strict` opaque cookie sessions + `X-CSRF-Token`, TOTP 2FA, RBAC
    - Realtime Authenticated SSE Stream (`/api/v1/admin/realtime/stream`)
    - Health/Readiness/Metrics (`/health`, `/ready`, `/metrics`)
    - Static SPA serving of `admin-panel/dist/` (NEVER swallowing `/api/*`, `/.well-known/*`, `/health`, `/ready`, `/metrics`)
  - **TLS 1.3 Framed Socket Server** (default `127.0.0.1:8443`):
    - OpenSSL TLS 1.3 preferred (`minVersion: 'TLSv1.2'`, `maxVersion: 'TLSv1.3'`, configurable `TLSv1.3` only, AEAD-only ciphers)
    - 4-byte uint32 big-endian length-prefixed JSON framing (`64 KiB` max control / `512 KiB` max chunk frame)
    - `SERVER_HELLO` signed challenge + X25519 ECDH + HKDF-SHA256 ephemeral per-session AES-256-GCM key
    - Monotonic `seq` counter + timestamp skew + nonce replay check on every post-auth frame
    - Shared live `RevocationBus` pushes signed `SESSION_REVOKED` frame & closes live socket in `< 50 ms` on ban/revoke/kick/kill-switch
  - **Background Workers** (`server/src/workers/`):
    - Dead-lease reaper (`DEACTIVATE_DEAD` vs `KEEP_DEAD`, `1..15m` resurrection windows)
    - Async Standard Webhooks delivery worker (exponential backoff + jitter, SSRF DNS-pinned socket, no 3xx redirects)
    - Async telemetry/validation log batch writer (admin security mutations flush synchronously!)
- **Admin Console Frontend (`admin-panel/`)**: React 19 + TS + Vite + Tailwind v4 SPA built to `admin-panel/dist/`. Zero `localStorage`/`sessionStorage` auth tokens; `HttpOnly` cookie + `X-CSRF-Token` header on all mutations.
- **Native Cross-Platform C++17 SDK & CLI (`client/`)**: Builds offline via CMake + OpenSSL 3.0+ on Linux (GCC 13/Clang 18) and Windows (`#ifdef _WIN32`). Splits into `liblicense_sdk` and `license_cli` (headless subcommands + interactive mode). Complete `socket_client.cpp`, SPKI certificate pinning, Ed25519 verification, X25519+HKDF, streaming AES-256-GCM decrypt + SHA-256 verify, cross-platform multi-component HWID, strict bounded JSON parser, non-echoing password input + memory zeroing, monotonic clock rollback guard.
- **Node/TypeScript SDK (`sdk/node/`)**: Zero-runtime-dependency TS/Node SDK using `node:crypto`, `node:tls`, and `fetch` with Ed25519 response verification, auto-heartbeat loop, offline `.lic` verification, and monotonic clock guard.

---

## Feature Inventory

> Every feature from all 3 Step 0 Survey reports is mapped to at least one milestone. **0 unassigned features.**
> (`N = 20` cohesive features → E2E minimums: Tier 1 ≥ 100, Tier 2 ≥ 100, Tier 3 ≥ 20, Tier 4 ≥ 10, Total ≥ 230 test cases.)

| # | ID | Feature | Description | Milestone(s) | Source |
|---:|---|---|---|---|---|
| 1 | F1 | Multi-Product Isolation, Kill-Switch & Version/Binary Gate | `products` CRUD, isolated keyspaces (cross-product → `NOT_FOUND`/`PRODUCT_SCOPE_MISMATCH`), emergency kill-switch (`503 KILL_SWITCH_ACTIVE`), SemVer `min_client_version`/`latest_client_version`/`blocked_versions` (`426 VERSION_OUTDATED`), optional `allowed_binary_hashes` SHA-256 whitelist (`403 CHECKSUM_MISMATCH`), per-product `enumeration_protection` (`STANDARD` vs `STRICT`). | M1, M2, M3 | survey_1, survey_3 |
| 2 | F2 | Policies, Licensing Models & Expiration Basis | Reusable templates for `PERPETUAL`, `SUBSCRIPTION`, `TRIAL`, `FLOATING`, `NODE_LOCKED`, `METERED`; atomic lazy expiry (`FROM_CREATION`, `FROM_FIRST_VALIDATION`, `FROM_FIRST_ACTIVATION`, `FROM_FIRST_DOWNLOAD`, `FROM_FIRST_USE`); seat/process/hardware/usage caps, heartbeat/cull/resurrection/overage/leasing/HWID/offline/borrow/VM/reset/rate-limit rules; per-license overrides. | M1, M2, M3 | survey_1, survey_3 |
| 3 | F3 | Crockford Base32 License Keys & Lifecycle | Checksummed segmented keys (`<PREFIX>-XXXXX-XXXXX-XXXXX-XXXXX-CC`, ≥120-bit CSPRNG, case/hyphen-insensitive `i/l→1`, `o→0`, pre-DB check-digit validation → `KEY_FORMAT_INVALID`). Stored ONLY as `HMAC-SHA256(KEY_PEPPER, canonical)` + `key_prefix`/`key_last4`. Single & bulk gen (≤1,000, one-time CSV/JSON export); `suspend`, `reinstate`, irreversible `revoke`, `ban`, `unban`, `extend`, `freeze`/`unfreeze`, `transfer`, `rotate`; `license_history` trail. | M1, M2, M3 | survey_1, survey_2, survey_3 |
| 4 | F4 | Ed25519 Signed Responses & JWKS Rotation | Native `node:crypto` RFC 8032 Ed25519 signing on **every** client/license response (valid & invalid; zero `node-forge`). Canonical headers: `Date`, `X-Server-Time`, `X-Response-Nonce`, `Digest: sha-256=<b64>`, `X-License-Signature` (+ RFC 9421 `Signature-Input`/`Signature` when `Accept-Signature` sent). Private keys AES-256-GCM wrapped by `MASTER_KEK`. `GET /.well-known/jwks.json` (`OKP`, RFC 7638 `kid`), zero-downtime key rotation (`active`/`retiring`/`revoked` on compromise + epoch bump). | M1, M2, M3 | survey_1, survey_3 |
| 5 | F5 | Challenge-Response Anti-Replay & Clock-Skew | Request timestamp (`X-Request-Timestamp`/body `timestamp`) vs skew window (`±300s` default → `400 CLOCK_SKEW` with signed `server_time`). CSPRNG request nonce (`X-Request-Nonce`/body `nonce`, 128–256 bit) in bounded TTL replay store (duplicate → `409 REPLAY_DETECTED`). 2-step challenge endpoint `POST /api/v1/client/challenge` (30s single-use signed nonce) + TLS `SERVER_HELLO` challenge + monotonic `seq`. | M1, M2 | survey_1, survey_2, survey_3 |
| 6 | F6 | Dual Validation Pipeline (Public Client vs Server RPC) | Ordered 28-code short-circuit pipeline (`MALFORMED_REQUEST` → `VALID`, failed checks never deduct quotas/seats). Public `/api/v1/client/*` (`STANDARD` vs `STRICT` 404 anti-enumeration) + authenticated server RPC `/api/v1/licenses/*` (HTTP 200 + code). Activation `conditions` (enforced) vs `meta` (informational). User key-based registration, login, and license upgrade. | M2 | survey_1, survey_3 |
| 7 | F7 | Multi-Component HWID, Fuzzy Matching & Anti-Trial-Abuse | Salted/hashed component identifiers (`cpu_id`, `motherboard`, `disk`, `os_machine_id`, `mac`). Matching: `EXACT`, `FUZZY_MOST`, `FUZZY_TWO`, `LOOSE`, `WEIGHTED_SCORE` (logs `drift_detected`). Uniqueness: `UNIQUE_PER_MACHINE`, `UNIQUE_PER_LICENSE`, `UNIQUE_PER_POLICY` (anti-trial-abuse → `TRIAL_ALREADY_USED`), `UNIQUE_PER_PRODUCT`, `UNIQUE_PER_ACCOUNT`. Hardware quotas (`max_cores`, `max_memory_bytes`, `max_disk_bytes`). `block_vms` → `VM_NOT_ALLOWED`. Bounded HWID reset quota + cooldown (`429 HWID_RESET_COOLDOWN`) + admin override w/ reason. Zero placeholder HWIDs. | M1, M2, M3 | survey_1, survey_2, survey_3 |
| 8 | F8 | Atomic Floating Seat Leases, Heartbeats & Borrowing | Opaque 256-bit `lease_token` (stored HMAC-hashed). Atomic `BEGIN IMMEDIATE` / `FOR UPDATE` transactions preventing TOCTOU under 50+ parallel activations; idempotent same-machine re-activation. `PER_MACHINE` vs `PER_INSTANCE` leasing; `NO_OVERAGE` / `ALLOW_1_25X_OVERAGE` / `ALLOW_1_5X_OVERAGE` / `ALLOW_2X_OVERAGE`. Heartbeat renewal/rotation, dead-lease reaper (`DEACTIVATE_DEAD` vs `KEEP_DEAD`) + resurrection (`NO_REVIVE`, `1..15m`, `ALWAYS_REVIVE`). Offline floating borrowing (`allow_borrow`, early release). | M1, M2 | survey_1, survey_3 |
| 9 | F9 | Metered Usage Quotas & Feature Entitlements | Named feature entitlement slugs attachable to policies & overridden per license with independent per-feature `expires_at` and consumption counters (`403 ENTITLEMENT_MISSING`). Atomic license `increment_usage`/`decrement`/`reset` (`400 QUOTA_EXCEEDED`, 0 deducted on failure/overflow). | M1, M2, M3 | survey_1, survey_3 |
| 10 | F10 | Server-Side Dynamic Runtime Variables & Secrets | Product/policy/license/user scoped key-value config; `is_secret` values AES-256-GCM encrypted at rest; returned ONLY to authenticated active unrevoked leases/sessions holding required entitlement; Ed25519-signed & optionally wrapped with ephemeral X25519+HKDF session key. | M1, M2, M3 | survey_1, survey_3 |
| 11 | F11 | Encrypted File Vault & Streaming Delivery | Per-file 256-bit CSPRNG DEK wrapped by `MASTER_KEK` (`AES-256-GCM`). UUID disk names, unified `VAULT_DIR`, `path.resolve()` containment check, extension + magic-byte validation, orphan cleanup on rejected upload, O(1) RAM streaming encrypt/decrypt/SHA-256. Single-use 30s REST download tickets + Range-safe streaming + TLS chunked AEAD transfer (server-clamped `chunk_size` `[4096, 262144]`, `drain` backpressure). `description`, `version`, `required_entitlement`, normalized `allowed_roles`, soft-delete permitting `fileid` re-upload, clean `download_logs` (no raw token/`encryption_key` leaks). | M1, M2, M3 | survey_1, survey_2, survey_3 |
| 12 | F12 | Offline `.lic` Certificates, Air-Gapped `.req` & CRL | PEM-armored `.lic` certs (`aes-256-gcm+ed25519` & `base64+ed25519`), domain-separated signatures (`license/`, `machine/`, `borrow/`, `refresh/`), HKDF-SHA256 derivation (`canonical_key` or `canonical_key:fingerprint`). Air-gapped `.req` → consumable `.lic` (configurable 72h validity). Offline `license_refresh.lic` w/ monotonic `refresh_seq`. Signed CRL `GET /api/v1/products/:id/crl`. | M1, M2, M3 | survey_1, survey_3 |
| 13 | F13 | Instant Revocation Bus, Blacklists, Rate Limits & Anomalies | Monotonic `system_epoch`/`product_epoch`/`license_epoch` + `RevocationBus` (in-process + Redis pub/sub adapter interface). Synchronous LRU cache eviction + live TLS `SESSION_REVOKED` push & disconnect (<50ms). Multi-dimensional cached blacklists (`ip`, `cidr`, `asn`, `hwid`, `component_hash`, `user_id`, `email_hash`, `key_prefix`, `username`, optional TTL, global/product). Bounded sliding-window rate limits (IP/key/account/HWID/socket conn cap). Anomaly detector (`IP_HOPPING`, `KEY_SHARING_SUSPECTED`, `BRUTE_FORCE_BURST`, `REPLAY_SPIKE`, `GEO_ASN_JUMP`) with `LOG_ONLY`/`FLAG_ALERT`/`AUTO_SUSPEND`/`AUTO_BAN`. | M1, M2, M3 | survey_1, survey_2, survey_3 |
| 14 | F14 | TLS 1.3 Framed Socket Server (Protocol v2) | Real TLS 1.3 preferred (`minVersion: TLSv1.2|TLSv1.3`, AEAD-only ciphers). 4-byte uint32 BE length-prefixed JSON framing (`64 KiB` control / `512 KiB` chunk cap). `SERVER_HELLO` signed challenge + X25519 ECDH + HKDF-SHA256 session key + Argon2id plaintext-over-TLS password auth (or license key). Ed25519-signed responses, monotonic `seq`, timestamp + nonce checks, DB/cache re-validation on every `HEARTBEAT` & `DOWNLOAD_REQUEST`. | M2 | survey_1, survey_2, survey_3 |
| 15 | F15 | Admin Auth, RBAC, TOTP 2FA, Scoped API Keys & Web Security | Argon2id passwords (`>=19 MiB, t=2, p=1`, dummy hash check on unknown username — zero timing/role/lockout enumeration). Atomic SQL login lockout. Opaque `HttpOnly; SameSite=Strict` cookies + session regeneration + `X-CSRF-Token` double-submit + full session revocation on logout/password reset/ban. RFC 6238 TOTP 2FA (`otpauth://` + hashed single-use backup codes). RBAC (`super_admin`, `admin`, `reseller`, `support`, `auditor`, `user`). Scoped API keys (`slsk_<env>_<id>_<secret>`). Strict Helmet CSP, explicit CORS allowlist, Zod validation, SQL column allowlists (zero SQLi!), sanitized error handler w/ `requestId`. | M1, M2, M3 | survey_1, survey_2, survey_3 |
| 16 | F16 | Standard Webhooks, Proxy Webhooks & SSRF Hardening | Standard Webhooks outbound (`whsec_<b64>`, `webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<b64>`, dual-secret rotation), exp-backoff + jitter retries, delivery logs, manual replay, test send. Client proxy webhooks (hides third-party secrets server-side). SSRF defense: HTTPS enforcement, reject URL creds, normalize IPv4/IPv6/hex/octal/IPv4-mapped-IPv6, single-shot DNS pinning to socket, block private/loopback/link-local/CGNAT/IMDS (`169.254.169.254`), `redirect: 'error'`, 5s timeout, 64 KiB body cap. | M1, M2, M3 | survey_1, survey_3 |
| 17 | F17 | Hash-Chained Audit Log, Analytics, SSE & Portal API | Append-only `audit_logs` (unifying socket, client & admin events), monotonic `sequence`, RFC 8785 canonical JSON, `SHA-256(...prev_hash)`, SQL `BEFORE UPDATE`/`DELETE` immutability triggers, periodic Ed25519 signed `audit_checkpoints`, `/verify` reporting exact `first_broken_sequence`. Fixed `24h`/`7d`/`30d` analytics charts (`Promise.all` + TTL cache). Authenticated SSE realtime stream. Dynamic `system_settings` CRUD. `/health`, `/ready` (real DB+key check), gated `/metrics` (Prometheus), encrypted backup export. Customer self-service portal API (`/api/v1/portal/*`). | M1, M2, M3 | survey_1, survey_2, survey_3 |
| 18 | F18 | High-Performance Hot Path (`<10ms` p95) | Fastify 5 + Pino redacted logger + SQLite WAL tuned pragmas + composite covering indexes + fixed MySQL 8 / PostgreSQL 16 reference DDL. Bounded LRU hot cache w/ synchronous epoch eviction, pre-parsed Ed25519 `KeyObject`, gzip/brotli (`>1024B`), async non-blocking telemetry batcher, keep-alive. Verified `p95 < 10 ms` cached validate latency & O(1) RAM 50MB streaming transfer. | M1, M2, M3, M6 | survey_1, survey_2, survey_3 |
| 19 | F19 | 21st.dev Obsidian Monochrome Admin Console UI | React 19 + TS + Vite + Tailwind v4 + shadcn/ui Radix + TanStack Table v8 + Recharts + Framer Motion + Lucide + `cmdk` + `sonner`. Dark obsidian monochrome tokens (`#09090B`/`#111114`/`#18181C`, hairline borders, Spotlight Cards, Shimmer CTA, Border Beam auth card, Sparklines, 5 WCAG-AA status pills icon+text, `tabular-nums`, Light/Dark + TR/EN toggles). Full views: Login+2FA, Collapsible Sidebar (`Cmd+B`), `⌘K` Command Palette, Overview Bento w/ "View as Table" chart toggle + live SSE feed, Licenses Vault (batch gen + one-time copy + `.lic` + drawer), Machines & Live Sessions (instant kick), Products/Policies, Users/Roles, File Vault, Variables & Entitlements, Security Center (Blacklist + Anomalies + Audit Chain Verifier), Webhooks & API Keys & JWKS, **Live API & In-Browser Web Crypto Ed25519 Signature Playground**, Settings (+ 2FA setup). Zero `localStorage` auth tokens. | M4 | survey_2, survey_3 |
| 20 | F20 | C++17 SDK/CLI, Node/TS SDK, Hygiene, Docker, CI & Docs | Cross-platform C++17 `liblicense_sdk` + `license_cli` (with real `socket_client.cpp`, OpenSSL 3 TLS 1.3 + SPKI pinning, Ed25519, X25519+HKDF, streaming AES-256-GCM + SHA-256, multi-component HWID, strict offline JSON parser, non-echoing password + zeroing, monotonic clock guard, CTest). Zero-dep `sdk/node/` TS SDK. `.gitignore` (ignores `.agents/`), all working npm scripts (`setup`, `start-all`, `build-client`, `clean`, `backup-db`, `restore-db`, `bench`), `+x` `.sh` scripts, `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, updated `README.md` & `docs/`. | M1 (`.gitignore`/certs), M5 | survey_1, survey_2, survey_3 |

---

## Milestones

| # | Name | Scope | Dependencies | Status | Sub-Orch Conv ID |
|---:|---|---|---|---|---|
| M1 | Foundation, Hygiene, Crypto & Data Core | `.gitignore`, workspace manifests/TS/ESLint, `packages/core` (crypto, config, SQLite WAL migrations & repos, LRU cache, `RevocationBus`, audit hash chain, rate limiter, SSRF validator, domain services), `database/` (SQLite/MySQL 8/Postgres 16 DDL + safe seed script), cert generator. | none | `DONE` (5/5 PASS, 95/95 tests, 208 exports, 7/7 CLEAN audits) | `b22c73ce9cd6d3ceb48afa1286a927af` |
| M2 | Server Engine: TLS 1.3 Socket, Client API, Vault & Protection | Fastify 5 server bootstrap, middleware, TLS 1.3 framed v2 socket server, `/api/v1/client/*`, `/api/v1/licenses/*`, `/.well-known/jwks.json`, `/api/v1/products/:id/crl`, `/api/v1/portal/*`, `/health`, `/ready`, `/metrics`, background workers (lease reaper, Standard Webhooks + SSRF, async audit batcher), pluggable admin route hook. | M1 | `DONE` (5/5 PASS, 40/40 server + 95/95 core, `p95=2.13ms`, kicks `1.64-16.38ms`, 5/5 CLEAN audits) | `5aaa9cdf959e8d3d98ce7fee5b2d3901` |
| M3 | Admin Control Plane API, RBAC, 2FA & Realtime Stream | Full `/api/v1/admin/*` CRUD & operational routes (auth+2FA+CSRF, products, policies, entitlements, licenses/bulk/offline, machines/activations, users, live sessions kick, encrypted file vault, variables, blacklists, anomalies, API keys, webhooks+replay+proxy, audit logs+checkpoints+verify, analytics charts, settings, JWKS rotation, backup), SSE live stream. | M2 | `DONE` (5/5 PASS, 165/165 tests [70/70 server, 30/30 admin], 102 routes, `p95=1.76ms`, TLS kicks `4.13-29.43ms`, 4/4 CLEAN audits) | `99fb13b739943e8b29453a4492f33d14` |
| M4 | 21st.dev Admin Console Frontend | Complete React 19 + TS + Vite + Tailwind v4 + shadcn/ui Admin Console (`admin-panel/` → `admin-panel/dist/`), all 21st.dev-caliber views, live Web Crypto Ed25519 playground, zero console errors, Playwright responsive verification against live server. | M3 | `DONE` (5/5 PASS in 2 iters, 193/193 tests, 22/22 dist parity, 17/17 Playwright, TLS kick `64.93ms`, 2/2 CLEAN audits) | `3f9105aaaa330ebe54d781474caf0357` |
| M5 | Cross-Platform C++17 SDK/CLI, Node SDK, Ops & Docs | `client/` (`liblicense_sdk` + `license_cli` w/ OpenSSL 3 & `socket_client.cpp`), `sdk/node/`, `scripts/` (`+x`), `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, updated `README.md` & `docs/`. | M2 | `DONE` (5/5 PASS, 16/16 CTest GCC/Clang/ASan+UBSan, 20/20 Node SDK zero-dep, `bench p95=1.95ms`, kicks `3.03-5.87ms`, 7/7 CLEAN audits) | `475958c99421335d4686ef8f9f6be8fd` |
| M6 | Final Milestone: E2E Pass (Tiers 1–4) + Tier 5 Hardening | Phase 1: poll `TEST_READY.md`, run & pass E2E Tiers 1 → 2 → 3 → 4 sequentially (100% pass, `<10ms` p95 latency, C++ CLI ↔ TLS 1.3 live kick, Playwright UI). Phase 2: Tier 5 Challenger-initiated white-box adversarial coverage hardening until 0 gaps. | M3, M4, M5, E2E | `IN_PROGRESS` (Phase 1: Tiers 1–4 **100% DONE `284/284` [`347/347` leaf] UNANIMOUS 5/5 PASS**, Whole-Project Audit `CLEAN`, `p95=2.58ms`, `248/248` unit, `26/26` SDK, `1/1` CTest; Phase 2 Tier 5 White-Box Hardening LIVE via `sub_orch_m6_tier5`) | `f0aa7dd4dcdf840321fb3e96ee31ec2c` |
| E2E | E2E Testing Track (Parallel) | Opaque-box, requirement-driven 4-tier E2E suite (`tests/e2e/`), `TEST_INFRA.md`, `TEST_READY.md` covering F1–F20 (`≥230` test cases). | none (parallel!) | `DONE` (5/5 PASS across all 3 waves, 53 files, 284 tests, `TEST_READY.md` published, ALL audits CLEAN) | `65bff4d706827670489d9bab826c8fb5` |

---

## Code Layout (Exclusive Write Ownership)

> Concurrent Workers MUST NEVER edit the same file. Every path below belongs to exactly one milestone during parallel waves.

```text
secure-license-system/
├── .gitignore                        # [M1] (MUST ignore .agents/, node_modules/, .env*, *.key, *.pem except test fixtures, data/, logs/, dist/, client/build/, coverage/)
├── package.json                      # [M1] (npm workspaces: packages/core, server, admin-panel, sdk/node; scripts calling scripts/*.mjs)
├── package-lock.json                 # [M1] (updated by M2/M4 when adding workspace deps — sequential across M1→M2→M4; M3 adds no root deps or uses already-installed deps; M5 sdk/node is ZERO runtime deps!)
├── tsconfig.base.json                # [M1]
├── eslint.config.mjs                 # [M1]
├── PROJECT.md                        # [Orchestrator ONLY]
├── TEST_INFRA.md                     # [E2E Track ONLY]
├── TEST_READY.md                     # [E2E Track ONLY]
├── Dockerfile                        # [M5]
├── .dockerignore                     # [M5]
├── docker-compose.yml                # [M5]
├── .github/workflows/ci.yml          # [M5]
├── README.md                         # [M5]
├── packages/
│   └── core/                         # [M1] Shared crypto, config, DB/repos, services, cache, RevocationBus, audit chain, SSRF, logger + unit tests
├── server/
│   ├── package.json                  # [M2]
│   ├── tsconfig.json                 # [M2]
│   ├── env.example                   # [M2]
│   ├── README.md                     # [M5]
│   └── src/
│       ├── index.ts, app.ts, config.ts, types.ts  # [M2] (app.ts imports dynamic/pluggable registerAdminPlugin from ./admin-plugin.js)
│       ├── admin-plugin.ts           # [M2 creates empty stub → M3 owns & implements!]
│       ├── middleware/               # [M2] (security headers, CORS, CSRF, rateLimit, auth/apiKey, signing, errorHandler)
│       ├── socket/                   # [M2] (TLS 1.3 framed v2 socket server + live connection registry)
│       ├── routes/
│       │   ├── health.ts             # [M2] (/health, /ready, /metrics)
│       │   ├── discovery.ts          # [M2] (/.well-known/jwks.json, /api/v1/products/:id/crl)
│       │   ├── client/               # [M2] (/api/v1/client/*)
│       │   ├── licenses/             # [M2] (/api/v1/licenses/* authenticated server RPC)
│       │   ├── portal/               # [M2] (/api/v1/portal/* customer self-service)
│       │   └── admin/                # [M3] (/api/v1/admin/*)
│       ├── realtime/                 # [M3] (SSE stream bound to RevocationBus & event bus)
│       └── workers/                  # [M2] (lease reaper, webhook delivery, async audit/telemetry batcher)
├── admin-panel/                      # [M4] (React 19 + TS + Vite + Tailwind v4 SPA → builds to admin-panel/dist/; M4 removes legacy broken admin-panel/src/*.js)
│   ├── env.example                   # [M4]
│   └── README.md                     # [M5]
├── client/                           # [M5] (Cross-platform C++17 liblicense_sdk + license_cli + CTest)
├── sdk/
│   └── node/                         # [M5] (Zero-dep TS/Node client SDK + unit tests)
├── database/                         # [M1] (SQLite migrations, fixed MySQL 8 schema.sql, schema.postgres.sql, safe seed.ts/seed.sql)
├── scripts/
│   ├── generate-certs.mjs            # [M1] (generates self-signed SAN TLS cert + prints SPKI SHA-256)
│   └── *                             # [M5] (setup.mjs, start-all.mjs, build-client.mjs, clean.mjs, backup-db.mjs, restore-db.mjs, bench.mjs, *.sh w/ +x, *.bat)
├── docs/                             # [M5] (protocol.md, security-guide.md, api-reference.md, architecture.md)
└── tests/
    └── e2e/                          # [E2E Track ONLY] (uses Node 22 native node:test + Python Playwright; zero root package.json mutations)
```

> **Note on `server/` legacy JS files**: M2 removes obsolete broken legacy `server/src/*.js` files (`socket_server.js`, `crypto.js`, `database.js`, `config.js`, `logger.js`, `server.js`) once replaced by `server/src/**/*.ts`. M4 removes obsolete broken legacy `admin-panel/src/**/*.js` files once replaced by the React/Vite/TS frontend.

---

## Interface Contracts

### 1. Environment Variables & Startup Contract
- **Build all**: `npm run build` → builds `packages/core/dist`, `server/dist`, `sdk/node/dist`, `admin-panel/dist`.
- **Seed / bootstrap admin**: `node packages/core/dist/db/seed.js` (also wired to `npm run seed`). Honors:
  - `DB_PATH` (default `./data/license.db`)
  - `MASTER_KEK`, `KEY_PEPPER`, `TOKEN_PEPPER` (64 hex chars = 32 bytes each; when `NODE_ENV !== 'production'`, if unset, auto-generates & persists to `<dirname(DB_PATH)>/.dev-secrets.json` mode `0600` with console banner; when `NODE_ENV === 'production'`, **MUST exit non-zero** if missing, `< 32 bytes`, or contains placeholder substrings `change-in-production`, `your-`, `default`, `secret`, `password`, `123456`).
  - `ADMIN_BOOTSTRAP_USERNAME` (default `admin`), `ADMIN_BOOTSTRAP_EMAIL` (default `admin@localhost`), `ADMIN_BOOTSTRAP_PASSWORD` (if unset, generates 24-char CSPRNG password and prints once to stdout; idempotent — never overwrites existing admin unless `SEED_FORCE=true`).
  - `SEED_DEMO_DATA=true|false` (optional future-dated demo product, policies, sample variables).
- **Start server**: `node server/dist/index.js` (also wired to `npm start`). Env vars:
  - `NODE_ENV=development|test|production`
  - `SERVER_MODE=combined|http|socket` (default `combined`)
  - `HTTP_HOST` (default `127.0.0.1`), `HTTP_PORT` (default `3000`)
  - `TLS_ENABLED` (default `true`), `TLS_HOST` (default `127.0.0.1`), `TLS_PORT` (default `8443`), `TLS_MIN_VERSION=TLSv1.2|TLSv1.3` (default `TLSv1.2`, max always `TLSv1.3`, AEAD-only ciphers), `TLS_CERT_PATH` (default `./certificates/server.crt`), `TLS_KEY_PATH` (default `./certificates/server.key`)
  - `DB_DIALECT=sqlite`, `DB_PATH` (default `./data/license.db`)
  - `VAULT_DIR` (default `./data/vault`)
  - `STATIC_DIR` (default `./admin-panel/dist`)
  - `CORS_ORIGINS` (comma-separated allowlist, default `http://localhost:3000,http://127.0.0.1:3000`)
  - `COOKIE_SECURE=auto|true|false` (`auto` = `true` when `NODE_ENV === 'production'`, `false` on local HTTP dev/test)
  - `TRUST_PROXY=false|true` (default `false`)
  - `CLOCK_SKEW_MS` (default `300000`)
  - `RATE_LIMIT_ENABLED` (default `true`)
  - `RATE_LIMIT_GLOBAL_RPM` (default `600`), `RATE_LIMIT_VALIDATE_RPM` (default `300`), `RATE_LIMIT_AUTH_RPM` (default `20`)
  - `METRICS_TOKEN` (optional Bearer token for `GET /metrics`; else requires admin session or `admin:full` API key)
  - `MAX_UPLOAD_BYTES` (default `104857600` = 100 MiB)
  - `WEBHOOK_TEST_ALLOW_PORT` (honored **only** when `NODE_ENV === 'test'`, strictly for loopback E2E webhook delivery receiver on that exact single port — default unset so ALL private/loopback/metadata IPs are strictly blocked!)
- **TLS cert generator**: `node scripts/generate-certs.mjs [--out ./certificates] [--cn localhost]` generates ECDSA P-256 (or RSA 2048) TLS cert with SAN (`DNS:localhost,IP:127.0.0.1,IP:::1`) and outputs JSON/line with `spkiSha256`.

### 2. Core Data Entities (`packages/core` ↔ `database/`)
SQLite WAL pragmas (applied on every open): `journal_mode=WAL; synchronous=NORMAL; foreign_keys=ON; cache_size=-64000; temp_store=MEMORY; mmap_size=268435456; busy_timeout=5000;`.
Tables:
1. `signing_keys`: `id`, `kid` UNIQUE, `algorithm` (`ed25519`), `public_key_b64url`, `private_key_enc`, `status` (`active|retiring|revoked`), `revoke_reason`, `not_before`, `expires_at`, `created_at`
2. `epochs`: `scope` PK (`system` | `product:<id>` | `license:<id>` | `blacklist`), `epoch` INTEGER NOT NULL DEFAULT 1, `updated_at`
3. `products`: `id`, `slug` UNIQUE, `name`, `description`, `key_prefix` (2–6 alnum), `signing_kid`, `min_client_version`, `latest_client_version`, `blocked_versions_json`, `update_url`, `allowed_binary_hashes_json`, `enforce_binary_hash`, `kill_switch_enabled`, `kill_switch_message`, `enumeration_protection` (`STANDARD|STRICT`), `status` (`active|archived`), `created_at`, `updated_at`
4. `entitlements`: `id`, `product_id` FK, `slug` (UNIQUE w/ `product_id`), `name`, `description`, `created_at`
5. `policies`: `id`, `product_id` FK, `name`, `model` (`PERPETUAL|SUBSCRIPTION|TRIAL|FLOATING|NODE_LOCKED|METERED`), `duration_seconds`, `expiration_basis` (`FROM_CREATION|FROM_FIRST_VALIDATION|FROM_FIRST_ACTIVATION|FROM_FIRST_DOWNLOAD|FROM_FIRST_USE`), `max_machines`, `max_processes`, `max_cores`, `max_memory_bytes`, `max_disk_bytes`, `max_uses`, `lease_ttl_seconds`, `heartbeat_interval_seconds`, `cull_strategy` (`DEACTIVATE_DEAD|KEEP_DEAD`), `resurrection_strategy` (`NO_REVIVE|1_MINUTE_REVIVE|2_MINUTE_REVIVE|5_MINUTE_REVIVE|10_MINUTE_REVIVE|15_MINUTE_REVIVE|ALWAYS_REVIVE`), `overage_strategy` (`NO_OVERAGE|ALLOW_1_25X_OVERAGE|ALLOW_1_5X_OVERAGE|ALLOW_2X_OVERAGE`), `leasing_strategy` (`PER_MACHINE|PER_INSTANCE`), `hwid_matching_strategy` (`EXACT|FUZZY_MOST|FUZZY_TWO|LOOSE|WEIGHTED_SCORE`), `hwid_uniqueness_strategy` (`UNIQUE_PER_MACHINE|UNIQUE_PER_LICENSE|UNIQUE_PER_POLICY|UNIQUE_PER_PRODUCT|UNIQUE_PER_ACCOUNT`), `allow_offline`, `offline_cert_ttl_seconds`, `offline_response_ttl_seconds`, `allow_borrow`, `max_borrow_seconds`, `block_vms`, `protected` (bool: blocks customer self-deactivate), `max_hwid_resets`, `hwid_reset_cooldown_hours`, `rate_limit_rpm`, `grace_period_seconds`, `created_at`, `updated_at`
6. `policy_entitlements`: `policy_id` FK, `entitlement_id` FK, `default_duration_seconds`, `default_max_uses`, PK `(policy_id, entitlement_id)`
7. `users`: `id`, `username` UNIQUE, `email` UNIQUE, `password_hash` (Argon2id), `role` (`super_admin|admin|reseller|support|auditor|user`), `status` (`active|suspended|banned`), `ban_reason`, `totp_secret_enc`, `totp_enabled`, `backup_codes_json`, `token_version` INTEGER DEFAULT 1, `login_attempts` INTEGER DEFAULT 0, `locked_until`, `last_login_at`, `created_at`, `updated_at`
8. `licenses`: `id`, `product_id` FK, `policy_id` FK, `user_id` FK nullable, `batch_id` nullable, `key_prefix`, `key_last4`, `key_hash` UNIQUE, `pepper_version` DEFAULT 1, `status` (`inactive|active|suspended|frozen|expired|revoked|banned`), `protected` nullable bool override, `max_machines_override`, `max_uses_override`, `uses` INTEGER DEFAULT 0, `hwid_resets_used` INTEGER DEFAULT 0, `last_hwid_reset_at`, `refresh_seq` INTEGER DEFAULT 0, `starts_at`, `expires_at`, `frozen_at`, `frozen_remaining_sec`, `first_validated_at`, `first_activated_at`, `revoked_at`, `revoke_reason`, `metadata_json`, `note`, `created_by`, `created_at`, `updated_at`
9. `license_entitlements`: `license_id` FK, `entitlement_id` FK, `expires_at` nullable, `max_uses` nullable, `uses` DEFAULT 0, PK `(license_id, entitlement_id)`
10. `machines`: `id`, `license_id` FK, `product_id` FK, `policy_id` FK, `fingerprint_hash`, `name`, `platform`, `os_info`, `ip_address`, `cores`, `memory_bytes`, `disk_bytes`, `is_vm`, `conditions_json`, `meta_json`, `status` (`active|dead|deactivated|revoked`), `last_heartbeat_at`, `heartbeat_dead_at`, `activated_at`, `last_seen_at`, `deactivated_at`, UNIQUE `(license_id, fingerprint_hash)`
11. `machine_components`: `id`, `machine_id` FK, `license_id` FK, `product_id` FK, `policy_id` FK, `component_type` (`cpu_id|motherboard|disk|os_machine_id|mac|custom`), `component_hash`, `created_at`
12. `leases`: `id`, `token_hash` UNIQUE, `license_id` FK, `machine_id` FK nullable, `product_id` FK, `user_id` FK nullable, `instance_id` nullable, `session_type` (`client_http|client_tls|borrow|portal`), `client_ip`, `client_version`, `last_seq` DEFAULT 0, `epoch_at_issue`, `is_borrowed` DEFAULT 0, `status` (`active|expired|dead|released|revoked`), `issued_at`, `expires_at`, `last_heartbeat_at`, `dead_at`, `revoked_at`, `revoke_reason`
13. `admin_sessions`: `id`, `token_hash` UNIQUE, `csrf_token_hash`, `user_id` FK, `token_version`, `client_ip`, `user_agent`, `totp_verified` DEFAULT 0, `issued_at`, `expires_at`, `last_activity_at`, `revoked_at`
14. `api_keys`: `id`, `public_id` UNIQUE, `key_hash` UNIQUE, `environment` (`live|test`), `name`, `scopes_json`, `product_ids_json`, `allowed_ips_json`, `created_by` FK, `expires_at`, `last_used_at`, `revoked_at`, `created_at`
15. `files`: `id`, `product_id` FK, `fileid`, `filename`, `storage_name` UNIQUE (UUID), `mime_type`, `description`, `version`, `file_size`, `sha256_hash`, `dek_wrapped`, `iv_hex`, `auth_tag_hex`, `required_entitlement`, `is_active` DEFAULT 1, `download_count` DEFAULT 0, `uploaded_by` FK, `created_at`, `updated_at`, partial UNIQUE `(product_id, fileid) WHERE is_active = 1`
16. `file_roles`: `file_id` FK, `role`, PK `(file_id, role)`
17. `download_tickets`: `id`, `token_hash` UNIQUE, `file_id` FK, `lease_id` FK, `license_id` FK, `expires_at`, `used_at`, `created_at`
18. `download_logs`: `id`, `file_id` FK, `license_id` FK nullable, `user_id` FK nullable, `lease_id` nullable, `client_ip`, `file_size`, `bytes_sent`, `status` (`started|completed|failed|cancelled`), `error_message`, `started_at`, `completed_at`
19. `runtime_variables`: `id`, `product_id` FK, `scope` (`product|policy|license|user`), `scope_id`, `var_key`, `var_value_enc`, `is_secret` DEFAULT 0, `required_entitlement`, `updated_by`, `created_at`, `updated_at`, UNIQUE `(product_id, scope, scope_id, var_key)`
20. `blacklists`: `id`, `product_id` FK nullable (`NULL` = global), `type` (`ip|cidr|asn|hwid|component_hash|user_id|email_hash|key_prefix|username`), `value`, `value_hash`, `reason`, `expires_at`, `created_by`, `created_at`
21. `anomaly_alerts`: `id`, `product_id` FK nullable, `license_id` FK nullable, `rule` (`IP_HOPPING|KEY_SHARING_SUSPECTED|BRUTE_FORCE_BURST|REPLAY_SPIKE|GEO_ASN_JUMP`), `severity` (`low|medium|high|critical`), `action_taken` (`LOG_ONLY|FLAG_ALERT|AUTO_SUSPEND|AUTO_BAN`), `client_ip`, `details_json`, `resolved_at`, `resolved_by`, `created_at`
22. `webhooks`: `id`, `product_id` FK nullable, `name`, `mode` (`outbound_event|client_proxy`), `url`, `secret_enc`, `prev_secret_enc`, `secret_rotate_until`, `events_json`, `headers_enc`, `is_active` DEFAULT 1, `failure_count` DEFAULT 0, `last_status_code`, `last_triggered_at`, `created_by`, `created_at`, `updated_at`
23. `webhook_deliveries`: `id`, `message_id` (`msg_...`), `webhook_id` FK, `event_type`, `payload_json`, `status` (`pending|delivered|retrying|dead_letter|failed`), `http_status`, `latency_ms`, `attempt` DEFAULT 0, `max_attempts` DEFAULT 10, `next_retry_at`, `error_message`, `response_snippet`, `created_at`, `updated_at`
24. `audit_logs`: `id`, `sequence` INTEGER UNIQUE NOT NULL, `timestamp` TEXT NOT NULL, `actor_type` (`admin|api_key|client|system`), `actor_id`, `action`, `resource_type`, `resource_id`, `product_id`, `severity` (`low|medium|high|critical`), `client_ip`, `user_agent`, `metadata_json`, `prev_hash`, `entry_hash` — **protected by `BEFORE UPDATE` & `BEFORE DELETE` SQL immutability triggers (`RAISE(ABORT, ...)` in SQLite)!**
25. `audit_checkpoints`: `id`, `up_to_sequence` UNIQUE, `head_hash`, `kid`, `signature`, `created_at`
26. `license_history`: `id`, `license_id` FK, `action`, `old_state_json`, `new_state_json`, `actor_user_id`, `reason`, `created_at`
27. `validation_logs`: `id`, `product_id`, `license_id`, `key_prefix`, `endpoint`, `code`, `valid`, `client_ip`, `fingerprint_hash`, `client_version`, `latency_ms`, `created_at`
28. `nonces`: `nonce_hash` PK, `purpose`, `expires_at` (used for 2-step challenges & persistent fallback; fast hot-path nonces checked in bounded in-memory TTL store!)
29. `system_settings`: `setting_key` PK, `setting_value`, `setting_type` (`string|number|boolean|json`), `description`, `updated_by`, `updated_at` (NO secrets stored in `system_settings`!)

### 3. Standard HTTP Envelope & Signing Headers
- **Admin & General Success**: `{ "success": true, "data": ..., "meta"?: { "page", "limit", "total", "totalPages" } }`
- **Error**: `{ "success": false, "error": { "code": "...", "message": "...", "details"?: [...] }, "requestId": "..." }`
- **Client/License Validation Responses**: Always signed with active Ed25519 key:
  - Headers:
    - `Date`: RFC 7231 UTC
    - `X-Server-Time`: Unix ms string
    - `X-Response-Nonce`: Echoed request nonce (or `"none"` if absent on malformed request)
    - `Digest`: `sha-256=<base64(SHA256(raw_response_bytes))>`
    - `X-License-Signature`: `keyid="<kid>", algorithm="ed25519", headers="(request-target) host date x-server-time x-response-nonce digest", signature="<base64_64B_sig>"`
    - `X-Response-Time`: `<float>ms`
    - When `Accept-Signature` header present: RFC 9421 `Signature-Input` and `Signature` headers.
  - Canonical Signing String (NO trailing newline):
    ```text
    (request-target): <lower_method> <exact_url_path_and_query>
    host: <req_host_header>
    date: <Date>
    x-server-time: <X-Server-Time>
    x-response-nonce: <X-Response-Nonce>
    digest: <Digest>
    ```
  - Body shape:
    `{ "success": true|false, "valid": true|false, "code": "<VALIDATION_CODE>", "message": "...", "serverTime": <unix_ms>, "nonce": "<echoed_nonce>", "data": { ... } }`

### 4. Complete REST Route Map

#### Public Discovery & Health (`M2`)
- `GET /health` → `200 { success: true, data: { status: "ok", uptimeSec, version } }` (no DB call, `<1ms`)
- `GET /ready` → `200` (or `503` if DB/signing key down) `{ success: true|false, data: { status, db, signingKey, activeKid, tlsSocket } }`
- `GET /metrics` → Prometheus text format (requires `Authorization: Bearer <METRICS_TOKEN>`, admin session, or `admin:full` API key)
- `GET /.well-known/jwks.json` → RFC 7517/8037 `OKP` Ed25519 JWKS (`Cache-Control: public, max-age=300`)
- `GET /api/v1/products/:idOrSlug/crl` → Ed25519-signed CRL `{ productId, epoch, generatedAt, nextUpdate, revokedLicenseIds, kid, signature }`

#### Public Client License API (`M2` — all responses Ed25519-signed!)
- `POST /api/v1/client/challenge` — issues 30s single-use server-signed nonce
- `POST /api/v1/client/validate` — ordered 28-code check (`product`, `licenseKey`, `fingerprint?`, `components?`, `clientVersion?`, `binarySha256?`, `isVm?`, `entitlements?`, `conditions?`, `incrementUsage?`, `featureUsage?`, `nonce`, `timestamp` — headers `X-Request-Nonce`/`X-Request-Timestamp` also accepted!)
- `POST /api/v1/client/activate` — atomic seat checkout (same fields + `machineName?`, `platform?`, `osInfo?`, `cores?`, `memoryBytes?`, `diskBytes?`, `instanceId?`, `meta?`, `clientX25519Pub?`) → issues opaque `leaseToken` + `machine` + `entitlements` + `variables`
- `POST /api/v1/client/deactivate` — releases machine/seat (`licenseKey` + `fingerprint` or `leaseToken`)
- `POST /api/v1/client/heartbeat` — validates & extends/rotates opaque `leaseToken` (returns updated `expiresAt`, optional rotated `leaseToken`, `entitlements`, `variables`, `epoch`)
- `POST /api/v1/client/borrow` — offline floating license borrowing (requires active `leaseToken`, `durationSeconds`) → returns signed borrow `.lic`
- `POST /api/v1/client/leases/release` — early release of floating/borrowed lease
- `POST /api/v1/client/register` — register end-user account redeeming an unused license key
- `POST /api/v1/client/login` — username + plaintext password over TLS (Argon2id) + `product` + HWID → issues `leaseToken`
- `POST /api/v1/client/upgrade` — apply new license key to authenticated user
- `POST /api/v1/client/variables` — fetch scoped runtime variables (requires active `leaseToken`; optional `keys[]`, optional `clientX25519Pub` for AES-256-GCM wrapping)
- `POST /api/v1/client/files` — list authorized downloadable artifacts for active `leaseToken`
- `POST /api/v1/client/files/:fileid/ticket` — issue single-use 30s download ticket for active `leaseToken`
- `GET /api/v1/client/files/:fileid/download?ticket=<tok>` — streaming decrypted artifact with `X-Content-SHA256`, `Accept-Ranges` (Range support for decrypted/whole stream as specified), `Content-Disposition`
- `POST /api/v1/client/webhooks/:webhookId/proxy` — execute server-side `client_proxy` webhook (requires active `leaseToken`, SSRF-hardened)
- `POST /api/v1/client/offline/activate` — submit air-gapped `.req` JSON payload → returns consumable signed `.lic` response (or `403` if offline disallowed)

#### Authenticated Server-to-Server RPC (`M2` — Bearer `slsk_...` API key, HTTP 200 for validation verdicts)
- `POST /api/v1/licenses/validate` (scope `licenses:verify`)
- `POST /api/v1/licenses/activate` (scope `licenses:verify` or `licenses:write`)
- `POST /api/v1/licenses/deactivate` (scope `licenses:verify` or `licenses:write`)
- `POST /api/v1/licenses/heartbeat` (scope `licenses:verify`)

#### Customer Self-Service Portal API (`M2`)
- `POST /api/v1/portal/session` — exchange valid `licenseKey` + `product` for short-lived scoped `portalToken`
- `GET /api/v1/portal/license` — redacted license summary, status, expiry, usage, HWID reset quota, active machines
- `POST /api/v1/portal/machines/:machineId/deactivate` — self-deactivate machine (respects `protected`, `max_hwid_resets`, `hwid_reset_cooldown_hours`)
- `POST /api/v1/portal/offline-cert` — download signed offline `.lic` certificate (if `allow_offline=true`)

#### Admin Control Plane API (`M3` — `HttpOnly; SameSite=Strict` session cookie + `X-CSRF-Token` OR Bearer `slsk_...` scoped API key)
- **Auth & 2FA**:
  - `POST /api/v1/admin/auth/login` (Argon2id + dummy hash anti-timing/enumeration; if `totp_enabled`, returns `requiresTotp: true` pending challenge cookie/token)
  - `POST /api/v1/admin/auth/verify-totp` (TOTP code or backup recovery code; calls session regeneration!)
  - `POST /api/v1/admin/auth/logout` (revokes DB session + clears cookie)
  - `GET /api/v1/admin/auth/session` (returns current admin profile + fresh `csrfToken`)
  - `POST /api/v1/admin/auth/change-password` (strong password policy + revokes all OTHER/ALL sessions)
  - `POST /api/v1/admin/auth/totp/setup` (generates secret + `otpauth://` URI)
  - `POST /api/v1/admin/auth/totp/enable` (verifies first code + returns one-time backup codes)
  - `POST /api/v1/admin/auth/totp/disable` (requires current password + TOTP code)
- **Products & Entitlements**:
  - `GET/POST /api/v1/admin/products`, `GET/PATCH/DELETE /api/v1/admin/products/:id`
  - `POST /api/v1/admin/products/:id/kill-switch` (toggle + instant `RevocationBus` kick!)
  - `GET/POST /api/v1/admin/products/:id/entitlements`, `DELETE /api/v1/admin/entitlements/:id`
- **Policies**:
  - `GET/POST /api/v1/admin/policies`, `GET/PATCH/DELETE /api/v1/admin/policies/:id`
- **Licenses**:
  - `GET/POST /api/v1/admin/licenses`, `POST /api/v1/admin/licenses/bulk` (≤1,000 keys, returns one-time keys + JSON/CSV format)
  - `GET/PATCH /api/v1/admin/licenses/:id`
  - `POST /api/v1/admin/licenses/:id/{suspend,reinstate,revoke,ban,unban,freeze,unfreeze,extend,transfer,rotate,reset-hwid,usage}`
  - `POST /api/v1/admin/licenses/bulk-action` (bulk `suspend|extend|revoke|freeze`)
  - `GET /api/v1/admin/licenses/:id/history`
  - `POST /api/v1/admin/licenses/:id/offline-cert` (download `.lic` license/machine/refresh cert)
  - `POST /api/v1/admin/licenses/:id/entitlements` (attach/override per-feature expiry/quota)
- **Machines & Live Sessions**:
  - `GET /api/v1/admin/machines`, `DELETE /api/v1/admin/machines/:id` (deactivate + kick lease)
  - `GET /api/v1/admin/sessions` (live TLS socket clients + HTTP leases + admin web sessions)
  - `DELETE /api/v1/admin/sessions/:id` (instant kill via `RevocationBus`!)
  - `POST /api/v1/admin/users/:id/kick-sessions` (kill all active sessions for user)
- **Users**:
  - `GET/POST /api/v1/admin/users`, `GET/PATCH/DELETE /api/v1/admin/users/:id` (`stats/overview` registered BEFORE `/:id`!)
  - `POST /api/v1/admin/users/:id/{ban,unban,reset-password}` (ban/reset immediately kills active sessions!)
  - `GET /api/v1/admin/users/stats/overview`
- **Encrypted File Vault**:
  - `GET /api/v1/admin/files/stats/overview` (registered BEFORE `/:id`!)
  - `GET /api/v1/admin/files` (strict allowlisted `sort`/`order` — ZERO SQLi!)
  - `GET/PATCH/DELETE /api/v1/admin/files/:id` (NEVER returns `dek_wrapped`/`storage_name`!)
  - `POST /api/v1/admin/files/upload` (multipart streaming encrypt w/ AES-256-GCM DEK, magic-byte check, orphan cleanup)
  - `GET /api/v1/admin/files/:id/downloads` (paginated, NEVER exposes raw tokens!)
- **Dynamic Runtime Variables**:
  - `GET/POST /api/v1/admin/variables`, `PATCH/DELETE /api/v1/admin/variables/:id` (masks `is_secret` values unless explicit `POST /:id/reveal` audited!)
- **Security, Blacklists & Anomalies**:
  - `GET/POST /api/v1/admin/blacklists`, `DELETE /api/v1/admin/blacklists/:id`
  - `GET /api/v1/admin/anomalies`, `POST /api/v1/admin/anomalies/:id/resolve`
- **Scoped API Keys & Ed25519 Signing Keys**:
  - `GET/POST /api/v1/admin/api-keys`, `POST /api/v1/admin/api-keys/:id/rotate`, `DELETE /api/v1/admin/api-keys/:id`
  - `GET /api/v1/admin/signing-keys`, `POST /api/v1/admin/signing-keys/rotate`, `POST /api/v1/admin/signing-keys/:kid/revoke`
- **Standard Webhooks**:
  - `GET/POST /api/v1/admin/webhooks`, `GET/PATCH/DELETE /api/v1/admin/webhooks/:id`
  - `POST /api/v1/admin/webhooks/:id/{test,rotate-secret}`
  - `GET /api/v1/admin/webhooks/:id/deliveries`, `POST /api/v1/admin/webhook-deliveries/:deliveryId/replay`
- **Tamper-Evident Audit Logs**:
  - `GET /api/v1/admin/audit-logs`, `GET /api/v1/admin/audit-logs/verify`, `POST /api/v1/admin/audit-logs/checkpoint`, `GET /api/v1/admin/audit-logs/export` (JSONL proof bundle)
- **Dashboard Analytics, Realtime, Settings & Backup**:
  - `GET /api/v1/admin/dashboard/overview` (parallel `Promise.all`, short TTL cache)
  - `GET /api/v1/admin/dashboard/charts/:type?range=24h|7d|30d` (`validations|downloads|security|licenses` — real lookback windows!)
  - `GET /api/v1/admin/dashboard/system-status` (real disk usage via `fs.statfs`, RAM, DB/WAL size, TLS cert expiry, p50/p95 latency, cache stats, zero secret/internal-path leaks!)
  - `GET /api/v1/admin/realtime/stream` (authenticated SSE: live validations, sessions, kicks, anomalies, revocations)
  - `GET/PATCH /api/v1/admin/settings` (dynamic `system_settings` CRUD, reject secret keys)
  - `POST /api/v1/admin/backup` (consistent SQLite backup encrypted w/ AES-256-GCM or downloadable stream, audited)

### 5. Validation Code Evaluation Order (Strict Short-Circuit)
`0 MALFORMED_REQUEST (400)` → `1 RATE_LIMITED (429)` → `2 CLOCK_SKEW (400)` → `3 REPLAY_DETECTED (409)` → `4 KILL_SWITCH_ACTIVE (503)` → `5 KEY_FORMAT_INVALID (400 / strict 404)` → `6 NOT_FOUND (404)` → `7 PRODUCT_SCOPE_MISMATCH (403 / strict 404)` → `8 BLACKLISTED (403 / strict 404)` → `9 BANNED (403 / strict 404)` → `10 REVOKED (403 / strict 404)` → `11 SUSPENDED (403 / strict 404)` → `12 FROZEN (403 / strict 404)` → `13 EXPIRED (403 / strict 404)` → `14 VERSION_OUTDATED (426)` → `15 CHECKSUM_MISMATCH (403)` → `16 VM_NOT_ALLOWED (403)` → `17 FINGERPRINT_SCOPE_REQUIRED (400)` → `18 FINGERPRINT_MISMATCH (403)` → `19 CONDITION_MISMATCH (403 / strict 404)` → `20 TRIAL_ALREADY_USED (403)` → `21 TOO_MANY_MACHINES (409)` → `22 TOO_MANY_PROCESSES (409)` → `23 TOO_MANY_CORES / TOO_MUCH_MEMORY / TOO_MUCH_DISK (409)` → `24 HEARTBEAT_NOT_STARTED (403)` → `25 HEARTBEAT_DEAD (403)` → `26 HWID_RESET_COOLDOWN (429)` → `27 ENTITLEMENT_MISSING (403)` → `28 QUOTA_EXCEEDED (400)` → `29 VALID (200)`.
*(In `STRICT` public anti-enumeration mode, codes 5–13 & 19 collapse to HTTP `404`, `code: "INVALID_LICENSE"` externally while storing full granular code internally in `validation_logs`!)*

### 6. TLS 1.3 Socket Server Wire Protocol (v2)
- Framing: `uint32be` byte length + UTF-8 JSON body. Control frame cap `65,536 B`; outgoing chunk frame cap `524,288 B`.
- On connect, server immediately pushes `SERVER_HELLO` (`protocol_version: 2`, `server_nonce` [32B b64url], `server_time` [ms], `server_x25519_pub` [32B raw b64url], `kid`, `signature` [Ed25519 over canonical JSON without `signature`]).
- Client frame: `{ "type": "<TYPE>", "seq": <int>=1, "timestamp": <unix_ms>, "nonce": "<b64url_16_to_64B>", "payload": { ... } }`.
- Server frame: `{ "type": "<TYPE>", "server_time": <unix_ms>, "nonce": "<echoed_or_server_nonce>", "kid": "<kid>", "payload": { ... }, "signature": "<b64_ed25519>" }`.
- Types: `SERVER_HELLO`, `AUTH_REQUEST`, `AUTH_RESPONSE`, `HEARTBEAT`, `HEARTBEAT_RESPONSE`, `GET_VARIABLE`, `VARIABLE_RESPONSE`, `DOWNLOAD_REQUEST`, `DOWNLOAD_META`, `DOWNLOAD_CHUNK`, `DOWNLOAD_COMPLETE`, `OFFLINE_LEASE_REQUEST`, `OFFLINE_LEASE_RESPONSE`, `DEACTIVATE`, `DEACTIVATE_RESPONSE`, `SESSION_REVOKED`, `LOGOUT`, `LOGOUT_RESPONSE`, `ERROR`.
- Session key: `HKDF-SHA256(ikm=X25519(priv, peer_pub), salt=server_nonce_raw || client_nonce_raw, info="sls-v2-session", len=32)`.
- File chunk encryption: `AES-256-GCM(key=session_key, iv=random_12B, aad=Buffer.from("${fileid}|${chunk_index}|${total_chunks}"))`. `DOWNLOAD_COMPLETE` includes plaintext `sha256` & `total_bytes` (Ed25519 signed).

### 7. C++17 CLI Interface (`client/build/license_cli`)
- `license_cli --version`
- `license_cli hwid [--json]`
- `license_cli verify-cert --cert <path.lic> --pubkey <path|hex|b64url> [--key <license_key>] [--hwid <fp>] [--json]`
- `license_cli auth --host <h> --port <p> --app <slug> (--key <license_key> | --user <u> --password-env <ENV>) --pubkey <path|hex|b64url> [--pin-spki <sha256_hex>] [--ca <path>] [--client-version <semver>] [--hwid <fp>] [--get-var <key>] [--download <fileid> --out <path>] [--heartbeat-wait <sec>] [--json]`
- Exit code `0` on success; non-zero deterministic exit codes on auth failure, signature mismatch, pin mismatch, checksum mismatch, or `SESSION_REVOKED` (prints structured JSON when `--json` passed).

---

## Verification & Non-Functional Targets

- **Hot-path latency**: Cached `POST /api/v1/client/validate` `p95 < 10 ms` (verified by benchmark script).
- **Concurrency / TOCTOU**: 50 parallel `POST /api/v1/client/activate` calls with distinct HWIDs against `max_machines = 1` → strictly `1` succeeds (`200 VALID`), `49` fail (`409 TOO_MANY_MACHINES`). Same-machine parallel retry is idempotent (`1` seat).
- **Live revocation latency**: Admin revoking license / banning user / killing session drops connected TLS 1.3 client with `SESSION_REVOKED` in `< 200 ms` (target `< 50 ms`).
- **Streaming memory**: Uploading & downloading a 50 MB artifact stays bounded (no full-file `readFileSync` buffering).
- **Zero legacy vulnerabilities**: All 28 findings (`S1`–`S28`) + 32 defects (`B1`–`B32`) + `node-forge` CVE-2026-33895 eliminated.
- **UI verification**: Headless Playwright Chromium renders every view cleanly with 0 console/page errors across `1440×900`, `1280×720`, `768×1024`, `390×844`; zero auth tokens in `localStorage`/`sessionStorage`; live Web Crypto Ed25519 signature verification works end-to-end.
- **Git cleanliness**: `.agents/` ignored in `.gitignore`; zero secrets, private keys, DB files, logs, or `node_modules` tracked.
