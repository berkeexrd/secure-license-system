# Secure License System v2.0

A server-side hardened, high-performance software licensing platform featuring **Ed25519 asymmetric response signing**, **TLS 1.3 Protocol v2 framed sockets**, **atomic floating seat leases**, **multi-component fuzzy HWID matching**, **encrypted streaming file vault**, **offline `.lic` certificates**, **instant live revocation**, and **cross-platform C++17 & zero-dependency Node.js/TypeScript SDKs**.

---

## Key Capabilities

- **Server-Side Security First**: Zero client-side secrets. Every public client and server-to-server validation response (valid and invalid) is cryptographically signed with **RFC 8032 Ed25519** (`X-License-Signature` + optional **RFC 9421** `Signature-Input`/`Signature`) backed by **RFC 7517/8037 JWKS** (`/.well-known/jwks.json`) and zero-downtime key rotation.
- **High Performance**: Built on **Fastify 5**, **SQLite WAL** (`better-sqlite3` with `BEGIN IMMEDIATE` atomic transactions + covering indexes), pre-parsed `KeyObject` signing, and a bounded LRU hot cache with synchronous epoch invalidation.
- **Anti-Replay & Anti-Tamper**: Challenge-response nonces (`POST /api/v1/client/challenge`), strict clock-skew enforcement (`±300s` default), monotonic server-time & local `CLOCK_MONOTONIC` rollback guards, RFC 8032 canonical `S < L` scalar validation, and **Crockford Base32 MOD-1021** checksummed license keys stored solely as `HMAC-SHA256(KEY_PEPPER, canonical)`.
- **Atomic Floating Seats & Borrowing**: `BEGIN IMMEDIATE` / `FOR UPDATE` seat checkout prevents TOCTOU over-allocation under parallel bursts; supports `PER_MACHINE`/`PER_INSTANCE` leasing, overage policies, heartbeat token rotation, dead-lease reaping & resurrection windows, and offline floating borrowing.
- **Encrypted Streaming File Vault**: Per-file 256-bit DEKs wrapped by `MASTER_KEK` (AES-256-GCM), O(1) RAM streaming encryption/decryption/SHA-256 verification, single-use 30-second REST download tickets with `Range` support, and TLS 1.3 chunked AEAD transfers.
- **Instant Live Revocation (`< 50 ms` target)**: Shared `RevocationBus` (in-process + Redis pub/sub adapter interface) evicts cached state synchronously and pushes signed `SESSION_REVOKED` frames over live TLS 1.3 sockets.
- **Tamper-Evident Audit Chain & Hardened Webhooks**: SQL-trigger-protected hash-chained `audit_logs` with periodic Ed25519 checkpoints, Standard Webhooks (`whsec_...`) with strict SSRF DNS-pinning and redirect blocking, and Argon2id + TOTP 2FA + `HttpOnly; SameSite=Strict` + CSRF admin control plane.

---

## Measured Performance (`node scripts/bench.mjs --json`)

Measured on Node `v22.23.5` (`linux/x64`, self-hosted SQLite WAL + HotCache, sequential keep-alive with inline Ed25519 verification):

| Benchmark | Metric | Measured Result | Target |
|---|---|---:|---:|
| Cached `POST /api/v1/client/validate` (1,000 reqs) | **p50 latency** | `1.40 ms` | — |
| Cached `POST /api/v1/client/validate` (1,000 reqs) | **p95 latency** | `1.90 ms` | `< 10 ms` |
| Cached `POST /api/v1/client/validate` (1,000 reqs) | **p99 latency** | `5.82 ms` | — |
| Cached `POST /api/v1/client/validate` (1,000 reqs) | **Mean / Throughput** | `1.54 ms` / `546.09 req/s` | — |
| Client-side Ed25519 signature verify (1,000/1,000) | **Mean / p95** | `0.27 ms` / `0.34 ms` | — |
| AES-256-GCM Vault Streaming (16 MiB × 3 runs) | **Throughput (SHA-256 verified)** | `105.47 MiB/s` | O(1) RAM |

Run the benchmark locally at any time:

```bash
node scripts/bench.mjs --assert-p95-ms 10
```

---

## Repository Structure

```text
secure-license-system/
├── packages/core/       # Shared crypto (native node:crypto + Argon2id), SQLite WAL repos, services, HotCache, RevocationBus
├── server/              # Unified Fastify 5 HTTP server + TLS 1.3 Protocol v2 framed socket server + background workers
├── admin-panel/         # Admin Control Plane SPA (served statically by server/ when built to admin-panel/dist/)
├── client/              # Cross-platform C++17 SDK (liblicense_sdk) + CLI (license_cli) + CTest (OpenSSL 3.0+)
├── examples/            # Production online loader examples (Rust zero-crate OpenSSL 3 + C++17 SDK)
├── sdk/node/            # Zero-runtime-dependency Node.js / TypeScript Client SDK (@sls/sdk-node)
├── database/            # SQLite migrations & safe seed script + MySQL 8 & PostgreSQL 16 reference DDLs
├── scripts/             # Cross-platform setup, launcher, C++ builder, encrypted DB backup/restore, cleaner, benchmark
├── docs/                # Protocol v2 spec, Security Guide, REST API Reference, Architecture
├── Dockerfile           # Multi-stage hardened non-root container (node:22-bookworm-slim, USER node)
├── docker-compose.yml   # Production compose stack (sls-server + postgres:16-alpine + redis:7-alpine)
└── .github/workflows/   # CI pipeline (core/server, zero-dep Node SDK, C++17 Linux/OpenSSL 3, ops/E2E, Docker)
```

---

## Quick Start

### Prerequisites

- **Node.js** `>= 22.0.0` and **npm** `>= 10.0.0`
- **OpenSSL** `3.0+` (for TLS certificate generation, C++17 SDK, and Rust loader)
- **CMake** `>= 3.16` and a **C++17** compiler (`g++ 13+`, `clang++ 16+`, or MSVC 2022) — for `client/` and `examples/cpp-loader/`
- **Rust** (`rustc` / `cargo`, edition 2021) — for `examples/rust-loader/` (zero external crates)

### 1. Bootstrap, Build & Seed

```bash
npm install
node scripts/setup.mjs
```

This creates runtime directories (`data/vault`, `logs`, `certificates`, `backups`), creates `.env` (mode `0600`) from `server/env.example`, generates SAN-enabled development TLS certificates (`certificates/server.crt` & `server.key`) with SPKI SHA-256 fingerprint, compiles `packages/core`, `server`, `sdk/node` (and `admin-panel` when built), and seeds SQLite with an initial admin account.

### 2. Start the Unified Server

```bash
node scripts/start-all.mjs
```

Default endpoints:
- **HTTP API**: `http://127.0.0.1:3000/api/v1`
- **Admin Console**: `http://127.0.0.1:3000/`
- **JWKS Discovery**: `http://127.0.0.1:3000/.well-known/jwks.json`
- **Health / Readiness**: `http://127.0.0.1:3000/health` & `/ready`
- **TLS 1.3 Socket Server (Protocol v2)**: `tls://127.0.0.1:8443`

### 3. Build & Run the Production Online Loaders (Rust & C++17)

Both examples demonstrate full online-only enforcement: HWID collection, TLS 1.3 + SPKI pinning, Ed25519 signature verification, X25519 + HKDF-SHA256 + AES-256-GCM secret variables, encrypted streaming File Vault downloads, and instant (`< 50 ms`) live revocation.

```bash
# Rust Online Loader (zero external crates, links system OpenSSL 3)
cargo build --release --manifest-path examples/rust-loader/Cargo.toml
./examples/rust-loader/target/release/sls-rust-loader --help

# C++17 Online Loader (links client/ license_sdk)
cmake -S examples/cpp-loader -B examples/cpp-loader/build -DCMAKE_BUILD_TYPE=Release
cmake --build examples/cpp-loader/build --parallel
./examples/cpp-loader/build/sls_cpp_loader --help
```

### 4. Build & Test the C++17 SDK & Zero-Dependency Node/TS SDK

```bash
node scripts/build-client.mjs --clean --test
npx tsc -p sdk/node/tsconfig.json
node --test sdk/node/tests/*.test.mjs
```

---

## Operations & Maintenance

| Task | Command |
|---|---|
| Generate / rotate dev TLS cert + print SPKI pin | `node scripts/generate-certs.mjs --out ./certificates --cn localhost --force` |
| Online encrypted SQLite WAL backup (`.slsbk`) | `node scripts/backup-db.mjs --out ./backups` |
| Verify encrypted backup integrity (no overwrite) | `node scripts/restore-db.mjs --in ./backups/<file>.slsbk --verify-only` |
| Atomic backup restore (unlinks stale `-wal`/`-shm`) | `node scripts/restore-db.mjs --in ./backups/<file>.slsbk --force` |
| Clean build artifacts (dry-run) | `node scripts/clean.mjs --dry-run` |
| Run hot-path + streaming vault benchmark | `node scripts/bench.mjs --assert-p95-ms 10` |

---

## Production Docker Deployment

Set all required 64-hex CSPRNG secrets (`MASTER_KEK`, `KEY_PEPPER`, `TOKEN_PEPPER`), `CORS_ORIGINS`, `POSTGRES_PASSWORD`, and `REDIS_PASSWORD` in your environment (never commit secrets), mount your TLS cert/key in `./certificates`, and run:

```bash
docker compose up -d --build
```

In `NODE_ENV=production`, the server fails closed at startup if any cryptographic key is missing, shorter than 32 bytes, low-entropy, or contains placeholder text.

---

## Documentation

- [Architecture Overview](docs/architecture.md)
- [Protocol v2 Wire & Cryptographic Specification](docs/protocol.md)
- [REST API Reference](docs/api-reference.md)
- [Security & Hardening Guide](docs/security-guide.md)
- [Server Operations Guide](server/README.md)
- [Admin Console Guide](admin-panel/README.md)
- [C++17 SDK & CLI Guide](client/README.md)
- [Zero-Dependency Node/TS SDK Guide](sdk/node/README.md)
