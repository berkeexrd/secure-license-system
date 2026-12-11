# Secure License System

Self-hosted software licensing server, admin console, and native client SDKs.

All validation logic, license keys, secret variables, floating seats, and file vault decryption stay on the server. Clients treat local state as untrusted and verify every response against the server's Ed25519 public key (fetched from `/.well-known/jwks.json` or pinned in the binary).

## Overview

- **Signed responses**: Every HTTP response under `/api/v1/client/*` and `/api/v1/licenses/*` (including errors) is signed with Ed25519 (`X-License-Signature`, plus optional RFC 9421 `Signature-Input`/`Signature`).
- **TLS 1.3 socket protocol**: Persistent framed binary protocol (`uint32be` JSON over TLS 1.3/1.2) with SPKI pinning, ephemeral X25519 + HKDF-SHA256 session keys, AES-256-GCM variables and file downloads, and live `SESSION_REVOKED` pushes.
- **Floating seats & HWID**: Atomic seat checkout via SQLite `BEGIN IMMEDIATE` transactions, multi-component hardware fingerprinting (`EXACT`, `FUZZY_MOST`, `FUZZY_TWO`, `LOOSE`, `WEIGHTED_SCORE`), heartbeat lease renewal/rotation, and dead-lease reaping.
- **Encrypted file vault**: Per-file 256-bit DEKs wrapped by `MASTER_KEK` (AES-256-GCM), streamed in constant memory with SHA-256 verification and single-use download tickets.
- **Admin console & audit log**: React/Vite SPA served directly by Fastify (`HttpOnly; SameSite=Strict` cookies, CSRF tokens, TOTP 2FA, RBAC), append-only hash-chained `audit_logs` protected by SQL triggers, and SSRF-checked webhooks.
- **Client SDKs & loaders**: C++17 SDK + CLI (`client/`), zero-dependency Node/TypeScript SDK (`sdk/node/`), and online loader examples in Rust and C++17 (`examples/`).

## Repository layout

```text
packages/core/       Shared crypto, SQLite WAL repos, services, hot cache, revocation bus
server/              Fastify 5 HTTP API, TLS 1.3 socket server, background workers
admin-panel/         React + Vite admin console (built to admin-panel/dist/)
client/              C++17 static library (liblicense_sdk), CLI (license_cli), and CTest suite
examples/            Online loader examples in Rust and C++17
sdk/node/            Node.js / TypeScript client SDK (@sls/sdk-node, zero runtime deps)
database/            SQLite schema, seed script, and MySQL 8 / PostgreSQL 16 reference schemas
scripts/             Setup, local runner, C++ build helper, encrypted backup/restore, benchmark
docs/                Architecture, wire protocol, REST API, and security notes
```

## Requirements

- Node.js 22+ and npm 10+
- OpenSSL 3.0+ (for TLS cert generation, `client/`, and `examples/rust-loader/`)
- CMake 3.16+ and a C++17 compiler (optional, for `client/` and `examples/cpp-loader/`)
- Rust toolchain, edition 2021 (optional, for `examples/rust-loader/`)

## Quick start

```bash
npm install
node scripts/setup.mjs
node scripts/start-all.mjs
```

`scripts/setup.mjs` initializes runtime directories (`data/vault`, `logs`, `certificates`, `backups`), copies `server/env.example` to `.env` (`0600`), generates a local dev TLS certificate with its SPKI SHA-256 pin, builds the workspaces, and seeds SQLite with an initial admin user.

Default local addresses:

- HTTP API: `http://127.0.0.1:3000/api/v1`
- Admin console: `http://127.0.0.1:3000/`
- JWKS: `http://127.0.0.1:3000/.well-known/jwks.json`
- Health / readiness: `http://127.0.0.1:3000/health`, `http://127.0.0.1:3000/ready`
- TLS socket server: `tls://127.0.0.1:8443`

## Building SDKs and loader examples

```bash
# C++17 SDK, CLI, and CTest
node scripts/build-client.mjs --clean --test

# Node / TypeScript SDK
npx tsc -p sdk/node/tsconfig.json
node --test sdk/node/tests/*.test.mjs

# Rust online loader (no external crates; links system OpenSSL 3)
cargo build --release --manifest-path examples/rust-loader/Cargo.toml
./examples/rust-loader/target/release/sls-rust-loader --help

# C++17 online loader
cmake -S examples/cpp-loader -B examples/cpp-loader/build -DCMAKE_BUILD_TYPE=Release
cmake --build examples/cpp-loader/build --parallel
./examples/cpp-loader/build/sls_cpp_loader --help
```

## Benchmarks

Run locally with `node scripts/bench.mjs --assert-p95-ms 10`. Sample numbers on Node 22 (`linux/x64`, SQLite WAL + in-memory cache, sequential keep-alive with client-side Ed25519 verification):

| Workload | Metric | Result |
|---|---|---:|
| Cached `POST /api/v1/client/validate` (1,000 reqs) | p50 / p95 / p99 | `1.40 ms` / `1.90 ms` / `5.82 ms` |
| Cached `POST /api/v1/client/validate` (1,000 reqs) | Mean / Throughput | `1.54 ms` / `546 req/s` |
| Client-side Ed25519 verify | Mean / p95 | `0.27 ms` / `0.34 ms` |
| AES-256-GCM vault stream (16 MiB x 3) | Throughput (SHA-256 verified) | `105.5 MiB/s` |

## Common tasks

| Task | Command |
|---|---|
| Generate/rotate local dev cert & print SPKI pin | `node scripts/generate-certs.mjs --out ./certificates --cn localhost --force` |
| Create encrypted SQLite backup (`.slsbk`) | `node scripts/backup-db.mjs --out ./backups` |
| Verify backup integrity without restoring | `node scripts/restore-db.mjs --in ./backups/<file>.slsbk --verify-only` |
| Restore encrypted backup | `node scripts/restore-db.mjs --in ./backups/<file>.slsbk --force` |
| Preview build artifact cleanup | `node scripts/clean.mjs --dry-run` |
| Run full test suite | `npm test` |

## Docker

Set 64-char hex keys for `MASTER_KEK`, `KEY_PEPPER`, and `TOKEN_PEPPER` along with `CORS_ORIGINS`, `POSTGRES_PASSWORD`, and `REDIS_PASSWORD`, mount your TLS cert/key in `./certificates`, and start the stack:

```bash
docker compose up -d --build
```

In `NODE_ENV=production`, the server refuses to start if any required secret is missing, shorter than 32 bytes, low-entropy, or looks like a placeholder.

## Docs

- [Architecture](docs/architecture.md)
- [Wire protocol & crypto spec](docs/protocol.md)
- [REST API reference](docs/api-reference.md)
- [Security guide](docs/security-guide.md)
- [Server](server/README.md)
- [Admin console](admin-panel/README.md)
- [C++17 SDK & CLI](client/README.md)
- [Node / TypeScript SDK](sdk/node/README.md)
