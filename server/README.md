# Secure License System v2.0 — Unified Server (`server/`)

The unified server runs both the **Fastify 5 HTTP API** (default `127.0.0.1:3000`) and the **TLS 1.3 Protocol v2 Framed Socket Server** (default `127.0.0.1:8443`) in a single low-latency Node.js 22 process backed by `@sls/core` and embedded **SQLite WAL**.

---

## Architecture Highlights

- **HTTP Engine**: Fastify 5 with Pino redacted structured logging, strict Helmet CSP headers, explicit CORS allowlist, Zod request validation, double-submit CSRF protection (`HttpOnly; SameSite=Strict` admin sessions), and sliding-window rate limiters.
- **Always-Signed Client Responses**: Every response under `/api/v1/client/*` and `/api/v1/licenses/*` (valid and error) is signed with active **Ed25519** (`X-License-Signature`, `Digest`, `X-Server-Time`, `X-Response-Nonce`, `Date`, plus **RFC 9421** `Content-Digest` / `Signature-Input` / `Signature` when `Accept-Signature` is sent). Compression is explicitly disabled on signed paths so `Digest` matches raw wire bytes identically.
- **TLS 1.3 Framed Socket Server**: AEAD-only TLS 1.3/1.2 (`SSL_OP_NO_COMPRESSION`), pre-handshake TCP connection & IP-blacklist gating, 4-byte `uint32be` JSON framing (`64 KiB` incoming / `512 KiB` outgoing cap), signed `SERVER_HELLO`, X25519 + HKDF-SHA256 per-session AES-256-GCM keys, monotonic `seq`, and instant `SESSION_REVOKED` push via `RevocationBus`.
- **Background Workers** (`server/src/workers/`):
  - `lease-reaper.ts`: Reaps dead heartbeats according to policy `cull_strategy` (`DEACTIVATE_DEAD` vs `KEEP_DEAD`) and `resurrection_strategy`.
  - `webhook-worker.ts`: Delivers Standard Webhooks (`whsec_...`) with exponential backoff + jitter through an SSRF-hardened DNS-pinned HTTP client (`redirect: 'error'`).
  - `telemetry-batcher.ts`: Non-blocking async batching for `validation_logs` while admin security mutations flush audit entries synchronously.

---

## Configuration (`server/env.example`)

Copy `server/env.example` to `.env` (mode `0600`) for local development, or inject variables via your secret manager in production:

| Variable | Default | Description |
|---|---|---|
| `NODE_ENV` | `development` | `development`, `test`, or `production` |
| `SERVER_MODE` | `combined` | `combined`, `http`, or `socket` |
| `HTTP_HOST` / `HTTP_PORT` | `127.0.0.1` / `3000` | Fastify HTTP bind host & port |
| `TLS_ENABLED` | `true` | Enable Protocol v2 TLS socket listener |
| `TLS_HOST` / `TLS_PORT` | `127.0.0.1` / `8443` | TLS socket bind host & port |
| `TLS_MIN_VERSION` | `TLSv1.2` | Minimum TLS version (`TLSv1.2` or `TLSv1.3`; max always `TLSv1.3`) |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | `./certificates/server.{crt,key}` | Server X.509 certificate & private key |
| `DB_DIALECT` | `sqlite` | Embedded SQLite WAL (reference MySQL 8 & Postgres 16 DDL in `database/`) |
| `DB_PATH` | `./data/license.db` | SQLite WAL database file path |
| `VAULT_DIR` | `./data/vault` | AES-256-GCM encrypted file vault directory |
| `STATIC_DIR` | `./admin-panel/dist` | Built Admin Console SPA static assets directory |
| `MASTER_KEK`, `KEY_PEPPER`, `TOKEN_PEPPER` | auto-dev `.dev-secrets.json` | **Required in production**: 64-hex (32-byte) high-entropy CSPRNG keys |
| `CORS_ORIGINS` | `http://localhost:3000,http://127.0.0.1:3000` | Comma-separated explicit CORS allowlist |
| `COOKIE_SECURE` | `auto` | `true` in production, `false` in local HTTP dev/test |
| `CLOCK_SKEW_MS` | `300000` | Maximum allowed client/server timestamp skew (`±5 min`) |
| `RATE_LIMIT_ENABLED` | `true` | Enable sliding-window IP/license/auth rate limiters |
| `METRICS_TOKEN` | *(unset)* | Optional Bearer token for `GET /metrics` (else requires admin auth) |

Generate production cryptographic keys:

```bash
node -e "for (const k of ['MASTER_KEK','KEY_PEPPER','TOKEN_PEPPER']) console.log(k + '=' + require('crypto').randomBytes(32).toString('hex'))"
```

---

## Build, Seed, Run & Test

```bash
# Build @sls/core and server
npm run build

# Bootstrap SQLite schema & initial admin account
npm run seed

# Generate SAN-enabled development TLS certs
npm run generate-certs

# Start unified HTTP + TLS 1.3 server
npm start
# Or via launcher script (loads .env, checks /ready, prints endpoints & SPKI pin):
node scripts/start-all.mjs

# Run server test suite
npm test
```

---

## Health, Readiness & Metrics

- `GET /health`: Fast (`< 1 ms`) liveness probe without DB queries.
- `GET /ready`: Deep readiness probe checking SQLite connectivity, active Ed25519 signing key (`activeKid`), and TLS socket status (`tlsSocket: { enabled, listening, port }`). Returns `503` if degraded.
- `GET /metrics`: Prometheus exposition format protected by `Authorization: Bearer <METRICS_TOKEN>`, an authenticated admin session, or an `admin:full` API key.

---

## Verified Hot-Path Performance

Measured via `node scripts/bench.mjs --json` on Node `v22.23.5` (`linux/x64`):
- Cached `POST /api/v1/client/validate` (1,000 requests): **p50 `1.40 ms`**, **p95 `1.90 ms`**, **p99 `5.82 ms`**, **mean `1.54 ms`** (`546.09 req/s` single-stream keep-alive with client-side Ed25519 verification).
- Encrypted File Vault streaming (16 MiB × 3 runs): **`105.47 MiB/s`** with end-to-end SHA-256 verification and O(1) RAM buffering.
