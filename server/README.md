# Server (`server/`)

Runs the Fastify 5 HTTP API (default `127.0.0.1:3000`) and the TLS 1.3 Protocol v2 socket server (default `127.0.0.1:8443`) in a single Node 22 process backed by `@sls/core` and SQLite WAL.

## Components

- **HTTP server**: Fastify 5 with Pino redacted logging, Helmet CSP headers, explicit CORS allowlist, Zod validation, CSRF checks on cookie-authenticated mutations, and sliding-window rate limits. All `/api/v1/client/*` and `/api/v1/licenses/*` responses are signed with Ed25519 (compression is disabled on signed paths so `Digest` matches raw wire bytes).
- **TLS socket server**: AEAD-only TLS 1.3/1.2 (`SSL_OP_NO_COMPRESSION`), pre-handshake IP/connection-cap checks, `uint32be` JSON framing (`64 KiB` in / `512 KiB` out), signed `SERVER_HELLO`, X25519 + HKDF-SHA256 session keys, monotonic `seq`, and live `SESSION_REVOKED` push via `RevocationBus`.
- **Workers** (`server/src/workers/`):
  - `lease-reaper.ts`: Reaps timed-out heartbeats per policy `cull_strategy` (`DEACTIVATE_DEAD` or `KEEP_DEAD`) and `resurrection_strategy`.
  - `webhook-worker.ts`: Delivers queued Standard Webhooks with backoff + jitter over DNS-pinned SSRF-checked sockets.
  - `telemetry-batcher.ts`: Batches `validation_logs` writes off the hot path and flushes on shutdown.

## Configuration

Copy `server/env.example` to `.env` (`chmod 600`) for local dev, or pass environment variables directly in production:

| Variable | Default | Notes |
|---|---|---|
| `NODE_ENV` | `development` | `development`, `test`, or `production` |
| `SERVER_MODE` | `combined` | `combined`, `http`, or `socket` |
| `HTTP_HOST` / `HTTP_PORT` | `127.0.0.1` / `3000` | Fastify bind address and port |
| `TLS_ENABLED` | `true` | Toggle TLS socket listener |
| `TLS_HOST` / `TLS_PORT` | `127.0.0.1` / `8443` | TLS socket bind address and port |
| `TLS_MIN_VERSION` | `TLSv1.2` | `TLSv1.2` or `TLSv1.3` (max is always `TLSv1.3`) |
| `TLS_CERT_PATH` / `TLS_KEY_PATH` | `./certificates/server.{crt,key}` | TLS certificate and private key |
| `DB_DIALECT` | `sqlite` | SQLite WAL runtime (MySQL 8 / Postgres 16 reference schemas in `database/`) |
| `DB_PATH` | `./data/license.db` | SQLite database path |
| `VAULT_DIR` | `./data/vault` | Encrypted file vault directory |
| `STATIC_DIR` | `./admin-panel/dist` | Built admin console assets |
| `MASTER_KEK`, `KEY_PEPPER`, `TOKEN_PEPPER` | `.dev-secrets.json` in dev | Required in production: 64-char hex (32 random bytes each) |
| `CORS_ORIGINS` | `http://localhost:3000,http://127.0.0.1:3000` | Comma-separated origin allowlist |
| `COOKIE_SECURE` | `auto` | `true` in production, `false` in local HTTP dev/test |
| `CLOCK_SKEW_MS` | `300000` | Allowed client/server clock skew (`+/-5 min`) |
| `RATE_LIMIT_ENABLED` | `true` | Enable sliding-window rate limits |
| `METRICS_TOKEN` | *(unset)* | Optional Bearer token for `GET /metrics` (otherwise requires admin auth) |

Generate production keys:

```bash
node -e "for (const k of ['MASTER_KEK','KEY_PEPPER','TOKEN_PEPPER']) console.log(k + '=' + require('crypto').randomBytes(32).toString('hex'))"
```

## Build and run

```bash
npm run build
npm run seed
npm run generate-certs
npm start
# or launch with .env loading and readiness check:
node scripts/start-all.mjs

# tests
npm test
```

## Probes and metrics

- `GET /health`: Fast liveness probe without DB queries.
- `GET /ready`: Checks SQLite connectivity, active Ed25519 `kid`, and TLS listener status (`503` if degraded).
- `GET /metrics`: Prometheus exposition format (requires `METRICS_TOKEN`, an admin session, or an `admin:full` API key).
