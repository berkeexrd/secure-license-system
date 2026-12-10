# Secure License System v2.0 — Admin Control Plane (`admin-panel/`)

The Admin Console is a single-page web application (SPA) built to `admin-panel/dist/` and served directly by the unified Fastify 5 server (`STATIC_DIR=./admin-panel/dist`) alongside `/api/v1/admin/*` and the authenticated SSE stream (`/api/v1/admin/realtime/stream`).

---

## Security & Authentication Contract

- **Zero Browser Token Storage**: Authentication tokens are **never** stored in `localStorage` or `sessionStorage`.
- **Opaque Cookie Sessions**: Login (`POST /api/v1/admin/auth/login`) issues a server-backed opaque session cookie with `HttpOnly; SameSite=Strict` (and `Secure` whenever `COOKIE_SECURE=true` or `NODE_ENV=production`).
- **TOTP 2FA**: Accounts with RFC 6238 TOTP enabled complete `POST /api/v1/admin/auth/verify-totp` (authenticator code or single-use hashed backup code), which performs session regeneration before granting full admin access.
- **CSRF Protection**: All state-mutating requests (`POST`, `PATCH`, `PUT`, `DELETE`) MUST include the `X-CSRF-Token` header obtained from `GET /api/v1/admin/auth/session`.
- **RBAC Enforcement**: Role-based access control (`super_admin`, `admin`, `reseller`, `support`, `auditor`) is enforced strictly server-side on every admin route.

---

## Views & Capabilities

- **Overview & Live Telemetry**: Real-time validation counts, active floating leases, anomaly alerts, disk/DB/WAL health, TLS certificate expiration, hot-path p50/p95 latency, and live SSE event feed.
- **Licenses Vault**: Single & bulk Crockford Base32 license generation (up to 1,000 keys with one-time CSV/JSON export), lifecycle actions (`suspend`, `reinstate`, `freeze`, `unfreeze`, `extend`, `transfer`, `rotate`, `revoke`, `ban`, `reset-hwid`), entitlement overrides, audit history, and offline `.lic` certificate download.
- **Machines & Live TLS Sessions**: Inspect active machine hardware components and live TLS 1.3 connections with one-click instant revocation (`DELETE /api/v1/admin/sessions/:id`).
- **Products & Policies**: Multi-product isolation, emergency kill-switch toggle, SemVer version gating, binary SHA-256 allowlists, `STANDARD`/`STRICT` anti-enumeration mode, and reusable policy templates (`PERPETUAL`, `SUBSCRIPTION`, `TRIAL`, `FLOATING`, `NODE_LOCKED`, `METERED`).
- **Encrypted File Vault**: Multipart streaming artifact upload (AES-256-GCM DEK encryption), role & entitlement gating, and sanitized download audit logs.
- **Dynamic Runtime Variables & Secrets**: Product/policy/license/user scoped key-value settings with encrypted `is_secret` values and audited reveal workflow.
- **Security Center**: Multi-dimensional blacklists (`ip`, `cidr`, `asn`, `hwid`, `component_hash`, `user_id`, `email_hash`, `key_prefix`, `username`), anomaly alert resolution, and hash-chained audit log verification (`GET /api/v1/admin/audit-logs/verify`).
- **Webhooks, API Keys & JWKS**: Standard Webhooks CRUD + secret rotation + delivery replay, scoped `slsk_...` API keys, Ed25519 signing key rotation/revocation, and an in-browser Web Crypto Ed25519 signature verification playground.

---

## Building & Serving

The unified server automatically serves `admin-panel/dist/` at `/` while reserving `/api/*`, `/.well-known/*`, `/health`, `/ready`, and `/metrics` exclusively for backend handlers:

```bash
# Build frontend assets (once Vite SPA workspace is present)
npm --prefix admin-panel run build

# Start unified server serving both API and Admin Console at http://127.0.0.1:3000/
node scripts/start-all.mjs

# Optional Vite hot-reload development mode (when Vite dev script is present)
node scripts/start-all.mjs --dev
```
