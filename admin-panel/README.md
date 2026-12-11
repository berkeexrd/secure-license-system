# Admin Console (`admin-panel/`)

React + Vite single-page app built to `admin-panel/dist/` and served directly by the Fastify server (`STATIC_DIR=./admin-panel/dist`) alongside `/api/v1/admin/*`.

## Authentication and sessions

- Tokens are never written to `localStorage` or `sessionStorage`.
- `POST /api/v1/admin/auth/login` sets an opaque `HttpOnly; SameSite=Strict` session cookie (`Secure` when `COOKIE_SECURE=true` or `NODE_ENV=production`).
- Accounts with TOTP 2FA enabled complete `POST /api/v1/admin/auth/verify-totp` (6-digit code or single-use backup code), which regenerates the session before granting full access.
- State-changing requests (`POST`, `PATCH`, `PUT`, `DELETE`) require the `X-CSRF-Token` header returned by `GET /api/v1/admin/auth/session`.
- Role checks (`super_admin`, `admin`, `reseller`, `support`, `auditor`) are enforced on the server for every route.

## Sections

- **Overview**: Validation counts, active floating leases, anomaly alerts, database/TLS status, and hot-path latency metrics.
- **Licenses**: Single and bulk key generation (up to 1,000 keys with one-time CSV/JSON export), lifecycle operations (`suspend`, `reinstate`, `freeze`, `unfreeze`, `extend`, `transfer`, `rotate`, `revoke`, `ban`, `reset-hwid`), entitlement overrides, and license history.
- **Machines & Sessions**: Hardware components per machine and active TLS 1.3 connections with immediate session revocation (`DELETE /api/v1/admin/sessions/:id`).
- **Products & Policies**: Product isolation, kill-switch toggle, SemVer version checks, binary SHA-256 allowlists, `STANDARD`/`STRICT` enumeration mode, and policy templates (`PERPETUAL`, `SUBSCRIPTION`, `TRIAL`, `FLOATING`, `NODE_LOCKED`, `METERED`).
- **File Vault**: Streaming multipart uploads encrypted with per-file AES-256-GCM DEKs, role/entitlement access rules, and download logs.
- **Runtime Variables**: Product/policy/license/user scoped key-value pairs with encrypted secrets and audited reveal.
- **Security & Audit**: Blacklists (`ip`, `cidr`, `asn`, `hwid`, `component_hash`, `user_id`, `email_hash`, `key_prefix`, `username`), anomaly resolution, and audit log chain verification (`GET /api/v1/admin/audit-logs/verify`).
- **Integrations & Keys**: Standard Webhooks CRUD, secret rotation, delivery replay, scoped `slsk_...` API keys, Ed25519 signing key rotation/revocation, and a Web Crypto Ed25519 verification playground.

## Build and development

```bash
# Build production assets to admin-panel/dist/
npm --prefix admin-panel run build

# Run unified server serving API + admin console at http://127.0.0.1:3000/
node scripts/start-all.mjs

# Run with Vite dev server hot reload
node scripts/start-all.mjs --dev
```
