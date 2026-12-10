# Secure License System v2.0 — REST API Reference

Base HTTP URL (default): `http://127.0.0.1:3000`

---

## Response Envelopes

- **Admin & General Success**: `{ "success": true, "data": ..., "meta"?: { "page", "limit", "total", "totalPages" } }`
- **Error**: `{ "success": false, "error": { "code": "...", "message": "...", "details"?: [...] }, "requestId": "..." }`
- **Signed Client / License RPC Envelope**:
  ```json
  {
    "success": true,
    "valid": true,
    "code": "VALID",
    "message": "License is valid",
    "serverTime": 1765285400123,
    "nonce": "<echoed_nonce>",
    "data": {}
  }
  ```
  All `/api/v1/client/*` and `/api/v1/licenses/*` JSON responses carry Ed25519 signature headers (`Date`, `X-Server-Time`, `X-Response-Nonce`, `Digest`, `X-License-Signature`, plus RFC 9421 `Content-Digest`/`Signature-Input`/`Signature` when `Accept-Signature` is supplied).

---

## 1. Public Health, Discovery & CRL

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/health` | None | Fast liveness check (`< 1 ms`, no DB query) |
| `GET` | `/ready` | None | Readiness probe checking DB, active Ed25519 `kid`, and TLS socket (`503` if degraded) |
| `GET` | `/metrics` | `METRICS_TOKEN`, admin session, or `admin:full` API key | Prometheus metrics exposition |
| `GET` | `/.well-known/jwks.json` | None | RFC 7517/8037 `OKP` Ed25519 JWKS (`active` + `retiring` keys; excludes `revoked`) |
| `GET` | `/api/v1/products/:idOrSlug/crl` | None | Ed25519-signed Certificate Revocation List (`productId`, `epoch`, `revokedLicenseIds`, `kid`, `signature`) |

---

## 2. Public Client License API (`/api/v1/client/*`)

Send `X-Request-Nonce` (16–128 safe ASCII chars) and `X-Request-Timestamp` (Unix ms) headers (or `nonce`/`timestamp` JSON fields) on every call.

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/v1/client/challenge` | Issues single-use 30s server-signed challenge nonce (`X-Response-Nonce` = issued challenge on 200) |
| `POST` | `/api/v1/client/validate` | Evaluates ordered 29-step validation pipeline (short-circuit; failed checks never deduct usage/seats) |
| `POST` | `/api/v1/client/activate` | Atomic seat checkout (`BEGIN IMMEDIATE`) → opaque `leaseToken`, `machine`, `entitlements`, `variables` (or `encryptedVariables` when `clientX25519Pub` sent) |
| `POST` | `/api/v1/client/deactivate` | Self-service machine deactivation (`leaseToken` OR `product` + `licenseKey` + `fingerprint`) |
| `POST` | `/api/v1/client/heartbeat` | Extends active `leaseToken` (optional `rotateToken: true`), returns fresh `expiresAt`, `entitlements`, `variables`, `epoch` |
| `POST` | `/api/v1/client/borrow` | Issues offline floating borrow `.lic` cert (`leaseToken`, `durationSeconds`, optional `alg`, `licenseKey`, `fingerprint`) |
| `POST` | `/api/v1/client/leases/release` | Releases an active floating or borrowed lease immediately (also disconnects bound TLS socket) |
| `POST` | `/api/v1/client/offline/activate` | Submits air-gapped `.req` JSON/base64 payload → returns consumable signed offline machine `.lic` cert |
| `POST` | `/api/v1/client/register` | Redeems an unbound license key to register a user account (**HTTP `201`** on success) |
| `POST` | `/api/v1/client/login` | Authenticates user with Argon2id plaintext password over TLS + HWID → issues `leaseToken` (supports `clientX25519Pub`) |
| `POST` | `/api/v1/client/upgrade` | Binds a new license key to an authenticated user account (`leaseToken` or `username` + `password`) |
| `POST` | `/api/v1/client/variables` | Resolves scoped dynamic runtime variables for active `leaseToken` (supports `keys[]` and `clientX25519Pub` → `encryptedPayload`) |
| `POST` | `/api/v1/client/files` | Lists vault artifacts authorized by active `leaseToken` entitlements and user roles |
| `POST` | `/api/v1/client/files/:fileid/ticket` | Issues single-use 30s download ticket for `:fileid` |
| `GET` | `/api/v1/client/files/:fileid/download?ticket=<tok>` | Streams decrypted artifact (`200` / `206 Range`, `X-Content-SHA256`, `Accept-Ranges: bytes`, RFC 5987 `Content-Disposition`); errors are Ed25519-signed |
| `POST` | `/api/v1/client/webhooks/:webhookId/proxy` | Executes SSRF-hardened server-side `client_proxy` webhook for active `leaseToken` |

### Ordered Validation Codes (Short-Circuit Evaluation)

`MALFORMED_REQUEST (400)` → `RATE_LIMITED (429)` → `CLOCK_SKEW (400)` → `REPLAY_DETECTED (409)` → `KILL_SWITCH_ACTIVE (503)` → `KEY_FORMAT_INVALID (400/404*)` → `NOT_FOUND (404)` → `PRODUCT_SCOPE_MISMATCH (403/404*)` → `BLACKLISTED (403/404*)` → `BANNED (403/404*)` → `REVOKED (403/404*)` → `SUSPENDED (403/404*)` → `FROZEN (403/404*)` → `EXPIRED (403/404*)` → `VERSION_OUTDATED (426)` → `CHECKSUM_MISMATCH (403)` → `VM_NOT_ALLOWED (403)` → `FINGERPRINT_SCOPE_REQUIRED (400)` → `FINGERPRINT_MISMATCH (403)` → `CONDITION_MISMATCH (403/404*)` → `TRIAL_ALREADY_USED (403)` → `TOO_MANY_MACHINES (409)` → `TOO_MANY_PROCESSES (409)` → `TOO_MANY_CORES` / `TOO_MUCH_MEMORY` / `TOO_MUCH_DISK (409)` → `HEARTBEAT_NOT_STARTED (403)` → `HEARTBEAT_DEAD (403)` → `HWID_RESET_COOLDOWN (429)` → `ENTITLEMENT_MISSING (403)` → `QUOTA_EXCEEDED (400)` → `VALID (200)`.
*(Codes marked `*` collapse to HTTP `404` `INVALID_LICENSE` when product `enumeration_protection = 'STRICT'`.)*

---

## 3. Authenticated Server-to-Server RPC (`/api/v1/licenses/*`)

Requires `Authorization: Bearer slsk_<env>_<id>_<secret>` with scope `licenses:verify` (or `licenses:write`). Returns signed HTTP `200` with deterministic validation `code`.

- `POST /api/v1/licenses/validate`
- `POST /api/v1/licenses/activate`
- `POST /api/v1/licenses/deactivate`
- `POST /api/v1/licenses/heartbeat`

---

## 4. Customer Self-Service Portal API (`/api/v1/portal/*`)

- `POST /api/v1/portal/session`: Exchanges `product` + `licenseKey` for a scoped `portalToken` (cannot be used as a client lease token).
- `GET /api/v1/portal/license`: Masked license summary, usage, reset quotas, and active machines (`Authorization: Bearer <portalToken>`).
- `POST /api/v1/portal/machines/:machineId/deactivate`: Self-deactivate a machine respecting `protected`, `max_hwid_resets`, and `hwid_reset_cooldown_hours`.
- `POST /api/v1/portal/offline-cert`: Download signed offline `.lic` certificate when policy enables `allow_offline`.

---

## 5. Admin Control Plane API (`/api/v1/admin/*`)

Authenticated via `HttpOnly; SameSite=Strict` session cookie + `X-CSRF-Token` header on all mutations, OR `Authorization: Bearer slsk_...` scoped API key.

- **Auth & 2FA**: `/auth/login`, `/auth/verify-totp`, `/auth/logout`, `/auth/session`, `/auth/change-password`, `/auth/totp/{setup,enable,disable}`
- **Products & Entitlements**: `/products`, `/products/:id`, `/products/:id/kill-switch`, `/products/:id/entitlements`, `/entitlements/:id`
- **Policies**: `/policies`, `/policies/:id`
- **Licenses**: `/licenses`, `/licenses/bulk`, `/licenses/bulk-action`, `/licenses/:id`, `/licenses/:id/{suspend,reinstate,revoke,ban,unban,freeze,unfreeze,extend,transfer,rotate,reset-hwid,usage,history,offline-cert,entitlements}`
- **Machines & Live Sessions**: `/machines`, `/machines/:id`, `/sessions`, `/sessions/:id`, `/users/:id/kick-sessions`
- **Users**: `/users/stats/overview`, `/users`, `/users/:id`, `/users/:id/{ban,unban,reset-password}`
- **Encrypted File Vault**: `/files/stats/overview`, `/files`, `/files/upload`, `/files/:id`, `/files/:id/downloads`
- **Runtime Variables**: `/variables`, `/variables/:id`, `/variables/:id/reveal`
- **Security & Audit**: `/blacklists`, `/blacklists/:id`, `/anomalies`, `/anomalies/:id/resolve`, `/audit-logs`, `/audit-logs/verify`, `/audit-logs/checkpoint`, `/audit-logs/export`
- **API Keys, JWKS & Webhooks**: `/api-keys`, `/api-keys/:id/rotate`, `/signing-keys`, `/signing-keys/rotate`, `/signing-keys/:kid/revoke`, `/webhooks`, `/webhooks/:id/{test,rotate-secret,deliveries}`, `/webhook-deliveries/:deliveryId/replay`
- **Analytics, Realtime, Settings & Backup**: `/dashboard/overview`, `/dashboard/charts/:type?range=24h|7d|30d`, `/dashboard/system-status`, `/realtime/stream` (SSE), `/settings`, `/backup`
