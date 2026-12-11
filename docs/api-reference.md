# REST API Reference

Default base URL: `http://127.0.0.1:3000`

## Response envelopes

Admin / general success:

```json
{ "success": true, "data": {}, "meta": { "page": 1, "limit": 20, "total": 100, "totalPages": 5 } }
```

Error:

```json
{ "success": false, "error": { "code": "...", "message": "...", "details": [] }, "requestId": "..." }
```

Signed client / RPC response:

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

All JSON responses under `/api/v1/client/*` and `/api/v1/licenses/*` include `Date`, `X-Server-Time`, `X-Response-Nonce`, `Digest`, and `X-License-Signature` (plus RFC 9421 headers when `Accept-Signature` is present).

## Health, discovery, and CRL

| Method | Path | Auth | Notes |
|---|---|---|---|
| `GET` | `/health` | None | Liveness probe (no DB query) |
| `GET` | `/ready` | None | Checks DB, active Ed25519 `kid`, and TLS listener (`503` if degraded) |
| `GET` | `/metrics` | `METRICS_TOKEN`, admin session, or `admin:full` API key | Prometheus metrics |
| `GET` | `/.well-known/jwks.json` | None | RFC 7517/8037 Ed25519 JWKS (`active` + `retiring` keys; excludes `revoked`) |
| `GET` | `/api/v1/products/:idOrSlug/crl` | None | Signed Certificate Revocation List (`productId`, `epoch`, `revokedLicenseIds`, `kid`, `signature`) |

## Client API (`/api/v1/client/*`)

Include `X-Request-Nonce` (16-128 safe ASCII chars) and `X-Request-Timestamp` (Unix ms) headers (or `nonce`/`timestamp` JSON fields) on each request.

| Method | Path | Notes |
|---|---|---|
| `POST` | `/api/v1/client/challenge` | Issues a single-use 30s signed challenge nonce (`X-Response-Nonce` holds the issued challenge on `200`) |
| `POST` | `/api/v1/client/validate` | Evaluates the ordered validation pipeline; failed checks do not deduct usage or seats |
| `POST` | `/api/v1/client/activate` | Atomic seat checkout returning `leaseToken`, `machine`, `entitlements`, and `variables` (or `encryptedVariables` if `clientX25519Pub` is provided) |
| `POST` | `/api/v1/client/deactivate` | Deactivates a machine using `leaseToken` or `product` + `licenseKey` + `fingerprint` |
| `POST` | `/api/v1/client/heartbeat` | Extends an active `leaseToken` (supports `rotateToken: true`), returning updated `expiresAt`, `entitlements`, `variables`, and `epoch` |
| `POST` | `/api/v1/client/borrow` | Issues a time-limited offline borrow `.lic` cert (`leaseToken`, `durationSeconds`, optional `alg`, `licenseKey`, `fingerprint`) |
| `POST` | `/api/v1/client/leases/release` | Releases an active floating/borrowed lease and drops any bound TLS socket |
| `POST` | `/api/v1/client/offline/activate` | Exchanges an air-gapped `.req` payload for a signed offline machine `.lic` cert |
| `POST` | `/api/v1/client/register` | Redeems an unbound license key to create a user account (`201` on success) |
| `POST` | `/api/v1/client/login` | Authenticates username + password (Argon2id) + HWID and returns a `leaseToken` (supports `clientX25519Pub`) |
| `POST` | `/api/v1/client/upgrade` | Attaches a new license key to an existing user (`leaseToken` or `username` + `password`) |
| `POST` | `/api/v1/client/variables` | Resolves scoped runtime variables for an active `leaseToken` (supports `keys[]` and `clientX25519Pub`) |
| `POST` | `/api/v1/client/files` | Lists vault files permitted by the active lease's entitlements and roles |
| `POST` | `/api/v1/client/files/:fileid/ticket` | Issues a single-use 30s download ticket for `:fileid` |
| `GET` | `/api/v1/client/files/:fileid/download?ticket=<tok>` | Streams decrypted file (`200` / `206 Range`, `X-Content-SHA256`, `Accept-Ranges: bytes`, RFC 5987 `Content-Disposition`); error responses are Ed25519-signed |
| `POST` | `/api/v1/client/webhooks/:webhookId/proxy` | Triggers a server-side `client_proxy` webhook for an active `leaseToken` |

### Validation status codes (evaluation order)

`MALFORMED_REQUEST (400)` -> `RATE_LIMITED (429)` -> `CLOCK_SKEW (400)` -> `REPLAY_DETECTED (409)` -> `KILL_SWITCH_ACTIVE (503)` -> `KEY_FORMAT_INVALID (400/404*)` -> `NOT_FOUND (404)` -> `PRODUCT_SCOPE_MISMATCH (403/404*)` -> `BLACKLISTED (403/404*)` -> `BANNED (403/404*)` -> `REVOKED (403/404*)` -> `SUSPENDED (403/404*)` -> `FROZEN (403/404*)` -> `EXPIRED (403/404*)` -> `VERSION_OUTDATED (426)` -> `CHECKSUM_MISMATCH (403)` -> `VM_NOT_ALLOWED (403)` -> `FINGERPRINT_SCOPE_REQUIRED (400)` -> `FINGERPRINT_MISMATCH (403)` -> `CONDITION_MISMATCH (403/404*)` -> `TRIAL_ALREADY_USED (403)` -> `TOO_MANY_MACHINES (409)` -> `TOO_MANY_PROCESSES (409)` -> `TOO_MANY_CORES` / `TOO_MUCH_MEMORY` / `TOO_MUCH_DISK (409)` -> `HEARTBEAT_NOT_STARTED (403)` -> `HEARTBEAT_DEAD (403)` -> `HWID_RESET_COOLDOWN (429)` -> `ENTITLEMENT_MISSING (403)` -> `QUOTA_EXCEEDED (400)` -> `VALID (200)`.

Codes marked `*` collapse to `404 INVALID_LICENSE` when product `enumeration_protection = 'STRICT'`.

## Server-to-server RPC (`/api/v1/licenses/*`)

Requires `Authorization: Bearer slsk_<env>_<id>_<secret>` with `licenses:verify` (or `licenses:write`). Returns signed HTTP `200` with the validation `code`.

- `POST /api/v1/licenses/validate`
- `POST /api/v1/licenses/activate`
- `POST /api/v1/licenses/deactivate`
- `POST /api/v1/licenses/heartbeat`

## Customer portal (`/api/v1/portal/*`)

- `POST /api/v1/portal/session`: Exchanges `product` + `licenseKey` for a scoped `portalToken` (rejected on client lease endpoints).
- `GET /api/v1/portal/license`: Masked license details, usage, reset quotas, and active machines (`Authorization: Bearer <portalToken>`).
- `POST /api/v1/portal/machines/:machineId/deactivate`: Self-deactivates a machine subject to `protected`, `max_hwid_resets`, and `hwid_reset_cooldown_hours`.
- `POST /api/v1/portal/offline-cert`: Generates a signed offline `.lic` certificate when policy allows `allow_offline`.

## Admin API (`/api/v1/admin/*`)

Accepts either an `HttpOnly; SameSite=Strict` session cookie plus `X-CSRF-Token` on mutations, or a scoped `Authorization: Bearer slsk_...` API key.

- Auth & 2FA: `/auth/login`, `/auth/verify-totp`, `/auth/logout`, `/auth/session`, `/auth/change-password`, `/auth/totp/{setup,enable,disable}`
- Products & entitlements: `/products`, `/products/:id`, `/products/:id/kill-switch`, `/products/:id/entitlements`, `/entitlements/:id`
- Policies: `/policies`, `/policies/:id`
- Licenses: `/licenses`, `/licenses/bulk`, `/licenses/bulk-action`, `/licenses/:id`, `/licenses/:id/{suspend,reinstate,revoke,ban,unban,freeze,unfreeze,extend,transfer,rotate,reset-hwid,usage,history,offline-cert,entitlements}`
- Machines & sessions: `/machines`, `/machines/:id`, `/sessions`, `/sessions/:id`, `/users/:id/kick-sessions`
- Users: `/users/stats/overview`, `/users`, `/users/:id`, `/users/:id/{ban,unban,reset-password}`
- File vault: `/files/stats/overview`, `/files`, `/files/upload`, `/files/:id`, `/files/:id/downloads`
- Runtime variables: `/variables`, `/variables/:id`, `/variables/:id/reveal`
- Security & audit: `/blacklists`, `/blacklists/:id`, `/anomalies`, `/anomalies/:id/resolve`, `/audit-logs`, `/audit-logs/verify`, `/audit-logs/checkpoint`, `/audit-logs/export`
- Keys & webhooks: `/api-keys`, `/api-keys/:id/rotate`, `/signing-keys`, `/signing-keys/rotate`, `/signing-keys/:kid/revoke`, `/webhooks`, `/webhooks/:id/{test,rotate-secret,deliveries}`, `/webhook-deliveries/:deliveryId/replay`
- Dashboard, realtime, settings & backup: `/dashboard/overview`, `/dashboard/charts/:type?range=24h|7d|30d`, `/dashboard/system-status`, `/realtime/stream`, `/settings`, `/backup`
