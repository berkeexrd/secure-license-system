# Security Guide

Client binaries are assumed to be untrusted. License checks, seat allocations, runtime secrets, vault decryption, and revocations happen on the server, and responses are signed with Ed25519 so tampered or spoofed responses fail verification on the client.

## Cryptographic primitives

| Use | Primitive | Notes |
|---|---|---|
| Response, frame, CRL, audit checkpoint & cert signing | Ed25519 (RFC 8032) via `node:crypto` / OpenSSL 3 | Enforces canonical scalar `S < L` to reject malleable signatures |
| Signing key rotation | JWKS (RFC 7517/8037 `OKP`, RFC 7638 `kid`) | `active -> retiring -> revoked`; revoked keys drop from JWKS and bump system epoch |
| Session key agreement | X25519 (RFC 7748) + HKDF-SHA256 (RFC 5869) | Rejects all-zero shared secrets in constant time |
| Vault files, secret vars, wrapped keys, Protocol v2 | AES-256-GCM (96-bit random IV, 128-bit tag, context AAD) | Per-file DEKs and signing keys wrapped under HKDF subkeys derived from `MASTER_KEK` |
| Passwords | Argon2id (`>= 19 MiB`, `t=2`, `p=1`) | Plaintext sent over TLS; unknown usernames still run a dummy hash check |
| Stored keys & tokens | HMAC-SHA256 (`KEY_PEPPER`, `TOKEN_PEPPER`) | License keys, lease/portal tokens, download tickets, and API keys are never stored in plaintext |
| Admin 2FA | TOTP (RFC 6238) + hashed backup codes | TOTP secrets encrypted with AES-256-GCM; sessions regenerate on 2FA verification |

## Secret management

In `NODE_ENV=production`, startup fails unless `MASTER_KEK`, `KEY_PEPPER`, and `TOKEN_PEPPER` are set to distinct 64-character hex strings (32 random bytes each) with adequate entropy and no placeholder substrings.

- Keep `.env`, `.dev-secrets.json`, `certificates/*.key`, `*.db`, and `*.slsbk` out of version control.
- Rotate TLS certs before expiry and ship the new SPKI SHA-256 pin alongside the current one before switching over.
- Rotate Ed25519 signing keys via `POST /api/v1/admin/signing-keys/rotate` (clients refresh `/.well-known/jwks.json` on unknown `kid`). If a key is compromised, call `POST /api/v1/admin/signing-keys/:kid/revoke` to bump the system epoch and disconnect active TLS clients.

## Server-side protections

### Anti-enumeration

Products can set `enumeration_protection = 'STRICT'` to collapse `KEY_FORMAT_INVALID`, `NOT_FOUND`, `PRODUCT_SCOPE_MISMATCH`, `BLACKLISTED`, `BANNED`, `REVOKED`, `SUSPENDED`, `FROZEN`, `EXPIRED`, and `CONDITION_MISMATCH` into a signed `404 INVALID_LICENSE` externally while keeping the exact reason in `validation_logs`.

### Anti-replay and clock rollback

- Requests carry `X-Request-Nonce` and `X-Request-Timestamp` (or use `POST /api/v1/client/challenge`).
- Out-of-window timestamps return signed `400 CLOCK_SKEW` (including `serverTime`); reused nonces return `409 REPLAY_DETECTED`.
- Both the C++17 and Node SDKs track monotonic server timestamps alongside local `CLOCK_MONOTONIC` / `process.hrtime.bigint()` state stored in mode-`0600` HMAC-authenticated watermark files.

### Floating seats and hardware binding

- Seat checkout runs inside SQLite `BEGIN IMMEDIATE` (or SQL `FOR UPDATE`) to prevent over-allocation under concurrent bursts.
- Multi-component HWID (`cpu_id`, `motherboard`, `disk`, `os_machine_id`, `mac`) supports `EXACT`, `FUZZY_MOST`, `FUZZY_TWO`, `LOOSE`, and `WEIGHTED_SCORE` matching, `UNIQUE_PER_POLICY` trial-abuse checks (`TRIAL_ALREADY_USED`), resource limits (`max_cores`, `max_memory_bytes`, `max_disk_bytes`), and `block_vms`.
- Placeholder HWIDs (`placeholder_hwid`, `default_hwid`, `00000000`, `ffffffff`, `unknown`, `none`, `null`, etc.) are rejected on the server.

### Blacklists, anomalies, and live revocation

- Blacklists match `ip`, `cidr`, `asn`, `hwid`, `component_hash`, `user_id`, `email_hash`, `key_prefix`, and `username` (globally or per product, with optional expiry).
- Anomaly rules detect `IP_HOPPING`, `KEY_SHARING_SUSPECTED`, `BRUTE_FORCE_BURST`, `REPLAY_SPIKE`, and `GEO_ASN_JUMP` with configurable responses (`LOG_ONLY`, `FLAG_ALERT`, `AUTO_SUSPEND`, `AUTO_BAN`).
- Revocations, bans, kicks, and kill-switches emit on `RevocationBus`, clearing `HotCache` synchronously and pushing signed `SESSION_REVOKED` frames to connected TLS sockets.

### Webhooks and SSRF

Outbound webhook calls require HTTPS, reject credentials in URLs, normalize IPv4/IPv6/hex/octal/IPv4-mapped addresses, resolve DNS once and connect directly to the validated IP, block private/loopback/link-local/CGNAT/metadata (`169.254.169.254`) ranges, disallow redirects (`redirect: 'error'`), cap response bodies at 64 KiB, and time out after 5 seconds. Payloads are signed per the Standard Webhooks format (`whsec_<b64>`, `webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<b64>`) with dual-secret rotation support.

### Audit log integrity

Security mutations append to `audit_logs` with a monotonic `sequence`, canonical JCS payload, and `entry_hash = SHA256(... || prev_hash)`. SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers block modification, and `GET /api/v1/admin/audit-logs/verify` checks the full chain and signed `audit_checkpoints`.

## Deployment checklist

1. Set `NODE_ENV=production`, `COOKIE_SECURE=true`, explicit `CORS_ORIGINS`, and `TLS_MIN_VERSION=TLSv1.3` (if all clients support TLS 1.3).
2. Enable TOTP 2FA on admin accounts and store backup codes offline.
3. Terminate HTTPS for the HTTP API (`TRUST_PROXY=true` only behind a trusted reverse proxy), and expose port `8443` directly with TLS 1.3 so client SPKI pinning works end-to-end.
4. Schedule encrypted backups via `node scripts/backup-db.mjs` and test them with `node scripts/restore-db.mjs --verify-only`.
5. Run containers as non-root `node` with `read_only: true` and `no-new-privileges:true` (see `Dockerfile` and `docker-compose.yml`).
