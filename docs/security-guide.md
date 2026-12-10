# Secure License System v2.0 — Security & Hardening Guide

Secure License System v2.0 was engineered from the ground up with a **server-side protection first** posture. Client binaries are treated as untrusted environments: all licensing decisions, dynamic secrets, entitlements, floating seat quotas, encrypted binaries, and revocations are enforced server-side and cryptographically attested with Ed25519.

---

## 1. Cryptographic Posture

| Purpose | Algorithm / Standard | Notes |
|---|---|---|
| Response, Frame, CRL, Audit Checkpoint & Offline Cert Signing | **Ed25519** (RFC 8032) via native `node:crypto` & OpenSSL 3 | Canonical `S < L` scalar check rejects malleable `S' = S + L` signatures; zero `node-forge` |
| Signing Key Discovery & Rotation | **JWKS** (RFC 7517/8037 `OKP`, RFC 7638 `kid`) | Zero-downtime `active → retiring → revoked` lifecycle; revoked keys excluded from JWKS & bump epoch |
| Ephemeral Key Agreement | **X25519** (RFC 7748) + **HKDF-SHA256** (RFC 5869) | Constant-time all-zero shared secret rejection defeats low-order Curve25519 attacks |
| Symmetric Encryption (Vault, Secrets, Wrapping, Protocol v2) | **AES-256-GCM** (96-bit CSPRNG IV, 128-bit tag, context AAD) | Per-file DEKs & Ed25519 private keys wrapped by `MASTER_KEK` HKDF subkeys |
| Password Hashing | **Argon2id** (`>= 19 MiB`, `t=2`, `p=1`) | Plaintext sent strictly over TLS (never pre-hashed); dummy hash check on unknown users defeats timing enumeration |
| Key / Token Hashing at Rest | **HMAC-SHA256** (`KEY_PEPPER`, `TOKEN_PEPPER`) | License keys, lease tokens, portal tokens, download tickets, and API keys are never stored in plaintext |
| Admin 2FA | **TOTP** (RFC 6238) + hashed single-use backup codes | TOTP secrets AES-256-GCM encrypted at rest; session regenerated upon 2FA verification |

---

## 2. Production Secret Management

In `NODE_ENV=production`, the server **fails closed at startup** unless `MASTER_KEK`, `KEY_PEPPER`, and `TOKEN_PEPPER` are all set to unique, high-entropy 64-character hexadecimal strings (32 CSPRNG bytes each) containing zero placeholder words (`default`, `secret`, `password`, `change-in-production`, `your-`, `123456`, etc.).

- **Never commit `.env`, `.dev-secrets.json`, `certificates/*.key`, `*.db`, or `*.slsbk` files.**
- Rotate `TLS_CERT_PATH` / `TLS_KEY_PATH` cleanly before expiration and distribute updated SPKI SHA-256 pins (`--pin-spki` / `pinSpkiSha256`) alongside backup pins before cutover.
- Rotate Ed25519 signing keys periodically via `POST /api/v1/admin/signing-keys/rotate` (clients auto-refresh `/.well-known/jwks.json` on new `kid`). On suspected key compromise, call `POST /api/v1/admin/signing-keys/:kid/revoke` to bump the system epoch and disconnect live TLS clients immediately.

---

## 3. Server-Side Protection Controls

### Anti-Enumeration (`STANDARD` vs `STRICT`)
Each product supports `enumeration_protection = 'STRICT'`, which collapses existence/status validation codes (`KEY_FORMAT_INVALID`, `NOT_FOUND`, `PRODUCT_SCOPE_MISMATCH`, `BLACKLISTED`, `BANNED`, `REVOKED`, `SUSPENDED`, `FROZEN`, `EXPIRED`, `CONDITION_MISMATCH`) into a uniform signed `HTTP 404` (`code: "INVALID_LICENSE"`) externally while preserving exact granular codes in `validation_logs`.

### Anti-Replay & Clock Rollback Protection
- Clients send CSPRNG `X-Request-Nonce` + `X-Request-Timestamp` (or use 2-step `POST /api/v1/client/challenge`).
- Server rejects out-of-window timestamps (`400 CLOCK_SKEW` with signed `serverTime`) and duplicate nonces (`409 REPLAY_DETECTED`).
- Both C++17 (`ClockGuard`) and Node (`ClockGuard` + `FileClockStateStore`) SDKs enforce monotonic server timestamps AND local `CLOCK_MONOTONIC` / `process.hrtime.bigint()` progression backed by mode-`0600` HMAC-authenticated watermark files.

### Atomic Floating Seats & Hardware Protection
- Seat checkout runs under SQLite `BEGIN IMMEDIATE` (or SQL `FOR UPDATE`), eliminating TOCTOU race conditions under high-concurrency bursts.
- Multi-component HWID (`cpu_id`, `motherboard`, `disk`, `os_machine_id`, `mac`) supports `EXACT`, `FUZZY_MOST`, `FUZZY_TWO`, `LOOSE`, and `WEIGHTED_SCORE` matching plus `UNIQUE_PER_POLICY` anti-trial-abuse (`TRIAL_ALREADY_USED`), hardware resource caps (`max_cores`, `max_memory_bytes`, `max_disk_bytes`), and `block_vms` enforcement.
- Forbidden placeholder HWIDs (`placeholder_hwid`, `admin_hwid_placeholder`, `default_hwid`, `00000000`, `ffffffff`, `unknown`, `none`, `null`) are rejected server-side.

### Instant Revocation, Blacklists & Anomaly Detection
- Multi-dimensional blacklists match across `ip`, `cidr`, `asn`, `hwid`, `component_hash`, `user_id`, `email_hash`, `key_prefix`, and `username` (global or per-product, optional TTL).
- Anomaly engine monitors `IP_HOPPING`, `KEY_SHARING_SUSPECTED`, `BRUTE_FORCE_BURST`, `REPLAY_SPIKE`, and `GEO_ASN_JUMP` with configurable actions (`LOG_ONLY`, `FLAG_ALERT`, `AUTO_SUSPEND`, `AUTO_BAN`).
- Any revocation, ban, kick, or kill-switch emits on `RevocationBus`, synchronously evicting `HotCache` and pushing signed `SESSION_REVOKED` frames to live TLS 1.3 clients in `< 50 ms`.

### SSRF-Hardened Standard Webhooks
- Enforces HTTPS, rejects URL credentials, normalizes IPv4/IPv6/hex/octal/IPv4-mapped-IPv6 literals, resolves DNS once and pins the validated IP directly to the outbound socket, blocks RFC 1918 / loopback / link-local / CGNAT / cloud metadata (`169.254.169.254`), disables HTTP 3xx redirects (`redirect: 'error'`), and caps response bodies at `64 KiB` with a `5s` timeout.
- Outbound events follow the **Standard Webhooks** signing spec (`whsec_<b64>`, `webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<b64>`) with dual-secret rotation.

### Tamper-Evident Hash-Chained Audit Log
- Every security mutation writes an append-only row to `audit_logs` with monotonic `sequence`, RFC 8785 canonical JSON, and `entry_hash = SHA256(... || prev_hash)`.
- SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers (`RAISE(ABORT, ...)`) block in-place modification.
- Periodic Ed25519-signed `audit_checkpoints` and `GET /api/v1/admin/audit-logs/verify` detect any tampering down to the exact `first_broken_sequence`.

---

## 4. Operational Hardening Checklist

1. Set `NODE_ENV=production`, `COOKIE_SECURE=true`, `TLS_MIN_VERSION=TLSv1.3` (when all clients support TLS 1.3), and an explicit `CORS_ORIGINS` allowlist.
2. Enable TOTP 2FA on all `super_admin` and `admin` accounts and store hashed backup codes offline.
3. Run behind TLS termination for HTTP (`TRUST_PROXY=true` only when strictly behind a trusted reverse proxy) and direct TLS 1.3 for port `8443` so client SPKI pinning works end-to-end.
4. Schedule automated encrypted SQLite WAL backups via `node scripts/backup-db.mjs` and test restoration regularly via `node scripts/restore-db.mjs --verify-only`.
5. Run the container as non-root `USER node` with `read_only: true`, `no-new-privileges:true`, and zero secrets baked into images (as configured in `Dockerfile` and `docker-compose.yml`).
