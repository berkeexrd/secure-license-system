# E2E Testing Infrastructure & Specification (`TEST_INFRA.md`)

> Authoritative specification for the opaque-box, requirement-driven 4-tier End-to-End testing suite of `secure-license-system`.
> Derived strictly from `.agents/teamwork/ORIGINAL_REQUEST.md` and `PROJECT.md` (Interface Contracts & 20-Feature Inventory).

- **Owner**: `sub_orch_e2e` (E2E Testing Track)
- **Last Updated**: `2026-12-09T10:33:00Z`
- **Target System**: `/home/antigravity/berkeexrd/secure-license-system`
- **Suite Root**: `tests/e2e/`
- **Primary Runner**: `node tests/e2e/run.mjs [--tier 1|2|3|4|all] [--filter <regex>] [--self-check] [--list] [--json]`

---

## 1. Test Philosophy

1. **Strictly Opaque-Box & Requirement-Driven**:
   - Every test case is derived solely from `ORIGINAL_REQUEST.md` and `PROJECT.md § Feature Inventory` + `§ Interface Contracts`.
   - Test files **MUST NEVER** import internal modules from `packages/core/src`, `server/src`, `admin-panel/src`, or `client/src`.
   - The system under test (SUT) is exercised exclusively across its external public boundaries:
     - HTTP REST APIs (`/api/v1/client/*`, `/api/v1/licenses/*`, `/api/v1/portal/*`, `/api/v1/admin/*`, `/.well-known/jwks.json`, `/api/v1/products/:id/crl`, `/health`, `/ready`, `/metrics`)
     - Authenticated Admin Realtime SSE stream (`/api/v1/admin/realtime/stream`)
     - TLS 1.3 Framed Binary-Prefix Socket Server (Protocol v2)
     - Native Cross-Platform C++17 CLI binary (`client/build/license_cli`)
     - Public Node/TypeScript SDK surface (`sdk/node/dist/index.js`)
     - 21st.dev Admin Console Web UI via headless Chromium Playwright (`1440×900`, `1280×720`, `768×1024`, `390×844`)
     - CLI scripts, filesystem side effects, exit codes, and SQLite DB verification (read/tamper checks on the isolated ephemeral test DB)
2. **Zero External npm Dependencies**:
   - All JS E2E runner, library helpers, and Tiers 1–4 test files use **Node.js v22 built-in modules ONLY** (`node:test`, `node:assert/strict`, `node:crypto`, `node:tls`, `node:http`, `node:net`, `node:fs`, `node:fs/promises`, `node:path`, `node:os`, `node:child_process`, `node:util`, `node:stream`, global `fetch` & `FormData`).
   - Browser/UI E2E tests use **Python 3.12 + pre-installed Playwright 1.65.2** (`/opt/pyenv/shims/python3` with cached Chromium in `/opt/ms-playwright/`), orchestrated transparently by Node test files so `node tests/e2e/run.mjs` executes everything through one unified runner.
3. **Cryptographic Authenticity Verified on Every Client Response**:
   - Every client/license validation response (both valid AND error outcomes!) is verified end-to-end against `GET /.well-known/jwks.json`: raw wire bytes hashed for `Digest: sha-256=...`, `X-Response-Nonce` constant-time echoed match, `X-Server-Time` freshness, RFC 7638 `kid` thumbprint, canonical signing string reconstruction, and RFC 8032 Ed25519 signature verification via `node:crypto`.
4. **Zero Cheating, Zero Flakiness, Zero Tautologies**:
   - Zero `test.skip`, `todo`, empty assertions, `assert.ok(true)`, or silent `catch` blocks.
   - Deterministic HTTP status codes, exact validation `code` strings, exact cryptographic verifications, and isolated per-test fixtures (unique product slugs, users, policies, keys) so every test is order-independent and filterable with `--filter`.
   - Every test server instance uses dynamically assigned ephemeral free ports (`HTTP_PORT`, `TLS_PORT`, `WEBHOOK_TEST_ALLOW_PORT`), fresh `mktemp` storage (`DB_PATH`, `VAULT_DIR`, ephemeral SAN TLS certs, CSPRNG `MASTER_KEK`/`KEY_PEPPER`/`TOKEN_PEPPER`), and guaranteed teardown on exit/signal.

---

## 2. Feature Inventory (F1–F20 Coverage Matrix)

> Complete 1-to-1 coverage of all `N = 20` features from `PROJECT.md § Feature Inventory`. Every feature has `6` Tier 1 happy-path tests (`>= 5` minimum) and `6` Tier 2 boundary/negative/security-rejection tests (`>= 5` minimum), plus cross-feature interactions in Tier 3 and full end-to-end workloads in Tier 4.

| ID | Feature | Tier 1 (Happy Path — 6 tests/feat) | Tier 2 (Boundary/Security/Negative — 6 tests/feat) | Tier 3 Pairs | Tier 4 Scenarios |
|---|---|---|---|---|---|
| **F1** | Multi-Product Isolation, Kill-Switch & Version/Binary Gate | Product CRUD, unique slug/prefix, SemVer min/latest passing, allowed binary SHA-256 whitelist match, `STANDARD` mode codes, `STRICT` mode valid pass | Cross-product key → `PRODUCT_SCOPE_MISMATCH`/`NOT_FOUND`, kill-switch → `503 KILL_SWITCH_ACTIVE`, SemVer `< min_client_version` → `426 VERSION_OUTDATED`, `blocked_versions` → `426`, wrong `binarySha256` → `403 CHECKSUM_MISMATCH`, `STRICT` collapses revoked/expired/invalid/missing → `404 INVALID_LICENSE` | T3-04, T3-07, T3-19, T3-26 | T4-01, T4-05 |
| **F2** | Policies, Licensing Models & Expiration Basis | Policy CRUD across models (`PERPETUAL`, `SUBSCRIPTION`, `TRIAL`, `FLOATING`, `NODE_LOCKED`, `METERED`), `FROM_CREATION`, `FROM_FIRST_VALIDATION`, `FROM_FIRST_ACTIVATION`, `FROM_FIRST_DOWNLOAD`/`FROM_FIRST_USE`, per-license overrides (`max_machines_override`, `max_uses_override`, `protected`) | Invalid model/duration rejection (`400`), `FROM_FIRST_ACTIVATION` stays inactive/unexpired before activation then locks synchronously on 1st activate, expired past `grace_period_seconds` → `403 EXPIRED`, validation inside grace window succeeds, deleting policy with active licenses handled cleanly, negative/zero limit bounds rejected | T3-02, T3-03, T3-12, T3-22 | T4-01, T4-02, T4-10 |
| **F3** | Crockford Base32 License Keys & Lifecycle | Key generation format `<PREFIX>-XXXXX-...-CC` & Crockford alphabet, case/hyphen/`i/l→1`/`o→0` normalization, bulk gen (≤1000) CSV/JSON export, `suspend`→`reinstate`, `freeze`→`unfreeze` (preserves remaining time), `extend`/`transfer`/`rotate` + `license_history` | Typo / bad check-digit → `400 KEY_FORMAT_INVALID` pre-DB, `revoke` irreversible (`reinstate` → `409`), `ban`→`403 BANNED` & `unban` restores, `frozen` → `403 FROZEN`, bulk `count > 1000` rejected (`400`), DB never stores plaintext key (only HMAC hash + prefix/last4) | T3-04, T3-07, T3-13, T3-23 | T4-01, T4-05 |
| **F4** | Ed25519 Signed Responses & JWKS Rotation | `GET /.well-known/jwks.json` RFC 7517/8037 OKP + RFC 7638 `kid`, canonical `X-License-Signature` + `Digest` on valid response, Ed25519 signature ALSO on invalid response, RFC 9421 `Accept-Signature` → `Signature-Input`/`Signature`, zero-downtime key rotation (`active`+`retiring` overlap), raw-byte Digest verification | Tampered response body fails Digest, tampered signature fails Ed25519 verify, non-canonical Ed25519 scalar `S + L` rejected (CVE-2026-33895), wrong/compromised `kid` revoked immediately & removed from JWKS + epoch bump, algorithm confusion (`algorithm="none"`/`hs256`) rejected by verifier, private key encrypted at rest (`private_key_enc` never exposed via API) | T3-07, T3-14, T3-20 | T4-03, T4-04, T4-05, T4-11 |
| **F5** | Challenge-Response Anti-Replay & Clock-Skew | Fresh CSPRNG nonce + current timestamp accepted & echoed in `X-Response-Nonce`, `POST /api/v1/client/challenge` issues 30s single-use server-signed nonce, challenge nonce accepted on `activate`, header (`X-Request-Nonce`/`X-Request-Timestamp`) vs body transport both accepted, valid request inside skew boundary (`±290s`), TLS `SERVER_HELLO` nonce + monotonic `seq` | Duplicate request nonce → `409 REPLAY_DETECTED`, timestamp `> +CLOCK_SKEW_MS` → `400 CLOCK_SKEW` (with signed `serverTime`), timestamp `< -CLOCK_SKEW_MS` → `400 CLOCK_SKEW`, reusing 2-step `/challenge` nonce → `409 REPLAY_DETECTED`, expired `/challenge` nonce rejected, malformed/short nonce (`<16B`) or non-numeric timestamp → `400 MALFORMED_REQUEST` | T3-08, T3-15, T3-24 | T4-03, T4-05, T4-07 |
| **F6** | Dual Validation Pipeline (Public Client vs Server RPC) | Public `/api/v1/client/validate` ordered pass (`200 VALID`), Server RPC `/api/v1/licenses/validate` with Bearer `slsk_...` (`licenses:verify`), Server RPC activate/heartbeat/deactivate, activation `conditions` (enforced match) + `meta` (informational), end-user `register` + `login`, user `upgrade` license key | Server RPC returns HTTP `200` + `valid:false` + exact `code` on expired/revoked/missing, Server RPC rejects missing/wrong-scope API key (`401`/`403`), activation `conditions` mismatch → `403 CONDITION_MISMATCH`, failed validation NEVER deducts quota or seat, short-circuit precedence (`CLOCK_SKEW` before `NOT_FOUND`; `KILL_SWITCH` before `REVOKED`), `MALFORMED_REQUEST` (`400`) on invalid JSON/missing fields | T3-01, T3-06, T3-12, T3-19 | T4-01, T4-05, T4-07 |
| **F7** | Multi-Component HWID, Fuzzy Matching & Anti-Trial-Abuse | Multi-component activation (`cpu_id`, `motherboard`, `disk`, `os_machine_id`, `mac`), `FUZZY_MOST` survives 1/5 component swap + logs `drift_detected`, `FUZZY_TWO` / `LOOSE` / `WEIGHTED_SCORE` matches, hardware quotas within limits (`cores`, `memoryBytes`, `diskBytes`), bounded HWID reset within quota, admin HWID reset override with mandatory audit reason | `EXACT` rejects 1/5 component swap → `403 FINGERPRINT_MISMATCH`, missing fingerprint on HWID policy → `400 FINGERPRINT_SCOPE_REQUIRED`, `UNIQUE_PER_POLICY` blocks 2nd trial key on same hardware (even after OS reinstall) → `403 TRIAL_ALREADY_USED`, `block_vms:true` + `isVm:true` → `403 VM_NOT_ALLOWED`, exceeding `max_cores`/`max_memory_bytes`/`max_disk_bytes` → `409 TOO_MANY_CORES`/`TOO_MUCH_MEMORY`/`TOO_MUCH_DISK`, HWID reset within cooldown or exhausted quota → `429 HWID_RESET_COOLDOWN` | T3-02, T3-10, T3-16, T3-25 | T4-09, T4-10 |
| **F8** | Atomic Floating Seat Leases, Heartbeats & Borrowing | Floating activate issues opaque `leaseToken`, `PER_MACHINE` idempotent same-machine re-activation (1 seat), `PER_INSTANCE` distinct `instanceId` seats, `POST /api/v1/client/heartbeat` renews/rotates lease, `POST /api/v1/client/borrow` issues signed borrow `.lic` + holds seat, `POST /api/v1/client/leases/release` frees seat early | Exceeding `max_machines` (`NO_OVERAGE`) → `409 TOO_MANY_MACHINES`, `PER_INSTANCE` exceeding `max_processes` → `409 TOO_MANY_PROCESSES`, expired lease reaped (`DEACTIVATE_DEAD` frees seat; `KEEP_DEAD` returns `403 HEARTBEAT_DEAD`), `NO_REVIVE` refuses heartbeat after dead vs `1_MINUTE_REVIVE` revives inside window, borrow disabled or exceeding `max_borrow_seconds` rejected (`403`/`400`), forged/revoked `leaseToken` rejected (`401`/`403`) | T3-03, T3-04, T3-11, T3-22 | T4-02, T4-04 |
| **F9** | Metered Usage Quotas & Feature Entitlements | Entitlement CRUD & attach to policy, per-license entitlement override with independent `expires_at` and `max_uses`, `validate` with `entitlements[]` granted, atomic `incrementUsage` updates `uses`/`remaining`, per-feature `featureUsage` metering, admin `usage` increment/decrement/reset | Missing entitlement → `403 ENTITLEMENT_MISSING`, expired per-feature entitlement → `403 ENTITLEMENT_MISSING`, `incrementUsage` overflow (`remaining < delta`) → `400 QUOTA_EXCEEDED` with **0 deducted**, failed validation (e.g. `SUSPENDED`) with `incrementUsage` deducts **0**, negative/invalid usage delta rejected (`400`), feature consumption cap overflow → `400 QUOTA_EXCEEDED` with 0 deducted | T3-05, T3-06, T3-12, T3-27 | T4-01, T4-14 |
| **F10** | Server-Side Dynamic Runtime Variables & Secrets | Product/policy/license/user scoped variables CRUD & precedence resolution, `is_secret:true` encrypted at rest & masked in admin list, explicit audited `POST /variables/:id/reveal`, `POST /api/v1/client/variables` returns Ed25519-signed map for active lease, selective `keys[]` filter, X25519+HKDF ephemeral AES-256-GCM wrapped variables when `clientX25519Pub` supplied | Unauthenticated/missing `leaseToken` → `401`/`403`, revoked/expired lease cannot read variables, missing `required_entitlement` hides/rejects gated variable, cross-product variable isolation (cannot leak other product's vars), non-admin/insufficient RBAC role cannot reveal secret variable, DB row stores ciphertext (`var_value_enc` does NOT contain plaintext secret) | T3-05, T3-08, T3-18 | T4-01, T4-03 |
| **F11** | Encrypted File Vault & Streaming Delivery | Admin multipart upload (AES-256-GCM encrypted at rest, UUID disk name, SHA-256 recorded), client lists authorized artifacts (`POST /api/v1/client/files`), single-use 30s download ticket (`POST /files/:fileid/ticket`), streaming decrypted download (`GET /download?ticket=...`) matching SHA-256 + `X-Content-SHA256`, HTTP `Range` partial byte request (`206 Partial Content`), soft-delete permits re-uploading same `fileid` + `download_logs` recorded cleanly | Path traversal filename (`../../etc/passwd`) neutralized/rejected, disallowed extension or magic-byte spoofing rejected + orphan file cleaned from `VAULT_DIR`, reusing single-use download ticket rejected (`401`/`403`/`404`), missing `required_entitlement` or unauthorized role rejected (`403`), `GET /admin/files?sort=id;DROP TABLE` SQLi rejected (`400`), `GET /admin/files/:id` & `/downloads` NEVER expose `dek_wrapped`, `storage_name`, or raw ticket token & on-disk file is ciphertext | T3-05, T3-11, T3-17, T3-27 | T4-03, T4-06, T4-14 |
| **F12** | Offline `.lic` Certificates, Air-Gapped `.req` & CRL | Admin exports `aes-256-gcm+ed25519` license `.lic` & decrypts via HKDF-SHA256 + verifies Ed25519 sig, `base64+ed25519` plaintext-signed `.lic`, machine-bound `.lic` (`canonical_key:fingerprint` HKDF), air-gapped `.req` → `POST /api/v1/client/offline/activate` consumable `.lic`, offline `license_refresh.lic` with monotonic `refresh_seq`, signed `GET /api/v1/products/:id/crl` | Wrong machine fingerprint fails AES-256-GCM auth tag on machine `.lic`, domain-separation prevents substituting `license/` sig as `machine/` cert, tampered `.lic` payload fails Ed25519 verification, policy `allow_offline:false` rejects `.req`/`.lic` (`403`), revoked license appears in signed CRL with bumped `epoch`, malformed `.req` payload rejected (`400`) | T3-04, T3-09, T3-14, T3-20 | T4-04, T4-07, T4-09 |
| **F13** | Instant Revocation Bus, Blacklists, Rate Limits & Anomalies | Synchronous LRU cache eviction (validate → revoke → immediate next validate returns `REVOKED`), multi-dimensional blacklists (`ip`, `cidr`, `hwid`, `component_hash`, `key_prefix`, `username`), global vs product-scoped blacklist + TTL expiry, sliding-window rate limit (`429 RATE_LIMITED` + `Retry-After`), anomaly alert creation (`IP_HOPPING`/`KEY_SHARING_SUSPECTED`/`BRUTE_FORCE_BURST`) + admin resolve, `AUTO_SUSPEND` anomaly action | Blacklisted IP/CIDR/HWID/component/key-prefix returns `403 BLACKLISTED`, expired TTL blacklist entry no longer blocks, product-A blacklist does NOT block product-B, rate-limit hit does NOT consume license usage quota, banning user immediately kills active sessions via `RevocationBus`, anomaly alert resolves with audit trail and cannot be forged by non-admin | T3-04, T3-07, T3-10, T3-26 | T4-03, T4-05, T4-10 |
| **F14** | TLS 1.3 Framed Socket Server (Protocol v2) | TLS 1.3 handshake + `SERVER_HELLO` Ed25519 verification, `AUTH_REQUEST` (key & user+password) + X25519+HKDF session key derivation, `HEARTBEAT` → `HEARTBEAT_RESPONSE`, `GET_VARIABLE` → `VARIABLE_RESPONSE`, `DOWNLOAD_REQUEST` → `DOWNLOAD_META` + AES-256-GCM `DOWNLOAD_CHUNK`s (AAD verified) + signed `DOWNLOAD_COMPLETE` SHA-256 match, `DEACTIVATE` & `LOGOUT` clean teardown | Oversized control frame (`>65,536 B`) disconnects/rejects, split-packet & coalesced-packet TCP framing handled cleanly, non-monotonic `seq` (duplicate/backward) rejected, stale timestamp or replayed nonce frame rejected, malicious `chunk_size=0`, `-1`, or `99999999` clamped to `[4096, 262144]` (no OOM/infinite loop), live admin ban/kick pushes signed `SESSION_REVOKED` frame & closes socket `<200ms` | T3-04, T3-08, T3-15, T3-21 | T4-03 |
| **F15** | Admin Auth, RBAC, TOTP 2FA, Scoped API Keys & Web Security | Admin login (`HttpOnly; SameSite=Strict` cookie + `csrfToken`), `GET /auth/session` + `POST /auth/logout` revoking DB session, TOTP 2FA setup/enable/login-verify/backup-code/disable, RBAC enforcement across `super_admin`/`admin`/`support`/`auditor`/`reseller`/`user`, scoped API key (`slsk_...`) create/use/rotate/revoke + IP/product scope, Helmet security headers + explicit CORS allowlist | Unknown user vs non-admin vs wrong password returns uniform `401` (zero role/lockout enumeration!), atomic SQL login lockout after threshold, missing/bad `X-CSRF-Token` on cookie-auth mutation → `403`, evil `Origin` NOT reflected with `Access-Control-Allow-Credentials`, `change-password` enforces strong password policy + revokes all other sessions, `auditor`/`support` denied destructive mutations (`403`) & expired/revoked API key → `401` | T3-01, T3-13, T3-18, T3-24, T3-28 | T4-05, T4-08 |
| **F16** | Standard Webhooks, Proxy Webhooks & SSRF Hardening | Outbound webhook CRUD + `whsec_` secret, event delivery with Standard Webhooks headers (`webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<b64>`) verified via HMAC-SHA256, zero-downtime `rotate-secret` emits dual `v1,<new> v1,<old>` signatures, `POST /webhooks/:id/test` + `deliveries` log + `replay`, `client_proxy` webhook hides upstream secret header server-side, retry/backoff status tracking on 500 receiver | SSRF rejects `http://127.0.0.1` (when `WEBHOOK_TEST_ALLOW_PORT` unset), rejects AWS IMDS `https://169.254.169.254`, rejects IPv4-mapped IPv6 `https://[::ffff:127.0.0.1]`, rejects hex/octal/private RFC1918 (`0x7f000001`, `10.0.0.1`, `192.168.1.1`) & URL embedded credentials (`https://user:pass@example.com`), `302` redirect to loopback treated as failure (`redirect: 'error'`), `client_proxy` rejects invalid/revoked `leaseToken` (`401`/`403`) | T3-06, T3-14, T3-21, T3-29 | T4-05, T4-13 |
| **F17** | Hash-Chained Audit Log, Analytics, SSE & Portal API | Audit log appends monotonic `sequence` + `prev_hash`/`entry_hash` across admin/client/socket actions, `GET /audit-logs/verify` passes + `POST /checkpoint` Ed25519 signed + JSONL `/export`, dashboard `/overview` + `/charts/:type?range=24h\|7d\|30d` + `/system-status`, authenticated SSE `/realtime/stream` receives live events, `system_settings` CRUD + encrypted `/backup`, Customer Portal `/portal/session` + `/license` + `/machines/:id/deactivate` + `/offline-cert` | SQL immutability trigger blocks direct `UPDATE`/`DELETE` on `audit_logs`, tampering chain (with trigger dropped on isolated DB) pinpoints exact `first_broken_sequence` in `/verify`, `system_settings` rejects secret key names (`master_kek`, `token_secret`, `key_pepper`), `/system-status` never leaks secrets or internal host paths, portal `/machines/:id/deactivate` rejects when `protected:true` (`403`), `/metrics` rejects unauthenticated caller (`401`/`403`) & `/ready` returns `503` if DB unreachable | T3-01, T3-09, T3-13, T3-23, T3-30 | T4-01, T4-05, T4-09, T4-12 |
| **F18** | High-Performance Hot Path (`<10ms` p95) | `GET /health` responds `<20ms` (`200`), cached `POST /client/validate` sustains `p95 < 10 ms` (target), response includes `X-Response-Time`, gzip/brotli compression activates for large responses (`>1024B`) and skips tiny payloads, SQLite DB runs in `WAL` mode (`PRAGMA journal_mode=wal`), concurrent reads + async telemetry writes stay non-blocking | Revoking cached license invalidates LRU synchronously (next validate immediately fails — zero stale cache window), bounded pagination rejects `limit > 100` (clamped or `400`), oversized JSON body (`>64 KiB` on hot path) rejected (`413`), upload exceeding `MAX_UPLOAD_BYTES` rejected cleanly without crash/OOM, large multi-MB streaming transfer keeps memory bounded, malformed `Accept-Encoding` handled safely | T3-07, T3-17, T3-26 | T4-02, T4-06 |
| **F19** | 21st.dev Obsidian Monochrome Admin Console UI | Playwright Chromium renders `/login` & logs in via `HttpOnly` cookie, App Shell Collapsible Sidebar + `Cmd+B` + `⌘K` Command Palette, Overview Bento Grid + "View as Table" chart toggle + live SSE feed, Licenses Vault generate/copy/revoke + Slide-Over Drawer + 5 WCAG-AA status pills (icon+text), Live API & Web Crypto Ed25519 Signature Playground (`VALID ✓`), Dark/Light + TR/EN toggles & responsive viewports (`1440×900`, `1280×720`, `768×1024`, `390×844`) | Zero `localStorage`/`sessionStorage` auth tokens after login, zero browser console errors / uncaught page errors / failed 5xx network requests, invalid login displays uniform `"Invalid credentials"` without leaking user existence, SPA catch-all NEVER swallows unknown `/api/v1/does-not-exist` (returns JSON `404`), desktop docked sidebar does NOT trap keyboard focus & mobile `390×844` swaps to Sheet with zero horizontal overflow, Live Playground tamper toggle detects altered signature (`TAMPERED ✗`) | T3-18, T3-28, T3-30 | T4-11 |
| **F20** | C++17 SDK/CLI, Node/TS SDK, Hygiene, Docker, CI & Docs | `license_cli --version` & `license_cli hwid --json` succeed deterministically, `license_cli verify-cert` verifies real server-issued `.lic`, `license_cli auth` connects over TLS 1.3 w/ `--pin-spki` + Ed25519 + `--get-var` + `--download`, `sdk/node` public API (`validate`, `activate`, `heartbeat`, `verifyOfflineCert`), `scripts/generate-certs.mjs` generates valid SAN cert + `spkiSha256`, `.gitignore`/scripts/`Dockerfile`/`docker-compose.yml`/`.github/workflows/ci.yml` hygiene checks | `license_cli auth` rejects wrong `--pin-spki` with non-zero exit code, `license_cli auth` rejects wrong `--pubkey` (Ed25519 mismatch), `license_cli verify-cert` rejects tampered `.lic` or wrong `--hwid`, `license_cli auth` exits cleanly with revocation status on live `SESSION_REVOKED`, `sdk/node` rejects tampered signature / clock rollback, `NODE_ENV=production` refuses boot without strong 32-byte secrets or with placeholder strings | T3-08, T3-09, T3-15, T3-25 | T4-03, T4-04, T4-07, T4-12 |

---

## 3. Test Architecture

### 3.1 Directory Layout (`tests/e2e/`)

```text
tests/e2e/
├── run.mjs                          # Unified CLI orchestrator (--tier, --filter, --self-check, --list, --json)
├── self-check.mjs                   # Syntax check (Node+Python), import verification, contract lint, harness unit self-tests
├── lib/
│   ├── env.mjs                      # Reads shared booted server config from E2E_ENV_FILE; unique fixture slug generator
│   ├── server.mjs                   # Ephemeral free ports, temp dir, SAN cert gen, seed, server spawn/wait-ready/teardown, spawnIsolatedServer()
│   ├── crypto.mjs                   # Ed25519 HTTP response verifier (raw bytes + Digest + canonical string + RFC 9421 + JWKS + RFC 7638 kid + S+L non-canonical mutator), Crockford Base32 helper, TOTP RFC 6238 generator, offline .lic PEM verifier/decryptor, Standard Webhooks HMAC-SHA256 verifier
│   ├── http.mjs                     # Cookie jar + CSRF admin client, signed client/RPC/portal HTTP helpers, multipart file upload helper, SSE stream reader
│   ├── tls-client.mjs               # TLS 1.3 Protocol v2 framed socket client (uint32be framing, split/coalesce injection, SERVER_HELLO Ed25519 verify, X25519+HKDF session key, AES-256-GCM chunk decrypt + SHA-256 verify)
│   ├── webhook-receiver.mjs         # Ephemeral loopback HTTP receiver for Standard Webhooks delivery, rotation, replay, 500 retry, and 302 redirect tests
│   ├── cli-runner.mjs               # Executes client/build/license_cli, node scripts/*, and Python Playwright scripts cleanly with timeouts & structured output
│   └── playwright_helper.py         # Shared Python 3.12 + Playwright 1.65.2 browser session, console/network error collector, storage auditor, viewport helper
├── tier1/                           # 120 Feature Coverage tests (10 files × 12 tests = 6 tests/feature × F1–F20)
│   ├── f01_f02_products_policies.test.mjs
│   ├── f03_f04_keys_signing.test.mjs
│   ├── f05_f06_replay_validation.test.mjs
│   ├── f07_f08_hwid_floating.test.mjs
│   ├── f09_f10_quotas_variables.test.mjs
│   ├── f11_f12_vault_offline.test.mjs
│   ├── f13_f14_revocation_tls.test.mjs
│   ├── f15_f16_admin_webhooks.test.mjs
│   ├── f17_f18_audit_portal_perf.test.mjs
│   ├── f19_f20_ui_sdks_ops.test.mjs
│   └── f19_ui_tier1.py
├── tier2/                           # 120 Boundary, Corner-Case & Security-Rejection tests (10 files × 12 tests = 6 tests/feature × F1–F20)
│   ├── f01_f02_products_policies.test.mjs
│   ├── f03_f04_keys_signing.test.mjs
│   ├── f05_f06_replay_validation.test.mjs
│   ├── f07_f08_hwid_floating.test.mjs
│   ├── f09_f10_quotas_variables.test.mjs
│   ├── f11_f12_vault_offline.test.mjs
│   ├── f13_f14_revocation_tls.test.mjs
│   ├── f15_f16_admin_webhooks.test.mjs
│   ├── f17_f18_audit_portal_perf.test.mjs
│   ├── f19_f20_ui_sdks_ops.test.mjs
│   └── f19_ui_tier2.py
├── tier3/                           # 30 Cross-Feature Pairwise Combination tests (5 files × 6 tests + Playwright UI driver)
│   ├── auth_rbac_audit_portal.test.mjs
│   ├── hwid_floating_revocation.test.mjs
│   ├── vault_entitlements_variables.test.mjs
│   ├── crypto_tls_offline_sdk.test.mjs
│   ├── webhooks_ssrf_strict_ui.test.mjs
│   └── f19_ui_tier3.py
└── tier4/                           # 14 Real-World End-to-End Application Scenarios
    ├── s01_saas_onboarding_lifecycle.test.mjs
    ├── s02_floating_toctou_reaper.test.mjs
    ├── s03_cpp_cli_tls_live_kick.test.mjs
    ├── s04_airgapped_offline_flow.test.mjs
    ├── s05_security_attack_battery.test.mjs
    ├── s06_perf_latency_streaming.test.mjs
    ├── s07_node_sdk_integration.test.mjs
    ├── s08_admin_rbac_2fa_apikeys.test.mjs
    ├── s09_customer_portal_flow.test.mjs
    ├── s10_fuzzy_hwid_trial_anomaly.test.mjs
    ├── s11_admin_ui_playwright.test.mjs
    ├── s11_admin_ui_workflow.py
    ├── s12_prod_boot_health_backup.test.mjs
    ├── s13_webhook_rotation_proxy_ssrf.test.mjs
    └── s14_vault_versions_range_audit.test.mjs
```

### 3.2 Runner Lifecycle (`node tests/e2e/run.mjs`)

1. **Arguments**:
   - `--tier 1|2|3|4|all` (default: `all`)
   - `--filter <regex>` (matches test names/IDs)
   - `--self-check` (runs static syntax checks, import checks, anti-cheat/threshold lint, and harness unit self-tests — requires NO built server!)
   - `--list` (lists discovered tier files and exact test counts)
   - `--json` (outputs machine-readable JSON summary at end)
   - `--timeout-ms <ms>` (per-test timeout, default `120000`)
2. **Live Execution Mode**:
   - Verifies built artifacts exist (`packages/core/dist/db/seed.js`, `server/dist/index.js`) with clear actionable diagnostic if not built yet.
   - Allocates 3 free ephemeral localhost ports (`httpPort`, `tlsPort`, `webhookAllowPort`).
   - Creates isolated temp directory (`mkdtemp`) with `0700` permissions containing `license.db`, `vault/`, `certs/`, and `e2e-env.json` (`0600`).
   - Generates fresh SAN TLS cert (`DNS:localhost,IP:127.0.0.1,IP:::1`) via `scripts/generate-certs.mjs` (or `openssl` fallback) and computes exact `spkiSha256`.
   - Generates CSPRNG 64-hex `MASTER_KEK`, `KEY_PEPPER`, `TOKEN_PEPPER`, `METRICS_TOKEN`, and strong admin password.
   - Runs `node packages/core/dist/db/seed.js` with `SEED_DEMO_DATA=false` and known bootstrap admin credentials.
   - Spawns `node server/dist/index.js` with `NODE_ENV=test`, generous main-server rate limits (while rate-limit tests spawn isolated tight-limit servers via `spawnIsolatedServer()`), and polls `GET /ready` until `200`.
   - Runs requested tier(s) via `node --test`, collecting exact pass/fail/skip/duration stats per tier.
   - Cleanly terminates server process (`SIGTERM` → wait → `SIGKILL`) and removes temp directory on completion, error, `SIGINT`, or `SIGTERM`.

### 3.3 Standard Test ID Scheme
Every single `test(...)` call MUST begin its name with a unique deterministic ID:
- Tier 1: `T1-F<01..20>-<01..06>: <concise requirement description>`
- Tier 2: `T2-F<01..20>-<01..06>: <concise boundary/negative description>`
- Tier 3: `T3-<01..30>: <feature pair interaction description>`
- Tier 4: `T4-<01..14>: <end-to-end scenario description>`

`self-check.mjs` parses every test file to assert zero duplicate IDs, zero skipped/todo tests, zero internal-src imports, zero bare tautologies, and verified counts meeting every coverage threshold.

---

## 4. Real-World Application Scenarios (Tier 4 — 14 Scenarios)

| ID | File | End-to-End Workload |
|---|---|---|
| `T4-01` | `s01_saas_onboarding_lifecycle.test.mjs` | Complete SaaS Product Onboarding & Multi-Tier Lifecycle: Product → Policies → Entitlements → Bulk 50 keys → Activate → Scoped Variables → Heartbeat → Upgrade → Revoke → Full Audit Chain Verify |
| `T4-02` | `s02_floating_toctou_reaper.test.mjs` | 50-Parallel Floating Seat TOCTOU Stress (50 distinct HWIDs on `max_machines=1` → strictly 1 `200`, 49 `409 TOO_MANY_MACHINES`) + Same-Machine Idempotency + Short-TTL Crash Reaper Recovery (`DEACTIVATE_DEAD`) |
| `T4-03` | `s03_cpp_cli_tls_live_kick.test.mjs` | Native C++17 `license_cli` ↔ TLS 1.3 Socket Server Full Session: SPKI Pinning + Ed25519 Verify + X25519/HKDF + Server Variable + Encrypted File Download (SHA-256 verified) + Instant Live Admin Ban Kick (`SESSION_REVOKED` `<200ms`) |
| `T4-04` | `s04_airgapped_offline_flow.test.mjs` | Air-Gapped Enterprise Offline Flow: `.req` → Consumable `.lic` → C++ CLI `verify-cert` → Offline Refresh `.lic` (`refresh_seq` increment) → Floating Borrow & Early Release → Signed CRL Check |
| `T4-05` | `s05_security_attack_battery.test.mjs` | Adversarial Security & Anti-Piracy Attack Battery: SQLi sort injection, Path Traversal upload/delete, SSRF multi-vector (`127.0.0.1`, `169.254.169.254`, `[::ffff:127.0.0.1]`, hex IP, `302` redirect), Nonce Replay, Clock Skew, Non-Canonical Ed25519 `S+L`, CORS+CSRF attack, Role/User Enumeration, Audit Chain Tamper Detection |
| `T4-06` | `s06_perf_latency_streaming.test.mjs` | Hot-Path Performance & Streaming Memory Benchmark: 500+ cached `POST /api/v1/client/validate` requests asserting `p95 < 10 ms` + multi-MB (25–50 MB) streaming upload & decrypted download integrity with bounded memory |
| `T4-07` | `s07_node_sdk_integration.test.mjs` | Node/TS SDK (`sdk/node/dist`) Full Integration Lifecycle: Validate, Activate, Auto-Heartbeat, Variables Fetch, Offline `.lic` Verify, Tampered Signature Rejection & Monotonic Clock Rollback Guard |
| `T4-08` | `s08_admin_rbac_2fa_apikeys.test.mjs` | Admin RBAC (`super_admin`/`admin`/`support`/`auditor`/`reseller`), TOTP 2FA Enrollment/Login/Backup-Code, Password Change Full Session Revocation & Scoped API Key Rotation/Revocation |
| `T4-09` | `s09_customer_portal_flow.test.mjs` | Customer Self-Service Portal End-to-End Flow: Portal Session → Inspect License & Devices → Self-Deactivate within Cooldown → Cooldown Rejection (`429`) → `protected: true` Enforcement (`403`) → Offline `.lic` Download |
| `T4-10` | `s10_fuzzy_hwid_trial_anomaly.test.mjs` | Multi-Component Fuzzy HWID Drift (`FUZZY_MOST` 4/5 match + `drift_detected`) + Anti-Trial-Abuse (`UNIQUE_PER_POLICY` blocking repeat trial after OS reinstall) + Velocity Anomaly Detection (`IP_HOPPING`/`KEY_SHARING`) |
| `T4-11` | `s11_admin_ui_playwright.test.mjs` | 21st.dev Admin Console Full Playwright Browser Workflow: Login, Collapsible Sidebar + `Cmd+B`, `⌘K` Command Palette, Overview Bento + "View as Table" toggle + live SSE feed, Generate/Copy/Revoke License + Slide-Over Drawer, Audit Chain Verify, Dark/Light & TR/EN toggles, Live Web Crypto Ed25519 Playground (valid + tamper), Zero `localStorage` tokens, Zero Console Errors across `1440×900`, `1280×720`, `768×1024`, `390×844` |
| `T4-12` | `s12_prod_boot_health_backup.test.mjs` | Production Fail-Closed Boot (missing/weak/placeholder secrets rejected non-zero; valid strong secrets boot), `/health`, `/ready` (`200` healthy vs `503` degraded), Metrics Auth (`METRICS_TOKEN` vs admin vs unauth), Encrypted Backup Export & Integrity Check |
| `T4-13` | `s13_webhook_rotation_proxy_ssrf.test.mjs` | Standard Webhooks Full Lifecycle: Event Delivery + HMAC Verify → Dual-Secret Rotation (`v1,<new> v1,<old>`) → Failing Receiver Retry + Manual Replay → Client Proxy Webhook (hides secret header) → Strict Server SSRF Enforcement |
| `T4-14` | `s14_vault_versions_range_audit.test.mjs` | Encrypted File Vault Full Lifecycle: Upload v1 (AES-256-GCM verified on disk) → Entitlement & Role Gating → Single-Use Ticket + HTTP `Range` Resume Download → Soft-Delete → Re-Upload Same `fileid` v2 → Clean `download_logs` Audit (Zero Token/DEK Leak) |

---

## 5. Coverage Thresholds (`N = 20` Features)

| Tier | Category | Mandatory Minimum | Target Planned | Per-Feature Floor |
|---|---|---:|---:|---|
| **Tier 1** | Feature Coverage (Happy Path) | `>= 100` | **120** | `6` tests/feature (`>= 5` min) across F1–F20 |
| **Tier 2** | Boundary, Corner & Security-Rejection | `>= 100` | **120** | `6` tests/feature (`>= 5` min) across F1–F20 |
| **Tier 3** | Cross-Feature Pairwise Combinations | `>= 25` | **30** | Multi-feature interactions across F1–F20 |
| **Tier 4** | Real-World Application Scenarios | `>= 12` | **14** | Full end-to-end workloads covering all 12 required + 2 extended |
| **Total** | **All Tiers Combined** | **`>= 237`** | **284** | 100% F1–F20 covered, 0 skips, 0 tautologies |
