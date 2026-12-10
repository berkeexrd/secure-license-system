# E2E Test Suite Ready (`TEST_READY.md`)

> **STATUS: READY FOR FINAL MILESTONE EXECUTION**
> Published by `sub_orch_e2e` (E2E Testing Track) at `2026-12-09T11:22:00Z` after unanimous **5/5 Strict AND Gate PASS** across Wave 1 (Harness), Wave 2 (Tiers 1–4), and Wave 3 (Integrated Cross-Tier Verification & Forensic Audit).

---

## 1. Quick-Start Execution Commands (For Final Milestone M6)

### Run Full 4-Tier E2E Suite (`284` Tests Across All `20` Features)
```bash
node tests/e2e/run.mjs
```

### Run Individual Tiers or Filtered Subsets
```bash
node tests/e2e/run.mjs --tier 1                  # 120 Feature Coverage tests (6/feature × F01–F20)
node tests/e2e/run.mjs --tier 2                  # 120 Boundary, Corner & Security-Rejection tests (6/feature × F01–F20)
node tests/e2e/run.mjs --tier 3                  #  30 Cross-Feature Pairwise Combination tests (T3-01..T3-30)
node tests/e2e/run.mjs --tier 4                  #  14 Real-World End-to-End Application Scenarios (T4-01..T4-14)
node tests/e2e/run.mjs --filter "T4-02|T4-03"    # Run specific scenario(s) by regex (fails fast with exit 1 on 0 matches)
node tests/e2e/run.mjs --tier all --json         # Machine-readable JSON summary output
```

### Self-Check & Discovery (No Built Server Required)
```bash
node tests/e2e/run.mjs --self-check              # Full syntax, import, anti-cheat, threshold & 9 harness unit self-tests
node tests/e2e/run.mjs --self-check --json       # Structured JSON self-check output
node tests/e2e/run.mjs --list --json             # List all 39 test files and 284 unique test IDs
```

---

## 2. Prerequisites Expected From Implementation Track (M1–M5)

When executing live mode (`node tests/e2e/run.mjs`), the runner automatically allocates 3 free ephemeral ports, creates an isolated `0700` temp directory (`DB_PATH`, `VAULT_DIR`, SAN ECDSA P-256 TLS cert + `spkiSha256`, CSPRNG 64-hex `MASTER_KEK`/`KEY_PEPPER`/`TOKEN_PEPPER`/`METRICS_TOKEN`), seeds via `SEED_DEMO_DATA=false`, boots the server, waits for `GET /ready` → `200`, runs all selected tiers, and cleanly tears down processes & temp files on completion or `SIGINT`/`SIGTERM`.

The following built artifacts MUST exist before running live E2E tests:
1. `packages/core/dist/db/seed.js` (M1 — CLI database seeder honoring `PROJECT.md §1` env vars)
2. `server/dist/index.js` (M2/M3 — combined HTTP REST + SSE + TLS 1.3 Protocol v2 socket server)
3. `admin-panel/dist/` (M4 — production Vite build of 21st.dev Obsidian Monochrome Admin Console served at `STATIC_DIR`)
4. `client/build/license_cli` (M5 — compiled native C++17 OpenSSL 3 CLI binary matching `PROJECT.md §7`)
5. `sdk/node/dist/index.js` (M5 — built zero-dependency Node/TS SDK public ESM entrypoint)
6. `scripts/generate-certs.mjs` (M1 — SAN TLS cert generator outputting `spkiSha256`)

**Runtime Dependencies (Already Installed in VM — Zero External npm Packages Required by `tests/e2e/`)**:
- Node.js v22 built-ins ONLY (`node:test`, `node:assert/strict`, `node:crypto`, `node:tls`, `node:http`, `node:net`, `node:sqlite`, `node:fs`, `node:child_process`, global `fetch`)
- Python 3.12 + pre-installed Playwright 1.65.2 (`/opt/pyenv/shims/python3`, `PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright/`) invoked automatically with `-B` & `PYTHONDONTWRITEBYTECODE=1`

---

## 3. Verified Suite Inventory & Coverage Thresholds

| Tier | Description | Mandatory Floor | Verified Actual | Files (`tests/e2e/`) | Unique Test IDs |
|---|---|---:|---:|---|---|
| **Harness** | Runner, Self-Check & Shared Libs | N/A | `9/9` unit self-tests | `10` files (`run.mjs`, `self-check.mjs`, `lib/*.{mjs,py}`) | N/A |
| **Tier 1** | Feature Coverage (Happy Path) | `>= 100` (`>= 5`/feat) | **`120`** (`6`/feat × `20`) | `10` `.test.mjs` + `f19_ui_tier1.py` | `T1-F01-01`..`T1-F20-06` |
| **Tier 2** | Boundary, Corner & Security Rejections | `>= 100` (`>= 5`/feat) | **`120`** (`6`/feat × `20`) | `10` `.test.mjs` + `f19_ui_tier2.py` | `T2-F01-01`..`T2-F20-06` |
| **Tier 3** | Cross-Feature Pairwise Combinations | `>= 25` | **`30`** | `5` `.test.mjs` + `f19_ui_tier3.py` | `T3-01`..`T3-30` |
| **Tier 4** | Real-World End-to-End Scenarios | `>= 12` | **`14`** | `14` `.test.mjs` + `s11_admin_ui_workflow.py` | `T4-01`..`T4-14` |
| **Total** | **Complete 4-Tier Suite** | **`>= 237`** | **`284`** (`0` duplicates) | **`53` files** (`48` `.mjs`, `5` `.py`) | **`284` unique IDs** |

### Complete Coverage Proofs
- **All `20 / 20` Features (`F01–F20`)**: Covered with `6` Tier 1 tests + `6` Tier 2 tests per feature, plus multi-feature pairwise interactions in Tier 3 and full application workloads in Tier 4.
- **All `33 / 33` Validation Codes (`PROJECT.md §5`)**: Every one of the `31` non-VALID codes (`MALFORMED_REQUEST` through `QUOTA_EXCEEDED`) + `VALID` + `STRICT` anti-enumeration `INVALID_LICENSE` is explicitly asserted in fail-closed tests.
- **All `12` Mandated Real-World Workloads + `2` Extended Workloads (`Tier 4`)**:
  - `T4-01`: SaaS Product Onboarding & Multi-Tier Lifecycle (`s01_saas_onboarding_lifecycle.test.mjs`)
  - `T4-02`: 50-Parallel Floating Seat TOCTOU Stress (`1×200`, `49×409`) + Idempotency + Crash Reaper (`s02_floating_toctou_reaper.test.mjs`)
  - `T4-03`: C++17 `license_cli` ↔ TLS 1.3 Socket Server + SPKI Pin + Encrypted Download + Live `<200ms` Ban Kick (`s03_cpp_cli_tls_live_kick.test.mjs`)
  - `T4-04`: Air-Gapped `.req`/`.lic` + C++ CLI `verify-cert` + Offline Refresh + Floating Borrow/Release + Signed CRL (`s04_airgapped_offline_flow.test.mjs`)
  - `T4-05`: 9-Vector Adversarial Security Battery (SQLi, Path Traversal, Multi-Vector SSRF + 302, Replay, Clock Skew, Non-Canonical Ed25519 `S+L`, CORS/CSRF, Uniform `401` Anti-Enumeration, SQLite Audit Trigger/Tamper) (`s05_security_attack_battery.test.mjs`)
  - `T4-06`: Hot-Path Performance Benchmark (500 cached validates `p95 < 10 ms`) + 50 MiB Streaming Upload/Download Bounded RSS/HWM (`s06_perf_latency_streaming.test.mjs`)
  - `T4-07`: Node/TS SDK (`sdk/node/dist/index.js`) Full Lifecycle + MITM Tamper + Clock Rollback Guard (`s07_node_sdk_integration.test.mjs`)
  - `T4-08`: 6-Role Admin RBAC + RFC 6238 TOTP 2FA + Single-Use Backup Codes + Password Change Revocation + Scoped API Keys (`s08_admin_rbac_2fa_apikeys.test.mjs`)
  - `T4-09`: Customer Self-Service Portal + Cooldown `429` + `protected: true` `403` + Offline `.lic` (`s09_customer_portal_flow.test.mjs`)
  - `T4-10`: Multi-Component `FUZZY_MOST` HWID Drift + `UNIQUE_PER_POLICY` Anti-Trial-Abuse + Velocity Anomaly Detection (`s10_fuzzy_hwid_trial_anomaly.test.mjs`)
  - `T4-11`: 21st.dev Admin Console Full Playwright Workflow Across `1440×900`, `1280×720`, `768×1024`, `390×844` (0 Console/Page/5xx Errors, 0 `localStorage` Tokens, Web Crypto Ed25519 Playground Valid + Tamper) (`s11_admin_ui_playwright.test.mjs` + `s11_admin_ui_workflow.py`)
  - `T4-12`: Production Fail-Closed Boot (Missing/Weak/6 Placeholders) + `/health`, `/ready` (`200`/`503`), `/metrics` Auth + Encrypted Backup (`s12_prod_boot_health_backup.test.mjs`)
  - `T4-13`: Standard Webhooks Dual-Secret Rotation (`v1,<new> v1,<old>`) + Failing Receiver Retry/Replay + Client Proxy + Strict SSRF (`s13_webhook_rotation_proxy_ssrf.test.mjs`)
  - `T4-14`: Encrypted File Vault v1/v2 Re-Upload + Entitlement/Role Gating + Single-Use Ticket + HTTP `Range` `206` + Clean `download_logs` (`s14_vault_versions_range_audit.test.mjs`)

---

## 4. Final Independent Verification Gate Proof (Wave 3 Iteration 3 — Unanimous 5/5 PASS)

### Verbatim Self-Check Output
```text
[E2E self-check:all] PASS — mjs=48, py=5, unitSelfTests=9, tierCounts=[T1:120, T2:120, T3:30, T4:14, Total:284]
  ✔ env: REPO_ROOT, uid, uniquePrefix (Crockford-safe), makeFingerprint, makeComponents, getTestEnv, sleep
  ✔ crypto: Ed25519 HTTP signing, Digest, 204 empty hash, non-canonical S+L, RFC 7638, RFC 9421, constant-time UTF-8
  ✔ crypto: Standard Webhooks vector, RFC 6238 TOTP vector, Crockford key helpers, offline .lic PEM, canonicalJson, TLS X25519+chunk
  ✔ server: getFreePort, generateSelfSignedCert SAN + 0o600 key + computeSpkiSha256, temp dir 0o700 cleanup
  ✔ tls-client: encodeFrame, FrameDecoder (1-byte split, coalesced, oversized, zero-len) & live TLS 1.3 handshake + SPKI pin + chunk download + SESSION_REVOKED
  ✔ http & webhook-receiver: cookie jar (Expires comma + Max-Age=0), CSRF, multipart ordering, signedPost valid/tamper, SSE, webhook 200/500/302
  ✔ cli-runner: runProcess echo/exit/stdin/timeout & spawnProcess waitExit/kill
  ✔ self-check: stripJsComments 1-to-1 offsets, regex/string safety, pagination objects, postfix ++/-- lexer, import evasions, options & tautologies
  ✔ playwright_helper.py: Python -B import, load_e2e_env, BrowserAuditContext 4xx-only guard
```

### Unanimous 5/5 Final Gate Verdicts
| Verifier | Role | Verdict | Key Verification Evidence |
|---|---|---|---|
| `wave3_iter3_reviewer_1` | Primary Integrated Reviewer | **APPROVE** | `53/53` files match `TEST_INFRA.md`, `48/48` `node --check`, `5/5` Python `-B`, `434/434` ESM lib imports, `0` `__pycache__` |
| `wave3_iter3_reviewer_2` | Secondary Cross-Tier Reviewer | **APPROVE** | Cross-tier isolation (`T1-F19-04`, paginated `/admin/sessions`, `24/24` `/offline-cert` `licenseKey`, `16/16` SQLite `busy_timeout`), `0/24` false passes, `2,984/2,984` PEM mutations caught |
| `wave3_iter3_challenger_1` | Runtime, CLI & Isolation Challenger | **PASS / APPROVE** | Live `--filter` fail-fast verified (`exit 1` before server boot), `39/39` top-level load safe, `44/44` pagination mocks, `0/35` false passes, `0` temp leaks |
| `wave3_iter3_challenger_2` | Feature Coverage & Anti-Cheat Challenger | **PASS / APPROVE** | Full Acorn ESTree AST + Python AST audit: `284` unique tests, `33/33` codes, `0` skips/tautologies/`assert.*`-in-`try/catch`, `0/17` wrong-error false passes, `9,024/9,024` PEM fuzz mutations caught |
| `wave3_iter3_auditor_1` | Forensic Integrity Auditor (BINARY VETO) | **CLEAN** | Final Intermediate E2E Track Audit (`tests/e2e/**` + `TEST_INFRA.md`): `0` integrity violations, strict opaque-box & exclusive ownership verified, `0` `__pycache__`/`.pyc`/stray artifacts |

- **Documentation**: See `TEST_INFRA.md` for full architecture, feature matrix, and harness contracts.
