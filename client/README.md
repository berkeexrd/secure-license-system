# Secure License System v2.0 — Cross-Platform C++17 SDK & CLI (`client/`)

A genuine, 100% offline-buildable C++17 static library (**`liblicense_sdk`**) and headless/interactive CLI (**`license_cli`**) built on **OpenSSL 3.0+** for Linux, macOS, and Windows.

---

## Highlights & Security Architecture

- **Real OpenSSL 3.0 Cryptography** (`crypto_utils.{h,cpp}`):
  - **Ed25519** signature verification with RFC 8032 canonical scalar enforcement (`S < L`, defeating malleable `S' = S + L` signatures) and RFC 7638 `kid` thumbprints.
  - Flexible public key loader supporting PEM SPKI, 64-hex, 43-char base64url, 44-char base64, and JWKS JSON (automatically skipping `status == "revoked"` keys and validating `kid`).
  - **X25519 ECDH** with constant-time all-zero low-order point rejection + **HKDF-SHA256** (`salt = raw_server_nonce || raw_client_nonce`, `info = "sls-v2-session"`).
  - **AES-256-GCM** (96-bit IV, 128-bit auth tag, AAD), streaming `Sha256Hasher`, HMAC-SHA256, PBKDF2-HMAC-SHA256, `RAND_bytes`, `CRYPTO_memcmp`, `OPENSSL_cleanse`, and RAII `SecureBuffer` / `SecureString`.
  - **Crockford Base32 MOD-1021** license key normalizer preserving product prefixes (`PRO`, `SLS`, `LIC`, etc.) while normalizing `I/L → 1`, `O → 0` on the 27-character suffix.
- **Strict Bounded JSON & RFC 8785 JCS** (`json_utils.{h,cpp}`):
  - Enforces max payload `524,288 B`, max depth `64`, strict UTF-8 & surrogate pair validation, duplicate-key rejection, and ES6/UTF-16 code-unit canonical JSON serialization byte-for-byte compatible with `@sls/core`.
- **Cross-Platform Multi-Component HWID** (`hwid_utils.{h,cpp}`):
  - Collects `os_machine_id`, `motherboard`, `cpu_id`, `disk`, `mac` across Linux/macOS/Windows (`#ifdef _WIN32` with explicit NUL termination on `RegQueryValueExA`), filters OEM dummy strings, reports `is_vm` to the server without aborting locally, and guarantees a 64-hex non-placeholder fingerprint even in minimal containers.
- **Offline `.lic` Verifier & Monotonic ClockGuard** (`license_manager.{h,cpp}`):
  - Verifies PEM-armored offline certificates across all 4 domains (`license`, `machine`, `borrow`, `refresh`) and both algorithms (`aes-256-gcm+ed25519` and `base64+ed25519`) using sign-then-decrypt.
  - Protects against clock tampering using `CLOCK_MONOTONIC` plus a mode-`0600` HMAC-SHA256 authenticated watermark file.
- **TLS 1.3 Protocol v2 Client** (`socket_client.{h,cpp}`):
  - AEAD-only TLS 1.3/1.2 (`SSL_OP_NO_COMPRESSION`), strict DNS-only SNI, real SHA-256 SPKI certificate pinning (`--pin-spki`), strict `--ca` verification (supporting both CA chains and self-signed `CA:FALSE` dev certs safely), `uint32be` framing (`64 KiB` out / `512 KiB` in), O(1) RAM streaming AES-256-GCM file downloads to `<out>.tmp` with atomic rename and SHA-256 check, and `< 50 ms` asynchronous `SESSION_REVOKED` wake-up via `poll()`/`select()` + `SSL_pending()`.

---

## Build & Run CTest

### Prerequisites

- CMake `>= 3.16`
- C++17 compiler (`g++ 13+`, `clang++ 16+`, or MSVC 2022)
- OpenSSL `3.0+` development headers (`libssl-dev` on Debian/Ubuntu)

### Build Commands

```bash
# Recommended cross-platform builder (clean Release build + CTest)
node scripts/build-client.mjs --clean --test

# Or directly via CMake
cmake -S client -B client/build -DCMAKE_BUILD_TYPE=Release
cmake --build client/build --parallel
ctest --test-dir client/build --output-on-failure
```

Artifacts emitted in `client/build/`:
- `liblicense_sdk.a` (or `license_sdk.lib` on Windows)
- `license_cli` (or `license_cli.exe` on Windows)
- `license_sdk_tests` (16-suite CTest runner)

---

## CLI Reference (`client/build/license_cli`)

```bash
# Print CLI & protocol version
./client/build/license_cli --version

# Collect local hardware fingerprint & components
./client/build/license_cli hwid --json

# Verify an offline PEM .lic certificate with monotonic watermark guard
./client/build/license_cli verify-cert \
  --cert ./license.lic \
  --pubkey ./jwks.json \
  --key SLS-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC \
  --hwid <64_hex_fingerprint> \
  --watermark ~/.sls-clock.wm \
  --json

# Authenticate over TLS 1.3 (license key or --user + --password-env), fetch encrypted variable,
# stream-download an encrypted vault file, and monitor for live SESSION_REVOKED events
./client/build/license_cli auth \
  --host 127.0.0.1 \
  --port 8443 \
  --app demo-app \
  --key SLS-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC \
  --pubkey ./jwks.json \
  --ca ./certificates/server.crt \
  --pin-spki <64_hex_spki_sha256> \
  --get-var secret_token \
  --download payload-bin --out ./payload.bin \
  --heartbeat-wait 10 \
  --json

# Interactive mode (hidden non-echoing password prompt + OPENSSL_cleanse)
./client/build/license_cli
```

---

## Deterministic Exit Codes

| Exit Code | Symbol | Meaning |
|---:|---|---|
| `0` | `OK` | Operation succeeded |
| `1` | `GENERIC_ERROR` | I/O or internal runtime error |
| `2` | `USAGE_ERROR` | Missing or invalid CLI arguments / public key format |
| `3` | `TLS_ERROR` | TCP connect failure or TLS handshake / CA verification error |
| `4` | `PIN_MISMATCH` | Server SPKI SHA-256 did not match `--pin-spki` |
| `5` | `SIGNATURE_INVALID` | Ed25519 signature invalid, non-canonical `S >= L`, or unknown `kid` |
| `6` | `AUTH_FAILED` | Server rejected license, credentials, version, or entitlement |
| `7` | `SESSION_REVOKED` | Server pushed signed `SESSION_REVOKED` frame |
| `8` | `CHECKSUM_MISMATCH` | Binary hash gate or downloaded artifact SHA-256/GCM tag failed |
| `9` | `PROTOCOL_ERROR` | Framing length violation, malformed JSON, or nonce/sequence mismatch |
| `10` | `CLOCK_ROLLBACK` | Server timestamp skew/rollback or local monotonic clock rollback |
