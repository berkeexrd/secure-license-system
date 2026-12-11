# C++17 SDK and CLI (`client/`)

Cross-platform C++17 static library (`liblicense_sdk`) and CLI (`license_cli`) built with CMake and OpenSSL 3.0+ for Linux, macOS, and Windows.

## What's included

- `crypto_utils.{h,cpp}`: OpenSSL 3 Ed25519 verification with canonical scalar check (`S < L`) and RFC 7638 `kid` thumbprints; public key loader supporting PEM SPKI, 64-hex, base64url, base64, and JWKS JSON; X25519 ECDH (rejecting all-zero shared secrets) + HKDF-SHA256; AES-256-GCM; streaming SHA-256; Crockford Base32 MOD-1021 key normalization; `OPENSSL_cleanse`-backed `SecureBuffer` and `SecureString`.
- `json_utils.{h,cpp}`: Bounded JSON parser (512 KiB max payload, depth 64, strict UTF-8, duplicate-key rejection) and RFC 8785 JCS serializer matching `@sls/core`.
- `hwid_utils.{h,cpp}`: Cross-platform hardware collector (`os_machine_id`, `motherboard`, `cpu_id`, `disk`, `mac`), OEM placeholder filtering, and `is_vm` reporting.
- `license_manager.{h,cpp}`: Offline `.lic` verifier across `license`, `machine`, `borrow`, and `refresh` domains (`aes-256-gcm+ed25519` and `base64+ed25519`) with `CLOCK_MONOTONIC` + mode-`0600` HMAC watermark rollback checks.
- `socket_client.{h,cpp}`: Protocol v2 TLS 1.3/1.2 client (`SSL_OP_NO_COMPRESSION`), DNS-only SNI, SHA-256 SPKI pinning (`--pin-spki`), `uint32be` framing (`64 KiB` out / `512 KiB` in), streaming AES-256-GCM downloads to `<out>.tmp` with atomic rename and SHA-256 verification, and live `SESSION_REVOKED` handling via `poll()`/`select()` + `SSL_pending()`.

## Build and test

Requires CMake 3.16+, a C++17 compiler (`g++ 13+`, `clang++ 16+`, or MSVC 2022), and OpenSSL 3.0+ headers (`libssl-dev` on Debian/Ubuntu).

```bash
# Build Release + run CTest via helper script
node scripts/build-client.mjs --clean --test

# Or invoke CMake directly
cmake -S client -B client/build -DCMAKE_BUILD_TYPE=Release
cmake --build client/build --parallel
ctest --test-dir client/build --output-on-failure
```

Build outputs in `client/build/`:
- `liblicense_sdk.a` (`license_sdk.lib` on Windows)
- `license_cli` (`license_cli.exe` on Windows)
- `license_sdk_tests`

## CLI usage

```bash
# Version info
./client/build/license_cli --version

# Print local HWID and components
./client/build/license_cli hwid --json

# Verify an offline .lic file
./client/build/license_cli verify-cert \
  --cert ./license.lic \
  --pubkey ./jwks.json \
  --key SLS-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC \
  --hwid <64_hex_fingerprint> \
  --watermark ~/.sls-clock.wm \
  --json

# Authenticate over TLS 1.3, fetch an encrypted variable, download a file, and monitor for revocation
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

# Interactive prompt
./client/build/license_cli
```

## Exit codes

| Code | Name | Meaning |
|---:|---|---|
| `0` | `OK` | Success |
| `1` | `GENERIC_ERROR` | I/O or internal runtime error |
| `2` | `USAGE_ERROR` | Bad CLI flags or invalid public key format |
| `3` | `TLS_ERROR` | TCP connect or TLS handshake / CA failure |
| `4` | `PIN_MISMATCH` | Peer SPKI SHA-256 does not match `--pin-spki` |
| `5` | `SIGNATURE_INVALID` | Ed25519 signature invalid, non-canonical `S >= L`, or unknown `kid` |
| `6` | `AUTH_FAILED` | Server rejected license, credentials, version, or entitlement |
| `7` | `SESSION_REVOKED` | Server pushed `SESSION_REVOKED` |
| `8` | `CHECKSUM_MISMATCH` | Binary hash check or download SHA-256/GCM tag failed |
| `9` | `PROTOCOL_ERROR` | Frame length violation, invalid JSON, or nonce/sequence mismatch |
| `10` | `CLOCK_ROLLBACK` | Timestamp skew or monotonic clock rollback detected |
