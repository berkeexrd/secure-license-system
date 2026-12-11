# C++17 Online Loader Example

Minimal C++17 loader linking [`liblicense_sdk`](../../client/) (OpenSSL 3 + native sockets). Requires live server authorization on every run with no offline bypass.

## Flow

1. Collects the machine HWID and component hashes (`cpu_id`, `motherboard`, `disk`, `os_machine_id`, `mac`).
2. Connects over TLS 1.3 with optional SHA-256 SPKI certificate pinning (`--pin-spki`).
3. Verifies `SERVER_HELLO` and every server frame with Ed25519 (`S < L`) and clock-skew checks.
4. Derives an ephemeral AES-256-GCM session key via X25519 + HKDF-SHA256 (`sls-v2-session`).
5. Optionally fetches an encrypted runtime variable (`--var`) and streams a File Vault artifact (`--download` / `--out`) with per-chunk AEAD + SHA-256 checks.
6. Monitors the TLS socket for `--monitor <sec>`, exiting immediately with code `7` on `SESSION_REVOKED`, and sends `LOGOUT` on clean exit.

## Build

```bash
cmake -S examples/cpp-loader -B examples/cpp-loader/build -DCMAKE_BUILD_TYPE=Release
cmake --build examples/cpp-loader/build --parallel
```

## Run

```bash
./examples/cpp-loader/build/sls_cpp_loader \
  --host 127.0.0.1 \
  --port 8443 \
  --product my-app \
  --key SLS-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC \
  --pubkey ./jwks.json \
  --ca ./server-cert.pem \
  --pin-spki <64-char-spki-sha256-hex> \
  --var API_ENDPOINT_SECRET \
  --download core-module-v2 \
  --out ./payload.bin \
  --monitor 5
```

## Exit codes

| Code | Meaning |
|---:|---|
| `0` | Authorized and logged out cleanly |
| `2` | Invalid arguments or bad license key checksum |
| `3` | TLS or network error |
| `4` | SPKI certificate pin mismatch |
| `5` | Ed25519 or AES-256-GCM verification failure |
| `6` | License or entitlement rejected |
| `7` | Live session revoked (`SESSION_REVOKED`) |
| `8` | Downloaded file SHA-256 mismatch |
