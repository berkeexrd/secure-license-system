# Enterprise C++17 Online Loader Example

Production-ready C++17 online application loader built directly on top of the repository's [`license_sdk`](../../client/) (OpenSSL 3 + POSIX/Win32 sockets, zero external dependencies).

## Security Capabilities Demonstrated
- **Online-Only Enforcement**: No offline `.lic` bypass or local trust; every launch requires live server authorization.
- **Hardware Fingerprinting**: Collects real machine HWID + hardware component hashes (`cpu_id`, `motherboard`, `disk`, `os_machine_id`, `mac`).
- **TLS 1.3 + SPKI Pinning**: Enforces TLS 1.3 AEAD ciphers and optional SHA-256 SPKI certificate pinning.
- **Zero-TOFU Ed25519 Verification**: Verifies every signed server frame (`SERVER_HELLO`, `AUTH_RESPONSE`, `VARIABLE_RESPONSE`, `DOWNLOAD_META`, `DOWNLOAD_CHUNK`, `DOWNLOAD_COMPLETE`, `HEARTBEAT_RESPONSE`, `SESSION_REVOKED`) with RFC 8032 canonical `S < L` enforcement and clock-skew protection.
- **Forward-Secret Session AEAD**: Derives a per-session AES-256-GCM key via ephemeral X25519 ECDH + HKDF-SHA256 (`sls-v2-session`).
- **Encrypted Runtime Variables & File Vault**: Decrypts server-held runtime secrets and streams encrypted binary payloads in O(1) RAM with per-chunk AES-256-GCM + AAD and full SHA-256 verification.
- **Instant Revocation (<50 ms)**: Listens on the persistent TLS 1.3 channel and immediately terminates the workload with exit code `7` on admin kick, ban, or product access lock.

## Build (Linux / macOS / Windows)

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

### Exit Codes
| Code | Meaning |
|---:|---|
| `0` | Authorized, verified, and cleanly logged out |
| `2` | Invalid arguments or malformed license key checksum |
| `3` | TLS / network connection error |
| `4` | Server SPKI certificate pin mismatch |
| `5` | Ed25519 signature or AES-256-GCM verification failure |
| `6` | License/entitlement rejected by server |
| `7` | Session revoked live by server (`SESSION_REVOKED`) |
| `8` | Downloaded payload SHA-256 checksum mismatch |
