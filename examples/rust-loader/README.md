# Enterprise Rust Online Loader Example

Production-ready Rust (`edition = "2021"`) online application loader with **zero external crate dependencies**, linking directly against system OpenSSL 3 (`libssl` + `libcrypto`) for instant offline compilation and minimal binary size.

## Security Capabilities Demonstrated
- **Online-Only Architecture**: Enforces live server authorization on every launch with zero offline `.lic` bypass or local trust.
- **Hardware Fingerprinting (`hwid.rs`)**: Collects deterministic machine HWID + hardware component hashes (`os_machine_id`, `motherboard`, `cpu_id`, `mac`).
- **TLS 1.3 + SPKI Pinning (`tls.rs`)**: Enforces TLS 1.3 AEAD ciphers, X.509 date & hostname/IP SAN verification, CA trust, and optional SHA-256 SPKI certificate pinning (`--pin-spki`).
- **Zero-TOFU Ed25519 Verification (`crypto.rs`, `json.rs`)**: Verifies every Protocol v2 server frame over RFC 8785 deterministic canonical JSON with RFC 8032 canonical `S < L` check, nonce binding, and monotonic clock-skew protection.
- **Forward-Secret Session AEAD (`protocol.rs`)**: Performs ephemeral X25519 ECDH (rejecting low-order points) + RFC 5869 HKDF-SHA256 (`sls-v2-session`) -> AES-256-GCM session encryption.
- **Encrypted Runtime Variables & File Vault**: Decrypts AES-256-GCM server-held secret variables and streams protected File Vault artifacts with per-chunk AEAD + AAD and full SHA-256 verification before atomic file commit.
- **Instant Revocation (<50 ms)**: Continuously polls the live TLS 1.3 socket and immediately zeroizes session keys and exits with code `7` when the server pushes `SESSION_REVOKED`.

## Build

Requires `rustc` / `cargo` and OpenSSL 3 development libraries (`libssl-dev` on Ubuntu/Debian). Compiles completely offline in ~1 second:

```bash
cargo build --release --manifest-path examples/rust-loader/Cargo.toml
```

## Run

```bash
./examples/rust-loader/target/release/sls-rust-loader \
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
