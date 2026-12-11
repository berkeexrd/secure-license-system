# Rust Online Loader Example

Standalone Rust (`edition = "2021"`) online loader using Protocol v2 over TLS 1.3. Has no external crate dependencies; it links directly against system OpenSSL 3 (`libssl` and `libcrypto`).

## Modules

- `hwid.rs`: Collects machine HWID and component hashes (`os_machine_id`, `motherboard`, `cpu_id`, `mac`).
- `tls.rs`: TLS 1.3 transport with CA verification, hostname/IP SAN checks, and optional SPKI SHA-256 pinning (`--pin-spki`).
- `crypto.rs` & `json.rs`: RFC 8785 JCS canonicalization, Ed25519 verification (`S < L`), X25519 ECDH, HKDF-SHA256, AES-256-GCM, and Crockford Base32 key validation.
- `protocol.rs`: Framed Protocol v2 client supporting authentication, encrypted runtime variables, streaming file downloads with SHA-256 verification, heartbeat monitoring, and `SESSION_REVOKED` handling.

## Build

Requires `rustc`/`cargo` and OpenSSL 3 development headers (`libssl-dev` on Debian/Ubuntu):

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
