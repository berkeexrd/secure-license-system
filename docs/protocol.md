# Secure License System v2.0 — Wire Protocol & Cryptographic Specification

This specification defines the byte-exact cryptographic and wire contracts shared across `@sls/core`, `server/`, `client/` (C++17), and `sdk/node/` (Node.js/TypeScript).

---

## 1. TLS 1.3 Framed Socket Protocol (v2)

### 1.1 Transport & Certificate Pinning

- **Minimum / Maximum TLS**: `TLSv1.2` (configurable `TLSv1.3`-only via `TLS_MIN_VERSION=TLSv1.3`), maximum always `TLSv1.3`.
- **Compression**: Strictly disabled (`SSL_OP_NO_COMPRESSION`).
- **AEAD-Only Cipher Suites**:
  - TLS 1.3: `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`.
  - TLS 1.2: `ECDHE-{ECDSA,RSA}-{AES256-GCM-SHA384,CHACHA20-POLY1305,AES128-GCM-SHA256}` with `!aNULL:!eNULL:!CBC:!RC4:!3DES:!MD5:!SHA1`.
- **SPKI Pinning**: Clients compute `lowercase_hex(SHA256(DER(SubjectPublicKeyInfo)))` of the peer leaf certificate and compare in constant time (`CRYPTO_memcmp` / `crypto.timingSafeEqual`) before transmitting any application bytes.
- **SNI**: Sent strictly for DNS hostnames; never sent for IPv4/IPv6 literals (RFC 6066).

### 1.2 Binary Framing

Every message is framed as:

```text
+-----------------------+--------------------------------------+
| length (uint32 BE)    | UTF-8 JSON payload (length bytes)    |
+-----------------------+--------------------------------------+
```

- **Client → Server maximum frame size**: `65,536` bytes (`64 KiB`).
- **Server → Client maximum frame size**: `524,288` bytes (`512 KiB`).
- Frame length `0` or exceeding cap terminates the connection immediately (fail-closed).

### 1.3 Frame Envelopes & Ed25519 Signing

**Client Frame:**
```json
{
  "type": "AUTH_REQUEST | HEARTBEAT | GET_VARIABLE | DOWNLOAD_REQUEST | OFFLINE_LEASE_REQUEST | DEACTIVATE | LOGOUT",
  "seq": 1,
  "timestamp": 1765285400123,
  "nonce": "<43-char canonical unpadded base64url of 32 CSPRNG bytes>",
  "payload": {}
}
```
- `seq` MUST start at `1` on `AUTH_REQUEST` and strictly increase (`seq > last_seq`) on every subsequent frame.
- `timestamp` MUST lie within `±CLOCK_SKEW_MS` (`±300,000 ms` default).
- `nonce` MUST be canonical unpadded base64url encoding `16..64` raw bytes and unique within the anti-replay window.

**Signed Server Frame:**
```json
{
  "type": "SERVER_HELLO | AUTH_RESPONSE | HEARTBEAT_RESPONSE | VARIABLE_RESPONSE | DOWNLOAD_META | DOWNLOAD_CHUNK | DOWNLOAD_COMPLETE | OFFLINE_LEASE_RESPONSE | DEACTIVATE_RESPONSE | LOGOUT_RESPONSE | SESSION_REVOKED | ERROR",
  "server_time": 1765285400125,
  "nonce": "<echoed client nonce, or server-generated nonce for SERVER_HELLO & SESSION_REVOKED>",
  "kid": "<43-char RFC 7638 SHA-256 JWK thumbprint>",
  "payload": {},
  "signature": "<88-char canonical standard base64 of 64-byte Ed25519 signature>"
}
```

**Verification Algorithm (Client):**
1. Decode `signature` strictly (88 chars → 64 bytes) and verify **RFC 8032 canonical scalar** `S < L` (little-endian `S = sig[32..63]`, `L = 2^252 + 27742317777372353535851937790883648493`). Reject `S >= L` (defeats malleable `S' = S + L`).
2. Resolve `kid` in local Ed25519 key ring (skipping `status === "revoked"` JWKs).
3. Construct `{ kid, nonce, payload, server_time, type }` (excluding `signature`) and serialize using **RFC 8785 JSON Canonicalization Scheme (JCS)** (keys sorted by UTF-16 code units, `-0 → 0`, ES6 shortest round-trip numbers, no `/` escaping).
4. Verify Ed25519 signature over UTF-8 canonical bytes.
5. Verify `|localNowMs - server_time| <= clockSkewMs` AND `server_time >= lastSeenServerTimeMs` (monotonic rollback guard).
6. For `SESSION_REVOKED`: immediately trigger revocation handler and close socket. For all request-response frames: verify constant-time equality `frame.nonce === sentNonce`.

### 1.4 Handshake & X25519 + HKDF-SHA256 Ephemeral Session Key

1. Immediately after TLS handshake, the server pushes signed `SERVER_HELLO`:
   ```json
   {
     "protocol_version": 2,
     "server_nonce": "<43-char b64url of 32 random bytes>",
     "server_time": 1765285400120,
     "server_x25519_pub": "<43-char b64url of 32-byte X25519 public key>"
   }
   ```
2. Client generates an ephemeral X25519 key pair and sends `AUTH_REQUEST` (`seq = 1`) carrying `client_x25519_pub` (43-char b64url), `product`, `fingerprint`, and either `license_key` OR `username` + verbatim plaintext `password` (never pre-hashed or trimmed; verified server-side with Argon2id).
3. Both peers compute:
   - `shared = X25519(priv, peer_pub)` — reject all-zero shared secret in constant time (RFC 7748 low-order point protection).
   - `salt = base64url_decode(server_nonce) || base64url_decode(auth_request.nonce)` (raw binary concatenation, 64 bytes).
   - `session_key = HKDF-SHA256(ikm = shared, salt = salt, info = "sls-v2-session", len = 32)`.
   - Zero `shared` and ephemeral private key immediately after derivation.

### 1.5 Encrypted Runtime Variables (`GET_VARIABLE`)

When `GET_VARIABLE` sets `"encrypt": true`, `VARIABLE_RESPONSE` encrypts UTF-8 JSON of resolved variables with AES-256-GCM:
- **Key**: 32-byte `session_key`
- **IV**: 12-byte random (`iv`, standard base64)
- **Auth Tag**: 16-byte GCM tag (`auth_tag`, standard base64)
- **AAD**: UTF-8 `"tls-var:" + product_id + ":" + lease_id + ":" + req_seq`

### 1.6 Streaming Encrypted Vault Download (`DOWNLOAD_REQUEST`)

1. Client sends `DOWNLOAD_REQUEST` (`{ fileid, chunk_size? }`; server clamps `chunk_size` to `[4096, 262144]`).
2. Server emits signed `DOWNLOAD_META` (`fileid`, `filename`, `mime_type`, `version`, `file_size`, `sha256`, `chunk_size`, `total_chunks`).
3. For each sequential `chunk_index` in `0 .. total_chunks - 1` (0 frames for 0-byte files), server emits signed `DOWNLOAD_CHUNK` containing AES-256-GCM encrypted plaintext chunk:
   - **Key**: 32-byte `session_key`
   - **IV**: fresh 12-byte CSPRNG IV per chunk (`iv`, std base64)
   - **AAD**: UTF-8 `"${fileid}|${chunk_index}|${total_chunks}"` (client-facing `fileid` slug!)
4. Server emits signed `DOWNLOAD_COMPLETE` (`fileid`, `sha256`, `total_bytes`, `total_chunks`).
5. Client streams decrypted chunks into `<out>.tmp` in O(1) RAM, verifies computed SHA-256 against **both** `DOWNLOAD_META.sha256` and `DOWNLOAD_COMPLETE.sha256` plus exact byte/chunk counts, and atomically renames to `<out>` (unlinking `<out>.tmp` on any failure or mid-stream `SESSION_REVOKED`).

---

## 2. HTTP Ed25519 & RFC 9421 Response Signatures

All responses under `/api/v1/client/*` and `/api/v1/licenses/*` (except raw 200/206 binary download streams, which carry `X-Content-SHA256`) include:

- `Date`: RFC 7231 UTC timestamp
- `X-Server-Time`: Unix milliseconds string
- `X-Response-Nonce`: Echoed request nonce (`X-Request-Nonce` or body `nonce`; for `POST /api/v1/client/challenge` HTTP `200`, this is the newly issued server challenge nonce)
- `Digest`: `sha-256=<standard_base64(SHA256(raw_wire_body_bytes))>`
- `X-License-Signature`:
  ```text
  keyid="<kid>", algorithm="ed25519", headers="(request-target) host date x-server-time x-response-nonce digest", signature="<88-char_std_b64>"
  ```

**Canonical Signing Input (6 lines joined by `\n`, NO trailing newline):**
```text
(request-target): <lowercase_method> <exact_path_and_query>
host: <lowercase_host_header>
date: <Date>
x-server-time: <X-Server-Time>
x-response-nonce: <X-Response-Nonce>
digest: <Digest>
```

**RFC 9421 (`Accept-Signature` header present):**
- Server additionally emits `Content-Digest: sha-256=:<b64>:`, `Signature-Input: sig1=(...)`, and `Signature: sig1=:<b64>:`.
- Mandatory covered components (all 9, no duplicates): `"@status"`, `"@method";req`, `"@path";req`, `"@query";req` (value is `"?"` when URL has no query string!), `"@authority";req`, `"date"`, `"x-server-time"`, `"x-response-nonce"`, `"content-digest"`.

**HTTP Ephemeral X25519 Wrapping:**
When `clientX25519Pub` is passed to `/api/v1/client/activate`, `/login`, or `/variables`, the server wraps variables with `alg: "x25519+hkdf-sha256+aes-256-gcm"`, `HKDF-SHA256(shared, raw_serverNonce || raw_clientNonce, "sls-v2-session", 32)`, and context-bound AAD:
- Activate: `activate:<productId>:<licenseId>:<leaseId>`
- Login: `login:<productId>:<licenseId>:<leaseId>`
- Variables: `vars:<productId>:<licenseId>:<leaseId>`

---

## 3. Offline `.lic` PEM Certificate Format

```text
-----BEGIN LICENSE CERTIFICATE-----
<64-col wrapped standard base64 of RFC 8785 JCS JSON envelope>
-----END LICENSE CERTIFICATE-----
```

**Envelope JSON:** `{ "alg": "aes-256-gcm+ed25519" | "base64+ed25519", "kid": "<kid>", "enc": "<...>", "sig": "<88-char std b64>" }`

- **Sign-Then-Decrypt**: Ed25519 signs UTF-8 `"<domain>/<kid>/<enc>"`, where `domain ∈ { "license", "machine", "borrow", "refresh" }`. Clients MUST verify the Ed25519 signature (with `S < L`) **before** decrypting or parsing JSON.
- **`aes-256-gcm+ed25519`**:
  - `enc = "<ct_std_b64>.<iv_12B_std_b64>.<tag_16B_std_b64>"`
  - `IKM = (domain === "machine" || domain === "borrow") ? canonicalLicenseKey + ":" + fingerprint : canonicalLicenseKey`
  - `key = HKDF-SHA256(ikm = IKM, salt = kid, info = "sls-" + domain + "-cert-v1", len = 32)`
  - `AAD = "<domain>/<kid>/aes-256-gcm+ed25519"`
- **`base64+ed25519`**: `enc = standard_base64(canonical_payload_json)`.
- **Validation Checks**: `payload.type === verifiedDomain`, local monotonic/watermark clock rollback, `issued_at <= now + skew`, `cert_ttl_expires_at`, `expires_at`, `consumable_until`, `revocation_epoch >= minRevocationEpoch`, `refresh_seq > lastRefreshSeq` (for `refresh`), constant-time `machine_fingerprint` match, and optional signed CRL check.

---

## 4. Crockford Base32 MOD-1021 License Keys

- Format: `<PREFIX>-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC` (`PREFIX` = 2–6 uppercase ASCII alphanumeric chars, 25 Crockford body chars encoding top 125 bits of 16 CSPRNG bytes, 2 Crockford check digits).
- Normalization: strip ASCII whitespace and `-`, uppercase, split right at offset `-27`:
  - Prefix is preserved verbatim (letters `I`, `L`, `O` in prefixes like `PRO`, `SLS`, `LIC` are **not** remapped!).
  - Suffix (27 chars) normalizes `I`/`L → 1` and `O → 0`, then validates membership in `0123456789ABCDEFGHJKMNPQRSTVWXYZ`.
- Check digits over `prefix + body25` using `UNIFIED_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZILOU"`:
  ```text
  acc = 1
  for ch in (prefix + body25):
      acc = (acc * 37 + index(ch)) % 1021
  acc = (acc * 37) % 1021
  check = [CROCKFORD[acc >> 5], CROCKFORD[acc & 31]]
  ```
- Storage: License keys are NEVER stored in plaintext; the database stores only `HMAC-SHA256(KEY_PEPPER, canonicalKey)` alongside non-sensitive `key_prefix` and `key_last4`.

---

## 5. Encrypted Database Backup Format (`.slsbk`)

Binary layout (`BackupService` / `scripts/backup-db.mjs` & `scripts/restore-db.mjs`):
```text
[ "SLSBK1" (6 bytes, AAD) ][ IV (12 bytes) ][ AES-256-GCM Ciphertext (streamed) ][ Auth Tag (16 bytes) ]
```
- Key derivation: `HKDF-SHA256(ikm = MASTER_KEK, salt = IV, info = "sls-db-backup-v1", len = 32)`.
- Written and restored in O(1) RAM with file mode `0600`, `PRAGMA integrity_check === 'ok'`, core schema verification, and stale `-wal`/`-shm` sidecar removal before atomic rename.
