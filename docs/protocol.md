# Wire Protocol and Cryptography

Wire formats and cryptographic contracts shared across `packages/core`, `server`, `client`, `sdk/node`, and `examples`.

## 1. TLS socket protocol (v2)

### Transport and pinning

- TLS versions: minimum `TLSv1.2` (`TLS_MIN_VERSION=TLSv1.3` for TLS 1.3 only), maximum `TLSv1.3`.
- Compression is disabled (`SSL_OP_NO_COMPRESSION`).
- Ciphers:
  - TLS 1.3: `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`.
  - TLS 1.2: `ECDHE-{ECDSA,RSA}-{AES256-GCM-SHA384,CHACHA20-POLY1305,AES128-GCM-SHA256}` with `!aNULL:!eNULL:!CBC:!RC4:!3DES:!MD5:!SHA1`.
- SPKI pinning: clients compute lowercase hex `SHA256(DER(SubjectPublicKeyInfo))` on the leaf cert and compare in constant time (`CRYPTO_memcmp` / `crypto.timingSafeEqual`) before sending application data.
- SNI is sent for DNS hostnames only, never for IP literals (RFC 6066).

### Framing

```text
+-----------------------+--------------------------------------+
| length (uint32 BE)    | UTF-8 JSON payload (length bytes)    |
+-----------------------+--------------------------------------+
```

- Max client -> server frame: `65,536` bytes (64 KiB).
- Max server -> client frame: `524,288` bytes (512 KiB).
- A zero-length or oversized frame closes the socket immediately.

### Frame structure and signing

Client frame:

```json
{
  "type": "AUTH_REQUEST | HEARTBEAT | GET_VARIABLE | DOWNLOAD_REQUEST | OFFLINE_LEASE_REQUEST | DEACTIVATE | LOGOUT",
  "seq": 1,
  "timestamp": 1765285400123,
  "nonce": "<43-char unpadded base64url of 32 random bytes>",
  "payload": {}
}
```

- `seq` starts at `1` on `AUTH_REQUEST` and strictly increases on every frame.
- `timestamp` must fall within `+/-CLOCK_SKEW_MS` (default `300,000 ms`).
- `nonce` must be canonical unpadded base64url (16-64 raw bytes) and unique within the replay window.

Signed server frame:

```json
{
  "type": "SERVER_HELLO | AUTH_RESPONSE | HEARTBEAT_RESPONSE | VARIABLE_RESPONSE | DOWNLOAD_META | DOWNLOAD_CHUNK | DOWNLOAD_COMPLETE | OFFLINE_LEASE_RESPONSE | DEACTIVATE_RESPONSE | LOGOUT_RESPONSE | SESSION_REVOKED | ERROR",
  "server_time": 1765285400125,
  "nonce": "<echoed client nonce, or server nonce for SERVER_HELLO / SESSION_REVOKED>",
  "kid": "<43-char RFC 7638 SHA-256 JWK thumbprint>",
  "payload": {},
  "signature": "<88-char standard base64 of 64-byte Ed25519 signature>"
}
```

Client verification steps:

1. Decode `signature` strictly (88 chars -> 64 bytes) and check canonical scalar `S < L` (little-endian `sig[32..63]`, `L = 2^252 + 27742317777372353535851937790883648493`). Reject `S >= L`.
2. Look up `kid` in the local Ed25519 key ring (skipping keys with `status === "revoked"`).
3. Serialize `{ kid, nonce, payload, server_time, type }` (without `signature`) using RFC 8785 JCS (keys sorted by UTF-16 code units, `-0 -> 0`, shortest ES6 number serialization, no `/` escaping).
4. Verify the Ed25519 signature over the UTF-8 JCS bytes.
5. Check `|localNowMs - server_time| <= clockSkewMs` and `server_time >= lastSeenServerTimeMs`.
6. For `SESSION_REVOKED`, invoke the revocation handler and close the socket. For request-response frames, check `frame.nonce === sentNonce` in constant time.

### Session key derivation (X25519 + HKDF-SHA256)

1. After TLS handshake, the server sends a signed `SERVER_HELLO`:
   ```json
   {
     "protocol_version": 2,
     "server_nonce": "<43-char b64url of 32 random bytes>",
     "server_time": 1765285400120,
     "server_x25519_pub": "<43-char b64url of 32-byte X25519 public key>"
   }
   ```
2. The client generates an ephemeral X25519 key pair and sends `AUTH_REQUEST` (`seq = 1`) with `client_x25519_pub`, `product`, `fingerprint`, and either `license_key` or `username` + plaintext `password` (sent verbatim over TLS; verified with Argon2id on the server).
3. Both sides derive the 32-byte session key:
   - `shared = X25519(priv, peer_pub)` (reject all-zero output in constant time per RFC 7748)
   - `salt = base64url_decode(server_nonce) || base64url_decode(auth_request.nonce)` (64 raw bytes)
   - `session_key = HKDF-SHA256(ikm = shared, salt = salt, info = "sls-v2-session", len = 32)`
   - Zero `shared` and the ephemeral private key immediately after derivation.

### Encrypted runtime variables (`GET_VARIABLE`)

With `"encrypt": true`, `VARIABLE_RESPONSE` encrypts the JSON payload with AES-256-GCM:

- Key: 32-byte `session_key`
- IV: random 12-byte IV (`iv`, standard base64)
- Auth tag: 16-byte GCM tag (`auth_tag`, standard base64)
- AAD: UTF-8 `"tls-var:" + product_id + ":" + lease_id + ":" + req_seq`

### Streaming file downloads (`DOWNLOAD_REQUEST`)

1. Client sends `DOWNLOAD_REQUEST` (`{ fileid, chunk_size? }`; server clamps `chunk_size` to `[4096, 262144]`).
2. Server sends signed `DOWNLOAD_META` (`fileid`, `filename`, `mime_type`, `version`, `file_size`, `sha256`, `chunk_size`, `total_chunks`).
3. For each `chunk_index` in `0 .. total_chunks - 1` (0 frames for empty files), server sends signed `DOWNLOAD_CHUNK` encrypted with AES-256-GCM:
   - Key: 32-byte `session_key`
   - IV: fresh 12-byte random IV per chunk (`iv`, standard base64)
   - AAD: UTF-8 `"${fileid}|${chunk_index}|${total_chunks}"` (uses client-facing `fileid` slug)
4. Server sends signed `DOWNLOAD_COMPLETE` (`fileid`, `sha256`, `total_bytes`, `total_chunks`).
5. Client writes decrypted chunks to `<out>.tmp`, verifies SHA-256 against both `DOWNLOAD_META.sha256` and `DOWNLOAD_COMPLETE.sha256` plus byte/chunk counts, and renames atomically to `<out>` (unlinking `<out>.tmp` on any error or mid-stream revocation).

## 2. HTTP response signatures

All JSON responses under `/api/v1/client/*` and `/api/v1/licenses/*` include:

- `Date`: RFC 7231 UTC timestamp
- `X-Server-Time`: Unix milliseconds string
- `X-Response-Nonce`: Echoed request nonce (for `POST /api/v1/client/challenge` HTTP `200`, the newly issued server challenge nonce)
- `Digest`: `sha-256=<standard_base64(SHA256(raw_wire_body_bytes))>`
- `X-License-Signature`:
  ```text
  keyid="<kid>", algorithm="ed25519", headers="(request-target) host date x-server-time x-response-nonce digest", signature="<88-char_std_b64>"
  ```

Signing input (6 lines joined by `\n`, no trailing newline):

```text
(request-target): <lowercase_method> <exact_path_and_query>
host: <lowercase_host_header>
date: <Date>
x-server-time: <X-Server-Time>
x-response-nonce: <X-Response-Nonce>
digest: <Digest>
```

When `Accept-Signature` is sent, the server also adds RFC 9421 headers (`Content-Digest: sha-256=:<b64>:`, `Signature-Input: sig1=(...)`, `Signature: sig1=:<b64>:`) covering all 9 components: `"@status"`, `"@method";req`, `"@path";req`, `"@query";req` (`"?"` when no query string is present), `"@authority";req`, `"date"`, `"x-server-time"`, `"x-response-nonce"`, and `"content-digest"`.

When `clientX25519Pub` is supplied to `/api/v1/client/activate`, `/login`, or `/variables`, returned variables are wrapped with `alg: "x25519+hkdf-sha256+aes-256-gcm"`, `HKDF-SHA256(shared, raw_serverNonce || raw_clientNonce, "sls-v2-session", 32)`, and route-specific AAD:

- Activate: `activate:<productId>:<licenseId>:<leaseId>`
- Login: `login:<productId>:<licenseId>:<leaseId>`
- Variables: `vars:<productId>:<licenseId>:<leaseId>`

## 3. Offline `.lic` certificate format

```text
-----BEGIN LICENSE CERTIFICATE-----
<64-col wrapped standard base64 of RFC 8785 JCS JSON envelope>
-----END LICENSE CERTIFICATE-----
```

Envelope JSON:

```json
{ "alg": "aes-256-gcm+ed25519 | base64+ed25519", "kid": "<kid>", "enc": "<...>", "sig": "<88-char std b64>" }
```

- Ed25519 signs UTF-8 `"<domain>/<kid>/<enc>"`, where `domain` is one of `license`, `machine`, `borrow`, `refresh`. Verify the signature (`S < L`) before decrypting or parsing JSON.
- For `aes-256-gcm+ed25519`:
  - `enc = "<ct_std_b64>.<iv_12B_std_b64>.<tag_16B_std_b64>"`
  - `IKM = (domain === "machine" || domain === "borrow") ? canonicalLicenseKey + ":" + fingerprint : canonicalLicenseKey`
  - `key = HKDF-SHA256(ikm = IKM, salt = kid, info = "sls-" + domain + "-cert-v1", len = 32)`
  - `AAD = "<domain>/<kid>/aes-256-gcm+ed25519"`
- For `base64+ed25519`: `enc = standard_base64(canonical_payload_json)`.
- Verification checks `payload.type === verifiedDomain`, local monotonic/watermark clock state, `issued_at <= now + skew`, `cert_ttl_expires_at`, `expires_at`, `consumable_until`, `revocation_epoch >= minRevocationEpoch`, `refresh_seq > lastRefreshSeq` (for `refresh`), constant-time `machine_fingerprint` match, and optional signed CRL.

## 4. License key format (Crockford Base32 MOD-1021)

Format: `<PREFIX>-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC` (`PREFIX` is 2-6 uppercase ASCII alphanumeric chars, followed by 25 Crockford chars encoding the top 125 bits of 16 random bytes, plus 2 Crockford check digits).

Normalization strips ASCII whitespace and `-`, uppercases, and splits at offset `-27`:
- The prefix is kept verbatim (`I`, `L`, `O` in prefixes like `PRO`, `SLS`, `LIC` are not remapped).
- The 27-char suffix maps `I`/`L -> 1` and `O -> 0`, then validates against `0123456789ABCDEFGHJKMNPQRSTVWXYZ`.

Checksum over `prefix + body25` using `UNIFIED_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZILOU"`:

```text
acc = 1
for ch in (prefix + body25):
    acc = (acc * 37 + index(ch)) % 1021
acc = (acc * 37) % 1021
check = [CROCKFORD[acc >> 5], CROCKFORD[acc & 31]]
```

The database never stores plaintext license keys; it stores only `HMAC-SHA256(KEY_PEPPER, canonicalKey)` along with `key_prefix` and `key_last4`.

## 5. Encrypted backup format (`.slsbk`)

```text
[ "SLSBK1" (6 bytes, AAD) ][ IV (12 bytes) ][ AES-256-GCM ciphertext ][ Auth tag (16 bytes) ]
```

Key derivation: `HKDF-SHA256(ikm = MASTER_KEK, salt = IV, info = "sls-db-backup-v1", len = 32)`. Restore validates `PRAGMA integrity_check === 'ok'`, verifies core tables, and removes stale `-wal`/`-shm` sidecars before atomic rename.
