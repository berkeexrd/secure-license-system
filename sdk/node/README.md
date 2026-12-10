# `@sls/sdk-node` — Zero-Dependency Node.js / TypeScript Client SDK

Official client SDK for **Secure License System v2.0** built strictly on Node.js 22 built-ins (`node:crypto`, `node:tls`, `node:net`, `node:fs`, `node:os`, `node:events`, `node:stream`, global `fetch`) with **zero runtime dependencies** (`"dependencies": {}`).

---

## Features

- **`LicenseHttpClient`**:
  - Supports all 16 `/api/v1/client/*` routes plus `GET /.well-known/jwks.json` and `GET /api/v1/products/:id/crl`.
  - Automatically verifies **Ed25519** (`X-License-Signature`) over raw wire bytes before `JSON.parse()`, enforces RFC 8032 canonical `S < L`, validates `Digest`, `X-Response-Nonce`, clock skew, and monotonic `lastSeenServerTimeMs` rollback protection.
  - Supports optional strict **RFC 9421** HTTP Message Signatures (`requestRfc9421: true`).
  - Rate-limited, deduplicated JWKS refresh-on-miss for zero-downtime key rotation (validating RFC 7638 `kid` thumbprints and skipping `status === 'revoked'` keys).
  - Automatic ephemeral **X25519 + HKDF-SHA256 + AES-256-GCM** decryption for `activate`, `login`, and `getVariables`.
  - O(1) RAM streaming `downloadFile()` with `X-Content-SHA256` verification, Range support, atomic rename, and automatic temp-file cleanup on mismatch.
  - Managed `startHeartbeatLoop()` / `stopHeartbeatLoop()` tracking rotated `leaseToken` values.
- **`LicenseTlsClient`** (`EventEmitter`):
  - Full Protocol v2 `uint32be` framed TLS 1.3/1.2 AEAD-only client with SHA-256 SPKI certificate pinning (`pinSpkiSha256`).
  - Verifies Ed25519 + `S < L` + clock skew/rollback on `SERVER_HELLO` and every server frame.
  - Streaming multi-chunk & 0-byte AES-256-GCM downloads with SHA-256 verification and real-time `'revoked'` events on `SESSION_REVOKED`.
- **Offline Verification & HWID**:
  - `verifyOfflineLicenseCert(pem, opts)` across all 4 domains (`license`, `machine`, `borrow`, `refresh`), both algorithms (`aes-256-gcm+ed25519`, `base64+ed25519`), Crockford Base32 key normalization, optional signed CRL enforcement, and `ClockGuard` / mode-`0600` HMAC `FileClockStateStore`.
  - `createOfflineActivationRequest(opts)` for air-gapped `.req` workflows.
  - `collectHwid(productScope?)` cross-platform multi-component hardware fingerprinter.

---

## Build & Test

```bash
# Compile TypeScript -> sdk/node/dist/index.js + index.d.ts
npx tsc -p sdk/node/tsconfig.json

# Lint with zero errors and zero warnings
npx eslint sdk/node/src

# Run 3-layer test suite (crypto/offline, active MITM security, live M2 server integration)
node --test sdk/node/tests/*.test.mjs
```

---

## Usage Examples

### HTTP Client (Ed25519 + RFC 9421 + X25519 Variables)

```ts
import { collectHwid, LicenseHttpClient } from '@sls/sdk-node';

const client = new LicenseHttpClient({
  baseUrl: 'http://127.0.0.1:3000',
  autoFetchJwks: true,
  requestRfc9421: true,
});

const hw = collectHwid('my-app');
const act = await client.activate({
  product: 'my-app',
  licenseKey: 'APP-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC',
  fingerprint: hw.fingerprint,
  components: hw.components.map(({ type, value }) => ({ type, value })),
  encryptVariables: true,
});

if (act.body.valid && act.body.data) {
  console.log('Lease active until:', act.body.data.expiresAt);
  console.log('Decrypted runtime variables:', act.body.data.variables);
}
```

### TLS 1.3 Socket Client (SPKI Pinning + Live Revocation)

```ts
import fs from 'node:fs';
import { collectHwid, LicenseTlsClient } from '@sls/sdk-node';

const tlsClient = new LicenseTlsClient({
  host: '127.0.0.1',
  port: 8443,
  publicKey: process.env.SLS_ED25519_PUBKEY_B64URL!,
  ca: fs.readFileSync('./certificates/server.crt'),
  pinSpkiSha256: process.env.SLS_SPKI_SHA256!,
  tls13Only: true,
});

tlsClient.on('revoked', ({ code, reason }) => {
  console.error(`Session revoked immediately (${code}): ${reason}`);
});

await tlsClient.connect();
await tlsClient.authenticate({
  product: 'my-app',
  licenseKey: 'APP-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC',
  fingerprint: collectHwid('my-app').fingerprint,
});

const secretVar = await tlsClient.getVariable('api_secret', { encrypt: true });
await tlsClient.downloadFile('app-bundle', './app-bundle.bin');
await tlsClient.logout();
```

### Offline `.lic` Verification with Persistent Clock Guard

```ts
import fs from 'node:fs';
import { ClockGuard, FileClockStateStore, verifyOfflineLicenseCert } from '@sls/sdk-node';

const guard = new ClockGuard({
  store: new FileClockStateStore('./.clock-watermark.json', 'my-machine-fp'),
});

const result = verifyOfflineLicenseCert(fs.readFileSync('./machine.lic', 'utf8'), {
  publicKey: process.env.SLS_ED25519_PUBKEY_B64URL!,
  licenseKey: 'APP-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC',
  fingerprint: 'my-machine-fp',
  clockGuard: guard,
});
```
