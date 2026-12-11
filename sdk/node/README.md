# `@sls/sdk-node`

Node.js / TypeScript client SDK built solely on Node 22 built-ins (`node:crypto`, `node:tls`, `node:net`, `node:fs`, `node:os`, `node:events`, `node:stream`, global `fetch`) with zero runtime dependencies.

## API overview

- `LicenseHttpClient`: Covers `/api/v1/client/*`, `/.well-known/jwks.json`, and `/api/v1/products/:id/crl`. Verifies Ed25519 (`X-License-Signature`, optional RFC 9421 via `requestRfc9421: true`) over raw response bytes before parsing JSON, checks `Digest`, `X-Response-Nonce`, clock skew, and monotonic `lastSeenServerTimeMs`, refreshes JWKS automatically on unknown `kid`, decrypts X25519-wrapped variables, streams `downloadFile()` with `X-Content-SHA256` verification, and manages heartbeat loops with rotated `leaseToken` tracking.
- `LicenseTlsClient` (`EventEmitter`): Protocol v2 `uint32be`-framed TLS 1.3/1.2 client with SPKI pinning (`pinSpkiSha256`), Ed25519 verification on every server frame, streaming AES-256-GCM downloads, and `'revoked'` events on `SESSION_REVOKED`.
- Offline & HWID helpers: `verifyOfflineLicenseCert`, `createOfflineActivationRequest`, `ClockGuard`, `FileClockStateStore`, `Ed25519KeyRing`, and `collectHwid`.

## Build and test

```bash
npx tsc -p sdk/node/tsconfig.json
npx eslint sdk/node/src
node --test sdk/node/tests/*.test.mjs
```

## Examples

### HTTP client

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
  console.log('Variables:', act.body.data.variables);
}
```

### TLS 1.3 socket client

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
  console.error(`Session revoked (${code}): ${reason}`);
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

### Offline `.lic` verification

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
