import http from 'node:http';
import { type JwksDocument, randomBase64Url } from '@sls/core';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
  verifyClientHttpSignature,
} from './helpers/test-server.js';

describe('09. Hot-Path Latency Benchmark (Cached POST /api/v1/client/validate p95 < 10ms)', () => {
  const handles: TestServerHandle[] = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.cleanup();
    }
  });

  it('achieves warmed cached POST /api/v1/client/validate p95 < 10 ms with full Ed25519 HTTP signing over keep-alive', async () => {
    const srv = await createTestServer({
      env: {
        RATE_LIMIT_ENABLED: 'true',
        RATE_LIMIT_GLOBAL_RPM: '50000',
        RATE_LIMIT_VALIDATE_RPM: '50000',
      },
    });
    handles.push(srv);

    const { product, licenseKey } = seedBasicFixture(srv.core, {
      policy: { model: 'PERPETUAL', maxMachines: null },
    });

    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();
    const agent = new http.Agent({ keepAlive: true, maxSockets: 4 });

    try {
      // Warmup (50 requests populates HotCache, V8 JIT, SQLite page cache, keep-alive socket)
      for (let i = 0; i < 50; i++) {
        const res = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
          method: 'POST',
          agent,
          body: {
            product: product.slug,
            licenseKey,
            nonce: randomBase64Url(20),
            timestamp: Date.now(),
          },
        });
        expect(res.statusCode).toBe(200);
      }

      // Measure 200 sequential warmed cached requests
      const latenciesMs: number[] = [];
      for (let i = 0; i < 200; i++) {
        const nonce = randomBase64Url(20);
        const startNs = process.hrtime.bigint();
        const res = await rawHttpRequest(srv.httpPort, '/api/v1/client/validate', {
          method: 'POST',
          agent,
          body: {
            product: product.slug,
            licenseKey,
            nonce,
            timestamp: Date.now(),
          },
        });
        const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
        latenciesMs.push(elapsedMs);
        expect(res.statusCode).toBe(200);

        // Spot-check Ed25519 signature integrity on sampled iterations
        if (i === 0 || i === 100 || i === 199) {
          const check = verifyClientHttpSignature({
            method: 'POST',
            url: '/api/v1/client/validate',
            host: `127.0.0.1:${srv.httpPort}`,
            resp: res,
            jwks,
            expectedNonce: nonce,
          });
          expect(check.primary.valid).toBe(true);
        }
      }

      const sorted = [...latenciesMs].sort((a, b) => a - b);
      const pct = (p: number): number =>
        sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)];
      const p50 = pct(50);
      const p95 = pct(95);
      const p99 = pct(99);
      const mean = latenciesMs.reduce((a, b) => a + b, 0) / latenciesMs.length;

      console.info(
        `[BENCH] Cached POST /api/v1/client/validate (n=200, Ed25519 signed): p50=${p50.toFixed(2)}ms p95=${p95.toFixed(2)}ms p99=${p99.toFixed(2)}ms mean=${mean.toFixed(2)}ms`,
      );

      expect(p95).toBeLessThan(10);
    } finally {
      agent.destroy();
    }
  });
});
