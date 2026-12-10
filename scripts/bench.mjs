#!/usr/bin/env node
/**
 * Performance benchmark for Secure License System v2.0.
 * Measures:
 *  1. Cached hot-path POST /api/v1/client/validate RTT (p50/p95/p99/mean/rps)
 *  2. 100% Ed25519 HTTP response signature verification latency & throughput
 *  3. O(1) RAM encrypted vault streaming download throughput (MB/s + SHA-256 + RSS delta)
 *
 * Supports self-hosted mode (in an isolated mktemp dir) OR external --url target mode.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '..');

function printHelp() {
  process.stdout.write(
    [
      'Usage: node scripts/bench.mjs [options]',
      '',
      'Options:',
      '  --url <baseUrl>       Target an already-running server instead of self-hosting',
      '  --product <slug>      Product slug when using --url',
      '  --key <licenseKey>    License key when using --url',
      '  --warmup <n>          Warmup validation requests (default: 100)',
      '  --iterations <n>      Measured validation requests (default: 1000)',
      '  --file-mb <n>         Vault streaming test artifact size in MiB (default: 16)',
      '  --download-runs <n>   Number of streaming download runs (default: 3)',
      '  --assert-p95-ms <ms>  Fail with exit code 1 if validate p95 exceeds threshold',
      '  --json                Emit machine-readable JSON benchmark report',
      '  --help                Show this help message',
      '',
    ].join('\n'),
  );
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

function httpRequestKeepAlive(agent, urlObj, method, headers, bodyBuf) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        protocol: urlObj.protocol,
        hostname: urlObj.hostname,
        port: urlObj.port,
        path: `${urlObj.pathname}${urlObj.search}`,
        method,
        agent,
        headers: {
          ...headers,
          ...(bodyBuf ? { 'Content-Length': String(bodyBuf.byteLength) } : {}),
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            rawBody: Buffer.concat(chunks),
          });
        });
      },
    );
    req.on('error', reject);
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

function streamDownloadKeepAlive(agent, urlObj) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        protocol: urlObj.protocol,
        hostname: urlObj.hostname,
        port: urlObj.port,
        path: `${urlObj.pathname}${urlObj.search}`,
        method: 'GET',
        agent,
      },
      (res) => {
        const hash = crypto.createHash('sha256');
        let bytes = 0;
        res.on('data', (chunk) => {
          hash.update(chunk);
          bytes += chunk.byteLength;
        });
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            bytes,
            sha256: hash.digest('hex'),
          });
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

async function main() {
  const { values } = parseArgs({
    options: {
      url: { type: 'string' },
      product: { type: 'string' },
      key: { type: 'string' },
      warmup: { type: 'string', default: '100' },
      iterations: { type: 'string', default: '1000' },
      'file-mb': { type: 'string', default: '16' },
      'download-runs': { type: 'string', default: '3' },
      'assert-p95-ms': { type: 'string' },
      json: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
  });

  if (values.help) {
    printHelp();
    return;
  }

  const warmup = Math.max(0, Number(values.warmup));
  const iterations = Math.max(10, Number(values.iterations));
  const fileMb = Math.max(1, Number(values['file-mb']));
  const downloadRuns = Math.max(1, Number(values['download-runs']));
  const assertP95Ms = values['assert-p95-ms'] !== undefined ? Number(values['assert-p95-ms']) : null;

  const coreEntry = path.join(REPO_ROOT, 'packages', 'core', 'dist', 'index.js');
  const serverAppEntry = path.join(REPO_ROOT, 'server', 'dist', 'app.js');
  if (!fs.existsSync(coreEntry)) {
    throw new Error(`Compiled @sls/core not found at ${coreEntry}. Run \`npm run build\` first.`);
  }
  const core = await import(pathToFileURL(coreEntry).href);

  let tmpDir = null;
  let builtServer = null;
  let baseUrl = values.url ? values.url.replace(/\/+$/, '') : '';
  let productSlug = values.product ?? 'bench-app';
  let licenseKey = values.key ?? '';
  let leaseToken = null;
  let vaultFileId = null;
  let vaultExpectedSha = null;

  const fingerprint = crypto.createHash('sha256').update('sls-bench-machine-1').digest('hex');
  const agent = new http.Agent({ keepAlive: true, maxSockets: 8 });

  try {
    if (!baseUrl) {
      if (!fs.existsSync(serverAppEntry)) {
        throw new Error(`Compiled server not found at ${serverAppEntry}. Run \`npm run build\` first.`);
      }
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sls-bench-'));
      const { buildServer } = await import(pathToFileURL(serverAppEntry).href);
      builtServer = await buildServer({
        env: {
          NODE_ENV: 'test',
          LOG_LEVEL: 'silent',
          SERVER_MODE: 'http',
          HTTP_HOST: '127.0.0.1',
          HTTP_PORT: '0',
          TLS_ENABLED: 'false',
          DB_PATH: path.join(tmpDir, 'bench.db'),
          VAULT_DIR: path.join(tmpDir, 'vault'),
          MASTER_KEK: crypto.randomBytes(32).toString('hex'),
          KEY_PEPPER: crypto.randomBytes(32).toString('hex'),
          TOKEN_PEPPER: crypto.randomBytes(32).toString('hex'),
          RATE_LIMIT_ENABLED: 'false',
        },
      });
      const addrs = await builtServer.start();
      baseUrl = addrs.httpUrl;

      const c = builtServer.ctx.core;
      const prod = c.products.create({ slug: productSlug, name: 'Bench Product', keyPrefix: 'BNC' });
      const pol = c.policies.create({
        productId: prod.id,
        name: 'Bench Policy',
        model: 'FLOATING',
        maxMachines: 10,
      });
      const lic = c.licenses.create({ productId: prod.id, policyId: pol.id });
      licenseKey = lic.plaintextKey;

      const act = c.machinesAndLeases.activate({
        licenseId: lic.license.id,
        fingerprint,
        sessionType: 'client_http',
        clientIp: '127.0.0.1',
      });
      leaseToken = act.leaseToken;

      // Generate deterministic streaming artifact of `fileMb` MiB without buffering whole file in RAM
      vaultFileId = 'bench-artifact';
      const chunkBuf = crypto.randomBytes(64 * 1024);
      const totalChunks = (fileMb * 1024 * 1024) / chunkBuf.byteLength;
      const expectedHasher = crypto.createHash('sha256');
      let emitted = 0;
      const genStream = new Readable({
        read() {
          if (emitted >= totalChunks) {
            this.push(null);
            return;
          }
          emitted++;
          expectedHasher.update(chunkBuf);
          this.push(chunkBuf);
        },
      });
      const uploaded = await c.fileVault.uploadStream({
        productId: prod.id,
        fileid: vaultFileId,
        filename: 'bench-artifact.bin',
        mimeType: 'application/octet-stream',
        stream: genStream,
      });
      vaultExpectedSha = uploaded.sha256Hash;
    } else if (!licenseKey) {
      throw new Error('--key <licenseKey> is required when using --url');
    }

    // Fetch JWKS and build KeyObject map
    const jwksUrl = new URL(`${baseUrl}/.well-known/jwks.json`);
    const jwksResp = await httpRequestKeepAlive(agent, jwksUrl, 'GET', { Accept: 'application/json' });
    if (jwksResp.status !== 200) {
      throw new Error(`Failed to fetch JWKS from ${jwksUrl.toString()} (HTTP ${jwksResp.status})`);
    }
    const jwks = JSON.parse(jwksResp.rawBody.toString('utf8'));
    const pubKeyByKid = new Map();
    for (const k of jwks.keys ?? []) {
      if (k.status !== 'revoked' && k.kty === 'OKP' && k.crv === 'Ed25519' && k.x) {
        pubKeyByKid.set(k.kid, core.ed25519PublicKeyFromRaw(k.x));
      }
    }

    const validateUrl = new URL(`${baseUrl}/api/v1/client/validate`);
    const reqBody = Buffer.from(
      JSON.stringify({
        product: productSlug,
        licenseKey,
        fingerprint,
      }),
      'utf8',
    );

    // 1. Warmup HotCache
    for (let i = 0; i < warmup; i++) {
      const nonce = crypto.randomBytes(18).toString('base64url');
      const r = await httpRequestKeepAlive(
        agent,
        validateUrl,
        'POST',
        {
          'Content-Type': 'application/json',
          'X-Request-Nonce': nonce,
          'X-Request-Timestamp': String(Date.now()),
        },
        reqBody,
      );
      if (r.status !== 200) {
        throw new Error(`Warmup validate returned HTTP ${r.status}: ${r.rawBody.toString('utf8')}`);
      }
    }

    // 2. Measured cached validate RTT + 100% Ed25519 signature verification
    const rttSamples = [];
    const verifySamples = [];
    const wallStartNs = process.hrtime.bigint();

    for (let i = 0; i < iterations; i++) {
      const nonce = crypto.randomBytes(18).toString('base64url');
      const t0 = process.hrtime.bigint();
      const r = await httpRequestKeepAlive(
        agent,
        validateUrl,
        'POST',
        {
          'Content-Type': 'application/json',
          'X-Request-Nonce': nonce,
          'X-Request-Timestamp': String(Date.now()),
        },
        reqBody,
      );
      const t1 = process.hrtime.bigint();
      if (r.status !== 200) {
        throw new Error(`Validate iteration ${i} failed with HTTP ${r.status}`);
      }
      rttSamples.push(Number(t1 - t0) / 1e6);

      const v0 = process.hrtime.bigint();
      const verified = core.verifyHttpResponseSignature(
        {
          method: 'POST',
          url: `${validateUrl.pathname}${validateUrl.search}`,
          host: validateUrl.host.toLowerCase(),
          statusCode: r.status,
          date: String(r.headers.date ?? ''),
          serverTimeMs: Number(r.headers['x-server-time']),
          responseNonce: String(r.headers['x-response-nonce'] ?? ''),
          rawBody: r.rawBody,
          digestHeader: String(r.headers.digest ?? ''),
          signatureHeader: String(r.headers['x-license-signature'] ?? ''),
          expectedNonce: nonce,
        },
        (kid) => pubKeyByKid.get(kid) ?? null,
      );
      const v1 = process.hrtime.bigint();
      if (!verified.valid) {
        throw new Error(`Ed25519 signature verification failed on iteration ${i}: ${verified.reason}`);
      }
      verifySamples.push(Number(v1 - v0) / 1e6);
    }

    const totalSec = Number(process.hrtime.bigint() - wallStartNs) / 1e9;
    rttSamples.sort((a, b) => a - b);
    verifySamples.sort((a, b) => a - b);

    const rttMean = rttSamples.reduce((a, b) => a + b, 0) / rttSamples.length;
    const verifyMean = verifySamples.reduce((a, b) => a + b, 0) / verifySamples.length;

    // 3. O(1) RAM encrypted vault streaming download benchmark (self-hosted mode)
    let vaultStats = null;
    if (leaseToken && vaultFileId) {
      const rssBefore = process.memoryUsage().rss;
      const runMbPerSec = [];
      let totalDownloadedBytes = 0;
      for (let rIdx = 0; rIdx < downloadRuns; rIdx++) {
        const ticketUrl = new URL(`${baseUrl}/api/v1/client/files/${vaultFileId}/ticket`);
        const tBody = Buffer.from(JSON.stringify({ leaseToken }), 'utf8');
        const tResp = await httpRequestKeepAlive(
          agent,
          ticketUrl,
          'POST',
          {
            'Content-Type': 'application/json',
            'X-Request-Nonce': crypto.randomBytes(18).toString('base64url'),
            'X-Request-Timestamp': String(Date.now()),
          },
          tBody,
        );
        if (tResp.status !== 200) {
          throw new Error(`Failed to obtain vault download ticket (HTTP ${tResp.status})`);
        }
        const ticket = JSON.parse(tResp.rawBody.toString('utf8')).data.ticket;
        const dlUrl = new URL(`${baseUrl}/api/v1/client/files/${vaultFileId}/download?ticket=${encodeURIComponent(ticket)}`);

        const d0 = process.hrtime.bigint();
        const dl = await streamDownloadKeepAlive(agent, dlUrl);
        const dSec = Number(process.hrtime.bigint() - d0) / 1e9;
        if (dl.status !== 200 || dl.sha256 !== vaultExpectedSha) {
          throw new Error(`Vault streaming download integrity mismatch (status=${dl.status})`);
        }
        totalDownloadedBytes = dl.bytes;
        runMbPerSec.push(dl.bytes / (1024 * 1024) / dSec);
      }
      const rssAfter = process.memoryUsage().rss;
      const avgMbPerSec = runMbPerSec.reduce((a, b) => a + b, 0) / runMbPerSec.length;
      vaultStats = {
        fileSizeBytes: totalDownloadedBytes,
        runs: downloadRuns,
        throughputMiBPerSec: round2(avgMbPerSec),
        rssDeltaMiB: round2((rssAfter - rssBefore) / (1024 * 1024)),
        sha256Verified: true,
      };
    }

    const report = {
      ok: true,
      mode: values.url ? 'external' : 'self-hosted',
      nodeVersion: process.versions.node,
      platform: `${os.platform()}/${os.arch()}`,
      validate: {
        warmup,
        iterations,
        p50Ms: round2(percentile(rttSamples, 50)),
        p95Ms: round2(percentile(rttSamples, 95)),
        p99Ms: round2(percentile(rttSamples, 99)),
        meanMs: round2(rttMean),
        minMs: round2(rttSamples[0]),
        maxMs: round2(rttSamples[rttSamples.length - 1]),
        rps: round2(iterations / totalSec),
        ed25519VerifiedCount: iterations,
        ed25519VerifyMeanMs: round2(verifyMean),
        ed25519VerifyP95Ms: round2(percentile(verifySamples, 95)),
      },
      vaultStream: vaultStats,
    };

    if (values.json) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      process.stdout.write(
        [
          '=== Secure License System v2.0 Benchmark ===',
          `Mode:       ${report.mode} (Node ${report.nodeVersion}, ${report.platform})`,
          `Validate:   ${iterations} reqs | p50=${report.validate.p50Ms}ms | p95=${report.validate.p95Ms}ms | p99=${report.validate.p99Ms}ms | mean=${report.validate.meanMs}ms | ${report.validate.rps} req/s`,
          `Ed25519:    100% verified (${iterations}/${iterations}) | mean=${report.validate.ed25519VerifyMeanMs}ms | p95=${report.validate.ed25519VerifyP95Ms}ms`,
          ...(vaultStats
            ? [
                `Vault I/O:  ${fileMb} MiB x ${downloadRuns} runs | ${vaultStats.throughputMiBPerSec} MiB/s | RSS delta=${vaultStats.rssDeltaMiB} MiB | SHA-256 verified`,
              ]
            : []),
        ].join('\n') + '\n',
      );
    }

    if (assertP95Ms !== null && report.validate.p95Ms > assertP95Ms) {
      throw new Error(
        `Validate p95 (${report.validate.p95Ms}ms) exceeded --assert-p95-ms threshold (${assertP95Ms}ms)`,
      );
    }
  } finally {
    agent.destroy();
    if (builtServer) await builtServer.stop();
    if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[bench] ERROR: ${message}\n`);
  process.exit(1);
});
