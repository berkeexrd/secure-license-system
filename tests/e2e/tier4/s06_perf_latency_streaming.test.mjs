import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { once } from 'node:events';
import { open, readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { performance } from 'node:perf_hooks';

import { uid, makeFingerprint, makeComponents } from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import { randomNonce, verifySignedResponse } from '../lib/crypto.mjs';

function pick(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

function percentile(values, p) {
  assert.ok(values.length > 0, 'percentile requires non-empty array');
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

async function readProcMemoryBytes(pid) {
  const statusText = await readFile(`/proc/${pid}/status`, 'utf8');
  const rssMatch = /^VmRSS:\s+(\d+)\s+kB$/m.exec(statusText);
  const hwmMatch = /^VmHWM:\s+(\d+)\s+kB$/m.exec(statusText);
  assert.ok(rssMatch, `could not read VmRSS for pid ${pid}`);
  assert.ok(hwmMatch, `could not read VmHWM for pid ${pid}`);
  return {
    rssBytes: Number(rssMatch[1]) * 1024,
    hwmBytes: Number(hwmMatch[1]) * 1024,
  };
}

function keepAlivePostJson({ agent, host, port, reqPath, bodyBuf, nonce, timestamp }) {
  return new Promise((resolve, reject) => {
    const t0 = performance.now();
    const hostHeader = `${host}:${port}`;
    const req = http.request(
      {
        agent,
        host,
        port,
        method: 'POST',
        path: reqPath,
        headers: {
          host: hostHeader,
          'content-type': 'application/json',
          'content-length': String(bodyBuf.byteLength),
          'accept-encoding': 'identity',
          'x-request-nonce': nonce,
          'x-request-timestamp': String(timestamp),
          connection: 'keep-alive',
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('error', reject);
        res.on('end', () => {
          const clientDurationMs = performance.now() - t0;
          const rawBody = Buffer.concat(chunks);
          let json = null;
          try {
            json = JSON.parse(rawBody.toString('utf8'));
          } catch {
            json = null;
          }
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            rawBody,
            json,
            clientDurationMs,
            host: hostHeader,
            pathAndQuery: reqPath,
            nonce,
          });
        });
      },
    );
    req.on('error', reject);
    req.end(bodyBuf);
  });
}

async function streamMultipartZipUpload({ host, port, cookieHeader, csrfToken, fields, filename, totalBytes }) {
  const boundary = `----SlsStreamBench${crypto.randomBytes(12).toString('hex')}`;
  const headerChunks = [];
  for (const [key, val] of Object.entries(fields)) {
    headerChunks.push(
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="${key}"\r\n\r\n${String(val)}\r\n`,
        'utf8',
      ),
    );
  }
  headerChunks.push(
    Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\nContent-Type: application/zip\r\n\r\n`,
      'utf8',
    ),
  );
  const preamble = Buffer.concat(headerChunks);
  const epilogue = Buffer.from(`\r\n--${boundary}--\r\n`, 'utf8');
  const contentLength = preamble.byteLength + totalBytes + epilogue.byteLength;

  const sha256 = crypto.createHash('sha256');
  const chunkSize = 64 * 1024;
  const patternChunk = Buffer.alloc(chunkSize);
  for (let i = 0; i < chunkSize; i += 1) {
    patternChunk[i] = (i * 73 + 19) & 0xff;
  }
  const firstChunk = Buffer.from(patternChunk);
  // Valid ZIP magic bytes PK\x03\x04 at offset 0
  firstChunk[0] = 0x50;
  firstChunk[1] = 0x4b;
  firstChunk[2] = 0x03;
  firstChunk[3] = 0x04;

  return new Promise((resolve, reject) => {
    const ac = new AbortController();
    const { signal } = ac;
    let settled = false;
    let expectedSha256 = null;

    const abortWriter = (reason) => {
      if (!ac.signal.aborted) {
        ac.abort(reason);
      }
    };

    const failOnce = (err) => {
      abortWriter(err);
      if (!settled) {
        settled = true;
        reject(err);
      }
    };

    const req = http.request(
      {
        host,
        port,
        method: 'POST',
        path: '/api/v1/admin/files/upload',
        headers: {
          'content-type': `multipart/form-data; boundary=${boundary}`,
          'content-length': String(contentLength),
          'accept-encoding': 'identity',
          cookie: cookieHeader,
          'x-csrf-token': csrfToken,
        },
      },
      (res) => {
        const resChunks = [];
        res.on('data', (c) => resChunks.push(c));
        res.once('error', failOnce);
        res.once('end', () => {
          abortWriter(new Error('response ended'));
          if (settled) {
            if (!req.writableEnded && !req.destroyed) req.destroy();
            return;
          }
          settled = true;
          if (!req.writableEnded && !req.destroyed) req.destroy();
          const raw = Buffer.concat(resChunks);
          const text = raw.toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            json = null;
          }
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            text,
            json,
            expectedSha256,
          });
        });
      },
    );

    req.once('close', () => abortWriter(new Error('request closed')));
    req.once('error', failOnce);

    const waitDrain = async () => {
      if (signal.aborted || req.destroyed || req.writableEnded) return false;
      try {
        await once(req, 'drain', { signal });
        return !(signal.aborted || req.destroyed || req.writableEnded);
      } catch (err) {
        if (err?.name === 'AbortError' || signal.aborted) {
          return false;
        }
        throw err;
      }
    };

    (async () => {
      if (signal.aborted || req.destroyed) return;
      if (!req.write(preamble)) {
        if (!(await waitDrain())) return;
      }
      let remaining = totalBytes;
      let isFirst = true;
      while (remaining > 0) {
        if (signal.aborted || req.destroyed) return;
        const sliceLen = Math.min(chunkSize, remaining);
        const src = isFirst ? firstChunk : patternChunk;
        const slice = sliceLen === chunkSize ? src : src.subarray(0, sliceLen);
        isFirst = false;
        sha256.update(slice);
        remaining -= sliceLen;
        if (!req.write(slice)) {
          if (!(await waitDrain())) return;
        }
      }
      if (signal.aborted || req.destroyed) return;
      expectedSha256 = sha256.digest('hex');
      if (!req.write(epilogue)) {
        if (!(await waitDrain())) return;
      }
      if (!signal.aborted && !req.destroyed && !req.writableEnded) {
        req.end();
      }
    })().catch((err) => {
      if (err?.name === 'AbortError' || signal.aborted) return;
      if (!req.destroyed) req.destroy(err);
      failOnce(err);
    });
  });
}

function streamDownloadAndHash({ host, port, reqPath }) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    let bytesReceived = 0;

    const req = http.request(
      {
        host,
        port,
        method: 'GET',
        path: reqPath,
        headers: {
          'accept-encoding': 'identity',
        },
      },
      (res) => {
        res.on('data', (chunk) => {
          bytesReceived += chunk.byteLength;
          hash.update(chunk);
        });
        res.on('error', reject);
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            bytesReceived,
            sha256: hash.digest('hex'),
          });
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

test('T4-06: Hot-path latency benchmark (500 cached validates p95 < 10ms) & 50 MiB streaming upload/download bounded RSS/HWM', async (t) => {
  let isolated = null;
  let agent = null;

  try {
    isolated = await spawnIsolatedServer({
      prefix: 'sls-t4-s06-',
      env: {
        RATE_LIMIT_ENABLED: 'false',
      },
    });

    const admin = new AdminClient(isolated.env.baseUrl);
    const client = new ClientApi(isolated.env.baseUrl);

    const loginRes = await admin.login(isolated.env.admin.username, isolated.env.admin.password);
    assert.strictEqual(loginRes.status, 200, `isolated admin login failed: ${loginRes.text}`);

    const jwks = await client.fetchJwks(true);
    assert.ok(jwks.keys.length >= 1);

    const product = await admin.createProduct({
      description: 'Tier 4 Perf & Streaming Benchmark Product',
      enumeration_protection: 'STANDARD',
    });
    const policy = await admin.createPolicy(product.id, {
      name: `PerfBench-${uid('pol')}`,
      model: 'SUBSCRIPTION',
      duration_seconds: 86_400 * 30,
      expiration_basis: 'FROM_CREATION',
      max_machines: 5,
      lease_ttl_seconds: 300,
    });
    const license = await admin.createLicense({ product_id: product.id, policy_id: policy.id });
    const licenseKey = pick(license, 'key', 'licenseKey', 'license_key');
    assert.ok(licenseKey);

    const fp = makeFingerprint(`perf-host-${uid('fp')}`);
    const components = makeComponents(`perf-host-${uid('c')}`);

    const actRes = await client.activate({
      product: product.slug,
      licenseKey,
      fingerprint: fp,
      components,
      machineName: 'perf-bench-box',
      platform: 'linux',
    });
    assert.strictEqual(actRes.status, 200);
    const leaseToken = pick(actRes.json?.data, 'leaseToken', 'lease_token');
    assert.ok(leaseToken);

    agent = new http.Agent({ keepAlive: true, maxSockets: 4 });

    await t.test('Part A: 500 cached POST /api/v1/client/validate requests sustain server & client p95 < 10 ms', async () => {
      const payloadBuf = Buffer.from(
        JSON.stringify({
          product: product.slug,
          licenseKey,
          fingerprint: fp,
        }),
        'utf8',
      );

      // Warm up hot LRU cache with 30 requests
      for (let i = 0; i < 30; i += 1) {
        const warm = await keepAlivePostJson({
          agent,
          host: isolated.env.httpHost,
          port: isolated.env.httpPort,
          reqPath: '/api/v1/client/validate',
          bodyBuf: payloadBuf,
          nonce: randomNonce(24),
          timestamp: Date.now(),
        });
        assert.strictEqual(warm.status, 200, `warmup #${i} failed: ${warm.status}`);
        assert.strictEqual(warm.json?.valid, true);
        assert.strictEqual(warm.json?.code, 'VALID');
      }

      const TOTAL = 500;
      const serverLatencies = [];
      const clientLatencies = [];
      const samplesToVerify = [];

      for (let i = 0; i < TOTAL; i += 1) {
        const res = await keepAlivePostJson({
          agent,
          host: isolated.env.httpHost,
          port: isolated.env.httpPort,
          reqPath: '/api/v1/client/validate',
          bodyBuf: payloadBuf,
          nonce: randomNonce(24),
          timestamp: Date.now(),
        });

        assert.strictEqual(res.status, 200, `validate #${i} returned HTTP ${res.status}`);
        assert.strictEqual(res.json?.valid, true, `validate #${i} valid !== true`);
        assert.strictEqual(res.json?.code, 'VALID', `validate #${i} code !== VALID`);

        const xrt = res.headers['x-response-time'];
        assert.ok(typeof xrt === 'string', `validate #${i} missing X-Response-Time header`);
        const m = /^(\d+(?:\.\d+)?)\s*ms$/i.exec(xrt.trim());
        assert.ok(m, `validate #${i} invalid X-Response-Time format: "${xrt}"`);
        serverLatencies.push(Number(m[1]));
        clientLatencies.push(res.clientDurationMs);

        // Capture >= 40 samples across start, middle, and end for full cryptographic Ed25519 verification
        if (i < 10 || i >= TOTAL - 10 || i % 20 === 0) {
          samplesToVerify.push(res);
        }
      }

      assert.ok(samplesToVerify.length >= 40, `expected >= 40 crypto samples, got ${samplesToVerify.length}`);
      for (const sample of samplesToVerify) {
        const verified = verifySignedResponse({
          method: 'POST',
          pathAndQuery: sample.pathAndQuery,
          host: sample.host,
          status: sample.status,
          headers: sample.headers,
          rawBody: sample.rawBody,
          expectedNonce: sample.nonce,
          jwks,
        });
        assert.ok(verified.kid, 'sampled hot-path response must verify Ed25519 cleanly');
      }

      const serverP50 = percentile(serverLatencies, 50);
      const serverP95 = percentile(serverLatencies, 95);
      const serverP99 = percentile(serverLatencies, 99);
      const clientP50 = percentile(clientLatencies, 50);
      const clientP95 = percentile(clientLatencies, 95);
      const clientP99 = percentile(clientLatencies, 99);

      assert.ok(
        serverP95 < 10,
        `server X-Response-Time p95=${serverP95.toFixed(2)}ms exceeded 10ms SLA (p50=${serverP50.toFixed(2)}ms, p99=${serverP99.toFixed(2)}ms)`,
      );
      assert.ok(
        clientP95 < 10,
        `client wire RTT p95=${clientP95.toFixed(2)}ms exceeded 10ms SLA (p50=${clientP50.toFixed(2)}ms, p99=${clientP99.toFixed(2)}ms)`,
      );
    });

    await t.test('Part B: 50 MiB streaming encrypted upload & decrypted download integrity with bounded server RSS & peak HWM', async () => {
      const PAYLOAD_BYTES = 50 * 1024 * 1024;
      const fileid = `stream-50m-${uid('f')}`;
      const memBefore = await readProcMemoryBytes(isolated.proc.pid);

      const uploadRes = await streamMultipartZipUpload({
        host: isolated.env.httpHost,
        port: isolated.env.httpPort,
        cookieHeader: admin.getCookieHeader(),
        csrfToken: admin.csrfToken,
        fields: {
          product_id: product.id,
          fileid,
          version: '1.0.0',
          description: '50 MiB streaming memory benchmark',
        },
        filename: 'stream-bench-50m.zip',
        totalBytes: PAYLOAD_BYTES,
      });

      assert.ok(
        uploadRes.status === 200 || uploadRes.status === 201,
        `50 MiB streaming upload failed: ${uploadRes.status} ${uploadRes.text}`,
      );
      assert.ok(
        typeof uploadRes.expectedSha256 === 'string' && /^[0-9a-f]{64}$/.test(uploadRes.expectedSha256),
        'streamed upload must produce full 64-hex expected SHA-256',
      );
      const fileMeta = uploadRes.json?.data ?? uploadRes.json;
      assert.strictEqual(
        Number(pick(fileMeta, 'file_size', 'fileSize')),
        PAYLOAD_BYTES,
        'uploaded file_size must match exact 50 MiB byte count',
      );
      assert.strictEqual(
        pick(fileMeta, 'sha256_hash', 'sha256Hash', 'sha256'),
        uploadRes.expectedSha256,
        'server-computed sha256_hash must match streamed upload SHA-256',
      );

      const memAfterUpload = await readProcMemoryBytes(isolated.proc.pid);

      // Verify on-disk file in VAULT_DIR is encrypted ciphertext (first 4 bytes !== PK\x03\x04)
      const vaultEntries = await readdir(isolated.env.vaultDir);
      assert.ok(vaultEntries.length >= 1, 'VAULT_DIR must contain encrypted file');
      const diskPath = path.join(isolated.env.vaultDir, vaultEntries[0]);
      const fh = await open(diskPath, 'r');
      try {
        const head = Buffer.alloc(16);
        await fh.read(head, 0, 16, 0);
        const isPlainZip = head[0] === 0x50 && head[1] === 0x4b && head[2] === 0x03 && head[3] === 0x04;
        assert.strictEqual(isPlainZip, false, 'on-disk vault artifact MUST be ciphertext, not plaintext ZIP');
      } finally {
        await fh.close();
      }

      // Issue single-use download ticket and stream decrypted download
      const ticketRes = await client.downloadTicket(fileid, { leaseToken });
      assert.strictEqual(ticketRes.status, 200, `download ticket failed: ${ticketRes.status} ${ticketRes.text}`);
      assert.ok(ticketRes.verified?.kid);
      const ticket = pick(ticketRes.json?.data, 'ticket', 'token', 'downloadTicket');
      assert.ok(typeof ticket === 'string' && ticket.length > 0, 'download ticket must be non-empty');

      const dlRes = await streamDownloadAndHash({
        host: isolated.env.httpHost,
        port: isolated.env.httpPort,
        reqPath: `/api/v1/client/files/${encodeURIComponent(fileid)}/download?ticket=${encodeURIComponent(ticket)}`,
      });
      assert.strictEqual(dlRes.status, 200, `50 MiB streaming download failed with HTTP ${dlRes.status}`);
      assert.strictEqual(dlRes.bytesReceived, PAYLOAD_BYTES, 'streamed download byte count mismatch');
      assert.strictEqual(
        dlRes.headers['x-content-sha256'],
        uploadRes.expectedSha256,
        'X-Content-SHA256 header mismatch',
      );
      assert.strictEqual(dlRes.sha256, uploadRes.expectedSha256, 'streamed decrypted SHA-256 mismatch');

      const memAfterDownload = await readProcMemoryBytes(isolated.proc.pid);
      const maxStreamingDeltaBytes = 80 * 1024 * 1024;
      const uploadRssDelta = memAfterUpload.rssBytes - memBefore.rssBytes;
      const downloadRssDelta = memAfterDownload.rssBytes - memBefore.rssBytes;
      const uploadHwmDelta = memAfterUpload.hwmBytes - memBefore.hwmBytes;
      const downloadHwmDelta = memAfterDownload.hwmBytes - memBefore.hwmBytes;

      assert.ok(
        uploadRssDelta < maxStreamingDeltaBytes,
        `server VmRSS grew by ${(uploadRssDelta / 1048576).toFixed(1)} MiB during 50 MiB streaming upload (limit 80 MiB)`,
      );
      assert.ok(
        downloadRssDelta < maxStreamingDeltaBytes,
        `server VmRSS grew by ${(downloadRssDelta / 1048576).toFixed(1)} MiB during 50 MiB streaming download (limit 80 MiB)`,
      );
      assert.ok(
        uploadHwmDelta < maxStreamingDeltaBytes,
        `server peak VmHWM grew by ${(uploadHwmDelta / 1048576).toFixed(1)} MiB during 50 MiB streaming upload (limit 80 MiB — full-file buffering suspected)`,
      );
      assert.ok(
        downloadHwmDelta < maxStreamingDeltaBytes,
        `server peak VmHWM grew by ${(downloadHwmDelta / 1048576).toFixed(1)} MiB during 50 MiB streaming download (limit 80 MiB — full-file buffering suspected)`,
      );
    });
  } finally {
    await Promise.allSettled(
      [
        () => agent?.destroy?.(),
        () => isolated?.stop?.(),
      ].map((fn) => Promise.resolve().then(fn)),
    );
  }
});
