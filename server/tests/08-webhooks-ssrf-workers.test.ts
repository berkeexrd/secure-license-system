import http from 'node:http';
import type net from 'node:net';
import {
  CoreError,
  ed25519PublicKeyFromRaw,
  ed25519Verify,
  type JwksDocument,
  verifyStandardWebhook,
} from '@sls/core';
import { afterEach, describe, expect, it } from 'vitest';
import { ssrfPinnedRequest } from '../src/workers/ssrf-http-client.js';
import {
  createTestServer,
  rawHttpRequest,
  seedBasicFixture,
  type TestServerHandle,
} from './helpers/test-server.js';

interface ReceivedWebhook {
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

async function startMockReceiver(): Promise<{
  port: number;
  received: ReceivedWebhook[];
  close(): Promise<void>;
}> {
  const received: ReceivedWebhook[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      received.push({ url: req.url ?? '/', headers: req.headers, body });

      if (req.url === '/redirect-imds') {
        res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
        res.end();
        return;
      }
      if (req.url === '/proxy-echo') {
        res.writeHead(200, {
          'content-type': 'application/json',
          'x-internal-secret-echo': 'should-be-filtered-out',
        });
        res.end(JSON.stringify({ ok: true, upstreamSawSecret: req.headers['x-upstream-secret'] === 'top-secret-header-val' }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ received: true }));
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as net.AddressInfo;
  return {
    port: addr.port,
    received,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe('08. Standard Webhooks Worker, Dual-Secret Rotation, Client Proxy, Multi-Vector SSRF & Audit Checkpoints', () => {
  const handles: TestServerHandle[] = [];
  const receivers: Array<{ close(): Promise<void> }> = [];

  afterEach(async () => {
    while (handles.length > 0) {
      await handles.pop()!.cleanup();
    }
    while (receivers.length > 0) {
      await receivers.pop()!.close();
    }
  });

  it('delivers Standard Webhooks with dual-secret rotation + Ed25519 signature, executes client_proxy hiding secret headers, and rejects 302 redirects + SSRF vectors', async () => {
    const receiver = await startMockReceiver();
    receivers.push(receiver);

    const srv = await createTestServer({
      env: { WEBHOOK_TEST_ALLOW_PORT: String(receiver.port) },
    });
    handles.push(srv);

    const { product, license, licenseKey } = seedBasicFixture(srv.core);
    const jwks = (await rawHttpRequest(srv.httpPort, '/.well-known/jwks.json')).json<JwksDocument>();

    // 1. Outbound Standard Webhook + Dual-Secret Rotation
    const createdHook = srv.core.webhooks.create({
      productId: product.id,
      name: 'Event Receiver',
      mode: 'outbound_event',
      url: `http://127.0.0.1:${receiver.port}/events`,
      events: ['license.revoked', 'test.event'],
    });
    const rotated = srv.core.webhooks.rotateSecret(createdHook.webhook.id, 3600);

    srv.core.webhooks.enqueueForWebhook(createdHook.webhook.id, 'test.event', { hello: 'world' });
    const cycle = await srv.built.ctx.webhookWorker.processDueOnce();
    expect(cycle.claimed).toBe(1);
    expect(cycle.delivered).toBe(1);
    expect(receiver.received.length).toBe(1);

    const msg = receiver.received[0];
    const whId = String(msg.headers['webhook-id']);
    const whTs = String(msg.headers['webhook-timestamp']);
    const whSig = String(msg.headers['webhook-signature']);

    // Verify Standard Webhook signature passes with BOTH new secret AND previous secret!
    expect(
      verifyStandardWebhook({
        messageId: whId,
        timestamp: whTs,
        rawBody: msg.body,
        signatureHeader: whSig,
        secrets: [rotated.plaintextSecret],
      }).valid,
    ).toBe(true);
    expect(
      verifyStandardWebhook({
        messageId: whId,
        timestamp: whTs,
        rawBody: msg.body,
        signatureHeader: whSig,
        secrets: [createdHook.plaintextSecret],
      }).valid,
    ).toBe(true);

    // Verify optional Ed25519 signature header against JWKS
    const edHeader = String(msg.headers['x-sls-ed25519-signature']);
    const edMatch = /keyid="([^"]+)",\s*signature="([^"]+)"/.exec(edHeader);
    expect(edMatch).not.toBeNull();
    const keyEntry = jwks.keys.find((k) => k.kid === edMatch![1])!;
    const edOk = ed25519Verify(
      Buffer.from(`${whId}.${whTs}.${msg.body}`, 'utf8'),
      Buffer.from(edMatch![2], 'base64'),
      ed25519PublicKeyFromRaw(keyEntry.x),
    );
    expect(edOk).toBe(true);

    // 2. Client Proxy Webhook hides server-side secret headers from client
    const proxyHook = srv.core.webhooks.create({
      productId: product.id,
      name: 'Client Proxy Target',
      mode: 'client_proxy',
      url: `http://127.0.0.1:${receiver.port}/proxy-echo`,
      events: ['*'],
      headers: { 'x-upstream-secret': 'top-secret-header-val' },
    });

    const act = await rawHttpRequest(srv.httpPort, '/api/v1/client/activate', {
      method: 'POST',
      body: { product: product.slug, licenseKey, fingerprint: 'proxy-client-hwid-01' },
    });
    const leaseToken = act.json<{ data: { leaseToken: string } }>().data.leaseToken;

    const proxyResp = await rawHttpRequest(
      srv.httpPort,
      `/api/v1/client/webhooks/${proxyHook.webhook.id}/proxy`,
      {
        method: 'POST',
        body: { leaseToken, payload: { action: 'ping' } },
      },
    );
    expect(proxyResp.statusCode).toBe(200);
    // Secret header MUST NEVER leak back to client!
    expect(proxyResp.text).not.toContain('top-secret-header-val');
    expect(proxyResp.text).not.toContain('should-be-filtered-out');
    const proxyData = proxyResp.json<{ data: { statusCode: number; body: string } }>().data;
    expect(proxyData.statusCode).toBe(200);
    expect(JSON.parse(proxyData.body)).toEqual({ ok: true, upstreamSawSecret: true });

    // 3. 302 Redirect to IMDS MUST be blocked by SSRF policy!
    const redirectHook = srv.core.webhooks.create({
      productId: product.id,
      name: 'Redirect Trap',
      mode: 'outbound_event',
      url: `http://127.0.0.1:${receiver.port}/redirect-imds`,
      events: ['*'],
    });
    const delivery = srv.core.webhooks.enqueueForWebhook(redirectHook.webhook.id, 'trap.test', {
      licenseId: license.id,
    });
    const trapOutcome = await srv.built.ctx.webhookWorker.deliverDeliveryNow(delivery.id);
    expect(trapOutcome.delivered).toBe(false);
    expect(trapOutcome.errorMessage).toContain('redirect');

    // 4. Multi-vector SSRF blocking (private IPv4, IMDS, loopback, IPv6, IPv4-mapped IPv6, hex IP)
    const blockedUrls = [
      'https://127.0.0.1/admin',
      'https://169.254.169.254/latest/meta-data/',
      'https://10.0.0.1/internal',
      'https://[::1]/secret',
      'https://[::ffff:127.0.0.1]/secret',
      'https://0x7f000001/secret',
      `http://127.0.0.1:${receiver.port + 1}/wrong-port`,
    ];
    for (const badUrl of blockedUrls) {
      let caught: unknown = null;
      try {
        await ssrfPinnedRequest({
          url: badUrl,
          nodeEnv: 'test',
          allowTestLoopbackPort: receiver.port,
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(CoreError);
      expect((caught as CoreError).code).toBe('SSRF_BLOCKED');
    }
  });

  it('flushes TelemetryBatcher and automatically creates verified Ed25519 audit checkpoints', async () => {
    const srv = await createTestServer();
    handles.push(srv);
    srv.core.telemetryAndSettings.setSetting('audit_checkpoint_interval', 3);

    srv.built.ctx.telemetryBatcher.enqueueValidation({
      productId: null,
      licenseId: null,
      keyPrefix: 'DEMO',
      endpoint: '/api/v1/client/validate',
      code: 'VALID',
      valid: true,
      clientIp: '127.0.0.1',
      fingerprintHash: null,
      clientVersion: '2.0.0',
      latencyMs: 1.5,
    });
    for (let i = 0; i < 4; i++) {
      srv.built.ctx.telemetryBatcher.enqueueAudit({
        actorType: 'client',
        actorId: `client-${i}`,
        action: 'client.test_event',
        resourceType: 'license',
        resourceId: `lic-${i}`,
        severity: 'low',
      });
    }

    const flushed = srv.built.ctx.telemetryBatcher.flush();
    expect(flushed.validationsFlushed).toBe(1);
    expect(flushed.auditsFlushed).toBe(4);
    expect(flushed.checkpointCreated).toBe(true);

    const chain = srv.core.auditLogs.verifyChain();
    expect(chain.valid).toBe(true);
    expect(chain.checkpointsVerified).toBeGreaterThanOrEqual(1);
  });
});
