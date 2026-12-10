import test from 'node:test';
import assert from 'node:assert/strict';

import { uid, makeFingerprint, makeComponents, sleep } from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import { verifyStandardWebhook } from '../lib/crypto.mjs';
import { startWebhookReceiver } from '../lib/webhook-receiver.mjs';

function pick(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

function extractDeliveries(json) {
  const d = json?.data ?? json;
  if (Array.isArray(d)) return d;
  if (Array.isArray(d?.items)) return d.items;
  if (Array.isArray(d?.deliveries)) return d.deliveries;
  return [];
}

function getHeader(headers, name) {
  const v = headers?.[name.toLowerCase()];
  return Array.isArray(v) ? v.join(' ') : v;
}

test('T4-13: Standard Webhooks HMAC delivery, dual-secret rotation, 500 retry + replay, client_proxy secret hiding & strict SSRF', async (t) => {
  let rx = null;
  let mainSrv = null;
  let strictSrv = null;

  try {
    rx = await startWebhookReceiver({ host: '127.0.0.1', port: 0 });
    mainSrv = await spawnIsolatedServer({
      prefix: 'sls-t4-s13-main-',
      webhookAllowPort: rx.port,
    });

    const admin = new AdminClient(mainSrv.env.baseUrl);
    const client = new ClientApi(mainSrv.env.baseUrl);

    const loginRes = await admin.login(mainSrv.env.admin.username, mainSrv.env.admin.password);
    assert.strictEqual(loginRes.status, 200, `isolated admin login failed: ${loginRes.text}`);
    await client.fetchJwks(true);

    const product = await admin.createProduct({
      description: 'Tier 4 Webhooks Lifecycle & Proxy Product',
      enumeration_protection: 'STANDARD',
    });
    const policy = await admin.createPolicy(product.id, {
      name: `WhPol-${uid('pol')}`,
      model: 'SUBSCRIPTION',
      duration_seconds: 86_400 * 30,
      expiration_basis: 'FROM_CREATION',
      max_machines: 3,
      lease_ttl_seconds: 300,
    });
    const lic = await admin.createLicense({ product_id: product.id, policy_id: policy.id });
    const licenseKey = pick(lic, 'key', 'licenseKey', 'license_key');
    const licenseId = pick(lic, 'id', 'license_id', 'licenseId');
    assert.ok(licenseKey && licenseId);

    let outboundWebhookId;
    let secretV1;
    let secretV2;
    let activeLeaseToken;

    await t.test('1. Outbound event webhook test & lifecycle event verified with Standard Webhooks HMAC-SHA256', async () => {
      const whRes = await admin.post('/api/v1/admin/webhooks', {
        product_id: product.id,
        name: `Outbound-${uid('wh')}`,
        mode: 'outbound_event',
        url: `${rx.url}/events`,
        events: ['license.activated'],
      });
      assert.ok(whRes.status === 200 || whRes.status === 201, `create outbound webhook failed: ${whRes.status} ${whRes.text}`);
      const whData = whRes.json?.data ?? whRes.json;
      outboundWebhookId = pick(whData, 'id');
      secretV1 = pick(whData, 'secret', 'signingSecret', 'signing_secret');
      assert.ok(outboundWebhookId, 'outbound webhook must return id');
      assert.ok(typeof secretV1 === 'string' && secretV1.startsWith('whsec_'), `secret must start with whsec_, got ${secretV1}`);

      // Trigger /test delivery
      rx.clear();
      const testRes = await admin.post(`/api/v1/admin/webhooks/${encodeURIComponent(outboundWebhookId)}/test`, {});
      assert.ok(testRes.status === 200 || testRes.status === 202, `webhook /test failed: ${testRes.status} ${testRes.text}`);

      const testEntry = await rx.waitForDelivery((e) => e.url.startsWith('/events'), 10_000);
      const whId = getHeader(testEntry.headers, 'webhook-id');
      const whTs = getHeader(testEntry.headers, 'webhook-timestamp');
      const whSig = getHeader(testEntry.headers, 'webhook-signature');
      assert.ok(whId && whTs && whSig, 'Standard Webhooks headers webhook-id/timestamp/signature required');
      const v1Check = verifyStandardWebhook({
        secret: secretV1,
        id: whId,
        timestamp: whTs,
        signatureHeader: whSig,
        rawBody: testEntry.rawBody,
      });
      assert.strictEqual(v1Check.valid, true, 'webhook /test HMAC signature failed verification against secretV1');
      assert.strictEqual(v1Check.matchedCount, 1);

      // Trigger real lifecycle event (license activation)
      rx.clear();
      const fp = makeFingerprint(`wh-act-${uid('fp')}`);
      const actRes = await client.activate({
        product: product.slug,
        licenseKey,
        fingerprint: fp,
        components: makeComponents(fp),
        machineName: 'webhook-event-host',
        platform: 'linux',
      });
      assert.strictEqual(actRes.status, 200);
      activeLeaseToken = pick(actRes.json?.data, 'leaseToken', 'lease_token');
      assert.ok(activeLeaseToken);

      const lifeEntry = await rx.waitForDelivery((e) => e.url.startsWith('/events'), 10_000);
      const lifeCheck = verifyStandardWebhook({
        secret: secretV1,
        id: getHeader(lifeEntry.headers, 'webhook-id'),
        timestamp: getHeader(lifeEntry.headers, 'webhook-timestamp'),
        signatureHeader: getHeader(lifeEntry.headers, 'webhook-signature'),
        rawBody: lifeEntry.rawBody,
      });
      assert.strictEqual(lifeCheck.valid, true, 'lifecycle event webhook HMAC failed verification against secretV1');
    });

    await t.test('2. Dual-secret rotation emits TWO v1,... signatures valid under BOTH secretV2 and secretV1', async () => {
      const rotRes = await admin.post(`/api/v1/admin/webhooks/${encodeURIComponent(outboundWebhookId)}/rotate-secret`, {});
      assert.strictEqual(rotRes.status, 200, `rotate-secret failed: ${rotRes.status} ${rotRes.text}`);
      const rotData = rotRes.json?.data ?? rotRes.json;
      secretV2 = pick(rotData, 'secret', 'signingSecret', 'signing_secret');
      assert.ok(typeof secretV2 === 'string' && secretV2.startsWith('whsec_'), 'rotated secret must start with whsec_');
      assert.notStrictEqual(secretV2, secretV1, 'rotated secretV2 must differ from secretV1');

      rx.clear();
      const testRes = await admin.post(`/api/v1/admin/webhooks/${encodeURIComponent(outboundWebhookId)}/test`, {});
      assert.ok(testRes.status === 200 || testRes.status === 202);

      const rotEntry = await rx.waitForDelivery((e) => e.url.startsWith('/events'), 10_000);
      const sigHeader = getHeader(rotEntry.headers, 'webhook-signature');
      const sigTokens = String(sigHeader || '').trim().split(/\s+/).filter(Boolean);
      assert.strictEqual(
        sigTokens.length,
        2,
        `rotated webhook MUST emit exactly 2 space-separated v1,... signatures, got: "${sigHeader}"`,
      );
      for (const tok of sigTokens) {
        assert.ok(tok.startsWith('v1,'), `each dual signature entry must start with v1,: ${tok}`);
      }

      const checkNew = verifyStandardWebhook({
        secret: secretV2,
        id: getHeader(rotEntry.headers, 'webhook-id'),
        timestamp: getHeader(rotEntry.headers, 'webhook-timestamp'),
        signatureHeader: sigHeader,
        rawBody: rotEntry.rawBody,
      });
      const checkOld = verifyStandardWebhook({
        secret: secretV1,
        id: getHeader(rotEntry.headers, 'webhook-id'),
        timestamp: getHeader(rotEntry.headers, 'webhook-timestamp'),
        signatureHeader: sigHeader,
        rawBody: rotEntry.rawBody,
      });
      assert.strictEqual(checkNew.valid, true, 'dual-signature header must verify under new secretV2');
      assert.strictEqual(checkOld.valid, true, 'dual-signature header must ALSO verify under previous secretV1 during rotation overlap');
    });

    await t.test('3. Failing receiver (500) tracks retry/failure status & manual replay delivers cleanly (200)', async () => {
      rx.setStatus(500, { error: 'simulated receiver outage' });
      rx.clear();

      const failTrigger = await admin.post(`/api/v1/admin/webhooks/${encodeURIComponent(outboundWebhookId)}/test`, {});
      assert.ok(
        [200, 202, 502].includes(failTrigger.status),
        `webhook /test against 500 receiver must return 200/202/502, got ${failTrigger.status} ${failTrigger.text}`,
      );

      await rx.waitForDelivery((e) => e.url.startsWith('/events'), 10_000);

      // Poll deliveries until the failed 500 record is persisted
      const pollDeadline = Date.now() + 6_000;
      let failedDelivery = null;
      while (Date.now() < pollDeadline) {
        const delivRes = await admin.get(`/api/v1/admin/webhooks/${encodeURIComponent(outboundWebhookId)}/deliveries`);
        assert.strictEqual(delivRes.status, 200);
        const list = extractDeliveries(delivRes.json);
        failedDelivery = list.find((d) => Number(pick(d, 'http_status', 'httpStatus')) === 500);
        if (failedDelivery) break;
        await sleep(200);
      }

      assert.ok(failedDelivery, 'deliveries log must record failed delivery with http_status === 500');
      assert.ok(Number(failedDelivery.attempt) >= 1, `expected attempt >= 1, got ${failedDelivery.attempt}`);
      assert.ok(
        ['retrying', 'failed', 'dead_letter'].includes(String(failedDelivery.status)),
        `expected status in retrying|failed|dead_letter, got ${failedDelivery.status}`,
      );

      // Switch receiver back to 200 OK & manually replay failed delivery
      rx.setStatus(200, { recovered: true });
      rx.clear();

      const replayRes = await admin.post(
        `/api/v1/admin/webhook-deliveries/${encodeURIComponent(failedDelivery.id)}/replay`,
        {},
      );
      assert.ok(
        replayRes.status === 200 || replayRes.status === 202,
        `delivery replay failed: ${replayRes.status} ${replayRes.text}`,
      );
      const replayData = replayRes.json?.data ?? replayRes.json;
      const replayId = pick(replayData, 'id', 'deliveryId', 'delivery_id', 'newDeliveryId', 'new_delivery_id');
      const failedMsgId = pick(failedDelivery, 'message_id', 'messageId');

      const replayEntry = await rx.waitForDelivery((e) => e.url.startsWith('/events'), 10_000);
      const replayWireMsgId = getHeader(replayEntry.headers, 'webhook-id');
      const replayHmac = verifyStandardWebhook({
        secret: secretV2,
        id: replayWireMsgId,
        timestamp: getHeader(replayEntry.headers, 'webhook-timestamp'),
        signatureHeader: getHeader(replayEntry.headers, 'webhook-signature'),
        rawBody: replayEntry.rawBody,
      });
      assert.strictEqual(replayHmac.valid, true, 'replayed delivery must carry valid Standard Webhooks HMAC');

      // Confirm delivery record (in-place update OR new replay row) reached delivered (200)
      const updateDeadline = Date.now() + 6_000;
      let updatedDelivery = null;
      while (Date.now() < updateDeadline) {
        const afterRes = await admin.get(`/api/v1/admin/webhooks/${encodeURIComponent(outboundWebhookId)}/deliveries`);
        assert.strictEqual(afterRes.status, 200);
        const list = extractDeliveries(afterRes.json);
        const target = list.find((d) => {
          if (String(d?.status ?? '') !== 'delivered' || Number(pick(d, 'http_status', 'httpStatus')) !== 200) {
            return false;
          }
          const dId = String(d?.id ?? '');
          const dMsgId = pick(d, 'message_id', 'messageId');
          return (
            dId === String(failedDelivery.id) ||
            (replayId !== undefined && dId === String(replayId)) ||
            (failedMsgId !== undefined && dMsgId !== undefined && String(dMsgId) === String(failedMsgId)) ||
            (Boolean(replayWireMsgId) && dMsgId !== undefined && String(dMsgId) === String(replayWireMsgId))
          );
        });
        if (target) {
          updatedDelivery = target;
          break;
        }
        await sleep(200);
      }
      assert.ok(updatedDelivery, 'replayed delivery must record status=delivered and http_status=200');
    });

    await t.test('4. client_proxy webhook hides upstream secret header & enforces valid unrevoked leaseToken', async () => {
      const upstreamSecret = `upstream-secret-${uid('sec')}`;
      const proxyWhRes = await admin.post('/api/v1/admin/webhooks', {
        product_id: product.id,
        name: `Proxy-${uid('wh')}`,
        mode: 'client_proxy',
        url: `${rx.url}/proxy-upstream`,
        headers: {
          'X-Upstream-Secret': upstreamSecret,
        },
      });
      assert.ok(
        proxyWhRes.status === 200 || proxyWhRes.status === 201,
        `create client_proxy webhook failed: ${proxyWhRes.status} ${proxyWhRes.text}`,
      );
      const proxyWebhookId = pick(proxyWhRes.json?.data ?? proxyWhRes.json, 'id');
      assert.ok(proxyWebhookId);

      // Admin GET must hide secret upstream headers
      const getProxyWh = await admin.get(`/api/v1/admin/webhooks/${encodeURIComponent(proxyWebhookId)}`);
      assert.strictEqual(getProxyWh.status, 200);
      assert.ok(
        !getProxyWh.text.includes(upstreamSecret),
        'GET /admin/webhooks/:id MUST NOT expose encrypted upstream secret header value',
      );

      rx.setMode({ status: 200, body: { proxied: true, safePayload: 'ok' } });
      rx.clear();

      const invokeOk = await client.proxyWebhook(proxyWebhookId, {
        leaseToken: activeLeaseToken,
        payload: { event: 'client-ping', seq: 1 },
      });
      assert.strictEqual(invokeOk.status, 200, `client proxy webhook failed: ${invokeOk.status} ${invokeOk.text}`);
      assert.ok(invokeOk.verified?.kid, 'client proxy response must be Ed25519 verified');
      assert.ok(
        !invokeOk.text.includes(upstreamSecret),
        'client proxy response MUST NEVER leak server-held X-Upstream-Secret',
      );

      const upstreamReq = await rx.waitForDelivery((e) => e.url.startsWith('/proxy-upstream'), 5_000);
      assert.strictEqual(
        getHeader(upstreamReq.headers, 'x-upstream-secret'),
        upstreamSecret,
        'upstream receiver must receive server-injected X-Upstream-Secret header',
      );

      // Forged leaseToken rejected 401/403
      const invokeForged = await client.proxyWebhook(proxyWebhookId, {
        leaseToken: 'forged-invalid-lease-token-value',
        payload: { event: 'forged' },
      });
      assert.ok(
        invokeForged.status === 401 || invokeForged.status === 403,
        `forged leaseToken on proxy webhook MUST return 401/403, got ${invokeForged.status}`,
      );

      // Revoked leaseToken rejected 401/403
      assert.strictEqual(
        (await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(licenseId)}/revoke`, { reason: 'Proxy revoke check' })).status,
        200,
      );
      const invokeRevoked = await client.proxyWebhook(proxyWebhookId, {
        leaseToken: activeLeaseToken,
        payload: { event: 'after-revoke' },
      });
      assert.ok(
        invokeRevoked.status === 401 || invokeRevoked.status === 403,
        `revoked leaseToken on proxy webhook MUST return 401/403, got ${invokeRevoked.status}`,
      );
    });

    await t.test('5. Strict isolated server (no WEBHOOK_TEST_ALLOW_PORT) blocks loopback & IMDS with 0 hits', async () => {
      strictSrv = await spawnIsolatedServer({
        prefix: 'sls-t4-s13-ssrf-',
        disableWebhookAllowPort: true,
      });
      const strictAdmin = new AdminClient(strictSrv.env.baseUrl);
      assert.strictEqual(
        (await strictAdmin.login(strictSrv.env.admin.username, strictSrv.env.admin.password)).status,
        200,
      );
      const strictProd = await strictAdmin.createProduct({ description: 'Strict SSRF Product' });

      rx.clear();
      const loopbackRes = await strictAdmin.post('/api/v1/admin/webhooks', {
        product_id: strictProd.id,
        name: uid('ssrf-loop'),
        mode: 'outbound_event',
        url: `${rx.url}/ssrf-blocked`,
        events: ['license.activated'],
      });
      assert.ok(
        loopbackRes.status === 400 || loopbackRes.status === 422,
        `strict server MUST reject loopback webhook URL, got ${loopbackRes.status} ${loopbackRes.text}`,
      );

      const imdsRes = await strictAdmin.post('/api/v1/admin/webhooks', {
        product_id: strictProd.id,
        name: uid('ssrf-imds'),
        mode: 'outbound_event',
        url: 'https://169.254.169.254/latest/meta-data/',
        events: ['license.activated'],
      });
      assert.ok(
        imdsRes.status === 400 || imdsRes.status === 422,
        `strict server MUST reject AWS IMDS webhook URL, got ${imdsRes.status} ${imdsRes.text}`,
      );

      assert.strictEqual(rx.received.length, 0, 'blocked SSRF attempts must produce 0 hits on receiver');
    });
  } finally {
    await Promise.allSettled(
      [
        () => rx?.close?.(),
        () => mainSrv?.stop?.(),
        () => strictSrv?.stop?.(),
      ].map((fn) => Promise.resolve().then(fn)),
    );
  }
});
