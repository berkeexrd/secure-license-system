import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { access, readdir } from 'node:fs/promises';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

import { getTestEnv, uid, uniquePrefix, makeFingerprint, sleep } from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import {
  jwkToEd25519PublicKey,
  makeNonCanonicalEd25519Signature,
  randomNonce,
  verifySignedResponse,
} from '../lib/crypto.mjs';
import { startWebhookReceiver } from '../lib/webhook-receiver.mjs';

function pick(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

function buildMinimalZip(marker = 'CLEAN-ZIP') {
  const buf = Buffer.alloc(1024);
  buf[0] = 0x50;
  buf[1] = 0x4b;
  buf[2] = 0x03;
  buf[3] = 0x04;
  Buffer.from(marker, 'utf8').copy(buf, 4);
  return buf;
}

async function exists(filePath) {
  try {
    await access(filePath);
    return true;
  } catch {
    return false;
  }
}

function assertSqliteTriggerAbort(err) {
  assert.ok(err instanceof Error, `Expected Error instance from SQLite trigger abort, got ${typeof err}`);
  assert.strictEqual(
    err.code,
    'ERR_SQLITE_ERROR',
    `Expected ERR_SQLITE_ERROR from SQLite immutability trigger, got code=${err.code} message=${err.message}`,
  );
  assert.strictEqual(
    err.errcode,
    1811,
    `Expected SQLITE_CONSTRAINT_TRIGGER (errcode=1811) from BEFORE UPDATE/DELETE trigger, got errcode=${err.errcode} (${err.errstr}): ${err.message}`,
  );
  return true;
}

test('T4-05: Adversarial 9-vector security battery (SQLi, path traversal, SSRF, replay, skew, S+L, CORS/CSRF, enum, audit tamper)', async (t) => {
  const env = getTestEnv();
  const mainAdmin = new AdminClient(env.baseUrl);
  const mainClient = new ClientApi(env.baseUrl);

  let isolated = null;
  let redirectServer = null;
  let canary = null;
  let sink = null;
  let redirectRx = null;

  try {
    const mainLogin = await mainAdmin.login(env.admin.username, env.admin.password);
    assert.strictEqual(mainLogin.status, 200, `main admin login failed: ${mainLogin.text}`);
    const mainJwks = await mainClient.fetchJwks(true);

    const mainProd = await mainAdmin.createProduct({
      description: 'Tier 4 Security Battery Product',
      enumeration_protection: 'STANDARD',
    });
    const mainPol = await mainAdmin.createPolicy(mainProd.id, {
      name: `SecBat-${uid('pol')}`,
      model: 'SUBSCRIPTION',
      duration_seconds: 86_400 * 30,
      expiration_basis: 'FROM_CREATION',
      max_machines: 3,
    });
    const mainLic = await mainAdmin.createLicense({ product_id: mainProd.id, policy_id: mainPol.id });
    const mainKey = pick(mainLic, 'key', 'licenseKey', 'license_key');
    assert.ok(mainKey);

    // Spawn strict isolated server (WEBHOOK_TEST_ALLOW_PORT unset) for SSRF, vault isolation & SQLite audit tamper tests
    isolated = await spawnIsolatedServer({
      prefix: 'sls-t4-s05-',
      disableWebhookAllowPort: true,
    });
    const isoAdmin = new AdminClient(isolated.env.baseUrl);
    const isoLogin = await isoAdmin.login(isolated.env.admin.username, isolated.env.admin.password);
    assert.strictEqual(isoLogin.status, 200, `isolated admin login failed: ${isoLogin.text}`);

    const isoProd = await isoAdmin.createProduct({
      description: 'Isolated Security Battery Product',
      enumeration_protection: 'STANDARD',
    });
    const isoPol = await isoAdmin.createPolicy(isoProd.id, {
      name: `IsoSec-${uid('pol')}`,
      model: 'SUBSCRIPTION',
      duration_seconds: 86_400 * 30,
      expiration_basis: 'FROM_CREATION',
    });
    await isoAdmin.createLicense({ product_id: isoProd.id, policy_id: isoPol.id });

    await t.test('Vector 1: SQLi sort/order injection rejected (400) and tables stay intact', async () => {
      const sqliQueries = [
        '/api/v1/admin/files?sort=id;DROP%20TABLE%20users--&order=DESC',
        '/api/v1/admin/files?sort=(SELECT%20password_hash%20FROM%20users)&order=ASC',
        '/api/v1/admin/files?sort=created_at&order=DESC;DELETE%20FROM%20files',
      ];
      for (const q of sqliQueries) {
        const res = await isoAdmin.get(q);
        assert.strictEqual(res.status, 400, `SQLi query ${q} MUST return 400, got ${res.status} ${res.text}`);
      }
      assert.strictEqual((await isoAdmin.get('/api/v1/admin/users')).status, 200, 'users table must remain intact');
      assert.strictEqual((await isoAdmin.get('/api/v1/admin/files')).status, 200, 'files table must remain intact');
    });

    await t.test('Vector 2: Path traversal upload/delete, magic-byte spoof & disallowed extension leave zero orphans', async () => {
      const beforeFiles = new Set(await readdir(isolated.env.vaultDir));

      const r1 = await isoAdmin.uploadFile('/api/v1/admin/files/upload', {
        fields: { product_id: isoProd.id, fileid: uid('travfn'), version: '1.0.0' },
        filename: '../../etc/passwd',
        content: buildMinimalZip('TRAV1'),
        contentType: 'application/octet-stream',
      });
      assert.strictEqual(r1.status, 400, `traversal filename upload MUST be rejected 400, got ${r1.status} ${r1.text}`);

      const r2 = await isoAdmin.uploadFile('/api/v1/admin/files/upload', {
        fields: { product_id: isoProd.id, fileid: '../../../escape', version: '1.0.0' },
        filename: 'safe.zip',
        content: buildMinimalZip('TRAV2'),
        contentType: 'application/zip',
      });
      assert.strictEqual(r2.status, 400, `traversal fileid upload MUST be rejected 400, got ${r2.status} ${r2.text}`);

      const r3 = await isoAdmin.uploadFile('/api/v1/admin/files/upload', {
        fields: { product_id: isoProd.id, fileid: uid('spoof'), version: '1.0.0' },
        filename: 'evil.zip',
        content: Buffer.from('#!/bin/sh\necho spoofed-zip-magic\n', 'utf8'),
        contentType: 'application/zip',
      });
      assert.strictEqual(r3.status, 400, `magic-byte spoofed evil.zip MUST return 400, got ${r3.status} ${r3.text}`);

      const r4 = await isoAdmin.uploadFile('/api/v1/admin/files/upload', {
        fields: { product_id: isoProd.id, fileid: uid('badext'), version: '1.0.0' },
        filename: 'shell.sh',
        content: Buffer.from('#!/bin/sh\necho blocked\n', 'utf8'),
        contentType: 'application/x-sh',
      });
      assert.strictEqual(r4.status, 400, `disallowed extension shell.sh MUST return 400, got ${r4.status} ${r4.text}`);

      const delTrav = await isoAdmin.delete('/api/v1/admin/files/..%2F..%2Fetc%2Fpasswd');
      assert.ok(
        delTrav.status === 400 || delTrav.status === 404,
        `path traversal delete MUST return 400/404, got ${delTrav.status}`,
      );

      const afterFiles = new Set(await readdir(isolated.env.vaultDir));
      assert.strictEqual(
        afterFiles.size,
        beforeFiles.size,
        `rejected uploads leaked orphan files in VAULT_DIR: before=${beforeFiles.size}, after=${afterFiles.size}`,
      );
      assert.strictEqual(
        await exists(path.resolve(isolated.env.vaultDir, '..', 'escape')),
        false,
        'no file may ever be written outside VAULT_DIR',
      );
    });

    await t.test('Vector 3: SSRF multi-vector blocked on strict server + 302 redirect SSRF blocked', async () => {
      canary = await startWebhookReceiver({ host: '127.0.0.1', port: 0 });
      sink = await startWebhookReceiver({ host: '127.0.0.1', port: 0 });

      const ssrfUrls = [
        `http://127.0.0.1:${canary.port}/ssrf`,
        `https://127.0.0.1:${canary.port}/ssrf`,
        'https://169.254.169.254/latest/meta-data/',
        'https://[::ffff:127.0.0.1]/ssrf',
        'https://0x7f000001/ssrf',
        'https://0177.0.0.1/ssrf',
        'https://10.0.0.1/ssrf',
        'https://192.168.1.1/ssrf',
        'https://user:pass@example.com/ssrf',
      ];

      for (const badUrl of ssrfUrls) {
        const res = await isoAdmin.post('/api/v1/admin/webhooks', {
          product_id: isoProd.id,
          name: uid('ssrf'),
          mode: 'outbound_event',
          url: badUrl,
          events: ['license.activated'],
        });
        assert.ok(
          res.status === 400 || res.status === 422,
          `strict server MUST reject SSRF webhook URL "${badUrl}" with 400/422, got ${res.status} ${res.text}`,
        );
      }
      assert.strictEqual(canary.received.length, 0, 'canary listener must receive 0 SSRF hits');

      // 302 Redirect SSRF on a dedicated isolated server bound to redirectRx's ephemeral port (0 EADDRINUSE collisions)
      redirectRx = await startWebhookReceiver({ host: '127.0.0.1', port: 0 });
      redirectRx.setRedirect(`http://127.0.0.1:${sink.port}/exfil`, 302);

      redirectServer = await spawnIsolatedServer({
        prefix: 'sls-t4-s05-redir-',
        webhookAllowPort: redirectRx.port,
      });
      const redirAdmin = new AdminClient(redirectServer.env.baseUrl);
      const redirLogin = await redirAdmin.login(
        redirectServer.env.admin.username,
        redirectServer.env.admin.password,
      );
      assert.strictEqual(redirLogin.status, 200, `redirect server admin login failed: ${redirLogin.text}`);
      const redirProd = await redirAdmin.createProduct({
        description: 'Isolated 302 Redirect SSRF Product',
        enumeration_protection: 'STANDARD',
      });

      const whRes = await redirAdmin.post('/api/v1/admin/webhooks', {
        product_id: redirProd.id,
        name: uid('redir'),
        mode: 'outbound_event',
        url: `http://127.0.0.1:${redirectRx.port}/bounce`,
        events: ['license.activated'],
      });
      assert.ok(whRes.status === 200 || whRes.status === 201, `creating redirect test webhook failed: ${whRes.text}`);
      const whId = pick(whRes.json?.data ?? whRes.json, 'id');
      assert.ok(whId, 'redirect test webhook must return id');

      const testDelivRes = await redirAdmin.post(`/api/v1/admin/webhooks/${encodeURIComponent(whId)}/test`, {});
      assert.ok(
        [200, 202, 502].includes(testDelivRes.status),
        `webhook /test against 302 redirect receiver must return 200/202/502, got ${testDelivRes.status} ${testDelivRes.text}`,
      );

      // Prove the server actually sent the outbound request to /bounce and received our 302 response
      const bounceEntry = await redirectRx.waitForDelivery((e) => e.url.startsWith('/bounce'), 8_000);
      assert.ok(
        bounceEntry && bounceEntry.url.startsWith('/bounce'),
        'server MUST actually attempt outbound HTTP delivery to /bounce before asserting 302 block',
      );

      // Poll /deliveries until status leaves 'pending' and explicitly settles into failed/retrying/dead_letter
      const FAILURE_STATUSES = new Set(['failed', 'retrying', 'dead_letter']);
      const pollDeadline = Date.now() + 8_000;
      let settledDelivery = null;
      let lastDeliveries = [];
      while (Date.now() < pollDeadline) {
        const delivListRes = await redirAdmin.get(`/api/v1/admin/webhooks/${encodeURIComponent(whId)}/deliveries`);
        assert.strictEqual(delivListRes.status, 200, `GET /deliveries failed: ${delivListRes.status} ${delivListRes.text}`);
        lastDeliveries = Array.isArray(delivListRes.json?.data)
          ? delivListRes.json.data
          : delivListRes.json?.data?.items ?? delivListRes.json?.data?.deliveries ?? [];

        const erroneouslyDelivered = lastDeliveries.find((d) => d?.status === 'delivered');
        assert.strictEqual(
          erroneouslyDelivered,
          undefined,
          `302 redirect webhook delivery MUST NEVER be marked delivered: ${JSON.stringify(erroneouslyDelivered)}`,
        );

        const failedEntry = lastDeliveries.find((d) => FAILURE_STATUSES.has(d?.status));
        if (failedEntry) {
          settledDelivery = failedEntry;
          break;
        }
        await sleep(150);
      }

      assert.ok(
        settledDelivery,
        `302 redirect delivery did not settle to failed/retrying/dead_letter (still pending or absent): ${JSON.stringify(lastDeliveries)}`,
      );
      assert.ok(
        FAILURE_STATUSES.has(settledDelivery.status),
        `302 redirect delivery must end in failed/retrying/dead_letter, got "${settledDelivery.status}"`,
      );

      // Short drain window to catch any delayed erroneous redirect follow, then assert 0 hits on sink
      await sleep(300);
      assert.strictEqual(sink.received.length, 0, '302 redirect target sink MUST receive 0 requests');
    });

    await t.test('Vector 4: Nonce replay rejected (409 REPLAY_DETECTED) for client nonce & /challenge nonce', async () => {
      const fp = makeFingerprint(`replay-${uid('fp')}`);
      const clientNonce = randomNonce(24);

      const first = await mainClient.validate(
        { product: mainProd.slug, licenseKey: mainKey, fingerprint: fp },
        { nonce: clientNonce },
      );
      assert.strictEqual(first.status, 200);
      assert.strictEqual(first.json?.code, 'VALID');
      assert.ok(first.verified?.kid);

      const replay = await mainClient.validate(
        { product: mainProd.slug, licenseKey: mainKey, fingerprint: fp },
        { nonce: clientNonce },
      );
      assert.strictEqual(replay.status, 409, `replayed client nonce MUST return 409, got ${replay.status}`);
      assert.strictEqual(replay.json?.valid, false);
      assert.strictEqual(replay.json?.code, 'REPLAY_DETECTED');
      assert.ok(replay.verified?.kid, 'replay error must be Ed25519 signed');

      // Server-issued /challenge nonce replay
      const chRes = await mainClient.challenge();
      assert.strictEqual(chRes.status, 200, `challenge failed: ${chRes.status} ${chRes.text}`);
      assert.ok(chRes.verified?.kid);
      const serverNonce = pick(chRes.json?.data, 'nonce', 'challenge', 'challengeNonce', 'challenge_nonce');
      assert.ok(
        typeof serverNonce === 'string' && serverNonce.length >= 16,
        `challenge must issue server nonce in response.data: ${chRes.text}`,
      );
      if (typeof chRes.json?.nonce === 'string') {
        assert.notStrictEqual(
          serverNonce,
          chRes.json.nonce,
          'issued /challenge nonce in data must be distinct from top-level echoed request nonce',
        );
      }

      const useCh = await mainClient.validate(
        { product: mainProd.slug, licenseKey: mainKey, fingerprint: fp },
        { nonce: serverNonce },
      );
      assert.strictEqual(useCh.status, 200, `first use of /challenge nonce failed: ${useCh.status} ${useCh.text}`);
      assert.strictEqual(useCh.json?.code, 'VALID');

      const replayCh = await mainClient.validate(
        { product: mainProd.slug, licenseKey: mainKey, fingerprint: fp },
        { nonce: serverNonce },
      );
      assert.strictEqual(replayCh.status, 409, `replaying /challenge nonce MUST return 409, got ${replayCh.status}`);
      assert.strictEqual(replayCh.json?.valid, false);
      assert.strictEqual(replayCh.json?.code, 'REPLAY_DETECTED');
      assert.ok(replayCh.verified?.kid);
    });

    await t.test('Vector 5: Clock skew (+600s and -600s) rejected (400 CLOCK_SKEW) with Ed25519-signed serverTime', async () => {
      const fp = makeFingerprint(`skew-${uid('fp')}`);
      const now = Date.now();

      for (const offsetMs of [600_000, -600_000]) {
        const skewRes = await mainClient.validate(
          { product: mainProd.slug, licenseKey: mainKey, fingerprint: fp },
          { timestamp: now + offsetMs },
        );
        assert.strictEqual(skewRes.status, 400, `clock skew (${offsetMs}ms) MUST return 400, got ${skewRes.status}`);
        assert.strictEqual(skewRes.json?.valid, false);
        assert.strictEqual(skewRes.json?.code, 'CLOCK_SKEW');
        assert.ok(skewRes.verified?.kid, 'CLOCK_SKEW response MUST be Ed25519 verified');
        const srvTime = pick(skewRes.json, 'serverTime', 'server_time') ?? pick(skewRes.json?.data, 'serverTime', 'server_time');
        assert.ok(typeof srvTime === 'number' && Math.abs(srvTime - Date.now()) < 30_000, `signed serverTime must be accurate, got ${srvTime}`);
      }
    });

    await t.test('Vector 6: Non-canonical Ed25519 signature (S + L) rejected by node:crypto & verifySignedResponse', async () => {
      const fp = makeFingerprint(`ed25519-sl-${uid('fp')}`);
      const nonce = randomNonce(24);
      const validRes = await mainClient.validate(
        { product: mainProd.slug, licenseKey: mainKey, fingerprint: fp },
        { nonce },
      );
      assert.strictEqual(validRes.status, 200);
      assert.ok(validRes.verified?.signatureBytes, 'verified response must carry raw 64-byte signature');

      const canonicalSig = validRes.verified.signatureBytes;
      const malleatedSig = makeNonCanonicalEd25519Signature(canonicalSig);
      assert.notStrictEqual(Buffer.compare(canonicalSig, malleatedSig), 0, 'S + L signature must differ from canonical');

      const jwk = mainJwks.keys.find((k) => k?.kid === validRes.verified.kid);
      assert.ok(jwk, 'signing kid must exist in JWKS');
      const pubKey = jwkToEd25519PublicKey(jwk);
      const msgBuf = Buffer.from(validRes.verified.canonicalString, 'utf8');

      assert.strictEqual(crypto.verify(null, msgBuf, pubKey, canonicalSig), true, 'baseline canonical signature must verify');
      assert.strictEqual(crypto.verify(null, msgBuf, pubKey, malleatedSig), false, 'malleated S + L signature MUST fail crypto.verify');

      const clonedHeaders = new Headers(validRes.headers);
      const origSigHeader = clonedHeaders.get('x-license-signature');
      assert.ok(origSigHeader);
      const tamperedHeader = origSigHeader.replace(
        /signature="[^"]+"/,
        `signature="${malleatedSig.toString('base64')}"`,
      );
      clonedHeaders.set('x-license-signature', tamperedHeader);

      assert.throws(
        () =>
          verifySignedResponse({
            method: 'POST',
            pathAndQuery: validRes.pathAndQuery,
            host: validRes.host,
            status: validRes.status,
            headers: clonedHeaders,
            rawBody: validRes.rawBody,
            expectedNonce: nonce,
            jwks: mainJwks,
          }),
        /Ed25519 signature verification failed/i,
        'verifySignedResponse MUST reject non-canonical Ed25519 S + L signature',
      );
    });

    await t.test('Vector 7: Evil CORS Origin not reflected with credentials + missing/forged CSRF rejected (403)', async () => {
      const evilOrigin = 'https://evil.attacker.invalid';
      const corsRes = await mainAdmin.get('/api/v1/admin/auth/session', {
        headers: { Origin: evilOrigin },
      });
      const acao = corsRes.headers.get('access-control-allow-origin');
      const acac = corsRes.headers.get('access-control-allow-credentials');
      assert.notStrictEqual(acao, evilOrigin, 'evil Origin MUST NOT be reflected in Access-Control-Allow-Origin');
      assert.ok(!(acao === '*' && acac === 'true'), 'wildcard ACAO with credentials=true is forbidden');

      const noCsrfRes = await mainAdmin.post(
        '/api/v1/admin/products',
        { slug: uid('nocsrf'), name: 'No CSRF Product', key_prefix: uniquePrefix() },
        { includeCsrf: false },
      );
      assert.strictEqual(noCsrfRes.status, 403, `missing X-CSRF-Token MUST return 403, got ${noCsrfRes.status}`);

      const forgedCsrfRes = await mainAdmin.post(
        '/api/v1/admin/products',
        { slug: uid('badcsrf'), name: 'Forged CSRF Product', key_prefix: uniquePrefix() },
        { headers: { 'x-csrf-token': 'forged-invalid-csrf-token-value' } },
      );
      assert.strictEqual(forgedCsrfRes.status, 403, `forged X-CSRF-Token MUST return 403, got ${forgedCsrfRes.status}`);
    });

    await t.test('Vector 8: Role/user enumeration returns uniform 401 code & message across all 3 invalid login cases', async () => {
      const regularUser = await mainAdmin.createUser({ role: 'user' });
      assert.ok(regularUser?.username && regularUser.plainPassword);
      const probeAdminUser = await mainAdmin.createUser({ role: 'admin' });
      assert.ok(probeAdminUser?.username && probeAdminUser.plainPassword);

      const probe1 = await new AdminClient(env.baseUrl).login(`ghost-${uid('noexist')}`, 'WrongPass!999xY');
      const probe2 = await new AdminClient(env.baseUrl).login(probeAdminUser.username, 'WrongPass!999xY');
      const probe3 = await new AdminClient(env.baseUrl).login(regularUser.username, regularUser.plainPassword);

      for (const [label, res] of [
        ['unknown username', probe1],
        ['wrong password', probe2],
        ['non-admin role:user with valid password', probe3],
      ]) {
        assert.strictEqual(res.status, 401, `${label} must return 401, got ${res.status}`);
        assert.strictEqual(res.json?.success, false, `${label} must return success: false`);
      }

      const code1 = probe1.json?.error?.code;
      const code2 = probe2.json?.error?.code;
      const code3 = probe3.json?.error?.code;
      const msg1 = probe1.json?.error?.message;
      const msg2 = probe2.json?.error?.message;
      const msg3 = probe3.json?.error?.message;

      assert.ok(typeof code1 === 'string' && code1.length > 0, `expected non-empty error.code on 401 login, got ${probe1.text}`);
      assert.ok(typeof msg1 === 'string' && msg1.length > 0, `expected non-empty error.message on 401 login, got ${probe1.text}`);

      assert.strictEqual(code1, code2, `error.code leaked existence: ${code1} vs ${code2}`);
      assert.strictEqual(code2, code3, `error.code leaked role: ${code2} vs ${code3}`);
      assert.strictEqual(msg1, msg2, `error.message leaked existence: "${msg1}" vs "${msg2}"`);
      assert.strictEqual(msg2, msg3, `error.message leaked role: "${msg2}" vs "${msg3}"`);
    });

    await t.test('Vector 9: Audit chain SQL immutability triggers & exact first_broken_sequence tamper detection', async () => {
      // Ensure isolated DB has plenty of audit rows and verifies cleanly first
      await isoAdmin.createLicense({ product_id: isoProd.id, policy_id: isoPol.id });
      const cleanVerify = await isoAdmin.get('/api/v1/admin/audit-logs/verify');
      assert.strictEqual(cleanVerify.status, 200);
      assert.strictEqual((cleanVerify.json?.data ?? cleanVerify.json)?.valid, true, 'baseline isolated audit chain must be valid');

      let targetSeq;
      const db = new DatabaseSync(isolated.env.dbPath);
      try {
        db.exec('PRAGMA busy_timeout = 5000;');
        const triggers = db
          .prepare("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_logs'")
          .all();

        const updateTriggers = triggers.filter((tr) => /BEFORE\s+UPDATE/i.test(String(tr.sql || '')));
        const deleteTriggers = triggers.filter((tr) => /BEFORE\s+DELETE/i.test(String(tr.sql || '')));
        assert.ok(updateTriggers.length >= 1, 'audit_logs MUST have a BEFORE UPDATE immutability trigger');
        assert.ok(deleteTriggers.length >= 1, 'audit_logs MUST have a BEFORE DELETE immutability trigger');

        const rows = db.prepare('SELECT sequence FROM audit_logs ORDER BY sequence ASC').all();
        assert.ok(rows.length >= 3, `expected >= 3 audit rows on isolated DB, got ${rows.length}`);
        targetSeq = Number(rows[Math.floor(rows.length / 2)].sequence);

        assert.throws(
          () => db.prepare("UPDATE audit_logs SET action = 'hacked' WHERE sequence = ?").run(targetSeq),
          assertSqliteTriggerAbort,
          'BEFORE UPDATE trigger MUST abort direct UPDATE on audit_logs with SQLITE_CONSTRAINT_TRIGGER (1811)',
        );
        assert.throws(
          () => db.prepare('DELETE FROM audit_logs WHERE sequence = ?').run(targetSeq),
          assertSqliteTriggerAbort,
          'BEFORE DELETE trigger MUST abort direct DELETE on audit_logs with SQLITE_CONSTRAINT_TRIGGER (1811)',
        );

        // Drop BEFORE UPDATE trigger(s) on isolated DB only to simulate privileged DB tampering
        for (const tr of updateTriggers) {
          assert.match(tr.name, /^[A-Za-z0-9_]+$/, `unexpected trigger identifier: ${tr.name}`);
          db.exec(`DROP TRIGGER IF EXISTS "${tr.name}"`);
        }
        db.prepare("UPDATE audit_logs SET action = 'TAMPERED_AUDIT_ENTRY' WHERE sequence = ?").run(targetSeq);
      } finally {
        db.close();
      }

      const tamperedVerify = await isoAdmin.get('/api/v1/admin/audit-logs/verify');
      assert.ok(tamperedVerify.status === 200 || tamperedVerify.status === 409, `unexpected /verify status: ${tamperedVerify.status}`);
      const verifyBody = tamperedVerify.json?.data ?? tamperedVerify.json;
      assert.strictEqual(verifyBody?.valid, false, 'tampered audit chain MUST report valid: false');
      const brokenSeq = Number(pick(verifyBody, 'first_broken_sequence', 'firstBrokenSequence'));
      assert.strictEqual(
        brokenSeq,
        targetSeq,
        `audit verifier must pinpoint exact tampered sequence ${targetSeq}, got ${brokenSeq}`,
      );
    });
  } finally {
    await Promise.allSettled(
      [
        () => redirectRx?.close?.(),
        () => sink?.close?.(),
        () => canary?.close?.(),
        () => redirectServer?.stop?.(),
        () => isolated?.stop?.(),
      ].map((fn) => Promise.resolve().then(fn)),
    );
  }
});
