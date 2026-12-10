import test from 'node:test';
import assert from 'node:assert/strict';

import { uid } from '../lib/env.mjs';
import { spawnIsolatedServer } from '../lib/server.mjs';
import { AdminClient } from '../lib/http.mjs';
import { runPlaywrightScript } from '../lib/cli-runner.mjs';

function pick(obj, ...keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) {
    if (obj[k] !== undefined && obj[k] !== null) return obj[k];
  }
  return undefined;
}

function extractList(payload) {
  const data = payload?.data ?? payload;
  if (Array.isArray(data)) return data;
  for (const key of ['items', 'licenses', 'rows', 'results']) {
    if (Array.isArray(data?.[key])) return data[key];
  }
  return [];
}

async function resolveLicenseFixture(admin, raw, label) {
  const licObj = raw?.license && typeof raw.license === 'object' ? raw.license : raw;
  const key = pick(raw, 'key', 'licenseKey', 'license_key') ?? pick(licObj, 'key', 'licenseKey', 'license_key');
  const id = pick(licObj, 'id', 'license_id', 'licenseId') ?? pick(raw, 'id', 'license_id', 'licenseId');
  assert.ok(typeof key === 'string' && key.length >= 16, `${label} must return raw license key`);
  assert.ok(typeof id === 'string' && id.length > 0, `${label} must return license id`);

  let prefix = pick(licObj, 'key_prefix', 'keyPrefix') ?? pick(raw, 'key_prefix', 'keyPrefix');
  let last4 = pick(licObj, 'key_last4', 'keyLast4') ?? pick(raw, 'key_last4', 'keyLast4');

  if (!prefix || !last4) {
    const detailRes = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(id)}`);
    if (detailRes.status === 200 && detailRes.json) {
      const d = detailRes.json?.data?.license ?? detailRes.json?.data ?? detailRes.json;
      prefix = prefix ?? pick(d, 'key_prefix', 'keyPrefix');
      last4 = last4 ?? pick(d, 'key_last4', 'keyLast4');
    }
  }

  const canonical = key.replace(/[^A-Za-z0-9]/g, '').toUpperCase();
  if (!prefix) prefix = key.includes('-') ? key.split('-', 1)[0].toUpperCase() : canonical.slice(0, 4);
  if (!last4) last4 = canonical.slice(-4);

  return {
    id: String(id),
    key: String(key),
    prefix: String(prefix),
    last4: String(last4),
  };
}

test('T4-11: 21st.dev Admin Console full Playwright Chromium workflow across 4 responsive viewports', async () => {
  const isolated = await spawnIsolatedServer({
    prefix: 'sls-t4-s11-ui-',
    seedDemoData: false,
  });

  try {
    const env = isolated.env;
    const admin = new AdminClient(env.baseUrl);

    const loginRes = await admin.login(env.admin.username, env.admin.password);
    assert.strictEqual(loginRes.status, 200, `admin login failed: ${loginRes.text}`);

    const product = await admin.createProduct({
      name: `UI Console Product ${uid('ui')}`,
      description: 'Seeded product for Tier 4 Playwright full admin workflow',
      enumeration_protection: 'STANDARD',
    });
    const policy = await admin.createPolicy(product.id, {
      name: `UI Policy ${uid('pol')}`,
      model: 'SUBSCRIPTION',
      duration_seconds: 86_400 * 30,
      expiration_basis: 'FROM_CREATION',
      max_machines: 5,
    });

    // Seed TWO distinct active licenses:
    //  1) playgroundLic: NEVER revoked (used for Step 4 live SSE validation + Step 8 Ed25519 Playground)
    //  2) revokeLic: dedicated active target for Step 5 Slide-Over Drawer + Revoke
    const rawPlayground = await admin.createLicense({ product_id: product.id, policy_id: policy.id });
    const playgroundLic = await resolveLicenseFixture(admin, rawPlayground, 'playgroundLicense');

    let rawRevoke = await admin.createLicense({ product_id: product.id, policy_id: policy.id });
    let revokeLic = await resolveLicenseFixture(admin, rawRevoke, 'revokeTargetLicense');
    if (revokeLic.last4.toUpperCase() === playgroundLic.last4.toUpperCase()) {
      rawRevoke = await admin.createLicense({ product_id: product.id, policy_id: policy.id });
      revokeLic = await resolveLicenseFixture(admin, rawRevoke, 'revokeTargetLicense');
    }
    assert.notStrictEqual(revokeLic.id, playgroundLic.id, 'revoke target and playground license must be distinct');

    const res = await runPlaywrightScript('tier4/s11_admin_ui_workflow.py', [], {
      envFile: isolated.envFile,
      timeoutMs: 105_000,
      env: {
        E2E_UI_PRODUCT_ID: String(product.id),
        E2E_UI_PRODUCT_SLUG: String(product.slug),
        E2E_UI_PRODUCT_NAME: String(product.name),
        E2E_UI_POLICY_ID: String(policy.id),
        E2E_UI_POLICY_NAME: String(policy.name),
        E2E_UI_LICENSE_ID: playgroundLic.id,
        E2E_UI_LICENSE_KEY: playgroundLic.key,
        E2E_UI_LICENSE_PREFIX: playgroundLic.prefix,
        E2E_UI_LICENSE_LAST4: playgroundLic.last4,
        E2E_UI_REVOKE_ID: revokeLic.id,
        E2E_UI_REVOKE_PREFIX: revokeLic.prefix,
        E2E_UI_REVOKE_LAST4: revokeLic.last4,
      },
    });

    assert.strictEqual(res.timedOut, false, `Playwright UI workflow timed out:\nstderr=${res.stderr}`);
    assert.strictEqual(res.signal, null, `Playwright UI workflow terminated by signal ${res.signal}:\nstderr=${res.stderr}`);
    assert.strictEqual(
      res.code,
      0,
      `Playwright UI workflow exited with code ${res.code}\nstdout:\n${res.stdout}\nstderr:\n${res.stderr}`,
    );
    assert.ok(res.json && typeof res.json === 'object', `Playwright workflow must emit JSON summary, got:\n${res.stdout}`);
    assert.strictEqual(res.json.ok, true, `Playwright workflow reported ok !== true: ${JSON.stringify(res.json)}`);

    const requiredSteps = [
      'login',
      'zeroStorageTokens',
      'sidebarToggle',
      'commandPalette',
      'overviewBentoTableAndSse',
      'licensesGenerateDrawerRevoke',
      'auditChainVerify',
      'themeAndLocaleToggles',
      'ed25519PlaygroundValidAndTamper',
      'responsiveSweep',
    ];
    for (const step of requiredSteps) {
      assert.strictEqual(
        res.json.steps?.[step],
        true,
        `Playwright checklist step "${step}" did not pass: ${JSON.stringify(res.json.steps)}`,
      );
    }

    const d = res.json.details || {};
    assert.ok(
      d.sidebarShortcutUsed === 'Control+b' || d.sidebarShortcutUsed === 'Meta+b',
      `Expected sidebar collapse via Cmd/Ctrl+B keyboard shortcut, got: ${JSON.stringify(d)}`,
    );
    assert.strictEqual(d.sidebarRestored, true, 'Sidebar must restore to expanded width via keyboard shortcut');
    assert.strictEqual(d.desktopFocusReachedMain, true, 'Desktop Tab navigation must exit sidebar into <main>');
    assert.ok(Number(d.kpiCardCount) >= 1, `Expected >= 1 Overview Bento KPI card, got: ${JSON.stringify(d)}`);
    assert.strictEqual(d.viewAsTableHasCells, true, 'View as Table must render populated <th> and <td> cells');
    assert.strictEqual(d.sseStreamConnected, true, 'Overview must establish SSE 200 text/event-stream');
    assert.strictEqual(d.sseLiveEventRendered, true, 'Overview live SSE feed DOM must render incoming validation event');
    assert.strictEqual(d.generatedKeyMatched, true, 'Generate License modal must display a newly generated Crockford key');
    assert.strictEqual(d.wcagPillVerified, true, 'Drawer must render compact leaf WCAG-AA icon+text status pill');
    assert.strictEqual(d.revokePreStatusNotRevoked, true, 'Target license must be non-revoked before clicking Revoke');
    assert.strictEqual(d.revokePostStatusRevoked, true, 'Target license pill must transition to revoked after Revoke');
    assert.strictEqual(d.auditVerifyHttp200, true, 'Audit Chain Verify must call GET /api/v1/admin/audit-logs/verify');
    assert.strictEqual(d.auditVerifyPositive, true, 'Audit Chain Verify must render positive integrity text without errors');
    assert.strictEqual(d.playgroundValidateHttp200, true, 'Playground must execute live POST /api/v1/client/validate');
    assert.strictEqual(d.playgroundValidSignatureVerified, true, 'Playground must verify authentic Ed25519 signature');
    assert.strictEqual(d.playgroundTamperDetected, true, 'Playground tamper toggle must flip signature status to TAMPERED/INVALID');

    const requiredViewports = ['1440x900', '1280x720', '768x1024', '390x844'];
    for (const vp of requiredViewports) {
      const metrics = res.json.viewports?.[vp];
      assert.ok(metrics && typeof metrics === 'object', `missing responsive metrics for viewport ${vp}`);
      assert.ok(
        metrics.scrollWidth <= metrics.viewportWidth,
        `horizontal overflow detected at ${vp}: scrollWidth=${metrics.scrollWidth} > viewportWidth=${metrics.viewportWidth}`,
      );
    }
    const mobile = res.json.viewports?.['390x844'];
    assert.strictEqual(mobile?.mobileSheetVerified, true, 'mobile 390x844 viewport must swap desktop sidebar to Sheet drawer');
    assert.ok(Number(mobile?.mobileSheetNavCount) >= 3, `mobile Sheet must render >= 3 nav links, got: ${JSON.stringify(mobile)}`);
    assert.ok(
      Number(mobile?.mobileSheetScrollWidth) <= 390,
      `horizontal overflow while mobile Sheet open at 390x844: ${JSON.stringify(mobile)}`,
    );

    assert.deepStrictEqual(res.json.audit?.consoleErrors ?? [], [], 'Playwright browser must have 0 console errors');
    assert.deepStrictEqual(res.json.audit?.pageErrors ?? [], [], 'Playwright browser must have 0 uncaught page errors');
    assert.deepStrictEqual(res.json.audit?.serverErrors ?? [], [], 'Playwright browser must have 0 failed 5xx network requests');

    // Ground-truth backend verification against isolated server
    const revCheck = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(revokeLic.id)}`);
    assert.strictEqual(revCheck.status, 200, `Failed to re-read revoked target license: ${revCheck.text}`);
    const revStatus = pick(revCheck.json?.data?.license ?? revCheck.json?.data ?? revCheck.json, 'status');
    assert.strictEqual(revStatus, 'revoked', `Expected revokeTargetLicense to be revoked in backend, got ${revStatus}`);

    const playCheck = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(playgroundLic.id)}`);
    assert.strictEqual(playCheck.status, 200, `Failed to re-read playground license: ${playCheck.text}`);
    const playStatus = pick(playCheck.json?.data?.license ?? playCheck.json?.data ?? playCheck.json, 'status');
    assert.strictEqual(playStatus, 'active', `Expected playgroundLicense to remain active in backend, got ${playStatus}`);

    const listRes = await admin.get('/api/v1/admin/licenses', {
      query: { product_id: product.id, limit: 50 },
    });
    assert.strictEqual(listRes.status, 200, `Failed to list licenses for UI product: ${listRes.text}`);
    const prodLicenses = extractList(listRes.json);
    assert.ok(
      prodLicenses.length >= 3,
      `Expected >= 3 licenses under UI product (2 seeded + >= 1 generated in UI), got ${prodLicenses.length}`,
    );
  } finally {
    await isolated.stop();
  }
});
