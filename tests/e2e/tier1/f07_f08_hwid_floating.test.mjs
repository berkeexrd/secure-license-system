import test from 'node:test';
import assert from 'node:assert/strict';
import { getTestEnv, uid, makeFingerprint, makeComponents, sleep } from '../lib/env.mjs';
import { verifyAndDecryptOfflineCert } from '../lib/crypto.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';

async function loginAdmin(env) {
  const admin = new AdminClient(env.baseUrl);
  const res = await admin.login(env.admin.username, env.admin.password);
  assert.equal(res.status, 200, `Admin login failed: ${res.status} ${res.text}`);
  assert.ok(admin.csrfToken);
  return admin;
}

function getLicenseKey(lic) {
  const key = lic?.key ?? lic?.licenseKey ?? lic?.license_key;
  assert.equal(typeof key, 'string');
  assert.ok(key.length >= 16);
  return key;
}

function getLeaseToken(res) {
  const data = res.json?.data ?? res.json;
  const tok = data?.leaseToken ?? data?.lease_token;
  assert.equal(typeof tok, 'string', `Expected leaseToken in response: ${res.text}`);
  assert.ok(tok.length >= 32);
  return tok;
}

function getList(res) {
  const data = res.json?.data ?? res.json;
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data?.rows)) return data.rows;
  return [];
}

function extractSessions(res) {
  const d = res.json?.data ?? res.json;
  if (Array.isArray(d)) return d;
  if (!d || typeof d !== 'object') return [];
  const combined = [];
  for (const key of [
    'items',
    'rows',
    'sessions',
    'leases',
    'httpLeases',
    'http_leases',
    'activeLeases',
    'active_leases',
    'clientSessions',
    'client_sessions',
    'tlsSessions',
    'tls_sessions',
    'tlsClients',
    'tls_clients',
  ]) {
    if (Array.isArray(d[key])) {
      combined.push(...d[key]);
    }
  }
  return combined;
}

function extractPem(res) {
  const d = res.json?.data ?? res.json;
  const pem =
    (typeof res.text === 'string' && res.text.trim().startsWith('-----BEGIN ') ? res.text.trim() : null) ??
    d?.certificate ??
    d?.cert ??
    d?.pem ??
    d?.lic;
  assert.equal(typeof pem, 'string', `Expected PEM certificate in response: ${res.text}`);
  assert.ok(pem.includes('-----BEGIN '), 'Expected PEM armor header');
  return pem;
}

// ============================================================================
// F07: Multi-Component HWID, Fuzzy Matching & Anti-Trial-Abuse (6 tests)
// ============================================================================

test('T1-F07-01: Multi-component HWID activation persists all 5 components and validates EXACT match', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    max_machines: 1,
    hwid_matching_strategy: 'EXACT',
    hwid_uniqueness_strategy: 'UNIQUE_PER_MACHINE',
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const seed = uid('hw-exact');
  const fingerprint = makeFingerprint(seed);
  const components = makeComponents(seed);
  assert.equal(components.length, 5);

  const actRes = await client.activate({
    product: prod.slug,
    licenseKey,
    fingerprint,
    components,
    machineName: 'workstation-exact',
  });
  assert.equal(actRes.status, 200);
  assert.equal(actRes.json?.valid, true);
  assert.equal(actRes.json?.code, 'VALID');
  getLeaseToken(actRes);

  const valRes = await client.validate({
    product: prod.slug,
    licenseKey,
    fingerprint,
    components,
  });
  assert.equal(valRes.status, 200);
  assert.equal(valRes.json?.valid, true);
  assert.equal(valRes.json?.code, 'VALID');
});

test('T1-F07-02: FUZZY_MOST survives 1-of-5 component swap (4/5 match) and flags/logs drift_detected', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    max_machines: 1,
    hwid_matching_strategy: 'FUZZY_MOST',
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const seed = uid('hw-fuzzy-most');
  const origFp = makeFingerprint(`${seed}-orig`);
  const origComps = makeComponents(seed);

  const actRes = await client.activate({
    product: prod.slug,
    licenseKey,
    fingerprint: origFp,
    components: origComps,
  });
  assert.equal(actRes.status, 200);
  assert.equal(actRes.json?.valid, true);

  // Swap 1 of 5 components (MAC address replaced -> 4/5 still match)
  const driftedFp = makeFingerprint(`${seed}-nic-swapped`);
  const driftedComps = makeComponents(seed, { mac: `replacement-nic-${seed}` });

  const valRes = await client.validate({
    product: prod.slug,
    licenseKey,
    fingerprint: driftedFp,
    components: driftedComps,
  });
  assert.equal(valRes.status, 200);
  assert.equal(valRes.json?.valid, true);
  assert.equal(valRes.json?.code, 'VALID');

  const flaggedInBody = Boolean(valRes.json?.data?.drift_detected ?? valRes.json?.data?.driftDetected);
  if (!flaggedInBody) {
    const matchesDriftForScope = (entry) => {
      if (!entry || typeof entry !== 'object') return false;
      const serialized = JSON.stringify(entry).toLowerCase();
      if (!serialized.includes('drift')) return false;
      return (
        entry.product_id === prod.id ||
        entry.resource_id === lic.id ||
        serialized.includes(String(prod.id).toLowerCase()) ||
        serialized.includes(String(lic.id).toLowerCase())
      );
    };

    let hasDriftAudit = false;
    const deadline = Date.now() + 2500;
    while (!hasDriftAudit && Date.now() < deadline) {
      const auditRes = await admin.get('/api/v1/admin/audit-logs', {
        query: { product_id: prod.id, page: 1, limit: 100 },
      });
      assert.equal(auditRes.status, 200);
      if (getList(auditRes).some(matchesDriftForScope)) {
        hasDriftAudit = true;
        break;
      }
      const totalPages = Number(auditRes.json?.meta?.totalPages ?? auditRes.json?.data?.meta?.totalPages ?? 1);
      if (Number.isInteger(totalPages) && totalPages > 1) {
        const tailRes = await admin.get('/api/v1/admin/audit-logs', {
          query: { product_id: prod.id, page: totalPages, limit: 100 },
        });
        assert.equal(tailRes.status, 200);
        if (getList(tailRes).some(matchesDriftForScope)) {
          hasDriftAudit = true;
          break;
        }
      }
      await sleep(150);
    }
    assert.ok(
      hasDriftAudit,
      `Expected drift_detected flag in response or scoped audit log matching product ${prod.id} / license ${lic.id}`,
    );
  }
});

test('T1-F07-03: FUZZY_TWO, LOOSE, and WEIGHTED_SCORE fuzzy strategies match allowed component overlaps', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);
  const prod = await admin.createProduct();

  const cases = [
    {
      strategy: 'FUZZY_TWO',
      // Keep 2/5 (cpu_id, motherboard), swap 3
      overrides: { disk: 'new-disk', os_machine_id: 'new-os', mac: 'new-mac' },
    },
    {
      strategy: 'LOOSE',
      // Keep 2/5 (cpu_id, disk), swap 3
      overrides: { motherboard: 'new-mb', os_machine_id: 'new-os', mac: 'new-mac' },
    },
    {
      strategy: 'WEIGHTED_SCORE',
      // Keep highest-weight core components (cpu_id, motherboard, disk), swap mac & os_machine_id
      overrides: { mac: 'new-nic', os_machine_id: 'reinstalled-os' },
    },
  ];

  for (const c of cases) {
    const policy = await admin.createPolicy(prod.id, {
      model: 'NODE_LOCKED',
      max_machines: 1,
      hwid_matching_strategy: c.strategy,
    });
    const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
    const licenseKey = getLicenseKey(lic);
    const seed = uid(`hw-${c.strategy.toLowerCase()}`);

    const actRes = await client.activate({
      product: prod.slug,
      licenseKey,
      fingerprint: makeFingerprint(`${seed}-a`),
      components: makeComponents(seed),
    });
    assert.equal(actRes.status, 200, `${c.strategy} activate failed: ${actRes.status} ${actRes.text}`);

    const valRes = await client.validate({
      product: prod.slug,
      licenseKey,
      fingerprint: makeFingerprint(`${seed}-b`),
      components: makeComponents(seed, c.overrides),
    });
    assert.equal(valRes.status, 200, `${c.strategy} fuzzy validate failed: ${valRes.status} ${valRes.text}`);
    assert.equal(valRes.json?.valid, true);
    assert.equal(valRes.json?.code, 'VALID');
  }
});

test('T1-F07-04: Hardware quotas (max_cores, max_memory_bytes, max_disk_bytes) and block_vms pass within policy limits', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const maxCores = 16;
  const maxMem = 34_359_738_368; // 32 GiB
  const maxDisk = 1_099_511_627_776; // 1 TiB

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    max_machines: 1,
    max_cores: maxCores,
    max_memory_bytes: maxMem,
    max_disk_bytes: maxDisk,
    block_vms: true,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const fp = makeFingerprint();
  const actRes = await client.activate({
    product: prod.slug,
    licenseKey,
    fingerprint: fp,
    components: makeComponents(),
    cores: maxCores,
    memoryBytes: maxMem,
    diskBytes: maxDisk,
    isVm: false,
    machineName: 'baremetal-node',
    platform: 'linux',
    osInfo: 'Ubuntu 24.04 LTS',
  });
  assert.equal(actRes.status, 200);
  assert.equal(actRes.json?.valid, true);
  assert.equal(actRes.json?.code, 'VALID');

  const valRes = await client.validate({
    product: prod.slug,
    licenseKey,
    fingerprint: fp,
    isVm: false,
  });
  assert.equal(valRes.status, 200);
  assert.equal(valRes.json?.valid, true);
  assert.equal(valRes.json?.code, 'VALID');
});

test('T1-F07-05: Bounded customer HWID reset within quota frees machine lock for replacement hardware', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    max_machines: 1,
    protected: false,
    max_hwid_resets: 2,
    hwid_reset_cooldown_hours: 0,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const fpA = makeFingerprint();
  const actA = await client.activate({
    product: prod.slug,
    licenseKey,
    fingerprint: fpA,
    components: makeComponents(),
  });
  assert.equal(actA.status, 200);
  const machineId = actA.json?.data?.machine?.id ?? actA.json?.data?.machineId;
  assert.ok(machineId, 'Expected machine.id on activation');

  const portalSess = await client.portalSession({ product: prod.slug, licenseKey });
  assert.equal(portalSess.status, 200);
  const portalToken = portalSess.json?.data?.portalToken ?? portalSess.json?.data?.token;
  assert.ok(portalToken);

  const deact = await client.portalPost(`/machines/${encodeURIComponent(machineId)}/deactivate`, portalToken, {});
  assert.equal(deact.status, 200, `Portal machine deactivate failed: ${deact.status} ${deact.text}`);

  const fpB = makeFingerprint();
  const actB = await client.activate({
    product: prod.slug,
    licenseKey,
    fingerprint: fpB,
    components: makeComponents(),
  });
  assert.equal(actB.status, 200);
  assert.equal(actB.json?.valid, true);
  assert.equal(actB.json?.code, 'VALID');
  getLeaseToken(actB);
});

test('T1-F07-06: Admin HWID reset override with mandatory audit reason clears protected binding and records history', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    max_machines: 1,
    protected: true,
    max_hwid_resets: 0,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const actA = await client.activate({
    product: prod.slug,
    licenseKey,
    fingerprint: makeFingerprint(),
    components: makeComponents(),
  });
  assert.equal(actA.status, 200);

  const resetRes = await admin.post(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/reset-hwid`, {
    reason: 'Warranty motherboard replacement RMA-9482',
  });
  assert.equal(resetRes.status, 200, `Admin reset-hwid failed: ${resetRes.status} ${resetRes.text}`);

  const actB = await client.activate({
    product: prod.slug,
    licenseKey,
    fingerprint: makeFingerprint(),
    components: makeComponents(),
  });
  assert.equal(actB.status, 200);
  assert.equal(actB.json?.valid, true);
  assert.equal(actB.json?.code, 'VALID');

  const histRes = await admin.get(`/api/v1/admin/licenses/${encodeURIComponent(lic.id)}/history`);
  assert.equal(histRes.status, 200);
  const history = getList(histRes);
  assert.ok(
    history.some((h) => String(h.action || '').toLowerCase().includes('hwid') || String(h.reason || '').includes('RMA-9482')),
    'Expected HWID reset override recorded in license_history',
  );
});

// ============================================================================
// F08: Atomic Floating Seat Leases, Heartbeats & Borrowing (6 tests)
// ============================================================================

test('T1-F08-01: Floating activation issues opaque high-entropy leaseToken and appears in active sessions', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    max_machines: 2,
    lease_ttl_seconds: 300,
    heartbeat_interval_seconds: 60,
    leasing_strategy: 'PER_MACHINE',
    overage_strategy: 'NO_OVERAGE',
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const actRes = await client.activate({
    product: prod.slug,
    licenseKey,
    fingerprint: makeFingerprint(),
  });
  assert.equal(actRes.status, 200);
  assert.equal(actRes.json?.valid, true);
  assert.equal(actRes.json?.code, 'VALID');

  const leaseToken = getLeaseToken(actRes);
  assert.equal(leaseToken.startsWith('eyJ'), false, 'leaseToken must be opaque, not a JWT');
  assert.equal(leaseToken.includes(licenseKey), false, 'leaseToken must never embed plaintext licenseKey');
  assert.ok(actRes.json?.data?.machine, 'Expected machine object in activation response');
  assert.ok(actRes.json?.data?.expiresAt ?? actRes.json?.data?.expires_at, 'Expected lease expiresAt');

  const machineId =
    actRes.json?.data?.machine?.id ?? actRes.json?.data?.machineId ?? actRes.json?.data?.machine_id;
  const leaseId =
    actRes.json?.data?.lease?.id ?? actRes.json?.data?.leaseId ?? actRes.json?.data?.lease_id;

  const matchesActiveLease = (s) => {
    if (!s || typeof s !== 'object') return false;
    if (s.status !== undefined && s.status !== 'active') return false;
    const sId = s.id ?? s.lease_id ?? s.leaseId;
    const sLicId = s.license_id ?? s.licenseId;
    const sMachId = s.machine_id ?? s.machineId;
    const sProdId = s.product_id ?? s.productId;
    if (leaseId && sId === leaseId) return true;
    if (sLicId && sLicId === lic.id) return true;
    if (machineId && sMachId && sMachId === machineId) return true;
    if (sProdId && sProdId === prod.id) return true;
    return false;
  };

  let foundSession = false;
  let page = 1;
  let totalPages = 1;
  const MAX_PAGES = 50;
  const seenIds = new Set();
  do {
    const sessRes = await admin.get('/api/v1/admin/sessions', {
      query: { page, limit: 100 },
    });
    assert.equal(sessRes.status, 200);
    assert.equal(
      sessRes.text.includes(leaseToken),
      false,
      'Admin sessions endpoint must NEVER leak raw leaseToken',
    );
    const sessions = extractSessions(sessRes);
    if (sessions.some(matchesActiveLease)) {
      foundSession = true;
      break;
    }
    let addedNew = false;
    for (const s of sessions) {
      const sid = s?.id ?? s?.lease_id ?? s?.leaseId;
      if (sid && !seenIds.has(sid)) {
        seenIds.add(sid);
        addedNew = true;
      }
    }
    const meta = sessRes.json?.meta ?? sessRes.json?.data?.meta;
    if (typeof meta?.totalPages === 'number' && meta.totalPages >= 1) {
      totalPages = Math.min(meta.totalPages, MAX_PAGES);
    } else if (typeof meta?.total === 'number' && typeof meta?.limit === 'number' && meta.limit > 0) {
      totalPages = Math.min(Math.ceil(meta.total / meta.limit), MAX_PAGES);
    } else if (sessions.length === 0 || !addedNew) {
      break;
    } else {
      totalPages = Math.min(page + 1, MAX_PAGES);
    }
    if (!addedNew && page > 1) break;
    page += 1;
  } while (page <= totalPages);

  assert.ok(
    foundSession,
    `Activated floating lease for license ${lic.id} (machine ${machineId ?? 'n/a'}) missing from GET /api/v1/admin/sessions`,
  );
});

test('T1-F08-02: PER_MACHINE leasing is idempotent on same-machine re-activation (strictly 1 seat occupied)', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    max_machines: 1,
    lease_ttl_seconds: 300,
    leasing_strategy: 'PER_MACHINE',
    overage_strategy: 'NO_OVERAGE',
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);
  const fp = makeFingerprint();

  const act1 = await client.activate({ product: prod.slug, licenseKey, fingerprint: fp });
  assert.equal(act1.status, 200);
  assert.equal(act1.json?.valid, true);

  const act2 = await client.activate({ product: prod.slug, licenseKey, fingerprint: fp });
  assert.equal(act2.status, 200, 'Same-machine re-activation must be idempotent even on max_machines=1');
  assert.equal(act2.json?.valid, true);
  assert.equal(act2.json?.code, 'VALID');

  const machinesRes = await admin.get('/api/v1/admin/machines', { query: { license_id: lic.id } });
  assert.equal(machinesRes.status, 200);
  const activeMachines = getList(machinesRes).filter((m) => m.license_id === lic.id && m.status === 'active');
  assert.equal(activeMachines.length, 1, `Expected strictly 1 active machine, found ${activeMachines.length}`);
});

test('T1-F08-03: PER_INSTANCE leasing issues distinct leaseTokens for distinct instanceIds up to max_processes', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    max_machines: 2,
    max_processes: 2,
    lease_ttl_seconds: 300,
    leasing_strategy: 'PER_INSTANCE',
    overage_strategy: 'NO_OVERAGE',
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);
  const fp = makeFingerprint();

  const act1 = await client.activate({ product: prod.slug, licenseKey, fingerprint: fp, instanceId: 'worker-proc-1' });
  assert.equal(act1.status, 200);
  assert.equal(act1.json?.valid, true);
  const lease1 = getLeaseToken(act1);

  const act2 = await client.activate({ product: prod.slug, licenseKey, fingerprint: fp, instanceId: 'worker-proc-2' });
  assert.equal(act2.status, 200);
  assert.equal(act2.json?.valid, true);
  const lease2 = getLeaseToken(act2);

  assert.notEqual(lease1, lease2, 'PER_INSTANCE must issue distinct lease tokens per instanceId');

  // Prove BOTH instance leases remain concurrently alive (act2 did not revoke/overwrite lease1)
  const hb1 = await client.heartbeat({ leaseToken: lease1 });
  assert.equal(hb1.status, 200, `Expected lease1 to remain active concurrently: ${hb1.status} ${hb1.text}`);
  assert.equal(hb1.json?.valid, true);
  assert.equal(hb1.json?.code, 'VALID');
  assert.ok(hb1.verified?.kid);

  const hb2 = await client.heartbeat({ leaseToken: lease2 });
  assert.equal(hb2.status, 200, `Expected lease2 to remain active concurrently: ${hb2.status} ${hb2.text}`);
  assert.equal(hb2.json?.valid, true);
  assert.equal(hb2.json?.code, 'VALID');
  assert.ok(hb2.verified?.kid);
});

test('T1-F08-04: POST /api/v1/client/heartbeat extends/rotates active floating lease with updated expiresAt and epoch', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    max_machines: 1,
    lease_ttl_seconds: 120,
    heartbeat_interval_seconds: 30,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const actRes = await client.activate({
    product: prod.slug,
    licenseKey,
    fingerprint: makeFingerprint(),
  });
  assert.equal(actRes.status, 200);
  const initialLease = getLeaseToken(actRes);
  const rawExp1 = actRes.json.data.expiresAt ?? actRes.json.data.expires_at;
  const exp1Ms = typeof rawExp1 === 'number' ? rawExp1 : Date.parse(rawExp1);

  await sleep(1100);

  const hbRes = await client.heartbeat({ leaseToken: initialLease });
  assert.equal(hbRes.status, 200);
  assert.equal(hbRes.json?.valid, true);
  assert.equal(hbRes.json?.code, 'VALID');

  const rawExp2 = hbRes.json.data.expiresAt ?? hbRes.json.data.expires_at;
  const exp2Ms = typeof rawExp2 === 'number' ? rawExp2 : Date.parse(rawExp2);
  assert.ok(Number.isFinite(exp1Ms) && Number.isFinite(exp2Ms), `Invalid lease expiry timestamps: ${rawExp1} -> ${rawExp2}`);
  assert.ok(exp2Ms > exp1Ms, `Heartbeat must extend lease expiry (${exp2Ms} <= ${exp1Ms})`);

  const epoch = hbRes.json?.data?.epoch;
  assert.ok(
    Number.isInteger(epoch) && epoch >= 1,
    `Heartbeat response must include integer epoch >= 1, got: ${JSON.stringify(epoch)} in ${hbRes.text}`,
  );

  // If server rotated leaseToken, verify the returned token works on follow-up heartbeat
  const nextLease = hbRes.json.data.leaseToken ?? hbRes.json.data.lease_token ?? initialLease;
  const hb2 = await client.heartbeat({ leaseToken: nextLease });
  assert.equal(hb2.status, 200);
  assert.equal(hb2.json?.valid, true);
  assert.equal(hb2.json?.code, 'VALID');
});

test('T1-F08-05: POST /api/v1/client/borrow issues Ed25519-signed borrow .lic certificate and holds floating seat', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    max_machines: 1,
    overage_strategy: 'NO_OVERAGE',
    allow_borrow: true,
    max_borrow_seconds: 3600,
    allow_offline: true,
    lease_ttl_seconds: 300,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);
  const fp = makeFingerprint();

  const actRes = await client.activate({ product: prod.slug, licenseKey, fingerprint: fp });
  assert.equal(actRes.status, 200);
  const leaseToken = getLeaseToken(actRes);

  const borrowRes = await client.borrow({
    leaseToken,
    durationSeconds: 1800,
  });
  assert.equal(borrowRes.status, 200, `Borrow failed: ${borrowRes.status} ${borrowRes.text}`);
  assert.equal(borrowRes.json?.valid, true);
  assert.equal(borrowRes.json?.code, 'VALID');
  assert.ok(borrowRes.verified?.kid);

  const pemText = extractPem(borrowRes);
  const jwks = await client.fetchJwks(true);
  const payload = verifyAndDecryptOfflineCert({
    pemText,
    domain: 'borrow',
    jwks,
    licenseKey,
    fingerprint: fp,
  });
  assert.ok(payload && typeof payload === 'object', 'Expected decrypted borrow .lic JSON payload');
  assert.ok(payload.expires_at ?? payload.expiresAt ?? payload.exp, 'Borrow cert payload must contain expiration');

  // Verify the borrowed lease actively holds the single floating seat (2nd distinct HWID must be blocked)
  const secondAct = await client.activate({
    product: prod.slug,
    licenseKey,
    fingerprint: makeFingerprint(),
  });
  assert.equal(
    secondAct.status,
    409,
    `Expected 409 TOO_MANY_MACHINES while floating seat is held by borrow, got ${secondAct.status}: ${secondAct.text}`,
  );
  assert.equal(secondAct.json?.valid, false);
  assert.equal(secondAct.json?.code, 'TOO_MANY_MACHINES');
  assert.ok(secondAct.verified?.kid, '409 TOO_MANY_MACHINES response must be Ed25519 signed');
});

test('T1-F08-06: POST /api/v1/client/leases/release frees floating seat early so another machine activates immediately', async () => {
  const env = getTestEnv();
  const admin = await loginAdmin(env);
  const client = new ClientApi(env.baseUrl);

  const prod = await admin.createProduct();
  const policy = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    max_machines: 1,
    overage_strategy: 'NO_OVERAGE',
    lease_ttl_seconds: 300,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: policy.id });
  const licenseKey = getLicenseKey(lic);

  const actA = await client.activate({
    product: prod.slug,
    licenseKey,
    fingerprint: makeFingerprint(),
  });
  assert.equal(actA.status, 200);
  const leaseA = getLeaseToken(actA);

  const relRes = await client.releaseLease({ leaseToken: leaseA });
  assert.equal(relRes.status, 200, `Lease release failed: ${relRes.status} ${relRes.text}`);
  assert.equal(relRes.json?.success, true);
  assert.ok(relRes.verified?.kid);

  const actB = await client.activate({
    product: prod.slug,
    licenseKey,
    fingerprint: makeFingerprint(),
  });
  assert.equal(actB.status, 200, 'Second machine must immediately activate after early lease release');
  assert.equal(actB.json?.valid, true);
  assert.equal(actB.json?.code, 'VALID');
  const leaseB = getLeaseToken(actB);
  assert.notEqual(leaseB, leaseA);
});
