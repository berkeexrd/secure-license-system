import { test } from 'node:test';
import assert from 'node:assert/strict';
import { getTestEnv, uid, makeFingerprint, makeComponents, sleep } from '../lib/env.mjs';
import { AdminClient, ClientApi } from '../lib/http.mjs';
import { randomNonce } from '../lib/crypto.mjs';

function extractKey(lic) {
  const key = lic?.licenseKey ?? lic?.license_key ?? lic?.key;
  assert.ok(typeof key === 'string' && key.length > 8, `Expected license key string, got: ${JSON.stringify(lic)}`);
  return key;
}

function extractLeaseToken(res) {
  const token =
    res.json?.data?.leaseToken ??
    res.json?.data?.lease_token ??
    res.json?.data?.lease?.token ??
    res.json?.leaseToken;
  assert.ok(typeof token === 'string' && token.length >= 16, `Expected leaseToken, got: ${res.text}`);
  return token;
}

function extractMachineId(res) {
  return (
    res.json?.data?.machine?.id ??
    res.json?.data?.machineId ??
    res.json?.data?.machine_id ??
    null
  );
}

function extractPortalToken(res) {
  const token = res.json?.data?.portalToken ?? res.json?.data?.portal_token ?? res.json?.data?.token ?? res.json?.portalToken;
  assert.ok(typeof token === 'string' && token.length >= 16, `Expected portalToken, got: ${res.text}`);
  return token;
}

async function createAuthedClients() {
  const env = getTestEnv();
  const admin = new AdminClient(env.baseUrl);
  const loginRes = await admin.login(env.admin.username, env.admin.password);
  assert.strictEqual(loginRes.status, 200, `Admin login failed: ${loginRes.text}`);
  const client = new ClientApi(env.baseUrl);
  return { env, admin, client };
}

test('T2-F07-01: EXACT HWID matching rejects 1-of-5 component swap with 403 FINGERPRINT_MISMATCH', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: 86400,
    max_machines: 1,
    hwid_matching_strategy: 'EXACT',
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const seed = `exact-hw-${uid('s')}`;
  const fp = makeFingerprint(seed);
  const components = makeComponents(seed);

  const act = await client.activate({ product: prod.slug, licenseKey: key, fingerprint: fp, components });
  assert.ok(act.verified && act.verified.kid);
  assert.strictEqual(act.status, 200, `Initial activate failed: ${act.text}`);

  // Swap only 1 of 5 hardware components (mac).
  const swappedComponents = makeComponents(seed, { mac: 'swapped-nic-001' });
  const swappedFp = makeFingerprint(`${seed}-swapped-mac`);
  const mismatch = await client.validate({
    product: prod.slug,
    licenseKey: key,
    fingerprint: swappedFp,
    components: swappedComponents,
  });
  assert.ok(mismatch.verified && mismatch.verified.kid, 'FINGERPRINT_MISMATCH must be Ed25519-signed');
  assert.strictEqual(mismatch.status, 403);
  assert.strictEqual(mismatch.json?.valid, false);
  assert.strictEqual(mismatch.json?.code, 'FINGERPRINT_MISMATCH');

  // Original exact hardware still passes.
  const ok = await client.validate({ product: prod.slug, licenseKey: key, fingerprint: fp, components });
  assert.strictEqual(ok.status, 200);
  assert.strictEqual(ok.json?.code, 'VALID');
});

test('T2-F07-02: Missing fingerprint and components on HWID-scoped NODE_LOCKED policy returns 400 FINGERPRINT_SCOPE_REQUIRED', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: 86400,
    max_machines: 1,
    hwid_matching_strategy: 'EXACT',
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const actMissing = await client.activate({ product: prod.slug, licenseKey: key });
  assert.ok(actMissing.verified && actMissing.verified.kid);
  assert.strictEqual(actMissing.status, 400);
  assert.strictEqual(actMissing.json?.valid, false);
  assert.strictEqual(actMissing.json?.code, 'FINGERPRINT_SCOPE_REQUIRED');

  // Bind to a real machine, then validate without fingerprint -> must also return 400 FINGERPRINT_SCOPE_REQUIRED.
  const fp = makeFingerprint(`scope-req-${uid('fp')}`);
  assert.strictEqual((await client.activate({ product: prod.slug, licenseKey: key, fingerprint: fp })).status, 200);

  const valMissing = await client.validate({ product: prod.slug, licenseKey: key });
  assert.ok(valMissing.verified && valMissing.verified.kid);
  assert.strictEqual(valMissing.status, 400);
  assert.strictEqual(valMissing.json?.valid, false);
  assert.strictEqual(valMissing.json?.code, 'FINGERPRINT_SCOPE_REQUIRED');
});

test('T2-F07-03: UNIQUE_PER_POLICY anti-trial-abuse blocks 2nd trial key on same hardware even after OS reinstall (403 TRIAL_ALREADY_USED)', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const trialPol = await admin.createPolicy(prod.id, {
    model: 'TRIAL',
    duration_seconds: 86400,
    max_machines: 1,
    hwid_matching_strategy: 'FUZZY_MOST',
    hwid_uniqueness_strategy: 'UNIQUE_PER_POLICY',
  });
  const trial1 = await admin.createLicense({ product_id: prod.id, policy_id: trialPol.id });
  const trial2 = await admin.createLicense({ product_id: prod.id, policy_id: trialPol.id });
  const key1 = extractKey(trial1);
  const key2 = extractKey(trial2);

  const hwSeed = `trial-hw-${uid('s')}`;
  const comps1 = makeComponents(hwSeed);
  const fp1 = makeFingerprint(hwSeed);

  const act1 = await client.activate({ product: prod.slug, licenseKey: key1, fingerprint: fp1, components: comps1 });
  assert.ok(act1.verified && act1.verified.kid);
  assert.strictEqual(act1.status, 200, `1st trial activation failed: ${act1.text}`);

  // Simulate OS reinstall: os_machine_id changes (and top-level fingerprint changes), but cpu/mobo/disk/mac match!
  const compsReinstalled = makeComponents(hwSeed, { os_machine_id: `fresh-os-${uid('os')}` });
  const fpReinstalled = makeFingerprint(`${hwSeed}-reinstalled`);

  const act2 = await client.activate({
    product: prod.slug,
    licenseKey: key2,
    fingerprint: fpReinstalled,
    components: compsReinstalled,
  });
  assert.ok(act2.verified && act2.verified.kid, 'TRIAL_ALREADY_USED must be Ed25519-signed');
  assert.strictEqual(act2.status, 403);
  assert.strictEqual(act2.json?.valid, false);
  assert.strictEqual(act2.json?.code, 'TRIAL_ALREADY_USED');
});

test('T2-F07-04: Policy block_vms:true rejects isVm:true with 403 VM_NOT_ALLOWED while physical host passes', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: 86400,
    max_machines: 2,
    block_vms: true,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);
  const fp = makeFingerprint(`vm-test-${uid('fp')}`);

  const vmVal = await client.validate({ product: prod.slug, licenseKey: key, fingerprint: fp, isVm: true });
  assert.ok(vmVal.verified && vmVal.verified.kid);
  assert.strictEqual(vmVal.status, 403);
  assert.strictEqual(vmVal.json?.valid, false);
  assert.strictEqual(vmVal.json?.code, 'VM_NOT_ALLOWED');

  const vmAct = await client.activate({ product: prod.slug, licenseKey: key, fingerprint: fp, isVm: true });
  assert.ok(vmAct.verified && vmAct.verified.kid);
  assert.strictEqual(vmAct.status, 403);
  assert.strictEqual(vmAct.json?.valid, false);
  assert.strictEqual(vmAct.json?.code, 'VM_NOT_ALLOWED');

  const bareMetalAct = await client.activate({ product: prod.slug, licenseKey: key, fingerprint: fp, isVm: false });
  assert.strictEqual(bareMetalAct.status, 200);
  assert.strictEqual(bareMetalAct.json?.code, 'VALID');
});

test('T2-F07-05: Hardware quotas reject excess CPU cores, memory, and disk with 409 TOO_MANY_CORES / TOO_MUCH_MEMORY / TOO_MUCH_DISK', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: 86400,
    max_machines: 2,
    max_cores: 4,
    max_memory_bytes: 8_589_934_592,
    max_disk_bytes: 107_374_182_400,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const coresRes = await client.activate({
    product: prod.slug,
    licenseKey: key,
    fingerprint: makeFingerprint(`hw-cores-${uid('f')}`),
    cores: 8,
    memoryBytes: 4_294_967_296,
    diskBytes: 53_687_091_200,
  });
  assert.ok(coresRes.verified && coresRes.verified.kid);
  assert.strictEqual(coresRes.status, 409);
  assert.strictEqual(coresRes.json?.valid, false);
  assert.strictEqual(coresRes.json?.code, 'TOO_MANY_CORES');

  const memRes = await client.activate({
    product: prod.slug,
    licenseKey: key,
    fingerprint: makeFingerprint(`hw-mem-${uid('f')}`),
    cores: 4,
    memoryBytes: 17_179_869_184,
    diskBytes: 53_687_091_200,
  });
  assert.ok(memRes.verified && memRes.verified.kid);
  assert.strictEqual(memRes.status, 409);
  assert.strictEqual(memRes.json?.valid, false);
  assert.strictEqual(memRes.json?.code, 'TOO_MUCH_MEMORY');

  const diskRes = await client.activate({
    product: prod.slug,
    licenseKey: key,
    fingerprint: makeFingerprint(`hw-disk-${uid('f')}`),
    cores: 4,
    memoryBytes: 4_294_967_296,
    diskBytes: 214_748_364_800,
  });
  assert.ok(diskRes.verified && diskRes.verified.kid);
  assert.strictEqual(diskRes.status, 409);
  assert.strictEqual(diskRes.json?.valid, false);
  assert.strictEqual(diskRes.json?.code, 'TOO_MUCH_DISK');

  // Boundary exact-limit hardware succeeds.
  const okRes = await client.activate({
    product: prod.slug,
    licenseKey: key,
    fingerprint: makeFingerprint(`hw-ok-${uid('f')}`),
    cores: 4,
    memoryBytes: 8_589_934_592,
    diskBytes: 107_374_182_400,
  });
  assert.strictEqual(okRes.status, 200);
  assert.strictEqual(okRes.json?.code, 'VALID');
});

test('T2-F07-06: HWID reset inside cooldown window or exceeding max_hwid_resets returns 429 HWID_RESET_COOLDOWN', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();

  // Case A: cooldown enforcement (max_hwid_resets=2, cooldown=24h)
  const cooldownPol = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: 86400,
    max_machines: 1,
    protected: false,
    max_hwid_resets: 2,
    hwid_reset_cooldown_hours: 24,
  });
  const licA = await admin.createLicense({ product_id: prod.id, policy_id: cooldownPol.id });
  const keyA = extractKey(licA);

  const actA1 = await client.activate({ product: prod.slug, licenseKey: keyA, fingerprint: makeFingerprint(`cd-m1-${uid('f')}`) });
  assert.strictEqual(actA1.status, 200);
  const mIdA1 = extractMachineId(actA1);
  assert.ok(mIdA1, `Expected machine id from activation: ${actA1.text}`);

  const pSessA = await client.portalSession({ product: prod.slug, licenseKey: keyA });
  assert.strictEqual(pSessA.status, 200, `Portal session failed: ${pSessA.text}`);
  const pTokA = extractPortalToken(pSessA);

  const reset1 = await client.portalPost(`machines/${mIdA1}/deactivate`, pTokA, {});
  assert.strictEqual(reset1.status, 200, `1st HWID reset should succeed: ${reset1.text}`);

  const actA2 = await client.activate({ product: prod.slug, licenseKey: keyA, fingerprint: makeFingerprint(`cd-m2-${uid('f')}`) });
  assert.strictEqual(actA2.status, 200);
  const mIdA2 = extractMachineId(actA2);
  assert.ok(mIdA2);

  // Immediate 2nd reset inside 24h cooldown MUST return 429 HWID_RESET_COOLDOWN.
  const reset2 = await client.portalPost(`machines/${mIdA2}/deactivate`, pTokA, {});
  assert.strictEqual(reset2.status, 429, `Expected 429 HWID_RESET_COOLDOWN inside cooldown, got ${reset2.status}: ${reset2.text}`);
  assert.strictEqual(reset2.json?.success, false);
  const reset2Code = reset2.json?.error?.code ?? reset2.json?.code;
  assert.strictEqual(reset2Code, 'HWID_RESET_COOLDOWN');

  // Case B: exhausted reset quota (max_hwid_resets=1, cooldown=0)
  const capPol = await admin.createPolicy(prod.id, {
    model: 'NODE_LOCKED',
    duration_seconds: 86400,
    max_machines: 1,
    protected: false,
    max_hwid_resets: 1,
    hwid_reset_cooldown_hours: 0,
  });
  const licB = await admin.createLicense({ product_id: prod.id, policy_id: capPol.id });
  const keyB = extractKey(licB);

  const actB1 = await client.activate({ product: prod.slug, licenseKey: keyB, fingerprint: makeFingerprint(`cap-m1-${uid('f')}`) });
  assert.strictEqual(actB1.status, 200);
  const mIdB1 = extractMachineId(actB1);
  assert.ok(mIdB1, `Expected machine id from 1st Case B activation: ${actB1.text}`);

  const pSessB = await client.portalSession({ product: prod.slug, licenseKey: keyB });
  assert.strictEqual(pSessB.status, 200);
  const pTokB = extractPortalToken(pSessB);

  assert.strictEqual((await client.portalPost(`machines/${mIdB1}/deactivate`, pTokB, {})).status, 200);

  const fpB2 = makeFingerprint(`cap-m2-${uid('f')}`);
  const actB2 = await client.activate({ product: prod.slug, licenseKey: keyB, fingerprint: fpB2 });
  assert.strictEqual(actB2.status, 200);
  const mIdB2 = extractMachineId(actB2);
  assert.ok(mIdB2, `Expected machine id from 2nd Case B activation: ${actB2.text}`);

  const capBlocked = await client.portalPost(`machines/${mIdB2}/deactivate`, pTokB, {});
  assert.strictEqual(
    capBlocked.status,
    429,
    `Expected 429 HWID_RESET_COOLDOWN when max_hwid_resets exhausted, got ${capBlocked.status}: ${capBlocked.text}`,
  );
  assert.strictEqual(capBlocked.json?.success, false);
  const capBlockedCode = capBlocked.json?.error?.code ?? capBlocked.json?.code;
  assert.strictEqual(
    capBlockedCode,
    'HWID_RESET_COOLDOWN',
    `Expected HWID_RESET_COOLDOWN when max_hwid_resets exhausted, got ${capBlockedCode}: ${capBlocked.text}`,
  );

  // Confirm mIdB2 stayed active (not deactivated) in admin machines list and validates cleanly.
  const machinesRes = await admin.get('/api/v1/admin/machines', { query: { license_id: licB.id } });
  assert.strictEqual(machinesRes.status, 200);
  const machines = Array.isArray(machinesRes.json?.data) ? machinesRes.json.data : machinesRes.json?.data?.items ?? [];
  const mB2Row = machines.find((m) => String(m.id) === String(mIdB2));
  assert.ok(mB2Row, `Expected machine ${mIdB2} in admin machines list: ${machinesRes.text}`);
  assert.strictEqual(mB2Row.status, 'active', `Expected machine ${mIdB2} to remain active after blocked reset, got ${mB2Row.status}`);

  const stillValid = await client.validate({ product: prod.slug, licenseKey: keyB, fingerprint: fpB2 });
  assert.ok(stillValid.verified && stillValid.verified.kid);
  assert.strictEqual(stillValid.status, 200);
  assert.strictEqual(stillValid.json?.valid, true);
  assert.strictEqual(stillValid.json?.code, 'VALID');
});

test('T2-F08-01: Floating license exceeding max_machines under NO_OVERAGE returns 409 TOO_MANY_MACHINES', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 1,
    overage_strategy: 'NO_OVERAGE',
    leasing_strategy: 'PER_MACHINE',
    lease_ttl_seconds: 60,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);

  const m1 = await client.activate({ product: prod.slug, licenseKey: key, fingerprint: makeFingerprint(`flt-m1-${uid('f')}`) });
  assert.ok(m1.verified && m1.verified.kid);
  assert.strictEqual(m1.status, 200);

  const m2 = await client.activate({ product: prod.slug, licenseKey: key, fingerprint: makeFingerprint(`flt-m2-${uid('f')}`) });
  assert.ok(m2.verified && m2.verified.kid, 'TOO_MANY_MACHINES must be Ed25519-signed');
  assert.strictEqual(m2.status, 409);
  assert.strictEqual(m2.json?.valid, false);
  assert.strictEqual(m2.json?.code, 'TOO_MANY_MACHINES');
});

test('T2-F08-02: PER_INSTANCE floating license exceeding max_processes returns 409 TOO_MANY_PROCESSES', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 5, // strictly > max_processes (2) so step 21 TOO_MANY_MACHINES cannot short-circuit step 22 TOO_MANY_PROCESSES
    max_processes: 2,
    overage_strategy: 'NO_OVERAGE',
    leasing_strategy: 'PER_INSTANCE',
    lease_ttl_seconds: 60,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const key = extractKey(lic);
  const fp = makeFingerprint(`per-inst-${uid('f')}`);

  const p1 = await client.activate({ product: prod.slug, licenseKey: key, fingerprint: fp, instanceId: 'proc-1' });
  assert.ok(p1.verified && p1.verified.kid);
  assert.strictEqual(p1.status, 200, `proc-1 failed: ${p1.text}`);
  const p2 = await client.activate({ product: prod.slug, licenseKey: key, fingerprint: fp, instanceId: 'proc-2' });
  assert.ok(p2.verified && p2.verified.kid);
  assert.strictEqual(p2.status, 200, `proc-2 failed: ${p2.text}`);

  const p3 = await client.activate({ product: prod.slug, licenseKey: key, fingerprint: fp, instanceId: 'proc-3' });
  assert.ok(p3.verified && p3.verified.kid, 'TOO_MANY_PROCESSES must be Ed25519-signed');
  assert.strictEqual(p3.status, 409);
  assert.strictEqual(p3.json?.valid, false);
  assert.strictEqual(p3.json?.code, 'TOO_MANY_PROCESSES');
});

test('T2-F08-03: Dead-lease reaper (DEACTIVATE_DEAD frees seat; KEEP_DEAD yields 403 HEARTBEAT_DEAD) and HEARTBEAT_NOT_STARTED', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();

  // (a) HEARTBEAT_NOT_STARTED on a floating heartbeat-required license validated before starting a heartbeat lease
  const hbReqPol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 1,
    overage_strategy: 'NO_OVERAGE',
    lease_ttl_seconds: 2,
    heartbeat_interval_seconds: 1,
    cull_strategy: 'KEEP_DEAD',
    resurrection_strategy: 'NO_REVIVE',
  });
  const hbLic = await admin.createLicense({ product_id: prod.id, policy_id: hbReqPol.id });
  const hbKey = extractKey(hbLic);
  const fpUnstarted = makeFingerprint(`hb-unstarted-${uid('f')}`);

  const unstartedRes = await client.validate({ product: prod.slug, licenseKey: hbKey, fingerprint: fpUnstarted });
  assert.ok(unstartedRes.verified && unstartedRes.verified.kid);
  assert.strictEqual(unstartedRes.status, 403, `Expected 403 HEARTBEAT_NOT_STARTED, got ${unstartedRes.status}: ${unstartedRes.text}`);
  assert.strictEqual(unstartedRes.json?.valid, false);
  assert.strictEqual(unstartedRes.json?.code, 'HEARTBEAT_NOT_STARTED');

  // (b) DEACTIVATE_DEAD frees seat after lease_ttl_seconds: 2 expires
  const deactPol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 1,
    overage_strategy: 'NO_OVERAGE',
    lease_ttl_seconds: 2,
    heartbeat_interval_seconds: 1,
    cull_strategy: 'DEACTIVATE_DEAD',
    resurrection_strategy: 'NO_REVIVE',
  });
  const deactLic = await admin.createLicense({ product_id: prod.id, policy_id: deactPol.id });
  const deactKey = extractKey(deactLic);
  const fpA = makeFingerprint(`deact-a-${uid('f')}`);
  const fpB = makeFingerprint(`deact-b-${uid('f')}`);

  assert.strictEqual((await client.activate({ product: prod.slug, licenseKey: deactKey, fingerprint: fpA })).status, 200);
  const immediateB = await client.activate({ product: prod.slug, licenseKey: deactKey, fingerprint: fpB });
  assert.strictEqual(immediateB.status, 409);
  assert.strictEqual(immediateB.json?.code, 'TOO_MANY_MACHINES');

  // (c) KEEP_DEAD retains dead machine and yields 403 HEARTBEAT_DEAD after lease_ttl_seconds: 2 expires
  const fpKeep = makeFingerprint(`keep-a-${uid('f')}`);
  const keepAct = await client.activate({ product: prod.slug, licenseKey: hbKey, fingerprint: fpKeep });
  assert.strictEqual(keepAct.status, 200);
  const keepToken = extractLeaseToken(keepAct);

  // Bounded polling up to 10s (400ms intervals) using non-renewing calls ONLY (never client.heartbeat() in a poll loop!).
  await sleep(2200);
  let deactFreed = false;
  let keepDeadObserved = false;
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline && (!deactFreed || !keepDeadObserved)) {
    if (!deactFreed) {
      // Different machine fpB: rejected 409 attempts never renew fpA's lease.
      const tryB = await client.activate({ product: prod.slug, licenseKey: deactKey, fingerprint: fpB });
      if (tryB.status === 200 && tryB.json?.code === 'VALID') {
        assert.ok(tryB.verified && tryB.verified.kid);
        deactFreed = true;
      }
    }
    if (!keepDeadObserved) {
      // Read-only validate() never renews leases.
      const valCheck = await client.validate({ product: prod.slug, licenseKey: hbKey, fingerprint: fpKeep });
      if (valCheck.status === 403 && valCheck.json?.code === 'HEARTBEAT_DEAD') {
        assert.ok(valCheck.verified && valCheck.verified.kid);
        assert.strictEqual(valCheck.json?.valid, false);
        keepDeadObserved = true;
      }
    }
    if (!deactFreed || !keepDeadObserved) await sleep(400);
  }
  assert.strictEqual(deactFreed, true, 'DEACTIVATE_DEAD must reap expired lease and allow M2 to acquire seat');
  assert.strictEqual(keepDeadObserved, true, 'KEEP_DEAD must cause read-only validate to return 403 HEARTBEAT_DEAD after lease expires');

  // Once dead state is confirmed via validate(), issue ONE heartbeat call and strictly assert 403 HEARTBEAT_DEAD.
  const deadHb = await client.heartbeat({ leaseToken: keepToken });
  assert.ok(deadHb.verified && deadHb.verified.kid, 'KEEP_DEAD heartbeat error must be Ed25519-signed');
  assert.strictEqual(deadHb.status, 403, `Expected 403 HEARTBEAT_DEAD on dead KEEP_DEAD lease heartbeat, got ${deadHb.status}: ${deadHb.text}`);
  assert.strictEqual(deadHb.json?.valid, false);
  assert.strictEqual(deadHb.json?.code, 'HEARTBEAT_DEAD');
});

test('T2-F08-04: Resurrection strategy NO_REVIVE rejects dead-lease heartbeat while 1_MINUTE_REVIVE revives within 60s window', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();

  const noRevPol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 1,
    lease_ttl_seconds: 2,
    heartbeat_interval_seconds: 1,
    cull_strategy: 'KEEP_DEAD',
    resurrection_strategy: 'NO_REVIVE',
  });
  const revPol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 1,
    lease_ttl_seconds: 2,
    heartbeat_interval_seconds: 1,
    cull_strategy: 'KEEP_DEAD',
    resurrection_strategy: '1_MINUTE_REVIVE',
  });

  const noRevLic = await admin.createLicense({ product_id: prod.id, policy_id: noRevPol.id });
  const revLic = await admin.createLicense({ product_id: prod.id, policy_id: revPol.id });
  const noRevKey = extractKey(noRevLic);
  const revKey = extractKey(revLic);
  const noRevFp = makeFingerprint(`norev-${uid('f')}`);
  const revFp = makeFingerprint(`rev1m-${uid('f')}`);

  const noRevAct = await client.activate({
    product: prod.slug,
    licenseKey: noRevKey,
    fingerprint: noRevFp,
  });
  assert.strictEqual(noRevAct.status, 200);
  const noRevToken = extractLeaseToken(noRevAct);

  const revAct = await client.activate({
    product: prod.slug,
    licenseKey: revKey,
    fingerprint: revFp,
  });
  assert.strictEqual(revAct.status, 200);
  const revToken = extractLeaseToken(revAct);

  // Wait past 2s lease TTL; poll read-only validate() (never heartbeat!) until BOTH leases report 403 HEARTBEAT_DEAD.
  await sleep(2400);
  let noRevDeadObserved = false;
  let revDeadObserved = false;
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline && (!noRevDeadObserved || !revDeadObserved)) {
    if (!noRevDeadObserved) {
      const valNoRev = await client.validate({ product: prod.slug, licenseKey: noRevKey, fingerprint: noRevFp });
      if (valNoRev.status === 403 && valNoRev.json?.code === 'HEARTBEAT_DEAD') {
        assert.ok(valNoRev.verified && valNoRev.verified.kid);
        assert.strictEqual(valNoRev.json?.valid, false);
        noRevDeadObserved = true;
      }
    }
    if (!revDeadObserved) {
      const valRev = await client.validate({ product: prod.slug, licenseKey: revKey, fingerprint: revFp });
      if (valRev.status === 403 && valRev.json?.code === 'HEARTBEAT_DEAD') {
        assert.ok(valRev.verified && valRev.verified.kid);
        assert.strictEqual(valRev.json?.valid, false);
        revDeadObserved = true;
      }
    }
    if (!noRevDeadObserved || !revDeadObserved) await sleep(400);
  }
  assert.strictEqual(noRevDeadObserved, true, 'NO_REVIVE license must transition to 403 HEARTBEAT_DEAD after lease TTL');
  assert.strictEqual(revDeadObserved, true, '1_MINUTE_REVIVE license must transition to 403 HEARTBEAT_DEAD before testing resurrection');

  // Issue ONE heartbeat per dead lease: NO_REVIVE rejects 403 HEARTBEAT_DEAD; 1_MINUTE_REVIVE revives with signed 200 VALID.
  const noRevHb = await client.heartbeat({ leaseToken: noRevToken });
  assert.ok(noRevHb.verified && noRevHb.verified.kid, 'NO_REVIVE heartbeat rejection must be Ed25519-signed');
  assert.strictEqual(noRevHb.status, 403, `NO_REVIVE must refuse heartbeat with 403 HEARTBEAT_DEAD, got ${noRevHb.status}: ${noRevHb.text}`);
  assert.strictEqual(noRevHb.json?.valid, false);
  assert.strictEqual(noRevHb.json?.code, 'HEARTBEAT_DEAD');

  const revived = await client.heartbeat({ leaseToken: revToken });
  assert.ok(revived.verified && revived.verified.kid, 'Revived heartbeat response must be Ed25519-signed');
  assert.strictEqual(revived.status, 200, `1_MINUTE_REVIVE must revive dead lease within 60s window, got ${revived.status}: ${revived.text}`);
  assert.strictEqual(revived.json?.valid, true);
  assert.strictEqual(revived.json?.code, 'VALID');

  // Confirm resurrected lease validates as 200 VALID again immediately after resurrection.
  const postReviveVal = await client.validate({ product: prod.slug, licenseKey: revKey, fingerprint: revFp });
  assert.ok(postReviveVal.verified && postReviveVal.verified.kid);
  assert.strictEqual(postReviveVal.status, 200, `Resurrected lease must validate 200 VALID, got ${postReviveVal.status}: ${postReviveVal.text}`);
  assert.strictEqual(postReviveVal.json?.valid, true);
  assert.strictEqual(postReviveVal.json?.code, 'VALID');
});

test('T2-F08-05: Floating borrow rejected when allow_borrow:false (403) or durationSeconds exceeds max_borrow_seconds / non-positive (400)', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();

  // Case A: allow_borrow: false -> 403
  const noBorrowPol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 1,
    lease_ttl_seconds: 60,
    allow_borrow: false,
  });
  const licA = await admin.createLicense({ product_id: prod.id, policy_id: noBorrowPol.id });
  const actA = await client.activate({
    product: prod.slug,
    licenseKey: extractKey(licA),
    fingerprint: makeFingerprint(`noborrow-${uid('f')}`),
  });
  assert.strictEqual(actA.status, 200);
  const tokenA = extractLeaseToken(actA);

  const disallowedRes = await client.borrow({ leaseToken: tokenA, durationSeconds: 600 });
  assert.ok(disallowedRes.verified && disallowedRes.verified.kid);
  assert.strictEqual(disallowedRes.status, 403, `Expected 403 when allow_borrow=false, got ${disallowedRes.status}: ${disallowedRes.text}`);
  assert.strictEqual(disallowedRes.json?.valid, false);

  // Case B: allow_borrow: true, max_borrow_seconds: 3600 -> > 3600, 0, -10 rejected with 400
  const borrowPol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 1,
    lease_ttl_seconds: 60,
    allow_borrow: true,
    max_borrow_seconds: 3600,
  });
  const licB = await admin.createLicense({ product_id: prod.id, policy_id: borrowPol.id });
  const actB = await client.activate({
    product: prod.slug,
    licenseKey: extractKey(licB),
    fingerprint: makeFingerprint(`borrow-cap-${uid('f')}`),
  });
  assert.strictEqual(actB.status, 200);
  const tokenB = extractLeaseToken(actB);

  for (const badDur of [7200, 0, -10]) {
    const res = await client.borrow({ leaseToken: tokenB, durationSeconds: badDur });
    assert.ok(res.verified && res.verified.kid);
    assert.strictEqual(res.status, 400, `Expected 400 for durationSeconds=${badDur}, got ${res.status}: ${res.text}`);
    assert.strictEqual(res.json?.valid, false);
  }
});

test('T2-F08-06: Forged 256-bit leaseToken, released leaseToken, and admin-revoked leaseToken are rejected on /heartbeat and /variables', async () => {
  const { admin, client } = await createAuthedClients();
  const prod = await admin.createProduct();
  const pol = await admin.createPolicy(prod.id, {
    model: 'FLOATING',
    duration_seconds: 86400,
    max_machines: 1,
    lease_ttl_seconds: 60,
  });
  const lic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const act = await client.activate({
    product: prod.slug,
    licenseKey: extractKey(lic),
    fingerprint: makeFingerprint(`tok-rev-${uid('f')}`),
  });
  assert.strictEqual(act.status, 200);
  const realToken = extractLeaseToken(act);

  // (a) Forged random 256-bit token
  const forgedToken = randomNonce(32);
  const forgedHb = await client.heartbeat({ leaseToken: forgedToken });
  assert.ok(forgedHb.verified && forgedHb.verified.kid);
  assert.ok([401, 403].includes(forgedHb.status), `Expected 401/403 for forged leaseToken heartbeat, got ${forgedHb.status}`);
  assert.strictEqual(forgedHb.json?.valid, false);

  const forgedVar = await client.variables({ leaseToken: forgedToken });
  assert.ok(forgedVar.verified && forgedVar.verified.kid);
  assert.ok([401, 403].includes(forgedVar.status), `Expected 401/403 for forged leaseToken variables, got ${forgedVar.status}`);
  assert.strictEqual(forgedVar.json?.valid, false);

  // (b) Client-released lease token
  const relRes = await client.releaseLease({ leaseToken: realToken });
  assert.strictEqual(relRes.status, 200, `Lease release failed: ${relRes.text}`);

  const releasedHb = await client.heartbeat({ leaseToken: realToken });
  assert.ok(releasedHb.verified && releasedHb.verified.kid);
  assert.ok([401, 403].includes(releasedHb.status), `Expected 401/403 for released leaseToken heartbeat, got ${releasedHb.status}`);
  assert.strictEqual(releasedHb.json?.valid, false);

  const releasedVar = await client.variables({ leaseToken: realToken });
  assert.ok(releasedVar.verified && releasedVar.verified.kid);
  assert.ok([401, 403].includes(releasedVar.status), `Expected 401/403 for released leaseToken variables, got ${releasedVar.status}`);
  assert.strictEqual(releasedVar.json?.valid, false);

  // (c) Admin-revoked license/lease token (real POST /api/v1/admin/licenses/:id/revoke)
  const revLic = await admin.createLicense({ product_id: prod.id, policy_id: pol.id });
  const revAct = await client.activate({
    product: prod.slug,
    licenseKey: extractKey(revLic),
    fingerprint: makeFingerprint(`tok-adm-rev-${uid('f')}`),
  });
  assert.strictEqual(revAct.status, 200);
  const revokedToken = extractLeaseToken(revAct);

  // Sanity: lease token is active before admin revocation (use read-only /variables so token is not rotated).
  const preRevVar = await client.variables({ leaseToken: revokedToken });
  assert.ok(preRevVar.verified && preRevVar.verified.kid);
  assert.strictEqual(preRevVar.status, 200);

  const admRevRes = await admin.post(`/api/v1/admin/licenses/${revLic.id}/revoke`, {
    reason: 'T2-F08-06 admin lease revoke',
  });
  assert.strictEqual(admRevRes.status, 200, `Admin license revoke failed: ${admRevRes.text}`);

  const revokedHb = await client.heartbeat({ leaseToken: revokedToken });
  assert.ok(revokedHb.verified && revokedHb.verified.kid, 'Admin-revoked leaseToken heartbeat rejection must be Ed25519-signed');
  assert.ok([401, 403].includes(revokedHb.status), `Expected 401/403 for admin-revoked leaseToken heartbeat, got ${revokedHb.status}: ${revokedHb.text}`);
  assert.strictEqual(revokedHb.json?.valid, false);

  const revokedVar = await client.variables({ leaseToken: revokedToken });
  assert.ok(revokedVar.verified && revokedVar.verified.kid, 'Admin-revoked leaseToken variables rejection must be Ed25519-signed');
  assert.ok([401, 403].includes(revokedVar.status), `Expected 401/403 for admin-revoked leaseToken variables, got ${revokedVar.status}: ${revokedVar.text}`);
  assert.strictEqual(revokedVar.json?.valid, false);
});
