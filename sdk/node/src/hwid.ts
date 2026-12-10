import fs from 'node:fs';
import os from 'node:os';
import { sha256Hex } from './crypto.js';
import type { CollectedHwid, HwidComponentType } from './types.js';

const FORBIDDEN_PLACEHOLDERS = new Set([
  'placeholder_hwid',
  'admin_hwid_placeholder',
  'default_hwid',
  '00000000',
  'ffffffff',
  'unknown',
  'none',
  'null',
  'undefined',
  'n/a',
  'na',
  'placeholder',
  'unknown-stub',
  'to be filled by o.e.m.',
  'to be filled by oem',
  'default string',
  'system serial number',
  'system product name',
  'system manufacturer',
  'chassis serial number',
  'board serial number',
  'not specified',
  'not applicable',
  'oem',
  'invalid',
  'empty',
  '00000000-0000-0000-0000-000000000000',
  'ffffffff-ffff-ffff-ffff-ffffffffffff',
  '03000200-0400-0500-0006-000700080009',
  '00:00:00:00:00:00',
  'ff:ff:ff:ff:ff:ff',
]);

const FORBIDDEN_PLACEHOLDERS_STRIPPED = new Set(
  [...FORBIDDEN_PLACEHOLDERS].map((s) => s.replace(/[-:_.\s]+/g, '')),
);

export function isForbiddenHardwarePlaceholder(val: string): boolean {
  const lower = val.trim().toLowerCase();
  if (lower.length === 0) return true;
  if (FORBIDDEN_PLACEHOLDERS.has(lower)) return true;

  const stripped = lower.replace(/[-:_.\s]+/g, '');
  if (stripped.length === 0) return true;
  if (FORBIDDEN_PLACEHOLDERS_STRIPPED.has(stripped)) return true;

  const strippedHex = stripped.startsWith('0x') ? stripped.slice(2) : stripped;
  if (strippedHex.length < 2 || /^(.)\1+$/.test(strippedHex)) return true;
  if (strippedHex.length >= 8 && /^[0f]+$/.test(strippedHex)) return true;

  return false;
}

function isDummy(val: string): boolean {
  return isForbiddenHardwarePlaceholder(val);
}

function readFirstLine(filePath: string): string {
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    const nl = raw.indexOf('\n');
    return (nl >= 0 ? raw.slice(0, nl) : raw).trim();
  } catch {
    return '';
  }
}

function detectVm(): boolean {
  if (os.platform() === 'linux') {
    if (fs.existsSync('/.dockerenv') || fs.existsSync('/run/.containerenv')) {
      return true;
    }
    const dmi = [
      readFirstLine('/sys/class/dmi/id/sys_vendor'),
      readFirstLine('/sys/class/dmi/id/product_name'),
      readFirstLine('/sys/class/dmi/id/bios_vendor'),
    ]
      .join(' ')
      .toLowerCase();
    if (
      /(qemu|kvm|vmware|virtualbox|vbox|hyper-v|xen|parallels|bochs|google compute|amazon ec2|digitalocean)/.test(
        dmi,
      )
    ) {
      return true;
    }
    try {
      const cpuinfo = fs.readFileSync('/proc/cpuinfo', 'utf8');
      if (/\bhypervisor\b/i.test(cpuinfo)) return true;
    } catch {
      // ignore
    }
    try {
      const cgroup = fs.readFileSync('/proc/1/cgroup', 'utf8').toLowerCase();
      if (/(docker|kubepods|containerd|lxc)/.test(cgroup)) return true;
    } catch {
      // ignore
    }
  }
  return false;
}

/**
 * Zero-dependency cross-platform multi-component HWID collector.
 * Never emits forbidden placeholder strings even inside minimal containers.
 */
export function collectHwid(productScope?: string): CollectedHwid {
  const components: Array<{ type: HwidComponentType; value: string; hash: string }> = [];
  const seen = new Set<HwidComponentType>();

  const add = (type: HwidComponentType, raw: string): void => {
    const val = raw.trim();
    if (val.length < 2 || val.length > 512 || isDummy(val) || seen.has(type)) {
      return;
    }
    seen.add(type);
    components.push({
      type,
      value: val,
      hash: sha256Hex(`${type}:${val}`),
    });
  };

  const plat = os.platform();
  if (plat === 'linux') {
    const machineId =
      readFirstLine('/etc/machine-id') || readFirstLine('/var/lib/dbus/machine-id');
    add('os_machine_id', machineId);

    const dmiUuid = readFirstLine('/sys/class/dmi/id/product_uuid');
    const boardSerial = readFirstLine('/sys/class/dmi/id/board_serial');
    const mbParts = [dmiUuid, boardSerial].filter((s) => s.length > 0 && !isDummy(s));
    if (mbParts.length > 0) {
      add('motherboard', mbParts.join('|'));
    }

    try {
      const uuids = fs
        .readdirSync('/dev/disk/by-uuid')
        .filter((f) => !f.startsWith('.') && !isDummy(f))
        .sort();
      if (uuids.length > 0) {
        add('disk', uuids.join(','));
      }
    } catch {
      // ignore
    }
  }

  const cpus = os.cpus();
  if (cpus.length > 0) {
    const first = cpus[0];
    add('cpu_id', `${os.arch()}:${first.model.trim()}:${cpus.length}`);
  }

  const nics = os.networkInterfaces();
  const macs: string[] = [];
  for (const [ifaceName, addrs] of Object.entries(nics)) {
    if (!addrs || ifaceName === 'lo' || ifaceName.startsWith('veth') || ifaceName.startsWith('docker')) {
      continue;
    }
    for (const addr of addrs) {
      if (addr.internal || !addr.mac) continue;
      const mac = addr.mac.toLowerCase();
      if (!isDummy(mac)) {
        macs.push(mac);
      }
    }
  }
  const uniqueMacs = [...new Set(macs)].sort();
  if (uniqueMacs.length > 0) {
    add('mac', uniqueMacs.join(','));
  }

  let diskBytes = 0;
  try {
    const statfs = fs.statfsSync(plat === 'win32' ? 'C:\\' : '/');
    diskBytes = statfs.blocks * statfs.bsize;
  } catch {
    diskBytes = 0;
  }

  const machineName = os.hostname() || 'unknown-host';
  const osInfo = `${os.type()} ${os.release()} ${os.arch()}`;
  const cores = Math.max(1, cpus.length);
  const memoryBytes = os.totalmem();

  if (components.length === 0) {
    add(
      'custom',
      sha256Hex(`host=${machineName}|os=${osInfo}|cores=${cores}|mem=${memoryBytes}|disk=${diskBytes}`),
    );
  }

  components.sort((a, b) => a.type.localeCompare(b.type));

  const scopePrefix = productScope ? `sls-hwid-v2|scope=${productScope}|` : 'sls-hwid-v2|';
  const fpSource =
    `${scopePrefix}platform=${plat}\n` +
    components.map((c) => `${c.type}:${c.value}`).join('\n') +
    '\n';
  const fingerprint = sha256Hex(fpSource);

  return {
    fingerprint,
    components,
    cores,
    memoryBytes,
    diskBytes,
    platform: plat,
    osInfo,
    machineName,
    isVm: detectVm(),
  };
}
