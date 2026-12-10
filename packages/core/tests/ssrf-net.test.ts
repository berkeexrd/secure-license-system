import { describe, expect, it } from 'vitest';
import { ipMatchesAny, ipMatchesCidr, normalizeIp, parseCidr } from '../src/net/ip-cidr.js';
import {
  assertSafeWebhookUrlSyntax,
  isPrivateOrReservedIp,
  parseNormalizedIp,
  resolveAndPinUrl,
  SsrfError,
} from '../src/security/ssrf.js';

describe('SSRF bypass defenses & IPv4/IPv6 CIDR matching', () => {
  it('blocks every private, loopback, link-local, IMDS, CGNAT, NAT64, IPv4-mapped, hex/octal/int/shorthand IP & scheme', async () => {
    const blockedUrls = [
      // Schemes & credentials
      'http://example.com/hook',
      'file:///etc/passwd',
      'gopher://127.0.0.1:6379/',
      'https://user:pass@example.com/hook',
      // Loopback / Private / IMDS IPv4 (including obfuscated encodings)
      'https://127.0.0.1/hook',
      'https://0x7f000001/hook',
      'https://0177.0.0.1/hook',
      'https://2130706433/hook',
      'https://127.1/hook',
      'https://0.0.0.0/hook',
      'https://10.0.0.1/hook',
      'https://100.64.0.1/hook',
      'https://169.254.169.254/latest/meta-data/',
      'https://172.16.0.1/hook',
      'https://192.0.0.1/hook',
      'https://192.168.1.1/hook',
      'https://198.18.0.1/hook',
      'https://224.0.0.1/hook',
      'https://240.0.0.1/hook',
      'https://255.255.255.255/hook',
      // IPv6, IPv4-mapped IPv6, NAT64, ULA, link-local, multicast, hostnames
      'https://[::]/hook',
      'https://[::1]/hook',
      'https://[::ffff:127.0.0.1]/hook',
      'https://[::ffff:7f00:1]/hook',
      'https://[0:0:0:0:0:ffff:169.254.169.254]/hook',
      'https://[64:ff9b::127.0.0.1]/hook',
      'https://[64:ff9b::7f00:1]/hook',
      'https://[fc00::1]/hook',
      'https://[fd12::1]/hook',
      'https://[fe80::1]/hook',
      'https://[ff02::1]/hook',
      'https://localhost/hook',
      'https://localhost./hook',
      'https://sub.localhost/hook',
      'https://metadata.google.internal/computeMetadata/v1/',
    ];

    for (const url of blockedUrls) {
      expect(() => assertSafeWebhookUrlSyntax(url, { nodeEnv: 'production' })).toThrow(SsrfError);
      await expect(resolveAndPinUrl(url, { nodeEnv: 'production' })).rejects.toThrow(SsrfError);
    }

    // Standalone obfuscated IP normalization checks
    expect(parseNormalizedIp('0x7f000001')?.canonical).toBe('127.0.0.1');
    expect(parseNormalizedIp('0177.0.0.1')?.canonical).toBe('127.0.0.1');
    expect(parseNormalizedIp('2130706433')?.canonical).toBe('127.0.0.1');
    expect(parseNormalizedIp('127.1')?.canonical).toBe('127.0.0.1');
    expect(isPrivateOrReservedIp('0x7f000001')).toBe(true);
    expect(isPrivateOrReservedIp('fe80::1%eth0')).toBe(true);
    expect(isPrivateOrReservedIp('93.184.216.34')).toBe(false);
  });

  it('rejects split-horizon DNS where ANY returned address is private/reserved', async () => {
    await expect(
      resolveAndPinUrl('https://split.example.com/hook', {
        nodeEnv: 'production',
        resolver: async () => [
          { address: '93.184.216.34', family: 4 },
          { address: '10.0.0.5', family: 4 },
        ],
      }),
    ).rejects.toThrow(SsrfError);
  });

  it('returns Node 22 Happy-Eyeballs compatible pinned lookup supporting { all: true } and scalar callbacks', async () => {
    const pinned = await resolveAndPinUrl('https://webhooks.example.com/events', {
      nodeEnv: 'production',
      resolver: async () => [{ address: '93.184.216.34', family: 4 }],
    });

    expect(pinned.resolvedIp).toBe('93.184.216.34');
    expect(pinned.family).toBe(4);
    expect(pinned.port).toBe(443);

    // { all: true } callback form (Node 22 default autoSelectFamily)
    const allResult = await new Promise<unknown>((resolve, reject) => {
      pinned.lookup('webhooks.example.com', { all: true } as never, (err, res) => {
        if (err) reject(err);
        else resolve(res);
      });
    });
    expect(allResult).toEqual([{ address: '93.184.216.34', family: 4 }]);

    // Scalar callback form
    const scalarResult = await new Promise<{ address: string; family: number }>((resolve, reject) => {
      pinned.lookup('webhooks.example.com', {} as never, (err, address, family) => {
        if (err) reject(err);
        else resolve({ address: String(address), family: Number(family) });
      });
    });
    expect(scalarResult).toEqual({ address: '93.184.216.34', family: 4 });

    // Mismatched hostname rejected
    await expect(
      new Promise((resolve, reject) => {
        pinned.lookup('evil.example.com', { all: true } as never, (err, res) => {
          if (err) reject(err);
          else resolve(res);
        });
      }),
    ).rejects.toThrow(SsrfError);
  });

  it('strictly gates WEBHOOK_TEST_ALLOW_PORT to NODE_ENV=test and exact loopback port', async () => {
    const ok1 = await resolveAndPinUrl('http://127.0.0.1:9999/hook', {
      nodeEnv: 'test',
      allowTestLoopbackPort: 9999,
    });
    expect(ok1.resolvedIp).toBe('127.0.0.1');
    expect(ok1.port).toBe(9999);

    const ok2 = await resolveAndPinUrl('http://localhost:9999/hook', {
      nodeEnv: 'test',
      allowTestLoopbackPort: 9999,
    });
    expect(ok2.resolvedIp).toBe('127.0.0.1');

    // Wrong port rejected
    await expect(
      resolveAndPinUrl('http://127.0.0.1:9998/hook', {
        nodeEnv: 'test',
        allowTestLoopbackPort: 9999,
      }),
    ).rejects.toThrow(SsrfError);

    // Non-test env rejected
    await expect(
      resolveAndPinUrl('http://127.0.0.1:9999/hook', {
        nodeEnv: 'development',
        allowTestLoopbackPort: 9999,
      }),
    ).rejects.toThrow(SsrfError);

    // Non-loopback private IP rejected even on allowed port
    await expect(
      resolveAndPinUrl('http://169.254.169.254:9999/hook', {
        nodeEnv: 'test',
        allowTestLoopbackPort: 9999,
      }),
    ).rejects.toThrow(SsrfError);
  });

  it('normalizes IPv4-mapped IPv6 and matches IPv4/IPv6 CIDRs accurately', () => {
    expect(normalizeIp('::ffff:192.0.2.42')?.canonical).toBe('192.0.2.42');
    expect(normalizeIp('::ffff:c000:022a')?.canonical).toBe('192.0.2.42');
    expect(ipMatchesCidr('::ffff:192.0.2.42', '192.0.2.0/24')).toBe(true);
    expect(ipMatchesCidr('192.0.3.42', '192.0.2.0/24')).toBe(false);
    expect(ipMatchesCidr('2001:db8:abcd::1', '2001:db8::/32')).toBe(true);
    expect(ipMatchesCidr('2001:db9::1', '2001:db8::/32')).toBe(false);
    expect(parseCidr('192.0.2.99/24')?.canonical).toBe('192.0.2.0/24');
    expect(ipMatchesAny('::ffff:10.20.30.40', ['10.20.0.0/16', '2001:db8::/32'])).toBe(true);
  });
});
