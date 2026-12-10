import dns from 'node:dns';
import type net from 'node:net';
import { type NormalizedIp, parseNormalizedIp } from '../net/ip-cidr.js';

export { type NormalizedIp, parseNormalizedIp };

export type SsrfErrorCode =
  | 'SSRF_INVALID_URL'
  | 'SSRF_SCHEME_FORBIDDEN'
  | 'SSRF_CREDENTIALS_FORBIDDEN'
  | 'SSRF_HOSTNAME_FORBIDDEN'
  | 'SSRF_IP_FORBIDDEN'
  | 'SSRF_DNS_FAILED'
  | 'SSRF_HOSTNAME_MISMATCH';

export class SsrfError extends Error {
  readonly code: SsrfErrorCode;

  constructor(code: SsrfErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'SsrfError';
    this.code = code;
  }
}

export interface ResolveAndPinOptions {
  nodeEnv?: string;
  allowTestLoopbackPort?: number | string | null;
  resolver?: (hostname: string) => Promise<Array<{ address: string; family: 4 | 6 }>>;
}

export interface PinnedUrlTarget {
  url: URL;
  hostname: string;
  port: number;
  resolvedIp: string;
  family: 4 | 6;
  lookup: net.LookupFunction;
}

// Blocked IPv4 CIDR ranges [networkUint32, prefixLength]
const BLOCKED_IPV4_CIDRS: ReadonlyArray<readonly [number, number]> = [
  [0x0000_0000, 8], // 0.0.0.0/8 (this network / unspecified)
  [0x0a00_0000, 8], // 10.0.0.0/8 (RFC 1918)
  [0x6440_0000, 10], // 100.64.0.0/10 (RFC 6598 CGNAT)
  [0x7f00_0000, 8], // 127.0.0.0/8 (loopback)
  [0xa9fe_0000, 16], // 169.254.0.0/16 (link-local & cloud IMDS)
  [0xac10_0000, 12], // 172.16.0.0/12 (RFC 1918)
  [0xc000_0000, 24], // 192.0.0.0/24 (IETF protocol assignments)
  [0xc058_6300, 24], // 192.88.99.0/24 (6to4 relay anycast)
  [0xc0a8_0000, 16], // 192.168.0.0/16 (RFC 1918)
  [0xc612_0000, 15], // 198.18.0.0/15 (benchmarking)
  [0xe000_0000, 4], // 224.0.0.0/4 (multicast)
  [0xf000_0000, 4], // 240.0.0.0/4 (reserved & broadcast 255.255.255.255)
];

function ipv4InCidr(ipUint32: number, networkUint32: number, prefix: number): boolean {
  const mask = prefix === 0 ? 0 : (0xffff_ffff << (32 - prefix)) >>> 0;
  return ((ipUint32 & mask) >>> 0) === ((networkUint32 & mask) >>> 0);
}

function isBlockedIpv4Int(ipUint32: number): boolean {
  for (const [netInt, prefix] of BLOCKED_IPV4_CIDRS) {
    if (ipv4InCidr(ipUint32, netInt, prefix)) return true;
  }
  return false;
}

const UINT128_ALL_ONES = (1n << 128n) - 1n;

function ipv6InCidr(val: bigint, network: bigint, prefix: number): boolean {
  const mask =
    prefix === 0 ? 0n : (UINT128_ALL_ONES << BigInt(128 - prefix)) & UINT128_ALL_ONES;
  return (val & mask) === (network & mask);
}

const BLOCKED_IPV6_CIDRS: ReadonlyArray<readonly [bigint, number]> = [
  [0x0000_0000_0000_0000_0000_0000_0000_0000n, 96], // ::/96 (::, ::1, IPv4-compatible)
  [0x0064_ff9b_0000_0000_0000_0000_0000_0000n, 96], // 64:ff9b::/96 (NAT64 well-known)
  [0x0064_ff9b_0001_0000_0000_0000_0000_0000n, 48], // 64:ff9b:1::/48 (NAT64 local)
  [0x0100_0000_0000_0000_0000_0000_0000_0000n, 64], // 100::/64 (discard-only)
  [0x2001_0000_0000_0000_0000_0000_0000_0000n, 32], // 2001::/32 (Teredo)
  [0x2002_0000_0000_0000_0000_0000_0000_0000n, 16], // 2002::/16 (6to4)
  [0xfc00_0000_0000_0000_0000_0000_0000_0000n, 7], // fc00::/7 (ULA private)
  [0xfe80_0000_0000_0000_0000_0000_0000_0000n, 10], // fe80::/10 (link-local)
  [0xfec0_0000_0000_0000_0000_0000_0000_0000n, 10], // fec0::/10 (deprecated site-local)
  [0xff00_0000_0000_0000_0000_0000_0000_0000n, 8], // ff00::/8 (multicast)
];

const IPV4_MAPPED_NET = 0x0000_0000_0000_0000_0000_ffff_0000_0000n; // ::ffff:0:0/96
const IPV4_TRANSLATED_NET = 0x0000_0000_0000_0000_ffff_0000_0000_0000n; // ::ffff:0:0:0/96

function isBlockedIpv6BigInt(val: bigint): boolean {
  // Unwrap IPv4-mapped (::ffff:0:0/96) and IPv4-translated (::ffff:0:0:0/96)
  if (ipv6InCidr(val, IPV4_MAPPED_NET, 96) || ipv6InCidr(val, IPV4_TRANSLATED_NET, 96)) {
    const low32 = Number(val & 0xffff_ffffn) >>> 0;
    return isBlockedIpv4Int(low32);
  }
  for (const [netBig, prefix] of BLOCKED_IPV6_CIDRS) {
    if (ipv6InCidr(val, netBig, prefix)) return true;
  }
  return false;
}

/**
 * Returns true if the given IP (IPv4, IPv6, obfuscated hex/octal/int, mapped IPv6, NAT64)
 * is private, loopback, link-local, metadata, multicast, reserved, or unparseable.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  const parsed = parseNormalizedIp(ip);
  if (!parsed) return true; // Fail closed on unparseable IP
  if (parsed.family === 4 && parsed.ipv4Int !== undefined) {
    return isBlockedIpv4Int(parsed.ipv4Int);
  }
  if (parsed.family === 6 && parsed.ipv6BigInt !== undefined) {
    return isBlockedIpv6BigInt(parsed.ipv6BigInt);
  }
  return true;
}

function parseAllowPort(val: number | string | null | undefined): number | null {
  if (val === undefined || val === null || val === '') return null;
  const s = String(val).trim();
  if (!/^\d+$/.test(s)) return null;
  const n = Number(s);
  return Number.isSafeInteger(n) && n >= 1 && n <= 65535 ? n : null;
}

function normalizeHostname(rawHostname: string): string {
  let host = rawHostname.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  return host.replace(/\.+$/, '');
}

const FORBIDDEN_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
]);

function isForbiddenHostname(hostNoDots: string): boolean {
  if (!hostNoDots) return true;
  if (FORBIDDEN_HOSTNAMES.has(hostNoDots)) return true;
  if (
    hostNoDots.endsWith('.localhost') ||
    hostNoDots.endsWith('.local') ||
    hostNoDots.endsWith('.internal')
  ) {
    return true;
  }
  return false;
}

export function assertSafeWebhookUrlSyntax(
  rawUrl: string,
  options: Pick<ResolveAndPinOptions, 'nodeEnv' | 'allowTestLoopbackPort'> = {},
): { url: URL; isAllowedTestLoopback: boolean } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch (err) {
    throw new SsrfError('SSRF_INVALID_URL', 'Invalid webhook URL syntax', { cause: err });
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new SsrfError(
      'SSRF_CREDENTIALS_FORBIDDEN',
      'Credentials embedded in webhook URL are forbidden',
    );
  }

  const rawHost = parsed.hostname.trim().toLowerCase();
  const rawHostUnbracketed =
    rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost;
  if (
    rawHostUnbracketed.length === 0 ||
    rawHostUnbracketed.startsWith('.') ||
    rawHostUnbracketed.includes('..')
  ) {
    throw new SsrfError(
      'SSRF_INVALID_URL',
      `Malformed webhook hostname "${parsed.hostname}"`,
    );
  }

  const hostNorm = normalizeHostname(parsed.hostname);
  const nodeEnv = options.nodeEnv ?? process.env.NODE_ENV;
  const allowPortRaw =
    options.allowTestLoopbackPort !== undefined
      ? options.allowTestLoopbackPort
      : process.env.WEBHOOK_TEST_ALLOW_PORT;
  const allowPort = nodeEnv === 'test' ? parseAllowPort(allowPortRaw) : null;

  // Strict test-only loopback exception: all conditions must hold simultaneously
  // Validate raw trimmed authority before WHATWG URL normalization so trailing dots
  // (e.g. `127.0.0.1.`) and obfuscated forms (e.g. `0x7f000001`, `127.1`) are rejected consistently.
  const rawLoopbackMatch = /^http:\/\/(?:127\.0\.0\.1|localhost):(\d+)(?:[/?#]|$)/i.exec(
    rawUrl.trim(),
  );
  if (
    nodeEnv === 'test' &&
    allowPort !== null &&
    rawLoopbackMatch !== null &&
    rawLoopbackMatch[1] === String(allowPort) &&
    parsed.protocol === 'http:' &&
    parsed.port !== '' &&
    Number(parsed.port) === allowPort &&
    !rawHostUnbracketed.endsWith('.') &&
    (hostNorm === '127.0.0.1' || hostNorm === 'localhost')
  ) {
    return { url: parsed, isAllowedTestLoopback: true };
  }

  if (parsed.protocol !== 'https:') {
    throw new SsrfError(
      'SSRF_SCHEME_FORBIDDEN',
      `Webhook URL scheme "${parsed.protocol}" is forbidden; only https: is allowed`,
    );
  }

  if (isForbiddenHostname(hostNorm)) {
    throw new SsrfError(
      'SSRF_HOSTNAME_FORBIDDEN',
      `Webhook hostname "${hostNorm}" is forbidden`,
    );
  }

  // If the hostname is an IP literal (IPv4 or IPv6), validate hostNorm immediately
  const parsedIp = parseNormalizedIp(hostNorm);
  if (parsedIp) {
    if (isPrivateOrReservedIp(hostNorm)) {
      throw new SsrfError(
        'SSRF_IP_FORBIDDEN',
        `Webhook target IP "${parsedIp.canonical}" is in a private or reserved range`,
      );
    }
  } else if (rawHost.startsWith('[') || rawHostUnbracketed.includes(':')) {
    throw new SsrfError(
      'SSRF_INVALID_URL',
      `Invalid IPv6 literal in webhook hostname "${parsed.hostname}"`,
    );
  }

  return { url: parsed, isAllowedTestLoopback: false };
}

function createPinnedLookup(
  expectedHostNorm: string,
  resolvedIp: string,
  family: 4 | 6,
): net.LookupFunction {
  const lookupFn = (
    hostname: string,
    optionsOrCb: unknown,
    maybeCb?: unknown,
  ): void => {
    const hasOptions = typeof optionsOrCb !== 'function';
    const cb = (hasOptions ? maybeCb : optionsOrCb) as (
      err: NodeJS.ErrnoException | null,
      address?: string | dns.LookupAddress[],
      family?: number,
    ) => void;
    const opts = hasOptions ? (optionsOrCb as dns.LookupOptions | number | undefined) : undefined;

    const reqHostNorm = normalizeHostname(hostname);
    if (reqHostNorm !== expectedHostNorm) {
      process.nextTick(() => {
        cb(
          new SsrfError(
            'SSRF_HOSTNAME_MISMATCH',
            `Pinned DNS lookup rejected mismatched hostname "${hostname}"`,
          ),
        );
      });
      return;
    }

    const wantAll = typeof opts === 'object' && opts !== null && opts.all === true;
    process.nextTick(() => {
      if (wantAll) {
        cb(null, [{ address: resolvedIp, family }]);
      } else {
        cb(null, resolvedIp, family);
      }
    });
  };

  return lookupFn as unknown as net.LookupFunction;
}

/**
 * Validates webhook URL syntax, resolves ALL DNS A/AAAA records (blocking split-horizon
 * attacks where ANY record points to a private/reserved IP), and returns a Node 22
 * Happy-Eyeballs-compatible DNS-pinned `lookup` function.
 */
export async function resolveAndPinUrl(
  rawUrl: string,
  options: ResolveAndPinOptions = {},
): Promise<PinnedUrlTarget> {
  const { url, isAllowedTestLoopback } = assertSafeWebhookUrlSyntax(rawUrl, options);
  const hostNorm = normalizeHostname(url.hostname);
  const port = url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80;

  if (isAllowedTestLoopback) {
    return {
      url,
      hostname: hostNorm,
      port,
      resolvedIp: '127.0.0.1',
      family: 4,
      lookup: createPinnedLookup(hostNorm, '127.0.0.1', 4),
    };
  }

  // Direct IP literal: no DNS call needed
  const directIp = parseNormalizedIp(hostNorm);
  if (directIp) {
    if (isPrivateOrReservedIp(hostNorm)) {
      throw new SsrfError(
        'SSRF_IP_FORBIDDEN',
        `Webhook target IP "${directIp.canonical}" is blocked`,
      );
    }
    return {
      url,
      hostname: hostNorm,
      port,
      resolvedIp: directIp.canonical,
      family: directIp.family,
      lookup: createPinnedLookup(hostNorm, directIp.canonical, directIp.family),
    };
  }

  // Resolve ALL DNS records
  let records: Array<{ address: string; family: 4 | 6 }>;
  try {
    if (options.resolver) {
      records = await options.resolver(hostNorm);
    } else {
      const resolved = await dns.promises.lookup(hostNorm, {
        all: true,
        verbatim: true,
      });
      records = resolved.map((r) => ({
        address: r.address,
        family: r.family === 6 ? 6 : 4,
      }));
    }
  } catch (err) {
    throw new SsrfError('SSRF_DNS_FAILED', `DNS lookup failed for "${hostNorm}"`, {
      cause: err,
    });
  }

  if (!records || records.length === 0) {
    throw new SsrfError('SSRF_DNS_FAILED', `DNS lookup returned no addresses for "${hostNorm}"`);
  }

  // Validate EVERY returned IP address to block split-horizon / DNS rebinding tricks
  const validated: Array<{ address: string; family: 4 | 6 }> = [];
  for (const rec of records) {
    const parsed = parseNormalizedIp(rec.address);
    if (!parsed || isPrivateOrReservedIp(rec.address)) {
      throw new SsrfError(
        'SSRF_IP_FORBIDDEN',
        `DNS record "${rec.address}" for "${hostNorm}" resolves to a private or reserved range`,
      );
    }
    validated.push({ address: parsed.canonical, family: parsed.family });
  }

  const chosen = validated[0];
  return {
    url,
    hostname: hostNorm,
    port,
    resolvedIp: chosen.address,
    family: chosen.family,
    lookup: createPinnedLookup(hostNorm, chosen.address, chosen.family),
  };
}
