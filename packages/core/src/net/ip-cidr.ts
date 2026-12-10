/**
 * Shared IPv4 / IPv6 normalizer (including obfuscated hex/octal/integer/shorthand IPv4,
 * IPv4-mapped IPv6, NAT64, zone IDs) and BigInt CIDR matcher.
 * Reused by SSRF validator, BlacklistService, and ApiKeyService.
 */

export interface NormalizedIp {
  family: 4 | 6;
  canonical: string;
  ipv4Int?: number; // uint32 when family === 4
  ipv6BigInt?: bigint; // uint128 when family === 6
  /** Populated when family === 6 and address is ::ffff:0:0/96 (IPv4-mapped IPv6). */
  mappedIpv4Int?: number;
}

export interface SimpleNormalizedIp {
  version: 4 | 6;
  canonical: string;
  value: bigint;
}

export interface ParsedCidr {
  version: 4 | 6;
  network: bigint;
  mask: bigint;
  prefixLength: number;
  canonical: string;
}

const IPV4_MAPPED_PREFIX = 0x0000_0000_0000_0000_0000_ffff_0000_0000n;
const IPV4_MAPPED_MASK = 0xffff_ffff_ffff_ffff_ffff_ffff_0000_0000n;

export function ipv4IntToString(intVal: number): string {
  const n = intVal >>> 0;
  return `${(n >>> 24) & 0xff}.${(n >>> 16) & 0xff}.${(n >>> 8) & 0xff}.${n & 0xff}`;
}

export function ipv6BigIntToCanonical(val: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(Number((val >> BigInt(i * 16)) & 0xffffn));
  }

  // RFC 5952 longest run of >= 2 zero groups compression
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(':');
  }

  const left = groups
    .slice(0, bestStart)
    .map((g) => g.toString(16))
    .join(':');
  const right = groups
    .slice(bestStart + bestLen)
    .map((g) => g.toString(16))
    .join(':');
  return `${left}::${right}`;
}

function parseIpv4Part(part: string): number | null {
  if (part.length === 0) return null;
  // Hex: 0x... or 0X...
  if (/^0[xX][0-9a-fA-F]+$/.test(part)) {
    const val = Number.parseInt(part.slice(2), 16);
    return Number.isSafeInteger(val) && val >= 0 && val <= 0xffff_ffff ? val : null;
  }
  // Octal: leading 0 followed by octal digits
  if (/^0[0-7]+$/.test(part)) {
    const val = Number.parseInt(part, 8);
    return Number.isSafeInteger(val) && val >= 0 && val <= 0xffff_ffff ? val : null;
  }
  // Reject invalid octal like 08 or 09
  if (/^0\d+$/.test(part)) {
    return null;
  }
  // Decimal
  if (/^(0|[1-9]\d*)$/.test(part)) {
    const val = Number.parseInt(part, 10);
    return Number.isSafeInteger(val) && val >= 0 && val <= 0xffff_ffff ? val : null;
  }
  return null;
}

/**
 * Parses standard dotted-quad IPv4 as well as legacy/obfuscated forms:
 * - 1-part uint32 (decimal, hex 0x7f000001, octal 017700000001)
 * - 2-part (127.1), 3-part (127.0.1), 4-part mixed (0177.0.0.1, 0x7f.0.0.1)
 */
export function parseIpv4Flexible(raw: string): number | null {
  if (raw.length === 0 || raw.includes(':')) return null;
  // Reject trailing dot or consecutive dots
  if (raw.startsWith('.') || raw.endsWith('.') || raw.includes('..')) return null;

  const parts = raw.split('.');
  if (parts.length < 1 || parts.length > 4) return null;

  const nums: number[] = [];
  for (const part of parts) {
    const parsed = parseIpv4Part(part);
    if (parsed === null) return null;
    nums.push(parsed);
  }

  if (nums.length === 1) {
    return nums[0] >>> 0;
  }
  if (nums.length === 2) {
    if (nums[0] > 0xff || nums[1] > 0xff_ffff) return null;
    return (((nums[0] << 24) | nums[1]) >>> 0);
  }
  if (nums.length === 3) {
    if (nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xffff) return null;
    return (((nums[0] << 24) | (nums[1] << 16) | nums[2]) >>> 0);
  }
  // 4 parts
  if (nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xff || nums[3] > 0xff) return null;
  return (((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]) >>> 0);
}

/**
 * Strict dotted-decimal IPv4 parser for embedded IPv4 tails inside IPv6 (e.g. ::ffff:127.0.0.1).
 */
function parseStrictDottedIpv4(raw: string): number | null {
  const parts = raw.split('.');
  if (parts.length !== 4) return null;
  let acc = 0;
  for (const p of parts) {
    if (!/^(0|[1-9]\d{0,2})$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    acc = (acc * 256 + n) >>> 0;
  }
  return acc;
}

export function parseIpv6ToBigInt(raw: string): bigint | null {
  if (!raw.includes(':')) return null;
  // At most one '::'
  const doubleColonParts = raw.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side: string, allowIpv4Tail: boolean): number[] | null => {
    if (side === '') return [];
    const tokens = side.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok === '') return null;
      if (allowIpv4Tail && i === tokens.length - 1 && tok.includes('.')) {
        const ipv4 = parseStrictDottedIpv4(tok);
        if (ipv4 === null) return null;
        out.push((ipv4 >>> 16) & 0xffff, ipv4 & 0xffff);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        out.push(Number.parseInt(tok, 16));
      }
    }
    return out;
  };

  let groups: number[];
  if (doubleColonParts.length === 1) {
    const parsed = parseSide(doubleColonParts[0], true);
    if (!parsed || parsed.length !== 8) return null;
    groups = parsed;
  } else {
    const left = parseSide(doubleColonParts[0], false);
    const right = parseSide(doubleColonParts[1], true);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  }

  let acc = 0n;
  for (const g of groups) {
    acc = (acc << 16n) | BigInt(g);
  }
  return acc;
}

/**
 * Strips IPv6 brackets `[...]` and `%zoneId`, then parses IPv4 (including hex/octal/int/shorthand)
 * or IPv6 (including `::` compression and embedded IPv4).
 */
export function parseNormalizedIp(raw: string): NormalizedIp | null {
  if (typeof raw !== 'string') return null;
  let cleaned = raw.trim();
  if (cleaned.length === 0) return null;

  if (cleaned.startsWith('[') && cleaned.endsWith(']')) {
    const interior = cleaned.slice(1, -1);
    if (!interior.includes(':')) {
      return null;
    }
    cleaned = interior;
  }
  // RFC 4007 / RFC 6874 zone identifiers (e.g. fe80::1%eth0 or fe80::1%25eth0) exist strictly
  // in IPv6, never IPv4. Reject IPv4 '%', empty/bare '%25', spaces, or nested '%'.
  const zoneIdx = cleaned.indexOf('%');
  if (zoneIdx !== -1) {
    const beforeZone = cleaned.slice(0, zoneIdx);
    const zonePart = cleaned.slice(zoneIdx + 1);
    if (
      !beforeZone.includes(':') ||
      zonePart.length === 0 ||
      zonePart === '25' ||
      !/^[A-Za-z0-9._-]+$/.test(zonePart)
    ) {
      return null;
    }
    cleaned = beforeZone;
  }

  if (cleaned.includes(':')) {
    const v6 = parseIpv6ToBigInt(cleaned);
    if (v6 === null) return null;
    const result: NormalizedIp = {
      family: 6,
      canonical: ipv6BigIntToCanonical(v6),
      ipv6BigInt: v6,
    };
    if ((v6 & IPV4_MAPPED_MASK) === IPV4_MAPPED_PREFIX) {
      result.mappedIpv4Int = Number(v6 & 0xffff_ffffn);
    }
    return result;
  }

  const v4 = parseIpv4Flexible(cleaned);
  if (v4 === null) return null;
  return {
    family: 4,
    canonical: ipv4IntToString(v4),
    ipv4Int: v4,
  };
}

/**
 * Normalizes an IP for blacklist / API key CIDR matching:
 * unwraps IPv4-mapped IPv6 (`::ffff:192.0.2.1` or `::ffff:c000:0201`) to IPv4 so
 * IPv4 CIDR rules match dual-stack sockets seamlessly.
 */
export function normalizeIp(ip: string): SimpleNormalizedIp | null {
  const parsed = parseNormalizedIp(ip);
  if (!parsed) return null;
  if (parsed.family === 4 && parsed.ipv4Int !== undefined) {
    return {
      version: 4,
      canonical: parsed.canonical,
      value: BigInt(parsed.ipv4Int),
    };
  }
  if (parsed.mappedIpv4Int !== undefined) {
    return {
      version: 4,
      canonical: ipv4IntToString(parsed.mappedIpv4Int),
      value: BigInt(parsed.mappedIpv4Int),
    };
  }
  if (parsed.ipv6BigInt !== undefined) {
    return {
      version: 6,
      canonical: parsed.canonical,
      value: parsed.ipv6BigInt,
    };
  }
  return null;
}

export function parseCidr(cidr: string): ParsedCidr | null {
  if (typeof cidr !== 'string') return null;
  const trimmed = cidr.trim();
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx === -1 || trimmed.indexOf('/', slashIdx + 1) !== -1) {
    return null;
  }

  const ipPart = trimmed.slice(0, slashIdx);
  const prefixPart = trimmed.slice(slashIdx + 1);
  if (!/^\d{1,3}$/.test(prefixPart)) return null;

  const parsed = parseNormalizedIp(ipPart);
  if (!parsed) return null;

  const rawPrefixLength = Number(prefixPart);
  if (!Number.isSafeInteger(rawPrefixLength) || rawPrefixLength < 0) {
    return null;
  }

  let version: 4 | 6;
  let bits: number;
  let prefixLength: number;
  let ipValue: bigint;

  if (parsed.family === 4 && parsed.ipv4Int !== undefined) {
    if (rawPrefixLength > 32) return null;
    version = 4;
    bits = 32;
    prefixLength = rawPrefixLength;
    ipValue = BigInt(parsed.ipv4Int);
  } else if (parsed.family === 6 && parsed.mappedIpv4Int !== undefined) {
    // IPv4-mapped IPv6 CIDR (e.g. ::ffff:192.0.2.0/120 -> 192.0.2.0/24).
    // Reject prefixes < 96 or > 128 on IPv4-mapped IPv6 literals.
    if (rawPrefixLength < 96 || rawPrefixLength > 128) return null;
    version = 4;
    bits = 32;
    prefixLength = rawPrefixLength - 96;
    ipValue = BigInt(parsed.mappedIpv4Int);
  } else if (parsed.family === 6 && parsed.ipv6BigInt !== undefined) {
    if (rawPrefixLength > 128) return null;
    version = 6;
    bits = 128;
    prefixLength = rawPrefixLength;
    ipValue = parsed.ipv6BigInt;
  } else {
    return null;
  }

  const allOnes = (1n << BigInt(bits)) - 1n;
  const mask =
    prefixLength === 0 ? 0n : (allOnes << BigInt(bits - prefixLength)) & allOnes;
  const network = ipValue & mask;

  const networkStr =
    version === 4
      ? ipv4IntToString(Number(network))
      : ipv6BigIntToCanonical(network);

  return {
    version,
    network,
    mask,
    prefixLength,
    canonical: `${networkStr}/${prefixLength}`,
  };
}

export function ipMatchesCidr(ip: string, cidr: string | ParsedCidr): boolean {
  const parsedIp = normalizeIp(ip);
  if (!parsedIp) return false;

  const parsedCidr = typeof cidr === 'string' ? parseCidr(cidr) : cidr;
  if (!parsedCidr) return false;

  if (parsedIp.version !== parsedCidr.version) return false;
  return (parsedIp.value & parsedCidr.mask) === parsedCidr.network;
}

export function ipMatchesAny(ip: string, rules: readonly string[]): boolean {
  const parsedIp = normalizeIp(ip);
  if (!parsedIp) return false;

  for (const rule of rules) {
    const trimmed = rule.trim();
    if (!trimmed) continue;
    if (trimmed.includes('/')) {
      const cidr = parseCidr(trimmed);
      if (cidr && cidr.version === parsedIp.version) {
        if ((parsedIp.value & cidr.mask) === cidr.network) return true;
      }
    } else {
      const exact = normalizeIp(trimmed);
      if (exact && exact.version === parsedIp.version && exact.value === parsedIp.value) {
        return true;
      }
    }
  }
  return false;
}
