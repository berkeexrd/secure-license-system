/**
 * ISO-8601 UTC millisecond timestamp helpers and SemVer 2.0.0 comparator.
 */

export function nowIso(nowMs: number = Date.now()): string {
  return new Date(nowMs).toISOString();
}

export function toIsoUtc(value: Date | number | string): string {
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new TypeError('Invalid Date passed to toIsoUtc');
    }
    return value.toISOString();
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError('Non-finite timestamp passed to toIsoUtc');
    }
    return new Date(value).toISOString();
  }
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) {
    throw new TypeError(`Invalid date string passed to toIsoUtc: "${value}"`);
  }
  return new Date(ms).toISOString();
}

export function parseIsoMs(iso: string): number {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) {
    throw new TypeError(`Invalid ISO timestamp: "${iso}"`);
  }
  return ms;
}

export function addSecondsIso(baseMs: number, seconds: number): string {
  return new Date(baseMs + seconds * 1000).toISOString();
}

// Strict SemVer 2.0.0 regex (major.minor.patch[-prerelease][+build])
const SEMVER_REGEX =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/;

const NUMERIC_IDENT_REGEX = /^(0|[1-9]\d*)$/;

export interface ParsedSemVer {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
  build: string | null;
}

export function parseSemVer(version: string): ParsedSemVer | null {
  const trimmed = version.trim();
  const match = SEMVER_REGEX.exec(trimmed);
  if (!match) {
    return null;
  }
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ? match[4].split('.') : [],
    build: match[5] ?? null,
  };
}

export function isValidSemVer(version: string): boolean {
  return parseSemVer(version) !== null;
}

/**
 * SemVer 2.0.0 §10 & §11 comparison.
 * Build metadata (+...) is ignored.
 * Returns -1 if a < b, 0 if a == b, 1 if a > b.
 */
export function compareSemVer(a: string, b: string): -1 | 0 | 1 {
  const pa = parseSemVer(a);
  const pb = parseSemVer(b);
  if (!pa || !pb) {
    throw new TypeError(`Invalid SemVer comparison: "${a}" vs "${b}"`);
  }

  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;

  const aPre = pa.prerelease;
  const bPre = pb.prerelease;
  if (aPre.length === 0 && bPre.length === 0) return 0;
  // Normal version has higher precedence than pre-release
  if (aPre.length === 0) return 1;
  if (bPre.length === 0) return -1;

  const minLen = Math.min(aPre.length, bPre.length);
  for (let i = 0; i < minLen; i++) {
    const ai = aPre[i];
    const bi = bPre[i];
    if (ai === bi) continue;

    const aNum = NUMERIC_IDENT_REGEX.test(ai);
    const bNum = NUMERIC_IDENT_REGEX.test(bi);
    if (aNum && bNum) {
      const an = Number(ai);
      const bn = Number(bi);
      if (an !== bn) return an < bn ? -1 : 1;
    } else if (aNum && !bNum) {
      // Numeric identifiers always have lower precedence than non-numeric
      return -1;
    } else if (!aNum && bNum) {
      return 1;
    } else {
      return ai < bi ? -1 : 1;
    }
  }

  if (aPre.length === bPre.length) return 0;
  return aPre.length < bPre.length ? -1 : 1;
}
