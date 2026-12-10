/**
 * RFC 8785 JSON Canonicalization Scheme (JCS) serializer.
 * - Object keys sorted strictly by UTF-16 code units (`a < b ? -1 : a > b ? 1 : 0`)
 * - Numbers follow ES6 Number::toString (`-0` -> `"0"`, rejects NaN/Infinity)
 * - Strings reject lone UTF-16 surrogates for strict UTF-8 round-trip safety
 * - Rejects undefined, bigint, function, symbol, and circular structures with TypeError
 */

const LONE_SURROGATE_REGEX =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function compareUtf16CodeUnits(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function serializeJcs(value: unknown, ancestors: Set<object>): string {
  if (value === null) {
    return 'null';
  }

  const t = typeof value;
  if (t === 'boolean') {
    return value ? 'true' : 'false';
  }

  if (t === 'number') {
    const n = value as number;
    if (!Number.isFinite(n)) {
      throw new TypeError(`RFC 8785 JCS rejects non-finite number: ${String(n)}`);
    }
    if (Object.is(n, -0)) {
      return '0';
    }
    return JSON.stringify(n);
  }

  if (t === 'string') {
    const s = value as string;
    if (LONE_SURROGATE_REGEX.test(s)) {
      throw new TypeError('RFC 8785 JCS rejects strings containing lone UTF-16 surrogates');
    }
    return JSON.stringify(s);
  }

  if (t === 'undefined' || t === 'bigint' || t === 'function' || t === 'symbol') {
    throw new TypeError(`RFC 8785 JCS rejects unsupported type: ${t}`);
  }

  const obj = value as object;
  if (ancestors.has(obj)) {
    throw new TypeError('RFC 8785 JCS rejects circular object reference');
  }

  ancestors.add(obj);
  try {
    // Handle objects with toJSON() (e.g. Date) cleanly while preventing circular toJSON() recursion
    const maybeToJson = (obj as { toJSON?: unknown }).toJSON;
    if (typeof maybeToJson === 'function') {
      const converted = (maybeToJson as () => unknown).call(obj);
      return serializeJcs(converted, ancestors);
    }
    if (Array.isArray(obj)) {
      const items: string[] = [];
      for (let i = 0; i < obj.length; i++) {
        items.push(serializeJcs(obj[i], ancestors));
      }
      return `[${items.join(',')}]`;
    }

    const record = obj as Record<string, unknown>;
    const keys = Object.keys(record).sort(compareUtf16CodeUnits);
    const parts: string[] = [];
    for (const key of keys) {
      if (LONE_SURROGATE_REGEX.test(key)) {
        throw new TypeError('RFC 8785 JCS rejects object key containing lone UTF-16 surrogate');
      }
      const val = record[key];
      if (val === undefined) {
        throw new TypeError(
          `RFC 8785 JCS rejects undefined value for property "${key}" (use stripUndefined first)`,
        );
      }
      parts.push(`${JSON.stringify(key)}:${serializeJcs(val, ancestors)}`);
    }
    return `{${parts.join(',')}}`;
  } finally {
    ancestors.delete(obj);
  }
}

export function canonicalizeJson(value: unknown): string {
  return serializeJcs(value, new Set<object>());
}

export function canonicalizeJsonBuffer(value: unknown): Buffer {
  return Buffer.from(canonicalizeJson(value), 'utf8');
}

/**
 * Recursively strips `undefined` object properties (preserving array elements as-is)
 * so TypeScript objects with optional fields can be safely canonicalized.
 */
function stripUndefinedInternal<T>(value: T, ancestors: Set<object>): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  const obj = value as object;
  if (ancestors.has(obj)) {
    throw new TypeError('stripUndefined rejects circular object reference');
  }
  if (value instanceof Date) {
    return value;
  }

  ancestors.add(obj);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => stripUndefinedInternal(item, ancestors)) as unknown as T;
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v !== undefined) {
        Object.defineProperty(out, k, {
          value: stripUndefinedInternal(v, ancestors),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }
    return out as T;
  } finally {
    ancestors.delete(obj);
  }
}

export function stripUndefined<T>(value: T): T {
  return stripUndefinedInternal(value, new Set<object>());
}
