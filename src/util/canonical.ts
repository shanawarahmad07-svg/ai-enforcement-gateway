/**
 * Deterministic JSON serialization used for audit hashing.
 * Object keys are sorted recursively so a value read back from PostgreSQL
 * (jsonb, which does not preserve key order) hashes identically.
 */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(normalize(value, 0));
}

const MAX_DEPTH = 32;

function normalize(value: unknown, depth: number): unknown {
  if (depth > MAX_DEPTH) throw new Error('CANONICAL_JSON_TOO_DEEP');
  if (value === null) return null;

  switch (typeof value) {
    case 'string':
    case 'boolean':
      return value;
    case 'number':
      if (!Number.isFinite(value)) throw new Error('CANONICAL_JSON_NON_FINITE');
      return value;
    case 'object': {
      if (Array.isArray(value)) {
        return value.map((item) => normalize(item, depth + 1));
      }
      if (value instanceof Date) return value.toISOString();
      const source = value as Record<string, unknown>;
      const sorted: Record<string, unknown> = {};
      for (const key of Object.keys(source).sort()) {
        sorted[key] = normalize(source[key], depth + 1);
      }
      return sorted;
    }
    default:
      throw new Error('CANONICAL_JSON_UNSUPPORTED_TYPE');
  }
}
