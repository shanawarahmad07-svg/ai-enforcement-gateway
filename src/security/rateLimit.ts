import type { Database, Row } from '../db/database.ts';

export interface RateLimitDecision {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

export interface RateLimiter {
  consume(key: string, limit: number, windowMs: number, now?: number): Promise<RateLimitDecision>;
  isLimited(key: string, limit: number, now?: number): Promise<boolean>;
  record(key: string, windowMs: number, now?: number): Promise<void>;
}

interface Bucket {
  count: number;
  resetAt: number;
}

/**
 * In-process fixed-window limiter. Correct for a single gateway process; the
 * database-backed limiter below is required when more than one replica runs.
 */
export class MemoryRateLimiter implements RateLimiter {
  private readonly buckets = new Map<string, Bucket>();

  async consume(key: string, limit: number, windowMs: number, now = Date.now()): Promise<RateLimitDecision> {
    if (limit <= 0) return { allowed: true, remaining: Number.MAX_SAFE_INTEGER, retryAfterSeconds: 0 };
    const bucket = this.buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      this.buckets.set(key, { count: 1, resetAt: now + windowMs });
      this.prune(now);
      return { allowed: true, remaining: limit - 1, retryAfterSeconds: 0 };
    }
    if (bucket.count >= limit) {
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds: Math.max(1, Math.ceil((bucket.resetAt - now) / 1000)),
      };
    }
    bucket.count += 1;
    return { allowed: true, remaining: limit - bucket.count, retryAfterSeconds: 0 };
  }

  async isLimited(key: string, limit: number, now = Date.now()): Promise<boolean> {
    if (limit <= 0) return false;
    const bucket = this.buckets.get(key);
    return bucket !== undefined && bucket.resetAt > now && bucket.count >= limit;
  }

  async record(key: string, windowMs: number, now = Date.now()): Promise<void> {
    const bucket = this.buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      this.buckets.set(key, { count: 1, resetAt: now + windowMs });
      this.prune(now);
      return;
    }
    bucket.count += 1;
  }

  private prune(now: number): void {
    if (this.buckets.size < 2048) return;
    for (const [key, bucket] of this.buckets) {
      if (bucket.resetAt <= now) this.buckets.delete(key);
    }
  }
}

/**
 * Shared fixed-window limiter backed by PostgreSQL. The upsert is atomic, so
 * N gateway replicas enforce one limit rather than N independent limits.
 */
export class DatabaseRateLimiter implements RateLimiter {
  private readonly db: Database;

  constructor(db: Database) {
    this.db = db;
  }

  async consume(key: string, limit: number, windowMs: number, now = Date.now()): Promise<RateLimitDecision> {
    if (limit <= 0) return { allowed: true, remaining: Number.MAX_SAFE_INTEGER, retryAfterSeconds: 0 };
    const rows = await this.db.query(
      `INSERT INTO rate_limit_buckets (key, count, reset_at)
       VALUES ($1, 1, to_timestamp(($3::double precision + $2::double precision) / 1000.0))
       ON CONFLICT (key) DO UPDATE SET
         count = CASE
           WHEN rate_limit_buckets.reset_at <= to_timestamp($3::double precision / 1000.0) THEN 1
           ELSE rate_limit_buckets.count + 1
         END,
         reset_at = CASE
           WHEN rate_limit_buckets.reset_at <= to_timestamp($3::double precision / 1000.0)
             THEN to_timestamp(($3::double precision + $2::double precision) / 1000.0)
           ELSE rate_limit_buckets.reset_at
         END
       RETURNING count, reset_at`,
      [key, windowMs, now],
    );
    const row = rows[0];
    if (!row) return { allowed: true, remaining: limit - 1, retryAfterSeconds: 0 };
    const count = Number(row.count);
    const resetAt = toMillis(row.reset_at);
    return {
      allowed: count <= limit,
      remaining: Math.max(0, limit - count),
      retryAfterSeconds: count <= limit ? 0 : Math.max(1, Math.ceil((resetAt - now) / 1000)),
    };
  }

  async isLimited(key: string, limit: number, now = Date.now()): Promise<boolean> {
    if (limit <= 0) return false;
    const rows = await this.db.query(`SELECT count, reset_at FROM rate_limit_buckets WHERE key = $1`, [key]);
    const row = rows[0];
    if (!row) return false;
    return toMillis(row.reset_at) > now && Number(row.count) >= limit;
  }

  async record(key: string, windowMs: number, now = Date.now()): Promise<void> {
    await this.db.query(
      `INSERT INTO rate_limit_buckets (key, count, reset_at)
       VALUES ($1, 1, to_timestamp(($3::double precision + $2::double precision) / 1000.0))
       ON CONFLICT (key) DO UPDATE SET
         count = CASE
           WHEN rate_limit_buckets.reset_at <= to_timestamp($3::double precision / 1000.0) THEN 1
           ELSE rate_limit_buckets.count + 1
         END,
         reset_at = CASE
           WHEN rate_limit_buckets.reset_at <= to_timestamp($3::double precision / 1000.0)
             THEN to_timestamp(($3::double precision + $2::double precision) / 1000.0)
           ELSE rate_limit_buckets.reset_at
         END`,
      [key, windowMs, now],
    );
  }
}

export function createRateLimiter(backend: 'memory' | 'database', db?: Database): RateLimiter {
  if (backend === 'database') {
    if (!db) throw new Error('A database is required for the database rate limiter.');
    return new DatabaseRateLimiter(db);
  }
  return new MemoryRateLimiter();
}

function toMillis(value: unknown): number {
  if (value instanceof Date) return value.getTime();
  return new Date(String(value)).getTime();
}

export type { Row };
