import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { GatewayConfig } from '../config.ts';

export type Row = Record<string, unknown>;
export type Query = (sql: string, params?: unknown[]) => Promise<Row[]>;
export type Exec = (sql: string) => Promise<void>;

export interface Database {
  query: Query;
  exec: Exec;
  transaction<T>(fn: (query: Query) => Promise<T>): Promise<T>;
  ping(): Promise<void>;
  close(): Promise<void>;
}

interface Driver {
  query: Query;
  transaction: <T>(fn: (query: Query) => Promise<T>) => Promise<T>;
  transactionExec: <T>(fn: (query: Query, exec: Exec) => Promise<T>) => Promise<T>;
  exec: Exec;
  close(): Promise<void>;
}

export interface MigrationResult {
  applied: string[];
  alreadyApplied: string[];
}

const MIGRATIONS_DIR = fileURLToPath(new URL('../../db/migrations', import.meta.url));

export interface DatabaseOptions {
  /** Diagnostics use this to open a least-privilege role that must not run DDL. */
  skipMigrations?: boolean;
}

export async function createDatabase(
  config: Pick<GatewayConfig, 'databaseUrl' | 'pgliteDataDir'>,
  migrationsDir: string = MIGRATIONS_DIR,
  options: DatabaseOptions = {},
): Promise<Database> {
  const driver = config.databaseUrl
    ? await createPgDriver(config.databaseUrl)
    : await createPgliteDriver(config.pgliteDataDir);

  if (options.skipMigrations !== true) {
    await runMigrations(driver, migrationsDir);
  }

  return {
    query: driver.query,
    exec: driver.exec,
    transaction: driver.transaction,
    ping: async () => {
      await driver.query('SELECT 1 AS ok');
    },
    close: driver.close,
  };
}

/**
 * Applies SQL migrations in filename order.
 *
 * Each migration runs inside a transaction together with its
 * schema_migrations row, so a failure cannot leave a half-applied file. The
 * SHA-256 checksum of every applied file is recorded; editing an applied
 * migration makes startup fail instead of silently drifting from production.
 */
export async function runMigrations(driver: Driver, migrationsDir: string = MIGRATIONS_DIR): Promise<MigrationResult> {
  await driver.exec(
    `CREATE TABLE IF NOT EXISTS schema_migrations (
       version    text PRIMARY KEY,
       checksum   char(64) NOT NULL,
       applied_at timestamptz NOT NULL DEFAULT now()
     )`,
  );

  const applied: string[] = [];
  const alreadyApplied: string[] = [];
  const files = readdirSync(migrationsDir)
    .filter((name) => name.endsWith('.sql'))
    .sort();

  for (const file of files) {
    const sql = readFileSync(`${migrationsDir}/${file}`, 'utf8');
    const checksum = createHash('sha256').update(sql, 'utf8').digest('hex');
    const existing = await driver.query(`SELECT checksum FROM schema_migrations WHERE version = $1`, [file]);
    if (existing[0]) {
      if (String(existing[0].checksum) !== checksum) {
        throw new Error(
          `Migration ${file} has changed after it was applied. Refusing to start with a modified migration history.`,
        );
      }
      alreadyApplied.push(file);
      continue;
    }

    await driver.transactionExec(async (query, exec) => {
      await exec(sql);
      await query(`INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)`, [file, checksum]);
    });
    applied.push(file);
  }

  return { applied, alreadyApplied };
}

async function createPgliteDriver(dataDir: string): Promise<Driver> {
  const { PGlite } = await import('@electric-sql/pglite');
  const db = dataDir === 'memory://' ? new PGlite() : new PGlite(dataDir);
  await db.waitReady;

  return {
    query: async (sql, params) => {
      const result = await db.query(sql, params as never[] | undefined);
      return result.rows as Row[];
    },
    transaction: async (fn) =>
      db.transaction(async (tx) => {
        const query: Query = async (sql, params) => {
          const result = await tx.query(sql, params as never[] | undefined);
          return result.rows as Row[];
        };
        return fn(query);
      }),
    transactionExec: async (fn) =>
      db.transaction(async (tx) => {
        const query: Query = async (sql, params) => {
          const result = await tx.query(sql, params as never[] | undefined);
          return result.rows as Row[];
        };
        const exec: Exec = async (sql) => {
          await tx.exec(sql);
        };
        return fn(query, exec);
      }),
    exec: async (sql) => {
      await db.exec(sql);
    },
    close: async () => {
      await db.close();
    },
  };
}

async function createPgDriver(connectionString: string): Promise<Driver> {
  const { Pool } = await import('pg');
  const pool = new Pool({
    connectionString,
    ssl: process.env.DATABASE_SSL === 'true' ? { rejectUnauthorized: true } : undefined,
    max: 10,
  });

  return {
    query: async (sql, params) => {
      const result = await pool.query(sql, params);
      return result.rows as Row[];
    },
    transaction: async (fn) => {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const query: Query = async (sql, params) => {
          const result = await client.query(sql, params);
          return result.rows as Row[];
        };
        const result = await fn(query);
        await client.query('COMMIT');
        return result;
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
    },
    transactionExec: async (fn) => {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const query: Query = async (sql, params) => {
          const result = await client.query(sql, params);
          return result.rows as Row[];
        };
        const exec: Exec = async (sql) => {
          await client.query(sql);
        };
        const result = await fn(query, exec);
        await client.query('COMMIT');
        return result;
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
    },
    exec: async (sql) => {
      await pool.query(sql);
    },
    close: async () => {
      await pool.end();
    },
  };
}
