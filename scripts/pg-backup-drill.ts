/**
 * Backup and restore drill against a real server PostgreSQL.
 *
 *   PG_ADMIN_URL=postgres://admin:...@127.0.0.1:5432/postgres \
 *     node scripts/pg-backup-drill.ts
 *
 * What it proves:
 *   1. the migrations run on a fresh database and record their checksums;
 *   2. `pg_dump --format=custom` captures schema, rows and RLS policies;
 *   3. `pg_restore` into a second empty database reproduces all of it;
 *   4. the restored database has the same migration checksums, the seeded row,
 *      row-level security still enabled and forced, and the same policy count.
 *
 * What it does NOT prove: point-in-time recovery, WAL archiving, off-site
 * retention, or a restore into a different cluster. Those need a provider.
 *
 * Without PG_ADMIN_URL the drill writes a SKIP and exits 0, never a pass.
 */
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { Client } from 'pg';
import { createDatabase } from '../src/db/database.ts';

const EVIDENCE = join(process.cwd(), 'evidence', 'infra-backup.txt');

const lines: string[] = [];
let passes = 0;
let failures = 0;

function header(): void {
  lines.push('AI Enforcement Gateway infrastructure validation - backup/restore');
  lines.push(`generated: ${new Date().toISOString()}`);
  lines.push(`node: ${process.version} platform: ${process.platform} ${process.arch}`);
  lines.push(`host: ${process.env.COMPUTERNAME ?? process.env.HOSTNAME ?? 'unknown'}`);
  lines.push('');
}

function check(ok: boolean, name: string, detail: string): void {
  if (ok) passes += 1;
  else failures += 1;
  lines.push(`${ok ? 'PASS' : 'FAIL'}  ${name.padEnd(58)} ${detail}`);
}

function write(): void {
  mkdirSync(join(process.cwd(), 'evidence'), { recursive: true });
  lines.push('');
  if (passes === 0 && failures === 0) {
    lines.push('summary: 0 passed, 0 failed, 1 skipped');
  } else {
    lines.push(`summary: ${passes} passed, ${failures} failed`);
  }
  writeFileSync(EVIDENCE, `${lines.join('\n')}\n`);
  console.log(lines.join('\n'));
}

function withDatabase(url: string, database: string): string {
  const parsed = new URL(url);
  parsed.pathname = `/${database}`;
  return parsed.toString();
}

async function adminExec(url: string, sql: string): Promise<void> {
  const client = new Client({ connectionString: url });
  await client.connect();
  try {
    await client.query(sql);
  } finally {
    await client.end();
  }
}

async function adminScalar(url: string, sql: string): Promise<string> {
  const client = new Client({ connectionString: url });
  await client.connect();
  try {
    const result = await client.query(sql);
    const row = result.rows[0] as Record<string, unknown> | undefined;
    return row ? String(Object.values(row)[0]) : 'unknown';
  } finally {
    await client.end();
  }
}

function toolVersion(binary: string): string {
  try {
    return execFileSync(binary, ['--version'], { encoding: 'utf8' }).trim();
  } catch (error) {
    return `unavailable (${String(error).slice(0, 80)})`;
  }
}

async function main(): Promise<number> {
  const adminUrl = process.env.PG_ADMIN_URL;
  if (!adminUrl) {
    header();
    lines.push('SKIP  backup       PG_ADMIN_URL is not set (start infra/docker-compose.infra.yml postgres and export it)');
    write();
    return 0;
  }

  const suffix = randomBytes(3).toString('hex');
  const source = `aeg_drill_src_${suffix}`;
  const target = `aeg_drill_dst_${suffix}`;
  const sourceUrl = withDatabase(adminUrl, source);
  const targetUrl = withDatabase(adminUrl, target);
  const workdir = mkdtempSync(join(tmpdir(), 'aeg-backup-'));

  header();

  try {
    // Record both sides of the pair: a newer pg_dump can emit settings the
    // server rejects (pg_dump 17+ writes SET transaction_timeout = 0, which a
    // PostgreSQL 16 server does not know).
    lines.push(`pg_dump: ${toolVersion('pg_dump')}`);
    lines.push(`pg_restore: ${toolVersion('pg_restore')}`);
    lines.push(`server: PostgreSQL ${await adminScalar(adminUrl, 'SHOW server_version')}`);
    lines.push('');

    await adminExec(adminUrl, `DROP DATABASE IF EXISTS ${source}`);
    await adminExec(adminUrl, `DROP DATABASE IF EXISTS ${target}`);
    await adminExec(adminUrl, `CREATE DATABASE ${source}`);
    await adminExec(adminUrl, `CREATE DATABASE ${target}`);

    // 1. Migrate a fresh database through the same code the gateway uses.
    const sourceDb = await createDatabase({ databaseUrl: sourceUrl, pgliteDataDir: '' });
    const migrationRows = await sourceDb.query('SELECT version, checksum FROM schema_migrations ORDER BY version');
    check(migrationRows.length > 0, 'migrations applied to the source database', `${migrationRows.length} files`);

    await sourceDb.query(`INSERT INTO rate_limit_buckets (key, count, reset_at) VALUES ($1, $2, $3)`, [
      'drill-key',
      3,
      new Date(Date.now() + 60_000).toISOString(),
    ]);
    const rls = await sourceDb.query(
      `SELECT count(*)::int AS tables
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relrowsecurity AND c.relforcerowsecurity`,
    );
    const policies = await sourceDb.query(`SELECT count(*)::int AS n FROM pg_policies WHERE schemaname = 'public'`);
    const sourceTables = await sourceDb.query(
      `SELECT count(*)::int AS n FROM information_schema.tables
        WHERE table_schema = 'public' AND table_type = 'BASE TABLE'`,
    );
    await sourceDb.close();

    // 2. Dump.
    const dump = join(workdir, 'dump.pgc');
    execFileSync('pg_dump', ['--format=custom', '--no-owner', '--no-privileges', '--file', dump, sourceUrl], {
      stdio: 'pipe',
    });
    check(statSync(dump).size > 0, 'pg_dump produced a custom-format archive', `${statSync(dump).size} bytes`);

    // 3. Restore into an empty database.
    execFileSync('pg_restore', ['--no-owner', '--no-privileges', '--exit-on-error', '--dbname', targetUrl, dump], {
      stdio: 'pipe',
    });
    check(true, 'pg_restore completed into a second empty database', target);

    // 4. Compare.
    const restored = await createDatabase({ databaseUrl: targetUrl, pgliteDataDir: '' }, undefined, {
      skipMigrations: true,
    });
    const restoredMigrations = await restored.query('SELECT version, checksum FROM schema_migrations ORDER BY version');
    const sameMigrations =
      restoredMigrations.length === migrationRows.length &&
      restoredMigrations.every((row, index) => {
        const original = migrationRows[index] as { version: string; checksum: string };
        return row.version === original.version && row.checksum === original.checksum;
      });
    check(sameMigrations, 'restored migration checksums match the source', `${restoredMigrations.length} files`);

    const seeded = await restored.query(`SELECT count::int AS n FROM rate_limit_buckets WHERE key = 'drill-key'`);
    check(Number(seeded[0]?.n) === 3, 'the seeded row survived the round trip', `count=${String(seeded[0]?.n)}`);

    const restoredRls = await restored.query(
      `SELECT count(*)::int AS tables
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relrowsecurity AND c.relforcerowsecurity`,
    );
    check(
      Number(restoredRls[0]?.tables) === Number(rls[0]?.tables),
      'row-level security is still enabled and forced after restore',
      `${String(restoredRls[0]?.tables)} tables`,
    );

    const restoredPolicies = await restored.query(`SELECT count(*)::int AS n FROM pg_policies WHERE schemaname = 'public'`);
    check(
      Number(restoredPolicies[0]?.n) === Number(policies[0]?.n),
      'restored policy count matches the source',
      `${String(restoredPolicies[0]?.n)} policies`,
    );

    const restoredTables = await restored.query(
      `SELECT count(*)::int AS n FROM information_schema.tables
        WHERE table_schema = 'public' AND table_type = 'BASE TABLE'`,
    );
    check(
      Number(restoredTables[0]?.n) === Number(sourceTables[0]?.n),
      'restored table count matches the source',
      `${String(restoredTables[0]?.n)} tables`,
    );

    await restored.close();
  } catch (error) {
    // pg_dump/pg_restore put the actual database error on stderr; keep it.
    const stderr = (error as { stderr?: unknown }).stderr;
    const detail = typeof stderr === 'string' && stderr.trim().length > 0 ? stderr : String(error);
    check(false, 'the drill completed without an exception', detail.replace(/\s+/g, ' ').trim().slice(0, 500));
  } finally {
    rmSync(workdir, { recursive: true, force: true });
    for (const name of [source, target]) {
      try {
        await adminExec(adminUrl, `DROP DATABASE IF EXISTS ${name}`);
      } catch {
        // Cleanup failure must not change the drill result.
      }
    }
  }

  write();
  return failures === 0 ? 0 : 1;
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error: unknown) => {
    console.error(String(error));
    process.exitCode = 1;
  });
