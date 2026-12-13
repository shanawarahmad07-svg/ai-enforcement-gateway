import { createDatabase } from '../db/database.ts';
import { SqlAuditStore } from '../audit/store.ts';
import { loadLocalEnv } from '../util/loadEnv.ts';

loadLocalEnv();

function arg(name: string, fallback: string): string {
  const index = process.argv.indexOf(`--${name}`);
  if (index >= 0 && process.argv[index + 1]) return process.argv[index + 1] as string;
  return fallback;
}

const orgId = arg('org', 'org_demo');
const limit = Number(arg('limit', '50'));
const db = await createDatabase({
  databaseUrl: process.env.DATABASE_URL ?? null,
  pgliteDataDir: process.env.PGLITE_DATA_DIR ?? './.data/pglite',
});

try {
  const store = new SqlAuditStore(db);
  const verify = await store.verify(orgId);
  const events = await store.list(orgId, limit);
  console.log(JSON.stringify({ org_id: orgId, verify, events }, null, 2));
  if (!verify.ok) process.exitCode = 1;
} finally {
  await db.close();
}
