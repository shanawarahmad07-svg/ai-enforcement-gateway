import test from 'node:test';
import assert from 'node:assert/strict';
import { PGlite } from '@electric-sql/pglite';
import { startStack, sendRequest } from './fixtures.ts';
import { createDatabase } from '../src/db/database.ts';
import { SqlAuditStore } from '../src/audit/store.ts';

test('audit hash chain verifies legitimate history and detects a modified event', async (t) => {
  const stack = await startStack();
  let fullyStopped = false;
  t.after(async () => {
    if (!fullyStopped) await stack.stop();
  });

  const blocked = await stack.call('send_email', sendRequest(stack.permissionIds.draft, 'task_draft'));
  assert.equal(blocked.status, 403);

  const healthy = await (await stack.admin('/v1/admin/audit/verify?org_id=org_test')).json();
  assert.equal((healthy as { ok: boolean }).ok, true);

  await stack.stopGateway();

  const db = new PGlite(stack.dataDir);
  await db.waitReady;
  await db.query(
    `UPDATE audit_events SET reason_human = 'tampered after the fact' WHERE seq = (SELECT max(seq) FROM audit_events)`,
  );
  await db.close();

  const auditDb = await createDatabase({ databaseUrl: null, pgliteDataDir: stack.dataDir });
  const store = new SqlAuditStore(auditDb);
  const report = await store.verify('org_test');
  await auditDb.close();

  assert.equal(report.ok, false);
  assert.equal(report.reason, 'EVENT_HASH_MISMATCH');
  assert.equal(report.checked, 0);

  await stack.stop();
  fullyStopped = true;
});

test('audit hash chain detects a removed event', async (t) => {
  const stack = await startStack();
  let fullyStopped = false;
  t.after(async () => {
    if (!fullyStopped) await stack.stop();
  });

  await stack.call('send_email', sendRequest(stack.permissionIds.draft, 'task_draft'));
  await stack.stopGateway();

  const db = new PGlite(stack.dataDir);
  await db.waitReady;
  await db.query(`DELETE FROM audit_events WHERE seq = (SELECT max(seq) FROM audit_events)`);
  await db.close();

  const auditDb = await createDatabase({ databaseUrl: null, pgliteDataDir: stack.dataDir });
  const store = new SqlAuditStore(auditDb);
  const report = await store.verify('org_test');
  await auditDb.close();

  assert.equal(report.ok, false);
  assert.equal(report.reason, 'CHAIN_HEAD_MISMATCH');
  assert.equal(report.checked, 0);

  await stack.stop();
  fullyStopped = true;
});
