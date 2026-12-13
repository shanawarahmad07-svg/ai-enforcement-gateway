import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';

import { createDatabase, type Database } from '../src/db/database.ts';
import { ApprovalStore } from '../src/approvals/store.ts';
import type { ApprovalRequestInput } from '../src/approvals/types.ts';
import { runRetention } from '../src/maintenance/retention.ts';

let db: Database;
let store: ApprovalStore;

const ORG = 'org_phase9';
const BASE = new Date('2026-12-10T10:00:00.000Z');

before(async () => {
  db = await createDatabase({ databaseUrl: null, pgliteDataDir: 'memory://' });
  store = new ApprovalStore(db);
});

after(async () => {
  if (db) await db.close();
});

function input(overrides: Partial<ApprovalRequestInput> = {}): ApprovalRequestInput {
  return {
    org_id: ORG,
    agent_id: 'agent_phase9',
    task_id: `task_${randomUUID()}`,
    permission_id: randomUUID(),
    tool_name: 'send_email',
    action: 'send_email',
    request_hash: randomUUID().replace(/-/g, '').padEnd(64, '0').slice(0, 64),
    idempotency_key_hash: randomUUID().replace(/-/g, '').padEnd(64, '0').slice(0, 64),
    summary: { to: ['customer@example.com'], subject: 'Phase 9', body_preview: 'Hello' },
    ...overrides,
  };
}

const afterExpiry = new Date(BASE.getTime() + 61_000);

test('expireStale moves pending and approved requests past expiry to expired', async () => {
  const pending = await store.getOrCreate(input(), 60, BASE);
  assert.equal(pending.kind, 'pending');

  const approved = await store.getOrCreate(input(), 60, BASE);
  assert.equal(approved.kind, 'pending');
  const decided = await store.decide(
    ORG,
    approved.approval.approval_id,
    'approved',
    'admin_phase9',
    BASE,
  );
  assert.equal(decided?.status, 'approved');

  const longLived = await store.getOrCreate(input(), 86_400, BASE);
  assert.equal(longLived.kind, 'pending');

  const expired = await store.expireStale(ORG, afterExpiry);
  assert.equal(expired, 2);

  const pendingAfter = await store.get(ORG, pending.approval.approval_id, afterExpiry);
  assert.equal(pendingAfter?.status, 'expired');
  const approvedAfter = await store.get(ORG, approved.approval.approval_id, afterExpiry);
  assert.equal(approvedAfter?.status, 'expired');
  const longAfter = await store.get(ORG, longLived.approval.approval_id, afterExpiry);
  assert.equal(longAfter?.status, 'pending');
  assert.equal(await store.expireStale(ORG, afterExpiry), 0);
});

test('the approval list expires stale rows before applying the status filter', async () => {
  const request = await store.getOrCreate(input(), 60, BASE);
  assert.equal(request.kind, 'pending');

  const pending = await store.list(ORG, 'pending', 100, afterExpiry);
  assert.equal(
    pending.some((entry) => entry.approval_id === request.approval.approval_id),
    false,
    'an expired request is not listed as pending',
  );

  const expired = await store.list(ORG, 'expired', 100, afterExpiry);
  assert.equal(
    expired.some((entry) => entry.approval_id === request.approval.approval_id),
    true,
    'the same request is listed as expired',
  );
});

test('an expired approval cannot be decided and a retry creates a fresh request', async () => {
  const original = await store.getOrCreate(input(), 60, BASE);
  assert.equal(original.kind, 'pending');

  const decided = await store.decide(
    ORG,
    original.approval.approval_id,
    'approved',
    'admin_phase9',
    afterExpiry,
  );
  assert.equal(decided, null);
  const current = await store.get(ORG, original.approval.approval_id, afterExpiry);
  assert.equal(current?.status, 'expired');

  const retried = await store.getOrCreate(input(), 60, afterExpiry);
  assert.equal(retried.kind, 'pending');
  assert.notEqual(retried.approval.approval_id, original.approval.approval_id);
});

test('retention expires stale approvals, purges decided ones, and keeps live pending rows', async () => {
  const expiring = await store.getOrCreate(input(), 60, BASE);
  if (expiring.kind === 'none') assert.fail('expected a pending approval for the expiring request');
  const rejected = await store.getOrCreate(input(), 60, BASE);
  assert.equal(rejected.kind, 'pending');
  const rejectedRow = await store.decide(
    ORG,
    rejected.approval.approval_id,
    'rejected',
    'admin_phase9',
    BASE,
  );
  assert.equal(rejectedRow?.status, 'rejected');
  const live = await store.getOrCreate(input(), 365 * 24 * 60 * 60, BASE);
  assert.equal(live.kind, 'pending');

  const report = await runRetention(
    db,
    {
      nonceRetentionHours: 24,
      operationRetentionDays: 90,
      rateLimitRetentionMinutes: 60,
      approvalRetentionDays: 30,
    },
    new Date(BASE.getTime() + 31 * 24 * 60 * 60 * 1000),
  );

  assert.ok(report.approvals_expired >= 2, 'the expired approvals were transitioned');
  assert.ok(report.approval_requests >= 2, 'decided approvals were purged');

  const gone = await store.get(ORG, expiring.approval.approval_id, afterExpiry);
  assert.equal(gone, null);
  const rejectedGone = await store.get(ORG, rejected.approval.approval_id, afterExpiry);
  assert.equal(rejectedGone, null);
  const stillLive = await store.get(ORG, live.approval.approval_id, afterExpiry);
  assert.equal(stillLive?.status, 'pending');
});

test('retention never deletes enforcement audit history', async () => {
  const rows = await db.query(`SELECT count(*)::int AS count FROM audit_events`);
  const before = Number(rows[0]?.count ?? 0);
  await runRetention(
    db,
    {
      nonceRetentionHours: 1,
      operationRetentionDays: 1,
      rateLimitRetentionMinutes: 1,
      approvalRetentionDays: 1,
    },
    new Date('2026-12-10T12:00:00.000Z'),
  );
  const after = await db.query(`SELECT count(*)::int AS count FROM audit_events`);
  assert.equal(Number(after[0]?.count ?? 0), before);
});
