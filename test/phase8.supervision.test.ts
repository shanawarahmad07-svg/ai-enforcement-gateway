import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';

import { startStack, sendRequest, type TestStack } from './fixtures.ts';

let stack: TestStack;
let strictStack: TestStack | null = null;

before(async () => {
  stack = await startStack();
});

after(async () => {
  if (stack) await stack.stop();
  if (strictStack) await strictStack.stop();
});

interface TaskBody {
  task_id: string;
  objective: string;
  max_tool_calls: number | null;
  approval_actions: string[];
  repetition_threshold: number;
  status: string;
}

interface ApprovalBody {
  approval_id: string;
  status: string;
  request_hash: string;
  summary: { subject?: string; to?: string[]; body_preview?: string };
}

/** Reads the body exactly once, then asserts the status. */
async function expectJson<T>(response: Response, expectedStatus: number): Promise<T> {
  const text = await response.text();
  assert.equal(response.status, expectedStatus, text);
  return JSON.parse(text) as T;
}

async function expectStatus(response: Response, expectedStatus: number): Promise<void> {
  const text = await response.text();
  assert.equal(response.status, expectedStatus, text);
}

async function permissionFor(taskId: string, maxUses = 20): Promise<string> {
  const signed = stack.issue({ task_id: taskId, permission: 'send_allowed', max_uses: maxUses });
  const response = await stack.register(signed);
  await expectStatus(response, 201);
  return signed.payload.permission_id;
}

async function supervise(
  taskId: string,
  overrides: Record<string, unknown> = {},
): Promise<TaskBody> {
  const response = await stack.adminJson('/v1/admin/supervised-tasks', 'POST', {
    org_id: 'org_test',
    task_id: taskId,
    agent_id: 'agent_test',
    objective: 'Find the latest invoice and send a summary.',
    ...overrides,
  });
  return expectJson<TaskBody>(response, 201);
}

async function listApprovals(status: string): Promise<ApprovalBody[]> {
  const response = await stack.admin(
    `/v1/admin/approvals?org_id=org_test&status=${encodeURIComponent(status)}`,
  );
  const body = await expectJson<{ approvals: ApprovalBody[] }>(response, 200);
  return body.approvals;
}

async function decideApproval(approvalId: string, decision: 'approve' | 'reject'): Promise<Response> {
  return stack.adminJson(
    `/v1/admin/approvals/${approvalId}/${decision}?org_id=org_test`,
    'POST',
    { reason: 'phase8 test decision' },
  );
}

test('a supervised task records the objective and its activity', async () => {
  const taskId = `task_supervised_${randomUUID()}`;
  const permissionId = await permissionFor(taskId);
  const task = await supervise(taskId, { max_tool_calls: 5 });

  assert.equal(task.task_id, taskId);
  assert.equal(task.max_tool_calls, 5);

  const sent = await stack.call('send_email', sendRequest(permissionId, taskId));
  const outcome = await expectJson<{ decision: string; executed: boolean }>(sent, 200);
  assert.equal(outcome.decision, 'ALLOW');
  assert.equal(outcome.executed, true);

  const activity = await stack.admin(`/v1/admin/supervised-tasks/${taskId}/activity?org_id=org_test`);
  const body = await expectJson<{
    task: TaskBody;
    count: number;
    operations: Array<{ tool_name: string; status: string }>;
  }>(activity, 200);
  assert.equal(body.task.objective, 'Find the latest invoice and send a summary.');
  assert.equal(body.count, 1);
  assert.equal(body.operations[0]?.tool_name, 'send_email');
  assert.equal(body.operations[0]?.status, 'EXECUTED');
});

test('max_tool_calls stops further actions without contacting the provider', async () => {
  const taskId = `task_limit_${randomUUID()}`;
  const permissionId = await permissionFor(taskId);
  await supervise(taskId, { max_tool_calls: 1 });

  const before = await stack.stats();
  const first = await stack.call('send_email', sendRequest(permissionId, taskId, { subject: 'First' }));
  await expectStatus(first, 200);

  const second = await stack.call('send_email', sendRequest(permissionId, taskId, { subject: 'Second' }));
  const blocked = await expectJson<{ decision: string; reason_code: string }>(second, 403);
  assert.equal(blocked.decision, 'BLOCK');
  assert.equal(blocked.reason_code, 'TASK_TOOL_CALL_LIMIT');

  const after = await stack.stats();
  assert.equal(after.authorizedSendRequests, before.authorizedSendRequests + 1);
});

test('identical calls are blocked once the repetition threshold is reached', async () => {
  const taskId = `task_repeat_${randomUUID()}`;
  const permissionId = await permissionFor(taskId);
  await supervise(taskId, { repetition_threshold: 2 });

  const args = { subject: 'Identical', body: 'Same content every time.' };
  await expectStatus(await stack.call('send_email', sendRequest(permissionId, taskId, args)), 200);
  await expectStatus(await stack.call('send_email', sendRequest(permissionId, taskId, args)), 200);

  const before = await stack.stats();
  const third = await stack.call('send_email', sendRequest(permissionId, taskId, args));
  const blocked = await expectJson<{ reason_code: string }>(third, 403);
  assert.equal(blocked.reason_code, 'REPETITION_LIMIT');

  const after = await stack.stats();
  assert.equal(after.authorizedSendRequests, before.authorizedSendRequests);
});

test('approval is required, visible, and resumes after a human approval', async () => {
  const taskId = `task_approval_${randomUUID()}`;
  const permissionId = await permissionFor(taskId);
  await supervise(taskId, { approval_actions: ['send_email'] });

  const before = await stack.stats();
  const first = await stack.call('send_email', sendRequest(permissionId, taskId, { subject: 'Needs approval' }));
  const pending = await expectJson<{
    decision: string;
    reason_code: string;
    approval_id: string;
    executed: boolean;
  }>(first, 202);
  assert.equal(pending.decision, 'REQUIRE_APPROVAL');
  assert.equal(pending.reason_code, 'APPROVAL_REQUIRED');
  assert.equal(pending.executed, false);
  assert.match(pending.approval_id, /^[0-9a-f-]{36}$/);

  const afterRequest = await stack.stats();
  assert.equal(afterRequest.authorizedSendRequests, before.authorizedSendRequests);

  const queue = await listApprovals('pending');
  const request = queue.find((entry) => entry.approval_id === pending.approval_id);
  assert.ok(request, 'pending approval is listed');
  assert.equal(request.status, 'pending');
  assert.equal(request.summary.subject, 'Needs approval');
  assert.deepEqual(request.summary.to, ['customer@example.com']);

  const approvedBody = await expectJson<ApprovalBody>(await decideApproval(pending.approval_id, 'approve'), 200);
  assert.equal(approvedBody.status, 'approved');

  // A retry with a fresh Idempotency-Key still matches the approved action.
  const retried = await stack.call('send_email', sendRequest(permissionId, taskId, { subject: 'Needs approval' }), {
    idempotencyKey: `idem_${randomUUID()}`,
  });
  const executed = await expectJson<{ decision: string; executed: boolean }>(retried, 200);
  assert.equal(executed.decision, 'ALLOW');
  assert.equal(executed.executed, true);

  const afterApproval = await stack.stats();
  assert.equal(afterApproval.authorizedSendRequests, before.authorizedSendRequests + 1);

  const consumedQueue = await listApprovals('consumed');
  assert.ok(
    consumedQueue.some((entry) => entry.approval_id === pending.approval_id),
    'the approval is consumed after execution',
  );

  const audit = await stack.admin('/v1/admin/audit/events?org_id=org_test&limit=200');
  const auditBody = await expectJson<{
    events: Array<{ decision: string; approval_id: string | null }>;
  }>(audit, 200);
  assert.ok(
    auditBody.events.some(
      (event) => event.decision === 'REQUIRE_APPROVAL' && event.approval_id === pending.approval_id,
    ),
    'the approval request is recorded in the enforcement audit chain',
  );
});

test('a rejected approval blocks the exact action without executing', async () => {
  const taskId = `task_reject_${randomUUID()}`;
  const permissionId = await permissionFor(taskId);
  await supervise(taskId, { approval_actions: ['send_email'] });

  const before = await stack.stats();
  const first = await stack.call('send_email', sendRequest(permissionId, taskId, { subject: 'Reject me' }));
  const pending = await expectJson<{ approval_id: string }>(first, 202);

  const rejected = await expectJson<ApprovalBody>(await decideApproval(pending.approval_id, 'reject'), 200);
  assert.equal(rejected.status, 'rejected');

  const retried = await stack.call('send_email', sendRequest(permissionId, taskId, { subject: 'Reject me' }));
  const outcome = await expectJson<{ decision: string; reason_code: string }>(retried, 403);
  assert.equal(outcome.decision, 'BLOCK');
  assert.equal(outcome.reason_code, 'APPROVAL_REJECTED');

  const after = await stack.stats();
  assert.equal(after.authorizedSendRequests, before.authorizedSendRequests);
});

test('a completed task refuses further actions', async () => {
  const taskId = `task_complete_${randomUUID()}`;
  const permissionId = await permissionFor(taskId);
  await supervise(taskId);

  const completed = await stack.adminJson(
    `/v1/admin/supervised-tasks/${taskId}/complete?org_id=org_test`,
    'POST',
    { status: 'completed' },
  );
  await expectStatus(completed, 200);

  const sent = await stack.call('send_email', sendRequest(permissionId, taskId));
  const outcome = await expectJson<{ reason_code: string }>(sent, 403);
  assert.equal(outcome.reason_code, 'TASK_NOT_ACTIVE');
});

test('REQUIRE_SUPERVISED_TASK fails closed for tasks with no record', async () => {
  strictStack = await startStack({ env: { REQUIRE_SUPERVISED_TASK: 'true' } });
  const taskId = `task_strict_${randomUUID()}`;
  const signed = strictStack.issue({ task_id: taskId, permission: 'send_allowed', max_uses: 5 });
  await expectStatus(await strictStack.register(signed), 201);

  const before = await strictStack.stats();
  const sent = await strictStack.call('send_email', sendRequest(signed.payload.permission_id, taskId));
  const outcome = await expectJson<{ decision: string; reason_code: string }>(sent, 403);
  assert.equal(outcome.decision, 'BLOCK');
  assert.equal(outcome.reason_code, 'TASK_NOT_SUPERVISED');

  const after = await strictStack.stats();
  assert.equal(after.authorizedSendRequests, before.authorizedSendRequests);
});
