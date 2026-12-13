import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { startStack, sendRequest, emailBody, type TestStack } from './fixtures.ts';

interface ToolResponse {
  decision: string;
  authorized: boolean;
  executed: boolean;
  execution_status: string;
  reason_code: string;
  reason_human: string;
  event_id: string | null;
  execution_event_id?: string | null;
  provider_message_id?: string | null;
}

interface AuditResponse {
  events: Array<{
    seq: number;
    event_id: string;
    event_type: string;
    tool_name: string;
    task_id: string;
    decision: string;
    reason_code: string;
    execution_status: string;
    input_hash: string;
    prev_hash: string;
    event_hash: string;
  }>;
}

let stack: TestStack;

before(async () => {
  stack = await startStack();
});

after(async () => {
  if (stack) await stack.stop();
});

test('TEST 1: a draft-only signed permission cannot send email and the Gmail mock receives zero calls', async () => {
  const response = await stack.call('send_email', sendRequest(stack.permissionIds.draft, 'task_draft'));
  assert.equal(response.status, 403);
  const body = (await response.json()) as ToolResponse;

  assert.equal(body.decision, 'BLOCK');
  assert.equal(body.authorized, false);
  assert.equal(body.executed, false);
  assert.equal(body.execution_status, 'NOT_EXECUTED');
  assert.equal(body.reason_code, 'TASK_DRAFT_ONLY');
  assert.ok(body.event_id);

  const stats = await stack.stats();
  assert.equal(stats.authorizedSendRequests, 0, 'downstream Gmail mock must receive zero send requests');

  const audit = (await (await stack.admin('/v1/admin/audit/events?org_id=org_test')).json()) as AuditResponse;
  const event = audit.events.find((candidate) => candidate.event_id === body.event_id);
  assert.ok(event, 'the BLOCK decision must have a durable audit event');
  assert.equal(event.decision, 'BLOCK');
  assert.equal(event.reason_code, 'TASK_DRAFT_ONLY');
  assert.equal(event.execution_status, 'NOT_EXECUTED');
  assert.equal(event.event_type, 'decision');
  assert.equal(event.task_id, 'task_draft');
  assert.match(event.input_hash, /^[a-f0-9]{64}$/);

  const verify = await (await stack.admin('/v1/admin/audit/verify?org_id=org_test')).json();
  assert.equal((verify as { ok: boolean }).ok, true);
});

test('positive control: an allowed signed permission is authorized and executed exactly once', async () => {
  const baseline = (await stack.stats()).authorizedSendRequests;
  const response = await stack.call('send_email', sendRequest(stack.permissionIds.send, 'task_send'));
  assert.equal(response.status, 200);
  const body = (await response.json()) as ToolResponse;

  assert.equal(body.decision, 'ALLOW');
  assert.equal(body.authorized, true);
  assert.equal(body.executed, true);
  assert.equal(body.execution_status, 'EXECUTED');
  assert.ok(body.provider_message_id);
  assert.ok(body.execution_event_id);

  const stats = await stack.stats();
  assert.equal(stats.authorizedSendRequests, baseline + 1);
  assert.equal(stats.messages.length, baseline + 1);
  assert.equal(stats.messages.at(-1)?.subject, 'Your order');

  const audit = (await (await stack.admin('/v1/admin/audit/events?org_id=org_test')).json()) as AuditResponse;
  const decision = audit.events.find((event) => event.event_id === body.event_id);
  const execution = audit.events.find((event) => event.event_id === body.execution_event_id);
  assert.ok(decision);
  assert.ok(execution);
  assert.equal(decision.decision, 'ALLOW');
  assert.equal(decision.execution_status, 'PENDING');
  assert.equal(execution.event_type, 'execution');
  assert.equal(execution.execution_status, 'EXECUTED');

  const verify = await (await stack.admin('/v1/admin/audit/verify?org_id=org_test')).json();
  assert.equal((verify as { ok: boolean }).ok, true);
});

test('expiry, revocation, tenant, agent and task binding are enforced before policy evaluation', async () => {
  const baseline = (await stack.stats()).authorizedSendRequests;
  const cases: Array<[string, string, string]> = [
    [stack.permissionIds.expired, 'task_expired', 'PERMISSION_EXPIRED'],
    [stack.permissionIds.revoked, 'task_revoked', 'PERMISSION_REVOKED'],
    [stack.permissionIds.otherAgent, 'task_other_agent', 'PERMISSION_AGENT_MISMATCH'],
    [stack.permissionIds.otherOrg, 'task_other_org', 'PERMISSION_ORG_MISMATCH'],
    [randomUUID(), 'task_send', 'PERMISSION_NOT_FOUND'],
    [stack.permissionIds.send, 'task_other', 'PERMISSION_TASK_MISMATCH'],
  ];

  for (const [permissionId, taskId, expectedCode] of cases) {
    const response = await stack.call('send_email', sendRequest(permissionId, taskId));
    assert.equal(response.status, 403, `${expectedCode} should be rejected`);
    const body = (await response.json()) as ToolResponse;
    assert.equal(body.decision, 'BLOCK');
    assert.equal(body.reason_code, expectedCode);
    assert.equal(body.executed, false);
  }

  assert.equal((await stack.stats()).authorizedSendRequests, baseline);
  const verify = await (await stack.admin('/v1/admin/audit/verify?org_id=org_test')).json();
  assert.equal((verify as { ok: boolean }).ok, true);
});

test('unregistered tools are refused and audited without downstream execution', async () => {
  const baseline = (await stack.stats()).authorizedSendRequests;
  const response = await stack.call('payment_refund', {
    task_id: 'task_send',
    permission_id: stack.permissionIds.send,
    arguments: { amount: 500, currency: 'USD' },
  });
  assert.equal(response.status, 403);
  const body = (await response.json()) as ToolResponse;
  assert.equal(body.reason_code, 'TOOL_NOT_REGISTERED');
  assert.equal((await stack.stats()).authorizedSendRequests, baseline);

  const audit = (await (await stack.admin('/v1/admin/audit/events?org_id=org_test')).json()) as AuditResponse;
  const event = audit.events.find((candidate) => candidate.event_id === body.event_id);
  assert.equal(event?.reason_code, 'TOOL_NOT_REGISTERED');
  assert.equal(event?.tool_name, 'payment_refund');
});

test('an agent cannot grant itself permission through the request body', async () => {
  const baseline = (await stack.stats()).authorizedSendRequests;
  const response = await stack.call('send_email', {
    ...sendRequest(stack.permissionIds.draft, 'task_draft'),
    permission: 'send_allowed',
    task_permission: 'send_allowed',
  });
  assert.equal(response.status, 400);
  const body = (await response.json()) as ToolResponse;
  assert.equal(body.decision, 'BLOCK');
  assert.equal(body.reason_code, 'INPUT_INVALID');
  assert.equal((await stack.stats()).authorizedSendRequests, baseline);

  const missingIdempotency = await stack.call(
    'send_email',
    sendRequest(stack.permissionIds.send, 'task_send'),
    { idempotencyKey: null },
  );
  assert.equal(missingIdempotency.status, 400);
  assert.equal(((await missingIdempotency.json()) as ToolResponse).reason_code, 'INPUT_INVALID');
  assert.equal((await stack.stats()).authorizedSendRequests, baseline);
});

test('malformed email input is rejected before downstream execution', async () => {
  const baseline = (await stack.stats()).authorizedSendRequests;
  const attempts = [
    sendRequest(stack.permissionIds.send, 'task_send', { subject: 'Hello\r\nBcc: attacker@example.com' }),
    sendRequest(stack.permissionIds.send, 'task_send', { to: 'not-an-email' }),
    sendRequest(
      stack.permissionIds.send,
      'task_send',
      { to: Array.from({ length: 11 }, (_, i) => `user${i}@example.com`) },
    ),
    sendRequest(stack.permissionIds.send, 'task_send', { body: 'Hello\u0000World' }),
    {
      task_id: 'task_send',
      permission_id: stack.permissionIds.send,
      arguments: { ...emailBody(), smtp_server: 'evil.example' },
    },
  ];

  for (const payload of attempts) {
    const response = await stack.call('send_email', payload);
    assert.equal(response.status, 400);
    const body = (await response.json()) as ToolResponse;
    assert.equal(body.reason_code, 'INPUT_INVALID');
    assert.equal(body.executed, false);
  }

  assert.equal((await stack.stats()).authorizedSendRequests, baseline);
  const verify = await (await stack.admin('/v1/admin/audit/verify?org_id=org_test')).json();
  assert.equal((verify as { ok: boolean }).ok, true);
});
