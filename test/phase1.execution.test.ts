import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startStack, sendRequest, type TestStack } from './fixtures.ts';

interface ToolResponse {
  decision: string;
  authorized: boolean;
  executed: boolean;
  execution_status: string;
  reason_code: string;
  event_id: string | null;
  execution_event_id: string | null;
  idempotent_replay?: boolean;
}

let stack: TestStack;

before(async () => {
  // The mock accepts the request (counts it) but returns 500, simulating an
  // ambiguous provider-side outcome. The gateway must not report EXECUTED.
  stack = await startStack({ gmailMode: 'error' });
});

after(async () => {
  if (stack) await stack.stop();
});

test('authorization is not execution: an ambiguous provider failure yields ALLOW + UNKNOWN, never EXECUTED', async () => {
  const request = sendRequest(stack.permissionIds.send, 'task_send');
  const response = await stack.call('send_email', request, { idempotencyKey: 'idem_ambiguous_001' });
  assert.equal(response.status, 502);
  const body = (await response.json()) as ToolResponse;

  assert.equal(body.decision, 'ALLOW');
  assert.equal(body.authorized, true);
  assert.equal(body.executed, false);
  assert.equal(body.execution_status, 'UNKNOWN');
  assert.equal(body.reason_code, 'DOWNSTREAM_HTTP_500');
  assert.ok(body.event_id);
  assert.ok(body.execution_event_id);

  // The mock counted the accepted request, proving the ambiguity is real.
  const stats = await stack.stats();
  assert.equal(stats.authorizedSendRequests, 1);

  const audit = (await (await stack.admin('/v1/admin/audit/events?org_id=org_test')).json()) as {
    events: Array<{ event_id: string; decision: string; execution_status: string; event_type: string }>;
  };
  const decision = audit.events.find((event) => event.event_id === body.event_id);
  const execution = audit.events.find((event) => event.event_id === body.execution_event_id);
  assert.equal(decision?.decision, 'ALLOW');
  assert.equal(decision?.execution_status, 'PENDING');
  assert.equal(execution?.event_type, 'execution');
  assert.equal(execution?.execution_status, 'UNKNOWN');

  const verify = await (await stack.admin('/v1/admin/audit/verify?org_id=org_test')).json();
  assert.equal((verify as { ok: boolean }).ok, true);
});

test('an uncertain operation is replayed from the ledger, not sent again', async () => {
  const request = sendRequest(stack.permissionIds.send, 'task_send');
  const baseline = (await stack.stats()).authorizedSendRequests;
  const replay = await stack.call('send_email', request, { idempotencyKey: 'idem_ambiguous_001' });
  assert.equal(replay.status, 502);
  const body = (await replay.json()) as ToolResponse;

  assert.equal(body.decision, 'ALLOW');
  assert.equal(body.execution_status, 'UNKNOWN');
  assert.equal(body.idempotent_replay, true);
  assert.equal((await stack.stats()).authorizedSendRequests, baseline);
});
