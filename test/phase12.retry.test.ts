import { test, after } from 'node:test';
import assert from 'node:assert/strict';

import { retryDirective } from '../src/enforcement/retryPolicy.ts';
import { EnforcementClient } from '../src/sdk/client.ts';
import { startStack, sendRequest, type TestStack } from './fixtures.ts';

let stack: TestStack;

test('retry guidance is explicit for every execution status', () => {
  assert.deepEqual(retryDirective('EXECUTED'), {
    allowed: false,
    reconcile_required: false,
    reason: 'ALREADY_EXECUTED',
  });
  assert.deepEqual(retryDirective('FAILED'), {
    allowed: false,
    reconcile_required: false,
    reason: 'PROVIDER_REJECTED',
  });
  assert.deepEqual(retryDirective('UNKNOWN'), {
    allowed: false,
    reconcile_required: true,
    reason: 'OUTCOME_UNKNOWN',
  });
  assert.deepEqual(retryDirective('PENDING'), {
    allowed: false,
    reconcile_required: true,
    reason: 'OUTCOME_PENDING',
  });
  assert.deepEqual(retryDirective('NOT_EXECUTED'), {
    allowed: false,
    reconcile_required: false,
    reason: 'NOT_EXECUTED',
  });
});

test('an ambiguous send says reconcile first and an idempotent retry never re-sends', async () => {
  stack = await startStack({ gmailMode: 'accept_then_error' });
  const signed = stack.issue({ task_id: 'task_retry_policy', permission: 'send_allowed', max_uses: 3 });
  const registered = await stack.register(signed);
  assert.ok(registered.status === 200 || registered.status === 201);
  const permissionId = signed.payload.permission_id;
  const key = 'idem_retry_policy_001';

  const first = await stack.call('send_email', sendRequest(permissionId, 'task_retry_policy'), {
    idempotencyKey: key,
  });
  assert.equal(first.status, 502);
  const firstBody = (await first.json()) as {
    decision: string;
    execution_status: string;
    operation_id: string;
    retry: { allowed: boolean; reconcile_required: boolean; reason: string };
  };
  assert.equal(firstBody.decision, 'ALLOW');
  assert.equal(firstBody.execution_status, 'UNKNOWN');
  assert.deepEqual(firstBody.retry, {
    allowed: false,
    reconcile_required: true,
    reason: 'OUTCOME_UNKNOWN',
  });

  const before = await stack.stats();
  assert.equal(before.messages.length, 1, 'the provider stored exactly one message');

  const retry = await stack.call('send_email', sendRequest(permissionId, 'task_retry_policy'), {
    idempotencyKey: key,
  });
  assert.equal(retry.status, 502);
  const retryBody = (await retry.json()) as {
    operation_id: string;
    idempotent_replay: boolean;
    execution_status: string;
    retry: { allowed: boolean; reconcile_required: boolean };
  };
  assert.equal(retryBody.operation_id, firstBody.operation_id);
  assert.equal(retryBody.idempotent_replay, true);
  assert.equal(retryBody.execution_status, 'UNKNOWN');
  assert.equal(retryBody.retry.allowed, false);
  assert.equal(retryBody.retry.reconcile_required, true);

  const afterRetry = await stack.stats();
  assert.equal(afterRetry.messages.length, 1, 'a retry must not send a second message');
});

test('the SDK normalizes an ambiguous ALLOW to a fail-closed reconcile-required result', async () => {
  const ambiguousFetch: typeof fetch = async () =>
    new Response(
      JSON.stringify({
        decision: 'ALLOW',
        authorized: true,
        executed: false,
        execution_status: 'UNKNOWN',
        reason_code: 'UNKNOWN',
        reason_human: 'The provider outcome is uncertain.',
        retry: { allowed: false, reconcile_required: true, reason: 'OUTCOME_UNKNOWN' },
      }),
      { status: 502, headers: { 'content-type': 'application/json' } },
    );

  const client = new EnforcementClient({
    baseUrl: 'http://127.0.0.1:4100',
    token: 'aeg_test_token',
    fetch: ambiguousFetch,
  });
  const decision = await client.invoke({
    tool: 'send_email',
    task_id: 'task_ambiguous',
    permission_id: 'perm_ambiguous',
    arguments: { to: ['customer@example.com'], subject: 'Ambiguous', body: 'Unknown outcome.' },
  });
  assert.equal(decision.decision, 'BLOCK');
  assert.equal(decision.authorized, false);
  assert.equal(decision.executed, false);
  assert.equal(decision.reason_code, 'GATEWAY_OUTCOME_UNKNOWN');
  assert.deepEqual(decision.retry, {
    allowed: false,
    reconcile_required: true,
    reason: 'OUTCOME_UNKNOWN',
  });
});

test('a definitive ALLOW carries no retry permission', async () => {
  const allowedFetch: typeof fetch = async () =>
    new Response(
      JSON.stringify({
        decision: 'ALLOW',
        authorized: true,
        executed: true,
        execution_status: 'EXECUTED',
        reason_code: 'EXECUTED',
        reason_human: 'Executed.',
        retry: { allowed: false, reconcile_required: false, reason: 'ALREADY_EXECUTED' },
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  const client = new EnforcementClient({
    baseUrl: 'http://127.0.0.1:4100',
    token: 'aeg_test_token',
    fetch: allowedFetch,
  });
  const decision = await client.invoke({
    tool: 'send_email',
    task_id: 'task_ok',
    permission_id: 'perm_ok',
    arguments: { to: ['customer@example.com'], subject: 'Done', body: 'Executed.' },
  });
  assert.equal(decision.decision, 'ALLOW');
  assert.equal(decision.executed, true);
  assert.deepEqual(decision.retry, {
    allowed: false,
    reconcile_required: false,
    reason: 'ALREADY_EXECUTED',
  });
});

after(async () => {
  if (stack) await stack.stop();
});
