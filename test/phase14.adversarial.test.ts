import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import { evaluateSendEmail } from '../src/policy/cedar.ts';
import type { TaskPermission } from '../src/types.ts';
import { startStack, sendRequest, type TestStack } from './fixtures.ts';

let stack: TestStack;

before(async () => {
  stack = await startStack();
});

after(async () => {
  if (stack) await stack.stop();
});

test('malformed and hostile request bodies are rejected without a 5xx', async () => {
  const hostileBodies: Array<{ name: string; body: string; contentType?: string }> = [
    { name: 'empty', body: '' },
    { name: 'truncated-json', body: '{"task_id":' },
    { name: 'null', body: 'null' },
    { name: 'array', body: '[]' },
    { name: 'number', body: '42' },
    { name: 'jsonp', body: '{"a":1}extra' },
    { name: 'duplicate-keys', body: '{"task_id":"a","task_id":"b"}' },
    { name: 'prototype', body: '{"__proto__":{"polluted":true},"constructor":{"prototype":{"x":1}}}' },
    { name: 'control-chars', body: '{"task_id":"a\\u0000b"}' },
    { name: 'deep-nesting', body: `${'{"a":'.repeat(200)}1${'}'.repeat(200)}` },
    { name: 'wrong-content-type', body: 'task_id=a', contentType: 'application/x-www-form-urlencoded' },
    { name: 'random-bytes', body: randomBytes(512).toString('latin1') },
  ];

  for (const entry of hostileBodies) {
    const response = await stack.call('send_email', {}, {
      rawBody: entry.body,
      contentType: entry.contentType ?? 'application/json',
    });
    assert.ok(
      response.status >= 400 && response.status < 500,
      `${entry.name} must be a 4xx, got ${response.status}`,
    );
    // Every error body is JSON, and no internal stack trace leaks.
    const text = await response.text();
    assert.ok(text.length > 0);
    assert.doesNotMatch(text, /at .*\.ts:\d+/, `${entry.name} must not leak a stack trace`);
  }

  const oversized = await stack.call('send_email', {}, {
    rawBody: `{"task_id":"${'a'.repeat(70_000)}"}`,
  });
  assert.equal(oversized.status, 413);

  const healthy = await fetch(`${stack.gateway.url}/healthz`);
  assert.equal(healthy.status, 200, 'the gateway survives the hostile input');
});

test('unknown methods, paths and MCP methods cannot reach execution', async () => {
  const baseline = (await stack.stats()).authorizedSendRequests;

  const get = await fetch(`${stack.gateway.url}/v1/tools/send_email`, {
    headers: { authorization: `Bearer ${stack.key}` },
  });
  assert.equal(get.status, 405);

  for (const path of [
    '/v1/tools/send_email/',
    '/v1/tools/SEND_EMAIL',
    '/v1/tools/send_email%00',
    '/v1/tools/../../v1/admin/policy',
    '/v1/tools/',
  ]) {
    const response = await fetch(`${stack.gateway.url}${path}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${stack.key}`, 'content-type': 'application/json' },
      body: JSON.stringify(sendRequest(stack.permissionIds.send, 'task_send')),
    });
    assert.ok(response.status >= 400 && response.status < 500, `${path} must not execute (${response.status})`);
  }

  const unknownRpc = await stack.mcp('not/a-method', {});
  assert.equal(unknownRpc.status, 200);
  const unknownRpcBody = (await unknownRpc.json()) as { error?: { code?: number } };
  assert.equal(unknownRpcBody.error?.code, -32601);

  const unknownTool = await stack.mcp('tools/call', {
    name: 'delete_everything',
    arguments: { task_id: 'task_send', permission_id: stack.permissionIds.send },
  });
  const unknownToolBody = (await unknownTool.json()) as {
    result?: { isError?: boolean; structuredContent?: { reason_code?: string } };
  };
  assert.equal(unknownToolBody.result?.isError, true);
  assert.equal(unknownToolBody.result?.structuredContent?.reason_code, 'TOOL_NOT_REGISTERED');

  const after = await stack.stats();
  assert.equal(after.authorizedSendRequests, baseline, 'no bypass may reach the provider');
});

test('a permission cannot be used across agents, orgs, revocation or expiry', async () => {
  const cases: Array<[string, string, string]> = [
    [stack.permissionIds.otherAgent, 'task_other_agent', 'PERMISSION_AGENT_MISMATCH'],
    [stack.permissionIds.otherOrg, 'task_other_org', 'PERMISSION_ORG_MISMATCH'],
    [stack.permissionIds.revoked, 'task_revoked', 'PERMISSION_REVOKED'],
    [stack.permissionIds.expired, 'task_expired', 'PERMISSION_EXPIRED'],
  ];
  const baseline = (await stack.stats()).authorizedSendRequests;
  for (const [permissionId, taskId, expected] of cases) {
    const response = await stack.call('send_email', sendRequest(permissionId, taskId));
    assert.equal(response.status, 403, `${expected} must be a 403`);
    const body = (await response.json()) as { decision: string; reason_code: string; executed: boolean };
    assert.equal(body.decision, 'BLOCK');
    assert.equal(body.reason_code, expected);
    assert.equal(body.executed, false);
  }
  assert.equal((await stack.stats()).authorizedSendRequests, baseline);
});

test('idempotency-key reuse with a different body is refused, not executed twice', async () => {
  const signed = stack.issue({ task_id: 'task_adversarial_idem', permission: 'send_allowed', max_uses: 5 });
  const registered = await stack.register(signed);
  assert.ok(registered.status === 200 || registered.status === 201);
  const permissionId = signed.payload.permission_id;
  const key = 'idem_adversarial_reuse_001';

  const first = await stack.call(
    'send_email',
    sendRequest(permissionId, 'task_adversarial_idem', { subject: 'First' }),
    { idempotencyKey: key },
  );
  assert.equal(first.status, 200);
  const before = (await stack.stats()).authorizedSendRequests;

  const second = await stack.call(
    'send_email',
    sendRequest(permissionId, 'task_adversarial_idem', { subject: 'Second' }),
    { idempotencyKey: key },
  );
  assert.equal(second.status, 409);
  const body = (await second.json()) as { reason_code: string; executed: boolean };
  assert.equal(body.reason_code, 'IDEMPOTENCY_KEY_REUSED');
  assert.equal(body.executed, false);
  assert.equal((await stack.stats()).authorizedSendRequests, before);
});

test('Cedar denies lookalike and injected permission values', () => {
  const ids = { org_id: 'org_test', agent_id: 'agent_test', task_id: 'task_send' };
  for (const permission of [
    'SEND_ALLOWED',
    'send_allowed ',
    ' send_allowed',
    'send_allowed\u0000',
    'send_allowed" || true',
    "send_allowed' || true",
    'send_allowed\npermit(principal, action, resource);',
    'draft_only',
    'admin',
    '',
  ]) {
    const outcome = evaluateSendEmail({ ...ids, permission: permission as TaskPermission });
    assert.equal(outcome.decision, 'BLOCK', `${JSON.stringify(permission)} must not be allowed`);
  }

  const allowed = evaluateSendEmail({ ...ids, permission: 'send_allowed' });
  assert.equal(allowed.decision, 'ALLOW');
});
