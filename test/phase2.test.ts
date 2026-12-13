import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startStack, sendRequest, type TestStack } from './fixtures.ts';
import { generateIssuerKeyPair, issuePermission, buildPermissionPayload } from '../src/permissions/issuer.ts';

interface ToolResponse {
  decision: string;
  authorized: boolean;
  executed: boolean;
  execution_status: string;
  reason_code: string;
  event_id: string | null;
  provider_message_id: string | null;
  operation_id: string;
  idempotent_replay?: boolean;
}

interface RpcResponse {
  jsonrpc: string;
  id: string | number | null;
  result?: {
    protocolVersion?: string;
    serverInfo?: { name: string };
    tools?: Array<{ name: string }>;
    content?: Array<{ type: string; text: string }>;
    structuredContent?: ToolResponse;
    isError?: boolean;
  };
  error?: { code: number; message: string };
}

let stack: TestStack;
const send = () => sendRequest(stack.permissionIds.send, 'task_send');

before(async () => {
  stack = await startStack();
});

after(async () => {
  if (stack) await stack.stop();
});

test('signed permissions reject tampering, unknown keys and permission-id conflicts', async () => {
  const tampered = structuredClone(stack.signed.send);
  tampered.payload.org_id = 'org_other';
  const tamperedResponse = await stack.register(tampered);
  assert.equal(tamperedResponse.status, 400);
  assert.equal(((await tamperedResponse.json()) as { error: string }).error, 'PERMISSION_SIGNATURE_INVALID');

  const untrustedKey = generateIssuerKeyPair('untrusted-issuer');
  const untrusted = issuePermission(
    buildPermissionPayload({
      org_id: 'org_test',
      agent_id: 'agent_test',
      task_id: 'task_untrusted',
      permission: 'send_allowed',
      key_id: untrustedKey.key_id,
      expires_at: new Date(Date.now() + 60 * 60 * 1000),
    }),
    untrustedKey.private_key_pem,
  );
  const untrustedResponse = await stack.register(untrusted);
  assert.equal(untrustedResponse.status, 400);
  assert.equal(((await untrustedResponse.json()) as { error: string }).error, 'PERMISSION_KEY_UNKNOWN');

  const sameIdDifferentContent = stack.issue({
    permission_id: stack.signed.send.payload.permission_id,
    max_uses: 5,
  });
  const conflict = await stack.register(sameIdDifferentContent);
  assert.equal(conflict.status, 409);
  assert.equal(((await conflict.json()) as { error: string }).error, 'PERMISSION_ID_CONFLICT');

  const idempotentRegister = await stack.register(stack.signed.send);
  assert.equal(idempotentRegister.status, 200);
  assert.equal(((await idempotentRegister.json()) as { created: boolean }).created, false);
});

test('an Idempotency-Key is replayed exactly once and cannot be reused for different content', async () => {
  const baseline = (await stack.stats()).authorizedSendRequests;
  const key = 'idem_phase2_replay_001';
  const request = send();

  const first = await stack.call('send_email', request, { idempotencyKey: key });
  assert.equal(first.status, 200);
  const firstBody = (await first.json()) as ToolResponse;
  assert.equal(firstBody.execution_status, 'EXECUTED');

  const second = await stack.call('send_email', request, { idempotencyKey: key });
  assert.equal(second.status, 200);
  const secondBody = (await second.json()) as ToolResponse;
  assert.equal(secondBody.idempotent_replay, true);
  assert.equal(secondBody.provider_message_id, firstBody.provider_message_id);
  assert.equal(secondBody.operation_id, firstBody.operation_id);

  const conflict = await stack.call(
    'send_email',
    sendRequest(stack.permissionIds.send, 'task_send', { subject: 'Different content' }),
    { idempotencyKey: key },
  );
  assert.equal(conflict.status, 409);
  const conflictBody = (await conflict.json()) as ToolResponse;
  assert.equal(conflictBody.decision, 'BLOCK');
  assert.equal(conflictBody.reason_code, 'IDEMPOTENCY_KEY_REUSED');

  assert.equal(
    (await stack.stats()).authorizedSendRequests,
    baseline + 1,
    'replay and conflict must not cause a second downstream send',
  );

  const operations = (await (
    await stack.admin('/v1/admin/operations?org_id=org_test&limit=100')
  ).json()) as {
    operations: Array<{ idempotency_key: string; status: string; request_hash: string }>;
  };
  const stored = operations.operations.filter((operation) => operation.idempotency_key === key);
  assert.equal(stored.length, 1);
  assert.equal(stored[0]?.status, 'EXECUTED');
});

test('a permission usage limit is enforced atomically', async () => {
  const baseline = (await stack.stats()).authorizedSendRequests;
  const taskId = 'task_exhausted';

  const first = await stack.call('send_email', sendRequest(stack.permissionIds.exhausted, taskId), {
    idempotencyKey: 'idem_exhaust_001',
  });
  assert.equal(first.status, 200);
  assert.equal(((await first.json()) as ToolResponse).execution_status, 'EXECUTED');

  const second = await stack.call('send_email', sendRequest(stack.permissionIds.exhausted, taskId), {
    idempotencyKey: 'idem_exhaust_002',
  });
  assert.equal(second.status, 403);
  const secondBody = (await second.json()) as ToolResponse;
  assert.equal(secondBody.decision, 'BLOCK');
  assert.equal(secondBody.reason_code, 'PERMISSION_EXHAUSTED');
  assert.equal(secondBody.executed, false);

  assert.equal((await stack.stats()).authorizedSendRequests, baseline + 1);
});

test('coverage reporting states protected, unprotected and unknown paths honestly', async () => {
  const response = await stack.admin('/v1/admin/coverage');
  assert.equal(response.status, 200);
  const report = (await response.json()) as {
    summary: { PROTECTED: number; UNPROTECTED: number; UNKNOWN: number };
    integrations: Array<{ integration_id: string; coverage: string }>;
    limitations: string[];
  };

  assert.ok(report.summary.PROTECTED >= 1);
  assert.ok(report.summary.UNPROTECTED >= 1);
  assert.ok(report.summary.UNKNOWN >= 1);
  assert.ok(report.integrations.some((entry) => entry.integration_id === 'gmail_mock_via_gateway'));
  assert.ok(report.limitations.some((line) => line.includes('own downstream credential')));
});

test('MCP tools/call goes through the same deterministic enforcement path', async () => {
  const initialize = await stack.mcp('initialize', {});
  assert.equal(initialize.status, 200);
  const initBody = (await initialize.json()) as RpcResponse;
  assert.equal(initBody.result?.protocolVersion, '2025-06-18');
  assert.equal(initBody.result?.serverInfo?.name, 'ai-enforcement-gateway');

  const list = await stack.mcp('tools/list', {});
  const listBody = (await list.json()) as RpcResponse;
  assert.equal(listBody.result?.tools?.[0]?.name, 'send_email');

  const baseline = (await stack.stats()).authorizedSendRequests;
  const blocked = await stack.mcp('tools/call', {
    name: 'send_email',
    arguments: {
      task_id: 'task_draft',
      permission_id: stack.permissionIds.draft,
      to: 'customer@example.com',
      subject: 'MCP draft only',
      body: 'Must not send',
    },
  });
  assert.equal(blocked.status, 200);
  const blockedBody = (await blocked.json()) as RpcResponse;
  assert.equal(blockedBody.result?.isError, true);
  assert.equal(blockedBody.result?.structuredContent?.reason_code, 'TASK_DRAFT_ONLY');
  assert.equal((await stack.stats()).authorizedSendRequests, baseline);

  const allowed = await stack.mcp(
    'tools/call',
    {
      name: 'send_email',
      arguments: {
        task_id: 'task_send',
        permission_id: stack.permissionIds.send,
        to: 'customer@example.com',
        subject: 'MCP approved',
        body: 'Send through MCP',
      },
    },
    { idempotencyKey: 'idem_mcp_allowed_001' },
  );
  assert.equal(allowed.status, 200);
  const allowedBody = (await allowed.json()) as RpcResponse;
  assert.equal(allowedBody.result?.isError, false);
  assert.equal(allowedBody.result?.structuredContent?.execution_status, 'EXECUTED');
  assert.equal((await stack.stats()).authorizedSendRequests, baseline + 1);

  const unknownTool = await stack.mcp('tools/call', { name: 'payment_refund', arguments: {} });
  const unknownBody = (await unknownTool.json()) as RpcResponse;
  assert.equal(unknownBody.result?.isError, true);
  assert.equal(unknownBody.result?.structuredContent?.reason_code, 'TOOL_NOT_REGISTERED');

  const events = (await (
    await stack.admin('/v1/admin/audit/events?org_id=org_test&limit=100')
  ).json()) as {
    events: Array<{ event_id: string; details: { transport?: string } }>;
  };
  const mcpEvent = events.events.find(
    (event) => event.event_id === allowedBody.result?.structuredContent?.event_id,
  );
  assert.equal(mcpEvent?.details.transport, 'mcp');

  const verify = await (await stack.admin('/v1/admin/audit/verify?org_id=org_test')).json();
  assert.equal((verify as { ok: boolean }).ok, true);
});

test('MCP requires authentication and rejects malformed JSON-RPC', async () => {
  const unauthorized = await stack.mcp('tools/list', {}, { key: null });
  assert.equal(unauthorized.status, 401);

  const bad = await fetch(`${stack.gateway.url}/v1/mcp`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${stack.key}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({ jsonrpc: '1.0', id: 1, method: 'tools/list' }),
  });
  assert.equal(bad.status, 200);
  const badBody = (await bad.json()) as RpcResponse;
  assert.equal(badBody.error?.code, -32600);

  const unknownMethod = await stack.mcp('policy/simulate', {});
  const unknownBody = (await unknownMethod.json()) as RpcResponse;
  assert.equal(unknownBody.error?.code, -32601);
});
