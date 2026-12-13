import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';

import {
  ToolNotRegisteredError,
  isAuthorized,
  type AuthorizationDecision,
} from '../src/tools/contract.ts';
import { buildToolManifest } from '../src/tools/manifest.ts';
import { SEND_EMAIL_DESCRIPTOR, createGatewayToolManifest } from '../src/tools/sendEmail.ts';
import { EnforcementClient, SdkConfigurationError } from '../src/sdk/client.ts';
import { defineProtectedTool, protectTool } from '../src/sdk/protectedTool.ts';
import { createLangGraphToolNode, type LangGraphEnforcementState } from '../src/sdk/langgraph.ts';
import { startStack, type TestStack } from './fixtures.ts';

interface RpcToolBody {
  result?: {
    tools?: Array<{ name: string; inputSchema?: { required?: string[] } }>;
    structuredContent?: { decision?: string; reason_code?: string; executed?: boolean };
    isError?: boolean;
  };
}

let stack: TestStack;

before(async () => {
  stack = await startStack();
});

after(async () => {
  if (stack) await stack.stop();
});

function argumentsFor(subject: string): Record<string, unknown> {
  return { to: 'sdk@example.com', subject, body: 'Phase 6 SDK test.' };
}

function fakeDecision(overrides: Partial<AuthorizationDecision> = {}): AuthorizationDecision {
  return {
    decision: 'ALLOW',
    authorized: true,
    executed: false,
    execution_status: 'NOT_EXECUTED',
    reason_code: 'AUTHORIZED',
    reason_human: 'Authorized.',
    event_id: 'evt_fake',
    execution_event_id: null,
    operation_id: null,
    permission_id: null,
    idempotent_replay: false,
    retry: { allowed: false, reconcile_required: false, reason: 'NOT_EXECUTED' },
    body: {},
    ...overrides,
  };
}

function fakeClient(decision: AuthorizationDecision): EnforcementClient {
  return { invoke: async () => decision } as unknown as EnforcementClient;
}

async function closedPort(): Promise<number> {
  const server = createServer(() => undefined);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  const port = typeof address === 'object' && address !== null ? address.port : 0;
  await new Promise<void>((resolve, reject) =>
    server.close((error) => (error ? reject(error) : resolve())),
  );
  return port;
}

test('the tool manifest validates descriptors and denies unregistered tools by default', () => {
  const manifest = createGatewayToolManifest();
  assert.equal(manifest.version, '1.0.0');
  assert.equal(manifest.has('send_email'), true);
  assert.equal(manifest.get('send_email')?.action, 'send_email');
  assert.equal(manifest.get('send_email')?.required_scope, 'tools:send_email');

  const metadata = manifest.metadata();
  assert.equal(metadata.tools.length, 1);
  assert.equal(metadata.tools[0]?.name, 'send_email');

  assert.throws(
    () => manifest.assertRegistered('delete_everything'),
    (error: unknown) => error instanceof ToolNotRegisteredError && error.tool === 'delete_everything',
  );

  assert.throws(
    () => buildToolManifest([SEND_EMAIL_DESCRIPTOR, SEND_EMAIL_DESCRIPTOR]),
    /Duplicate tool registration/,
  );
  assert.throws(
    () => buildToolManifest([{ ...SEND_EMAIL_DESCRIPTOR, name: 'Bad Tool' }]),
    /Invalid tool name/,
  );
  assert.throws(
    () => buildToolManifest([{ ...SEND_EMAIL_DESCRIPTOR, version: 'v1' }]),
    /expected MAJOR.MINOR.PATCH/,
  );

  // The manifest does not create a second, weaker validator.
  const descriptor = manifest.assertRegistered('send_email');
  assert.throws(
    () =>
      descriptor.validate({
        task_id: 'task_send',
        permission_id: randomUUID(),
        arguments: { ...argumentsFor('unknown field'), extra: 'nope' },
      }),
    /Unknown field/,
  );
});

test('the SDK refuses a plaintext non-loopback base URL', () => {
  assert.throws(
    () => new EnforcementClient({ baseUrl: 'http://gateway.example.com', token: 't' }),
    SdkConfigurationError,
  );
  assert.throws(
    () => new EnforcementClient({ baseUrl: 'not a url', token: 't' }),
    SdkConfigurationError,
  );
  assert.throws(
    () => new EnforcementClient({ baseUrl: 'http://127.0.0.1:4100', token: '' }),
    SdkConfigurationError,
  );

  assert.doesNotThrow(
    () => new EnforcementClient({ baseUrl: 'http://127.0.0.1:4100', token: 't' }),
  );
  assert.doesNotThrow(
    () => new EnforcementClient({ baseUrl: 'https://gateway.example.com', token: 't' }),
  );
});

test('the SDK fails closed when the gateway is unreachable', async () => {
  const port = await closedPort();
  const client = new EnforcementClient({
    baseUrl: `http://127.0.0.1:${port}`,
    token: 'unused',
    timeoutMs: 2_000,
  });

  const decision = await client.invoke({
    tool: 'send_email',
    task_id: 'task_send',
    permission_id: randomUUID(),
    arguments: argumentsFor('unreachable'),
  });

  assert.equal(decision.decision, 'BLOCK');
  assert.equal(decision.authorized, false);
  assert.equal(decision.executed, false);
  assert.equal(isAuthorized(decision), false);
  assert.ok(
    decision.reason_code === 'GATEWAY_UNREACHABLE' || decision.reason_code === 'GATEWAY_TIMEOUT',
    `unexpected reason ${decision.reason_code}`,
  );
});

test('the SDK never upgrades an inconsistent or error-status ALLOW response', async () => {
  async function invokeAgainst(
    status: number,
    body: Record<string, unknown>,
  ): Promise<AuthorizationDecision> {
    const server = createServer((_req, res) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const address = server.address();
    assert.ok(address && typeof address === 'object');

    try {
      const client = new EnforcementClient({
        baseUrl: `http://127.0.0.1:${address.port}`,
        token: 'unused',
      });
      return await client.invoke({
        tool: 'send_email',
        task_id: 'task_send',
        permission_id: randomUUID(),
        arguments: argumentsFor(`fake response ${status}`),
      });
    } finally {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      });
    }
  }

  const inconsistent = await invokeAgainst(200, {
    decision: 'ALLOW',
    authorized: false,
    executed: true,
    execution_status: 'EXECUTED',
    reason_code: 'LOOKS_ALLOWED',
    reason_human: 'Inconsistent on purpose.',
  });
  assert.equal(inconsistent.decision, 'BLOCK');
  assert.equal(inconsistent.authorized, false);
  assert.equal(inconsistent.executed, false);
  assert.equal(inconsistent.reason_code, 'GATEWAY_RESPONSE_INVALID');

  // Even a well-formed ALLOW cannot be trusted on an error status.
  const errorStatus = await invokeAgainst(500, {
    decision: 'ALLOW',
    authorized: true,
    executed: false,
    execution_status: 'NOT_EXECUTED',
    reason_code: 'LOOKS_ALLOWED',
    reason_human: 'Error status on purpose.',
  });
  assert.equal(errorStatus.decision, 'BLOCK');
  assert.equal(errorStatus.authorized, false);
  assert.equal(errorStatus.executed, false);
  assert.equal(errorStatus.reason_code, 'GATEWAY_RESPONSE_INVALID');
});

test('SDK invoke executes an allowed tool once and reports a replay without re-executing', async () => {
  const client = new EnforcementClient({ baseUrl: stack.gateway.url, token: stack.key, timeoutMs: 10_000 });
  const baseline = (await stack.stats()).authorizedSendRequests;
  const key = 'idem_phase6_sdk_allow_001';

  const first = await client.invoke({
    tool: 'send_email',
    task_id: 'task_send',
    permission_id: stack.permissionIds.send,
    arguments: argumentsFor('SDK allowed'),
    idempotency_key: key,
  });
  assert.equal(first.decision, 'ALLOW');
  assert.equal(first.authorized, true);
  assert.equal(first.executed, true);
  assert.equal(first.execution_status, 'EXECUTED');
  assert.equal(isAuthorized(first), true);
  assert.equal((await stack.stats()).authorizedSendRequests, baseline + 1);

  const second = await client.invoke({
    tool: 'send_email',
    task_id: 'task_send',
    permission_id: stack.permissionIds.send,
    arguments: argumentsFor('SDK allowed'),
    idempotency_key: key,
  });
  assert.equal(second.decision, 'ALLOW');
  assert.equal(second.idempotent_replay, true);
  assert.equal((await stack.stats()).authorizedSendRequests, baseline + 1);
});

test('SDK invoke denies a blocked permission and an unregistered tool without executing', async () => {
  const client = new EnforcementClient({ baseUrl: stack.gateway.url, token: stack.key, timeoutMs: 10_000 });
  const baseline = (await stack.stats()).authorizedSendRequests;

  const blocked = await client.invoke({
    tool: 'send_email',
    task_id: 'task_draft',
    permission_id: stack.permissionIds.draft,
    arguments: argumentsFor('SDK draft'),
    idempotency_key: 'idem_phase6_sdk_block_001',
  });
  assert.equal(blocked.decision, 'BLOCK');
  assert.equal(blocked.authorized, false);
  assert.equal(blocked.executed, false);
  assert.equal(blocked.reason_code, 'TASK_DRAFT_ONLY');
  assert.equal((await stack.stats()).authorizedSendRequests, baseline);

  const unregistered = await client.invoke({
    tool: 'delete_everything',
    task_id: 'task_send',
    permission_id: stack.permissionIds.send,
    arguments: argumentsFor('SDK unknown tool'),
    idempotency_key: 'idem_phase6_sdk_unknown_001',
  });
  assert.equal(unregistered.decision, 'BLOCK');
  assert.equal(unregistered.reason_code, 'TOOL_NOT_REGISTERED');
  assert.equal((await stack.stats()).authorizedSendRequests, baseline);
});

test('never runs the local executor after BLOCK or a gateway-executed ALLOW', async () => {
  const client = new EnforcementClient({ baseUrl: stack.gateway.url, token: stack.key, timeoutMs: 10_000 });
  let localCalls = 0;
  const tool = protectTool({
    client,
    tool: 'send_email',
    localExecute: () => {
      localCalls++;
      return 'local-effect';
    },
  });

  const allowed = await tool.invoke({
    task_id: 'task_send',
    permission_id: stack.permissionIds.send,
    arguments: argumentsFor('wrapper allowed'),
    idempotency_key: 'idem_phase6_wrapper_001',
  });
  assert.equal(allowed.decision.decision, 'ALLOW');
  assert.equal(allowed.executed, true);
  assert.equal(allowed.decision.executed, true, 'the gateway performed the effect');
  assert.equal(localCalls, 0, 'a gateway-executed tool must not run twice');

  const blocked = await tool.invoke({
    task_id: 'task_draft',
    permission_id: stack.permissionIds.draft,
    arguments: argumentsFor('wrapper blocked'),
    idempotency_key: 'idem_phase6_wrapper_002',
  });
  assert.equal(blocked.decision.decision, 'BLOCK');
  assert.equal(blocked.executed, false);
  assert.equal(localCalls, 0);
});

test('an authorize-only ALLOW runs the local executor; FAILED and UNKNOWN never do', async () => {
  let calls = 0;
  const executor = () => {
    calls++;
    return 'executed-locally';
  };

  const authorizeOnly = defineProtectedTool({
    client: fakeClient(fakeDecision()),
    tool: 'send_email',
    localExecute: executor,
  });
  const allowed = await authorizeOnly.invoke({
    task_id: 'task_send',
    permission_id: randomUUID(),
    arguments: argumentsFor('authorize only'),
  });
  assert.equal(allowed.executed, true);
  assert.equal(allowed.result, 'executed-locally');
  assert.equal(calls, 1);

  for (const status of ['FAILED', 'UNKNOWN', 'PENDING'] as const) {
    const tool = defineProtectedTool({
      client: fakeClient(fakeDecision({ executed: false, execution_status: status })),
      tool: 'send_email',
      localExecute: executor,
    });
    const outcome = await tool.invoke({
      task_id: 'task_send',
      permission_id: randomUUID(),
      arguments: argumentsFor(`no local execute ${status}`),
    });
    assert.equal(outcome.executed, false);
  }
  assert.equal(calls, 1, 'FAILED/UNKNOWN/PENDING must never trigger a local effect');
});

test('LangGraph-shaped node uses the same decision contract', async () => {
  const client = new EnforcementClient({ baseUrl: stack.gateway.url, token: stack.key, timeoutMs: 10_000 });
  const node = createLangGraphToolNode({
    client,
    tool: 'send_email',
    taskId: (state) => state.task_id as string,
    permissionId: (state) => state.permission_id as string,
    arguments: (state) => state.arguments as Record<string, unknown>,
    idempotencyKey: (state) => state.idempotency_key as string,
  });

  const allowed = await node({
    task_id: 'task_send',
    permission_id: stack.permissionIds.send,
    arguments: argumentsFor('LangGraph allowed'),
    idempotency_key: 'idem_phase6_langgraph_001',
  });
  const allowedState = allowed.enforcement as LangGraphEnforcementState;
  assert.equal(allowedState.decision, 'ALLOW');
  assert.equal(allowedState.authorized, true);
  assert.equal(allowedState.executed, true);
  assert.equal(allowedState.executed_by, 'gateway');
  assert.equal(allowedState.blocked, false);

  const blocked = await node({
    task_id: 'task_draft',
    permission_id: stack.permissionIds.draft,
    arguments: argumentsFor('LangGraph blocked'),
    idempotency_key: 'idem_phase6_langgraph_002',
  });
  const blockedState = blocked.enforcement as LangGraphEnforcementState;
  assert.equal(blockedState.decision, 'BLOCK');
  assert.equal(blockedState.executed, false);
  assert.equal(blockedState.executed_by, 'none');
  assert.equal(blockedState.blocked, true);
});

test('HTTP and MCP adapters produce the same decision for the same manifest entry', async () => {
  const draftRequest = {
    task_id: 'task_draft',
    permission_id: stack.permissionIds.draft,
    arguments: argumentsFor('adapter equivalence'),
  };

  const http = await stack.call('send_email', draftRequest, { idempotencyKey: 'idem_phase6_equiv_http' });
  assert.equal(http.status, 403);
  const httpBody = (await http.json()) as { decision: string; reason_code: string; executed: boolean };

  const mcp = await stack.mcp('tools/call', {
    name: 'send_email',
    arguments: {
      task_id: 'task_draft',
      permission_id: stack.permissionIds.draft,
      ...argumentsFor('adapter equivalence'),
    },
  }, { idempotencyKey: 'idem_phase6_equiv_mcp' });
  assert.equal(mcp.status, 200);
  const mcpBody = (await mcp.json()) as RpcToolBody;
  assert.equal(httpBody.decision, 'BLOCK');
  assert.equal(httpBody.reason_code, mcpBody.result?.structuredContent?.reason_code);
  assert.equal(httpBody.executed, mcpBody.result?.structuredContent?.executed);

  const httpUnknown = await stack.call('delete_everything', draftRequest, {
    idempotencyKey: 'idem_phase6_equiv_http_unknown',
  });
  const httpUnknownBody = (await httpUnknown.json()) as { reason_code: string };
  const mcpUnknown = await stack.mcp('tools/call', {
    name: 'delete_everything',
    arguments: { task_id: 'task_send', permission_id: stack.permissionIds.send, ...argumentsFor('unknown') },
  }, { idempotencyKey: 'idem_phase6_equiv_mcp_unknown' });
  const mcpUnknownBody = (await mcpUnknown.json()) as RpcToolBody;
  assert.equal(httpUnknownBody.reason_code, 'TOOL_NOT_REGISTERED');
  assert.equal(mcpUnknownBody.result?.structuredContent?.reason_code, 'TOOL_NOT_REGISTERED');

  const list = await stack.mcp('tools/list', {});
  const listBody = (await list.json()) as RpcToolBody;
  assert.equal(listBody.result?.tools?.[0]?.name, 'send_email');
  assert.ok(listBody.result?.tools?.[0]?.inputSchema?.required?.includes('task_id'));
  assert.ok(listBody.result?.tools?.[0]?.inputSchema?.required?.includes('permission_id'));
});
