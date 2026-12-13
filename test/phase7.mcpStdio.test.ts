import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';

import {
  McpBridgeConfigurationError,
  StdioMcpBridge,
  deterministicIdempotencyKey,
  type StdioBridgeOptions,
} from '../src/mcp/stdioBridge.ts';
import {
  buildOpenCodeServerEntry,
  claudeDesktopConfigPath,
  mergeMcpServersConfig,
  mergeOpenCodeConfig,
  type BridgeServerSpec,
} from '../src/mcp/config.ts';
import { startStack, type TestStack } from './fixtures.ts';

interface CapturedCall {
  url: string;
  headers: Record<string, string>;
  body: Record<string, unknown>;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function capture(): { calls: CapturedCall[]; fetchImpl: typeof fetch } {
  const calls: CapturedCall[] = [];
  const fetchImpl: typeof fetch = async (input, init) => {
    const headers = (init?.headers ?? {}) as Record<string, string>;
    const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
    calls.push({ url: String(input), headers, body });
    return jsonResponse({
      jsonrpc: '2.0',
      id: body.id ?? null,
      result: { ok: true },
    });
  };
  return { calls, fetchImpl };
}

function bridgeWith(overrides: Partial<StdioBridgeOptions>): StdioMcpBridge {
  return new StdioMcpBridge({
    gatewayUrl: 'http://127.0.0.1:4100',
    token: 'test-agent-token',
    ...overrides,
  });
}

function parseFrame(output: string | null): Record<string, unknown> {
  assert.ok(output !== null, 'expected a response frame');
  return JSON.parse(output) as Record<string, unknown>;
}

test('the stdio bridge forwards initialize with the agent credential and never echoes it', async () => {
  const { calls, fetchImpl } = capture();
  const bridge = bridgeWith({ fetch: fetchImpl });

  const output = await bridge.handleLine(
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
  );
  const frame = parseFrame(output);

  assert.deepEqual(frame.result, { ok: true });
  assert.equal(frame.id, 1);
  assert.equal(calls.length, 1);
  assert.equal(calls[0]?.url, 'http://127.0.0.1:4100/v1/mcp');
  assert.equal(calls[0]?.headers.authorization, 'Bearer test-agent-token');
  assert.match(calls[0]?.headers['idempotency-key'] ?? '', /^mcp_[A-Za-z0-9]+$/);
  assert.equal(output?.includes('test-agent-token'), false);
});

test('the bridge injects server-side defaults and replays identical calls idempotently', async () => {
  const { calls, fetchImpl } = capture();
  const bridge = bridgeWith({
    fetch: fetchImpl,
    defaultTaskId: 'task_send',
    defaultPermissionId: '11111111-1111-4111-8111-111111111111',
  });

  const request = {
    jsonrpc: '2.0',
    id: 'call-1',
    method: 'tools/call',
    params: {
      name: 'send_email',
      arguments: { to: 'user@example.com', subject: 'Hello', body: 'Body' },
    },
  };
  await bridge.handleLine(JSON.stringify(request));
  await bridge.handleLine(JSON.stringify({ ...request, id: 'call-2' }));

  assert.equal(calls.length, 2);
  const first = calls[0]?.body as {
    params: { arguments: Record<string, unknown> };
  };
  const second = calls[1]?.body as {
    params: { arguments: Record<string, unknown> };
  };
  assert.equal(first.params.arguments.task_id, 'task_send');
  assert.equal(first.params.arguments.permission_id, '11111111-1111-4111-8111-111111111111');
  assert.equal(
    calls[0]?.headers['idempotency-key'],
    calls[1]?.headers['idempotency-key'],
    'a retried MCP call must reuse the key',
  );

  const changed = {
    ...request,
    id: 'call-3',
    params: { ...request.params, arguments: { ...request.params.arguments, subject: 'Different' } },
  };
  await bridge.handleLine(JSON.stringify(changed));
  assert.notEqual(calls[2]?.headers['idempotency-key'], calls[0]?.headers['idempotency-key']);
  assert.equal(second.params.arguments.task_id, 'task_send');
});

test('an explicit task_id or permission_id is not overwritten by a default', async () => {
  const { calls, fetchImpl } = capture();
  const bridge = bridgeWith({
    fetch: fetchImpl,
    defaultTaskId: 'task_default',
    defaultPermissionId: '11111111-1111-4111-8111-111111111111',
  });

  await bridge.handleLine(
    JSON.stringify({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'send_email',
        arguments: {
          task_id: 'task_explicit',
          permission_id: '22222222-2222-4222-8222-222222222222',
          to: 'user@example.com',
          subject: 'Hello',
          body: 'Body',
        },
      },
    }),
  );

  const body = calls[0]?.body as { params: { arguments: Record<string, unknown> } };
  assert.equal(body.params.arguments.task_id, 'task_explicit');
  assert.equal(body.params.arguments.permission_id, '22222222-2222-4222-8222-222222222222');
});

test('an unreachable gateway fails closed for tools/call and errors for other methods', async () => {
  const bridge = bridgeWith({
    fetch: async () => {
      throw new TypeError('fetch failed');
    },
  });

  const call = parseFrame(
    await bridge.handleLine(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'send_email',
          arguments: {
            task_id: 'task_send',
            permission_id: '11111111-1111-4111-8111-111111111111',
            to: 'user@example.com',
            subject: 'Hello',
            body: 'Body',
          },
        },
      }),
    ),
  );
  const result = call.result as {
    isError: boolean;
    structuredContent: { decision: string; reason_code: string; executed: boolean };
  };
  assert.equal(result.isError, true);
  assert.equal(result.structuredContent.decision, 'BLOCK');
  assert.equal(result.structuredContent.executed, false);
  assert.equal(result.structuredContent.reason_code, 'GATEWAY_UNREACHABLE');

  const list = parseFrame(
    await bridge.handleLine(JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/list' })),
  );
  assert.equal((list.error as { code: number }).code, -32001);
  assert.equal(JSON.stringify(call).includes('test-agent-token'), false);
});

test('non-2xx decisions and malformed responses are relayed as fail-closed tool errors', async () => {
  const unauthorized = bridgeWith({
    fetch: async () =>
      jsonResponse(
        {
          decision: 'BLOCK',
          authorized: false,
          executed: false,
          execution_status: 'NOT_EXECUTED',
          reason_code: 'UNAUTHENTICATED',
          reason_human: 'Missing or invalid agent credential.',
        },
        401,
      ),
  });
  const denied = parseFrame(
    await unauthorized.handleLine(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: { name: 'send_email', arguments: { task_id: 't', permission_id: 'p' } },
      }),
    ),
  );
  const deniedResult = denied.result as {
    isError: boolean;
    structuredContent: { reason_code: string };
  };
  assert.equal(deniedResult.isError, true);
  assert.equal(deniedResult.structuredContent.reason_code, 'UNAUTHENTICATED');

  const html = bridgeWith({
    fetch: async () => new Response('<html>proxy error</html>', { status: 200 }),
  });
  const invalid = parseFrame(
    await html.handleLine(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 6,
        method: 'tools/call',
        params: { name: 'send_email', arguments: { task_id: 't', permission_id: 'p' } },
      }),
    ),
  );
  const invalidResult = invalid.result as {
    isError: boolean;
    structuredContent: { reason_code: string };
  };
  assert.equal(invalidResult.isError, true);
  assert.equal(invalidResult.structuredContent.reason_code, 'GATEWAY_RESPONSE_INVALID');

  const mismatchedId = bridgeWith({
    fetch: async () => jsonResponse({ jsonrpc: '2.0', id: 'someone-else', result: { ok: true } }),
  });
  const mismatch = parseFrame(
    await mismatchedId.handleLine(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 7,
        method: 'tools/call',
        params: { name: 'send_email', arguments: { task_id: 't', permission_id: 'p' } },
      }),
    ),
  );
  const mismatchResult = mismatch.result as {
    isError: boolean;
    structuredContent: { reason_code: string };
  };
  assert.equal(mismatchResult.isError, true);
  assert.equal(mismatchResult.structuredContent.reason_code, 'GATEWAY_RESPONSE_INVALID');
});

test('notifications are forwarded but produce no stdout frame', async () => {
  const calls: CapturedCall[] = [];
  const bridge = bridgeWith({
    fetch: async (_input, init) => {
      const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      calls.push({ url: '', headers: {}, body });
      return new Response(null, { status: 202 });
    },
  });

  const output = await bridge.handleLine(
    JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
  );
  assert.equal(output, null);
  assert.equal(calls.length, 1);
  assert.equal(calls[0]?.body.method, 'notifications/initialized');
});

test('malformed input, batches and oversized lines are rejected locally', async () => {
  const { calls, fetchImpl } = capture();
  const bridge = bridgeWith({ fetch: fetchImpl, maxLineBytes: 128 });

  const parseError = parseFrame(await bridge.handleLine('{not json'));
  assert.equal((parseError.error as { code: number }).code, -32700);

  const batch = parseFrame(await bridge.handleLine(JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'ping' }])));
  assert.equal((batch.error as { code: number }).code, -32600);

  const oversized = parseFrame(
    await bridge.handleLine(
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { padding: 'x'.repeat(200) } }),
    ),
  );
  assert.equal((oversized.error as { code: number }).code, -32600);

  assert.equal(calls.length, 0, 'rejected frames must never reach the gateway');
});

test('the bridge refuses plaintext non-loopback URLs and missing credentials', () => {
  assert.throws(
    () => new StdioMcpBridge({ gatewayUrl: 'http://gateway.example.com', token: 't' }),
    McpBridgeConfigurationError,
  );
  assert.throws(
    () => new StdioMcpBridge({ gatewayUrl: 'not a url', token: 't' }),
    McpBridgeConfigurationError,
  );
  assert.throws(
    () => new StdioMcpBridge({ gatewayUrl: 'http://127.0.0.1:4100', token: '' }),
    McpBridgeConfigurationError,
  );
  assert.doesNotThrow(
    () => new StdioMcpBridge({ gatewayUrl: 'http://127.0.0.1:4100', token: 't' }),
  );
  assert.doesNotThrow(
    () => new StdioMcpBridge({ gatewayUrl: 'https://gateway.example.com', token: 't' }),
  );
});

test('generated host config preserves unrelated settings and is shaped per client', () => {
  const spec: BridgeServerSpec = {
    gatewayUrl: 'http://127.0.0.1:4100',
    token: 'dev-token',
    bridgePath: 'C:\\gateway\\src\\mcp\\stdio.ts',
    nodePath: 'C:\\Program Files\\nodejs\\node.exe',
    defaultTaskId: 'task_demo',
    defaultPermissionId: '11111111-1111-4111-8111-111111111111',
  };

  const claude = mergeMcpServersConfig(
    { mcpServers: { other: { command: 'other' } }, theme: 'dark' },
    'ai-enforcement-gateway',
    { command: spec.nodePath as string, args: [spec.bridgePath], env: {} },
  );
  assert.deepEqual(claude.theme, 'dark');
  assert.deepEqual((claude.mcpServers as Record<string, unknown>).other, { command: 'other' });

  const openCode = mergeOpenCodeConfig(
    { model: 'example/model', mcp: { servers: { other: { type: 'local', command: ['x'] } } } },
    'ai-enforcement-gateway',
    buildOpenCodeServerEntry(spec),
  );
  assert.equal(openCode.model, 'example/model');
  const servers = (openCode.mcp as { servers: Record<string, Record<string, unknown>> }).servers;
  assert.deepEqual(servers.other, { type: 'local', command: ['x'] });
  assert.equal(servers['ai-enforcement-gateway']?.protocol, 'legacy');
  assert.equal(servers['ai-enforcement-gateway']?.codemode, false);
  const environment = servers['ai-enforcement-gateway']?.environment as Record<string, string>;
  assert.equal(environment.AEG_AGENT_TOKEN, 'dev-token');
  assert.equal(environment.AEG_DEFAULT_TASK_ID, 'task_demo');

  assert.throws(() => mergeMcpServersConfig([], 'name', { command: 'x', args: [], env: {} }), /not a JSON object/);
  assert.throws(() => mergeOpenCodeConfig({ mcp: [] }, 'name', buildOpenCodeServerEntry(spec)), /not a JSON object/);
});

test('the Claude Desktop config path follows the platform convention', () => {
  const win = claudeDesktopConfigPath(
    'win32',
    { APPDATA: 'C:\\Users\\test\\AppData\\Roaming' },
    'C:\\Users\\test',
  );
  assert.equal(win, join('C:\\Users\\test\\AppData\\Roaming', 'Claude', 'claude_desktop_config.json'));

  const mac = claudeDesktopConfigPath('darwin', {}, '/Users/test');
  assert.equal(mac, join('/Users/test', 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'));

  const linux = claudeDesktopConfigPath('linux', { XDG_CONFIG_HOME: '/home/test/.config' }, '/home/test');
  assert.equal(linux, join('/home/test/.config', 'Claude', 'claude_desktop_config.json'));
});

test('deterministic keys are content-addressed, ignore key order and ignore the request id', () => {
  const base = {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name: 'send_email', arguments: { task_id: 't', permission_id: 'p', body: 'b', subject: 's' } },
  };
  const a = deterministicIdempotencyKey(base);
  const b = deterministicIdempotencyKey({
    params: { arguments: { subject: 's', body: 'b', permission_id: 'p', task_id: 't' }, name: 'send_email' },
    method: 'tools/call',
    id: 1,
    jsonrpc: '2.0',
  });
  const retriedWithNewId = deterministicIdempotencyKey({ ...base, id: 99 });
  assert.equal(a, b);
  assert.equal(a, retriedWithNewId, 'a client retry with a new JSON-RPC id must replay');
  assert.match(a, /^mcp_[0-9a-f]{48}$/);
});

let stack: TestStack;

before(async () => {
  stack = await startStack();
});

after(async () => {
  if (stack) await stack.stop();
});

test('end to end: the stdio bridge executes an allowed send and blocks a draft-only send', async () => {
  const baseline = (await stack.stats()).authorizedSendRequests;
  const bridge = new StdioMcpBridge({
    gatewayUrl: stack.gateway.url,
    token: stack.key,
    defaultTaskId: 'task_send',
    defaultPermissionId: stack.permissionIds.send,
    timeoutMs: 15_000,
  });

  const initialize = parseFrame(
    await bridge.handleLine(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} })),
  );
  assert.equal((initialize.result as { serverInfo: { name: string } }).serverInfo.name, 'ai-enforcement-gateway');

  const list = parseFrame(
    await bridge.handleLine(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })),
  );
  const tools = (list.result as { tools: Array<{ name: string; inputSchema: { required: string[] } }> }).tools;
  assert.equal(tools[0]?.name, 'send_email');
  assert.ok(tools[0]?.inputSchema.required.includes('task_id'));
  assert.ok(tools[0]?.inputSchema.required.includes('permission_id'));

  const callRequest = {
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: {
      name: 'send_email',
      arguments: { to: 'mcp@example.com', subject: 'Through MCP', body: 'Hello from the bridge.' },
    },
  };
  const allowed = parseFrame(await bridge.handleLine(JSON.stringify(callRequest)));
  const allowedResult = allowed.result as {
    isError: boolean;
    structuredContent: { decision: string; executed: boolean; idempotent_replay?: boolean };
  };
  assert.equal(allowedResult.isError, false);
  assert.equal(allowedResult.structuredContent.decision, 'ALLOW');
  assert.equal(allowedResult.structuredContent.executed, true);
  assert.equal((await stack.stats()).authorizedSendRequests, baseline + 1);

  const replay = parseFrame(await bridge.handleLine(JSON.stringify({ ...callRequest, id: 4 })));
  const replayResult = replay.result as {
    structuredContent: { idempotent_replay?: boolean };
  };
  assert.equal(replayResult.structuredContent.idempotent_replay, true);
  assert.equal((await stack.stats()).authorizedSendRequests, baseline + 1);

  const draftBridge = new StdioMcpBridge({
    gatewayUrl: stack.gateway.url,
    token: stack.key,
    defaultTaskId: 'task_draft',
    defaultPermissionId: stack.permissionIds.draft,
    timeoutMs: 15_000,
  });
  const blocked = parseFrame(
    await draftBridge.handleLine(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'send_email',
          arguments: { to: 'mcp@example.com', subject: 'Draft only', body: 'Must not send.' },
        },
      }),
    ),
  );
  const blockedResult = blocked.result as {
    isError: boolean;
    structuredContent: { decision: string; reason_code: string; executed: boolean };
  };
  assert.equal(blockedResult.isError, true);
  assert.equal(blockedResult.structuredContent.decision, 'BLOCK');
  assert.equal(blockedResult.structuredContent.reason_code, 'TASK_DRAFT_ONLY');
  assert.equal(blockedResult.structuredContent.executed, false);
  assert.equal((await stack.stats()).authorizedSendRequests, baseline + 1);
});
