import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { loadLocalEnv } from '../src/util/loadEnv.ts';
import { StdioMcpBridge } from '../src/mcp/stdioBridge.ts';

/**
 * Setup check for the stdio MCP bridge.
 *
 * Runs the same messages an MCP host would send (initialize, tools/list,
 * tools/call) and prints the gateway decision. It performs a real send through
 * the gateway when the permission allows it, so point it at the mock downstream
 * unless you intend to send real email.
 */

loadLocalEnv();

const args = process.argv.slice(2);

function arg(name: string, fallback?: string): string {
  const index = args.indexOf(`--${name}`);
  if (index >= 0 && args[index + 1] !== undefined) return args[index + 1] as string;
  if (fallback !== undefined) return fallback;
  throw new Error(`Missing required argument --${name}`);
}

interface Defaults {
  gateway_url?: string;
  task_id?: string;
  permission_id?: string;
}

async function main(): Promise<void> {
  const token = process.env.AEG_AGENT_TOKEN ?? process.env.DEV_AGENT_TOKEN;
  if (token === undefined || token.trim() === '') {
    throw new Error('No agent token. Run `npm run identity:init` first.');
  }

  const defaultsPath = resolve('.data/mcp/defaults.json');
  const defaults: Defaults = existsSync(defaultsPath)
    ? (JSON.parse(await readFile(defaultsPath, 'utf8')) as Defaults)
    : {};
  const taskId = arg('task-id', defaults.task_id);
  const permissionId = arg('permission-id', defaults.permission_id);

  if (taskId === undefined || permissionId === undefined) {
    throw new Error('No task/permission defaults. Run `npm run mcp:grant` while the gateway is running.');
  }

  const gatewayUrl =
    arg('url', process.env.AEG_GATEWAY_URL ?? defaults.gateway_url ?? 'http://127.0.0.1:4100');
  const bridge = new StdioMcpBridge({
    gatewayUrl,
    token,
    defaultTaskId: taskId,
    defaultPermissionId: permissionId,
    timeoutMs: 15_000,
  });

  async function roundTrip(id: string, method: string, params?: unknown): Promise<Record<string, unknown>> {
    const output = await bridge.handleLine(
      JSON.stringify({ jsonrpc: '2.0', id, method, ...(params === undefined ? {} : { params }) }),
    );
    if (output === null) throw new Error(`${method} returned no response.`);
    return JSON.parse(output) as Record<string, unknown>;
  }

  const initialize = await roundTrip('smoke-1', 'initialize', {});
  const serverInfo = (initialize.result as { serverInfo?: { name?: string; version?: string } } | undefined)
    ?.serverInfo;
  console.log(`initialize   -> ${serverInfo?.name ?? 'unknown'} ${serverInfo?.version ?? ''}`.trim());

  const list = await roundTrip('smoke-2', 'tools/list');
  const tools = (list.result as { tools?: Array<{ name: string }> } | undefined)?.tools ?? [];
  console.log(`tools/list   -> ${tools.map((tool) => tool.name).join(', ') || '(none)'}`);

  const call = await roundTrip('smoke-3', 'tools/call', {
    name: arg('tool', 'send_email'),
    arguments: {
      to: arg('to', 'smoke@example.com'),
      subject: arg('subject', 'Gateway MCP setup check'),
      body: arg('body', 'This message verifies the stdio MCP bridge.'),
    },
  });
  const result = call.result as
    | {
        isError?: boolean;
        structuredContent?: {
          decision?: string;
          executed?: boolean;
          execution_status?: string;
          reason_code?: string;
          reason_human?: string;
          idempotent_replay?: boolean;
        };
      }
    | undefined;
  const decision = result?.structuredContent;

  const decisionSummary =
    `${decision?.decision ?? 'INVALID'} ${decision?.execution_status ?? ''}`.trim() +
    (decision?.reason_code && decision.reason_code !== decision.execution_status
      ? ` [${decision.reason_code}]`
      : '') +
    (decision?.idempotent_replay === true ? ' (replay)' : '');
  console.log(`tools/call   -> ${decisionSummary}`);
  if (decision?.reason_human) console.log(`reason       -> ${decision.reason_human}`);

  if (decision?.decision !== 'ALLOW' || decision.executed !== true) {
    throw new Error(
      `The bridge did not execute the call (decision=${decision?.decision ?? 'none'}, ` +
        `reason=${decision?.reason_code ?? 'none'}).`,
    );
  }
  console.log('OK: the MCP bridge reached the gateway and the gateway executed the call.');
}

main().catch((error: unknown) => {
  console.error(`ERROR: ${(error as Error).message}`);
  process.exitCode = 1;
});
