import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';
import { loadLocalEnv } from '../util/loadEnv.ts';
import {
  McpBridgeConfigurationError,
  StdioMcpBridge,
  type StdioBridgeOptions,
} from './stdioBridge.ts';

/**
 * stdio MCP server entrypoint.
 *
 * MCP hosts start this process and speak newline-delimited JSON-RPC over its
 * stdin/stdout. Every message is forwarded to the gateway's HTTP MCP endpoint.
 * The agent credential is read from the host environment, so it is never part
 * of a tool schema and never visible to the model.
 */

function loadRepoEnv(): void {
  // The host may start the bridge with a different working directory. Load the
  // gateway's .env as a convenience for local development; existing process
  // environment variables still take precedence.
  const path = fileURLToPath(new URL('../../.env', import.meta.url));
  if (existsSync(path)) process.loadEnvFile(path);
}

function log(message: string): void {
  process.stderr.write(`aeg-mcp-stdio: ${message}\n`);
}

function envValue(name: string): string | undefined {
  const value = process.env[name];
  return value === undefined || value.trim() === '' ? undefined : value;
}

async function main(): Promise<void> {
  loadLocalEnv();
  loadRepoEnv();

  const gatewayUrl =
    envValue('AEG_GATEWAY_URL') ??
    `http://127.0.0.1:${envValue('GATEWAY_PORT') ?? '4100'}`;
  const token = envValue('AEG_AGENT_TOKEN') ?? envValue('DEV_AGENT_TOKEN') ?? '';

  const timeoutRaw = envValue('AEG_MCP_TIMEOUT_MS');
  const idempotencyRaw = envValue('AEG_MCP_IDEMPOTENCY_MODE');

  const options: StdioBridgeOptions = {
    gatewayUrl,
    token,
    defaultTaskId: envValue('AEG_DEFAULT_TASK_ID') ?? null,
    defaultPermissionId: envValue('AEG_DEFAULT_PERMISSION_ID') ?? null,
    ...(timeoutRaw === undefined ? {} : { timeoutMs: Number(timeoutRaw) }),
    ...(idempotencyRaw === 'random' || idempotencyRaw === 'deterministic'
      ? { idempotencyMode: idempotencyRaw }
      : {}),
  };

  let bridge: StdioMcpBridge;
  try {
    bridge = new StdioMcpBridge(options);
  } catch (error) {
    if (error instanceof McpBridgeConfigurationError) {
      log(error.message);
      process.exitCode = 2;
      return;
    }
    throw error;
  }

  log(
    `bridge ready -> ${gatewayUrl}/v1/mcp ` +
      `(defaults: ${options.defaultTaskId ? 'task' : 'none'}/${options.defaultPermissionId ? 'permission' : 'none'})`,
  );

  const input = createInterface({ input: process.stdin, crlfDelay: Infinity, terminal: false });

  // Process messages one at a time so responses stay in order and a slow call
  // cannot fan out unbounded concurrent requests to the gateway.
  let chain: Promise<void> = Promise.resolve();
  let closed = false;

  const stop = (): void => {
    if (closed) return;
    closed = true;
    input.close();
  };

  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);

  input.on('line', (line: string) => {
    chain = chain
      .then(async () => {
        const output = await bridge.handleLine(line);
        if (output === null) return;
        if (!process.stdout.write(`${output}\n`)) {
          await new Promise<void>((resolve) => process.stdout.once('drain', resolve));
        }
      })
      .catch((error: unknown) => {
        // The bridge already normalizes failures; this is a last-resort guard
        // so one bad message cannot take the MCP connection down.
        log(`unexpected bridge error: ${String(error)}`);
      });
  });

  await new Promise<void>((resolve) => input.once('close', () => resolve()));
  await chain;
}

main().catch((error: unknown) => {
  log(`fatal: ${String(error)}`);
  process.exitCode = 1;
});
