import { randomUUID } from 'node:crypto';
import { sha256Hex } from '../util/hash.ts';
import { checkBaseUrl } from '../util/url.ts';
import { isRecord } from '../tools/contract.ts';

/**
 * JSON-RPC over stdio bridge for MCP hosts (Claude Desktop, Cursor, OpenCode,
 * and any other client that speaks the MCP stdio transport).
 *
 * The bridge is deliberately dumb: it forwards each JSON-RPC message to the
 * gateway's HTTP MCP endpoint and relays the gateway's response. It contains no
 * policy, no local executor and no allow fallback. If the gateway cannot be
 * reached, a `tools/call` returns an `isError` result whose structured content
 * is the same fail-closed BLOCK shape the SDK uses.
 */

export interface StdioBridgeOptions {
  /** Gateway base URL. Must be HTTPS unless it targets loopback. */
  gatewayUrl: string;
  /** Agent credential. Read from the MCP host environment, never the model. */
  token: string;
  /** Optional server-side defaults injected when the model omits them. */
  defaultTaskId?: string | null;
  defaultPermissionId?: string | null;
  timeoutMs?: number;
  maxLineBytes?: number;
  /**
   * `deterministic` (default) derives the Idempotency-Key from the call
   * content, so a retried MCP call replays instead of sending twice.
   * `random` gives every call a fresh key, allowing intentional repeats.
   */
  idempotencyMode?: 'deterministic' | 'random';
  /** Injectable for tests; defaults to global fetch. */
  fetch?: typeof fetch;
}

type RpcId = string | number | null;

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_LINE_BYTES = 1_048_576;

export class McpBridgeConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'McpBridgeConfigurationError';
  }
}

export class StdioMcpBridge {
  private readonly endpoint: URL;
  private readonly token: string;
  private readonly defaultTaskId: string | null;
  private readonly defaultPermissionId: string | null;
  private readonly timeoutMs: number;
  private readonly maxLineBytes: number;
  private readonly idempotencyMode: 'deterministic' | 'random';
  private readonly fetchImpl: typeof fetch;

  constructor(options: StdioBridgeOptions) {
    const check = checkBaseUrl(options.gatewayUrl);
    if (!check.ok) {
      throw new McpBridgeConfigurationError(
        `AEG_GATEWAY_URL ${check.reason}. Point it at the gateway, for example http://127.0.0.1:4100.`,
      );
    }
    if (typeof options.token !== 'string' || options.token.trim() === '') {
      throw new McpBridgeConfigurationError(
        'AEG_AGENT_TOKEN is required. Run `npm run identity:init` to create a development credential.',
      );
    }
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new McpBridgeConfigurationError('timeoutMs must be a positive number.');
    }
    const maxLineBytes = options.maxLineBytes ?? DEFAULT_MAX_LINE_BYTES;
    if (!Number.isInteger(maxLineBytes) || maxLineBytes <= 0) {
      throw new McpBridgeConfigurationError('maxLineBytes must be a positive integer.');
    }
    this.endpoint = new URL('/v1/mcp', check.url);
    this.token = options.token;
    this.defaultTaskId = nonEmpty(options.defaultTaskId);
    this.defaultPermissionId = nonEmpty(options.defaultPermissionId);
    this.timeoutMs = timeoutMs;
    this.maxLineBytes = maxLineBytes;
    this.idempotencyMode = options.idempotencyMode ?? 'deterministic';
    this.fetchImpl = options.fetch ?? fetch;
  }

  /**
   * Handles one newline-delimited JSON-RPC message. Always returns a frame to
   * write to stdout, or null for a notification / empty line. Never throws.
   */
  async handleLine(line: string): Promise<string | null> {
    if (line.trim() === '') return null;
    if (Buffer.byteLength(line, 'utf8') > this.maxLineBytes) {
      return frame(rpcError(null, -32600, `Request exceeds ${this.maxLineBytes} bytes.`));
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      return frame(rpcError(null, -32700, 'Parse error: stdin is not valid JSON.'));
    }

    try {
      const response = await this.handleMessage(parsed);
      return response === null ? null : frame(response);
    } catch {
      // No detail is logged or returned: it could contain credential material
      // from the environment. Fail closed.
      return frame(
        rpcError(rpcIdOf(parsed), -32603, 'Internal bridge error; the request was not forwarded.'),
      );
    }
  }

  private async handleMessage(message: unknown): Promise<Record<string, unknown> | null> {
    if (Array.isArray(message)) {
      return rpcError(null, -32600, 'Batch requests are not supported on the stdio bridge.');
    }
    if (!isRecord(message)) {
      return rpcError(null, -32600, 'Invalid Request: expected a JSON-RPC object.');
    }
    if (message.jsonrpc !== '2.0' || typeof message.method !== 'string') {
      return rpcError(rpcIdOf(message), -32600, 'Invalid Request: jsonrpc must be "2.0" and method must be a string.');
    }

    const id = rpcIdOf(message);
    // Notifications (for example notifications/initialized) have no id. The
    // gateway acknowledges them with 202 and the bridge writes nothing back.
    if (!('id' in message) || message.id === undefined) {
      await this.forward(message, null, false);
      return null;
    }

    return this.forward(message, id, message.method === 'tools/call');
  }

  private async forward(
    message: Record<string, unknown>,
    id: RpcId,
    isToolCall: boolean,
  ): Promise<Record<string, unknown>> {
    const payload = isToolCall ? this.prepareToolCall(message) : message;
    if (isRecord(payload) && payload.__bridge_error === true) {
      return rpcError(id, -32602, String(payload.__bridge_error_message ?? 'Invalid params.'));
    }

    const idempotencyKey = this.idempotencyKeyFor(payload, isToolCall);

    let response: Response;
    try {
      response = await this.fetchImpl(this.endpoint, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${this.token}`,
          'content-type': 'application/json',
          accept: 'application/json',
          'idempotency-key': idempotencyKey,
          'user-agent': 'aeg-mcp-stdio/0.7.0',
        },
        body: JSON.stringify(payload),
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (error) {
      const name = (error as Error).name;
      const timeout = name === 'TimeoutError' || name === 'AbortError';
      return isToolCall
        ? failClosedToolResult(
            id,
            timeout ? 'GATEWAY_TIMEOUT' : 'GATEWAY_UNREACHABLE',
            timeout
              ? 'The enforcement gateway did not answer before the timeout; execution is refused (fail closed).'
              : 'The enforcement gateway is unreachable; execution is refused (fail closed).',
          )
        : rpcError(
            id,
            -32001,
            timeout
              ? 'The enforcement gateway timed out; no action was executed.'
              : 'The enforcement gateway is unreachable; no action was executed.',
          );
    }

    let text: string;
    try {
      text = await response.text();
    } catch {
      return isToolCall
        ? failClosedToolResult(id, 'GATEWAY_RESPONSE_INVALID', 'The gateway response could not be read; execution is refused.')
        : rpcError(id, -32002, 'The gateway response could not be read.');
    }

    // 202/204 is the gateway's acknowledgement of a notification.
    if (text.trim() === '' && response.status >= 200 && response.status < 300) {
      return id === null
        ? {}
        : isToolCall
          ? failClosedToolResult(id, 'GATEWAY_RESPONSE_INVALID', 'The gateway returned an empty tool response; execution is refused.')
          : rpcError(id, -32002, 'The gateway returned an empty response.');
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      return isToolCall
        ? failClosedToolResult(
            id,
            'GATEWAY_RESPONSE_INVALID',
            `The gateway returned a non-JSON response (HTTP ${response.status}); execution is refused.`,
          )
        : rpcError(id, -32002, `The gateway returned a non-JSON response (HTTP ${response.status}).`);
    }

    if (isJsonRpcResponse(parsed) && response.status >= 200 && response.status < 300) {
      // The gateway echoes the request id. Refuse a mismatch rather than
      // returning someone else's result to the model.
      if (id !== null && parsed.id !== id) {
        return isToolCall
          ? failClosedToolResult(id, 'GATEWAY_RESPONSE_INVALID', 'The gateway response id did not match the request; execution is refused.')
          : rpcError(id, -32002, 'The gateway response id did not match the request.');
      }
      return parsed;
    }

    // A non-2xx body from the gateway is a normalized decision, not JSON-RPC
    // (for example 401 authentication failure or 429 rate limiting).
    if (isToolCall) {
      const reason = isRecord(parsed) && typeof parsed.reason_code === 'string' ? parsed.reason_code : 'GATEWAY_ERROR';
      const human =
        isRecord(parsed) && typeof parsed.reason_human === 'string'
          ? parsed.reason_human
          : `The gateway refused the call (HTTP ${response.status}); execution is refused.`;
      return failClosedToolResult(id, reason, human);
    }
    return rpcError(id, -32003, `The gateway returned HTTP ${response.status}.`);
  }

  private prepareToolCall(message: Record<string, unknown>): Record<string, unknown> {
    const params = message.params;
    if (!isRecord(params)) {
      return {
        __bridge_error: true,
        __bridge_error_message: 'Invalid params: expected an object with name and arguments.',
      };
    }
    if (typeof params.name !== 'string' || !/^[a-z][a-z0-9_]{0,63}$/.test(params.name)) {
      return {
        __bridge_error: true,
        __bridge_error_message: 'Invalid params: name must be a registered tool identifier.',
      };
    }
    const args = params.arguments;
    if (!isRecord(args)) {
      return {
        __bridge_error: true,
        __bridge_error_message: 'Invalid params: arguments must be an object.',
      };
    }

    const injected: Record<string, unknown> = { ...args };
    if (injected.task_id === undefined && this.defaultTaskId !== null) {
      injected.task_id = this.defaultTaskId;
    }
    if (injected.permission_id === undefined && this.defaultPermissionId !== null) {
      injected.permission_id = this.defaultPermissionId;
    }

    return { ...message, params: { ...params, arguments: injected } };
  }

  private idempotencyKeyFor(payload: Record<string, unknown>, isToolCall: boolean): string {
    if (isToolCall && this.idempotencyMode === 'deterministic') {
      return deterministicIdempotencyKey(payload);
    }
    return `mcp_${randomUUID().replace(/-/g, '')}`;
  }
}

/**
 * Content-addressed key for MCP tool calls: identical arguments replay the
 * stored decision instead of performing the side effect twice. The request id
 * is deliberately excluded so a client retry with a new id still replays. The
 * key is a digest, so it never exposes message content.
 */
export function deterministicIdempotencyKey(message: Record<string, unknown>): string {
  return `mcp_${sha256Hex(stableStringify({ method: message.method, params: message.params })).slice(0, 48)}`;
}

function stableStringify(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((item) => stableStringify(item)).join(',')}]`;
  if (isRecord(value)) {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${stableStringify(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

function failClosedToolResult(id: RpcId, reasonCode: string, reasonHuman: string): Record<string, unknown> {
  const decision = {
    decision: 'BLOCK',
    authorized: false,
    executed: false,
    execution_status: 'NOT_EXECUTED',
    reason_code: reasonCode,
    reason_human: reasonHuman,
    event_id: null,
  };
  return {
    jsonrpc: '2.0',
    id,
    result: {
      content: [{ type: 'text', text: JSON.stringify(decision) }],
      structuredContent: decision,
      isError: true,
    },
  };
}

function isJsonRpcResponse(value: unknown): value is Record<string, unknown> & { id: RpcId } {
  if (!isRecord(value) || value.jsonrpc !== '2.0') return false;
  if (!('result' in value) && !('error' in value)) return false;
  return value.id === null || typeof value.id === 'string' || typeof value.id === 'number';
}

function rpcError(id: RpcId, code: number, message: string): Record<string, unknown> {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

function rpcIdOf(value: unknown): RpcId {
  if (!isRecord(value)) return null;
  const id = value.id;
  return typeof id === 'string' || typeof id === 'number' ? id : null;
}

function frame(value: Record<string, unknown>): string {
  return JSON.stringify(value);
}

function nonEmpty(value: string | null | undefined): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed === '' ? null : trimmed;
}
