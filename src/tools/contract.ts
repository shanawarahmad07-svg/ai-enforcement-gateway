import type { Decision, ExecutionStatus } from '../types.ts';

/**
 * Shared authorization contract used by every adapter (HTTP, MCP, LangGraph,
 * SDK) and by the gateway's tool manifest.
 *
 * Adapters normalize their wire format into a {@link ToolEnvelope} and hand it
 * to a descriptor's `validate` function. The descriptor is the only place that
 * knows the tool's argument shape, and the manifest is the only place that
 * decides whether a tool is registered. Nothing here evaluates policy.
 */

export type ToolTransport = 'http' | 'mcp' | 'langgraph' | 'sdk';

/** Transport-neutral request envelope. Every adapter must produce exactly this. */
export interface ToolEnvelope {
  task_id: string;
  permission_id: string;
  arguments: Record<string, unknown>;
}

/** A validated call, with typed arguments, ready for dispatch. */
export interface NormalizedInvocation<TArgs = unknown> {
  tool: string;
  action: string;
  resource: string;
  task_id: string;
  permission_id: string;
  args: TArgs;
}

export interface ToolDescriptor<TArgs = unknown> {
  readonly name: string;
  readonly version: string;
  readonly action: string;
  readonly resource: string;
  readonly description: string;
  readonly required_scope: string;
  readonly transports: readonly ToolTransport[];
  /** JSON Schema for the tool's own arguments (not the task/permission envelope). */
  readonly input_schema: Readonly<Record<string, unknown>>;
  /** Receives untrusted input (an adapter envelope) and performs strict validation. */
  readonly validate: (envelope: unknown) => NormalizedInvocation<TArgs>;
}

/**
 * The normalized decision returned by the gateway and by the SDK. The SDK
 * always builds one of these, including for transport failures, so callers have
 * a single fail-closed shape to branch on.
 */
export interface AuthorizationDecision {
  decision: Decision;
  authorized: boolean;
  executed: boolean;
  execution_status: ExecutionStatus;
  reason_code: string;
  reason_human: string;
  event_id: string | null;
  execution_event_id: string | null;
  operation_id: string | null;
  permission_id: string | null;
  idempotent_replay: boolean;
  /** Explicit guidance; the gateway never blind-retries an ambiguous effect. */
  retry: {
    allowed: boolean;
    reconcile_required: boolean;
    reason: string;
  };
  /** The gateway's original JSON body, retained for tool-specific fields. */
  body: Record<string, unknown>;
}

export class ToolNotRegisteredError extends Error {
  readonly tool: string;

  constructor(tool: string) {
    super(`Tool "${tool}" is not registered with the gateway.`);
    this.name = 'ToolNotRegisteredError';
    this.tool = tool;
  }
}

/** True only for an explicit permit. Everything else is denied. */
export function isAuthorized(decision: AuthorizationDecision): boolean {
  return decision.decision === 'ALLOW' && decision.authorized === true;
}

/** True only when the gateway (or the local executor) confirmed the effect. */
export function isExecuted(decision: AuthorizationDecision): boolean {
  return isAuthorized(decision) && decision.executed === true && decision.execution_status === 'EXECUTED';
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
