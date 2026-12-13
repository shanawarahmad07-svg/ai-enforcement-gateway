import type { EnforcementClient } from './client.ts';
import {
  defineProtectedTool,
  type LocalExecuteContext,
  type ProtectedToolCall,
} from './protectedTool.ts';

export interface LangGraphToolNodeOptions<TState extends Record<string, unknown>, TResult = unknown> {
  client: EnforcementClient;
  tool: string;
  taskId: (state: TState) => string;
  permissionId: (state: TState) => string;
  arguments: (state: TState) => Record<string, unknown>;
  idempotencyKey?: (state: TState) => string | undefined;
  /** State key that receives the enforcement outcome. Defaults to "enforcement". */
  stateKey?: string;
  localExecute?: (context: LocalExecuteContext) => Promise<TResult> | TResult;
}

export interface LangGraphEnforcementState {
  decision: string;
  authorized: boolean;
  executed: boolean;
  execution_status: string;
  reason_code: string;
  reason_human: string;
  event_id: string | null;
  executed_by: 'gateway' | 'local' | 'none';
  result: unknown;
  blocked: boolean;
}

/** A LangGraph-shaped node: state in, a partial state update out. */
export type LangGraphToolNode<TState extends Record<string, unknown>> = (
  state: TState,
) => Promise<Record<string, unknown>>;

/**
 * Reference LangGraph adapter. It intentionally has no LangGraph dependency: it
 * is a node function with the same `(state) => stateUpdate` shape, and it uses
 * the same enforcement client and decision contract as HTTP and MCP.
 */
export function createLangGraphToolNode<TState extends Record<string, unknown>, TResult = unknown>(
  options: LangGraphToolNodeOptions<TState, TResult>,
): LangGraphToolNode<TState> {
  const stateKey = options.stateKey ?? 'enforcement';
  const tool = defineProtectedTool<TResult>({
    client: options.client,
    tool: options.tool,
    ...(options.localExecute === undefined ? {} : { localExecute: options.localExecute }),
  });

  return async (state: TState): Promise<Record<string, unknown>> => {
    const idempotencyKey = options.idempotencyKey?.(state);
    const call: ProtectedToolCall = {
      task_id: options.taskId(state),
      permission_id: options.permissionId(state),
      arguments: options.arguments(state),
      ...(idempotencyKey === undefined ? {} : { idempotency_key: idempotencyKey }),
    };

    const outcome = await tool.invoke(call);
    const executedBy: LangGraphEnforcementState['executed_by'] = outcome.decision.executed
      ? 'gateway'
      : outcome.executed
        ? 'local'
        : 'none';

    const update: LangGraphEnforcementState = {
      decision: outcome.decision.decision,
      authorized: outcome.decision.authorized,
      executed: outcome.executed,
      execution_status: outcome.decision.execution_status,
      reason_code: outcome.decision.reason_code,
      reason_human: outcome.decision.reason_human,
      event_id: outcome.decision.event_id,
      executed_by: executedBy,
      result: outcome.result,
      blocked: !outcome.decision.authorized,
    };

    return { [stateKey]: update };
  };
}
