import {
  isAuthorized,
  type AuthorizationDecision,
} from '../tools/contract.ts';
import type { EnforcementClient } from './client.ts';

export interface ProtectedToolCall {
  task_id: string;
  permission_id: string;
  arguments: Record<string, unknown>;
  idempotency_key?: string;
}

export interface LocalExecuteContext {
  arguments: Record<string, unknown>;
  decision: AuthorizationDecision;
}

export interface ProtectedToolOptions<TResult = unknown> {
  client: EnforcementClient;
  /** Must match a tool registered in the gateway manifest. */
  tool: string;
  /**
   * Optional local executor for authorize-only tools. It is called only after
   * an ALLOW whose execution status is NOT_EXECUTED. It is never called for a
   * BLOCK, REQUIRE_APPROVAL, PENDING, FAILED or UNKNOWN decision, and never for
   * a tool the gateway already executed.
   */
  localExecute?: (context: LocalExecuteContext) => Promise<TResult> | TResult;
}

export interface ProtectedToolOutcome<TResult = unknown> {
  decision: AuthorizationDecision;
  executed: boolean;
  /** Gateway body for gateway-executed tools, or the local executor result. */
  result: TResult | Record<string, unknown> | null;
}

export interface ProtectedTool<TResult = unknown> {
  readonly tool: string;
  invoke(call: ProtectedToolCall): Promise<ProtectedToolOutcome<TResult>>;
}

/**
 * Wraps a tool call in enforcement. The wrapper cannot allow anything on its
 * own: it returns the gateway decision, and it only runs a local executor after
 * a confirmed authorize-only ALLOW.
 */
export function defineProtectedTool<TResult = unknown>(
  options: ProtectedToolOptions<TResult>,
): ProtectedTool<TResult> {
  return {
    tool: options.tool,
    async invoke(call: ProtectedToolCall): Promise<ProtectedToolOutcome<TResult>> {
      const decision = await options.client.invoke({
        tool: options.tool,
        task_id: call.task_id,
        permission_id: call.permission_id,
        arguments: call.arguments,
        idempotency_key: call.idempotency_key,
      });

      if (!isAuthorized(decision)) {
        return { decision, executed: false, result: null };
      }

      if (decision.executed) {
        return { decision, executed: true, result: decision.body };
      }

      if (decision.execution_status !== 'NOT_EXECUTED' || options.localExecute === undefined) {
        return { decision, executed: false, result: null };
      }

      const result = await options.localExecute({ arguments: call.arguments, decision });
      return { decision, executed: true, result };
    },
  };
}

/** Alias used in documentation and adapter wiring. */
export const protectTool = defineProtectedTool;
