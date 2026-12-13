import type { AuditStore } from '../audit/store.ts';
import type { AuditEvent, AuditEventInput, Decision, ExecutionStatus, RiskLevel } from '../types.ts';
import { POLICY_ID, POLICY_VERSION } from '../policy/deterministic.ts';

export interface DecisionAuditParams {
  org_id: string;
  agent_id: string;
  task_id: string;
  tool_name: string;
  input_hash: string;
  decision: Decision;
  reason_code: string;
  reason_human: string;
  risk_level: RiskLevel;
  latency_ms: number;
  policy_latency_ms?: number;
  execution_status?: ExecutionStatus;
  event_type?: 'decision' | 'execution';
  decision_event_id?: string | null;
  approval_id?: string | null;
  details: Record<string, unknown>;
}

export function appendDecisionAudit(
  audit: AuditStore,
  now: () => Date,
  params: DecisionAuditParams,
): Promise<AuditEvent> {
  const input: AuditEventInput = {
    org_id: params.org_id,
    agent_id: params.agent_id,
    task_id: params.task_id,
    ts: now().toISOString(),
    tool_name: params.tool_name,
    action_type: params.tool_name,
    input_hash: params.input_hash,
    policy_id: POLICY_ID,
    policy_version: POLICY_VERSION,
    decision: params.decision,
    reason_human: params.reason_human,
    reason_code: params.reason_code,
    risk_level: params.risk_level,
    latency_ms: Math.max(0, Math.round(params.latency_ms)),
    policy_latency_ms: params.policy_latency_ms ?? 0,
    execution_status: params.execution_status ?? 'NOT_EXECUTED',
    approval_id: params.approval_id ?? null,
    event_type: params.event_type ?? 'decision',
    decision_event_id: params.decision_event_id ?? null,
    details: params.details,
  };
  return audit.append(input);
}
