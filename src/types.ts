export type Decision = 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
export type ExecutionStatus = 'PENDING' | 'NOT_EXECUTED' | 'EXECUTED' | 'FAILED' | 'UNKNOWN';
export type EventType = 'decision' | 'execution';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type TaskPermission = 'draft_only' | 'send_allowed';

export type AgentAuthMethod = 'bearer' | 'signed';

/**
 * The authenticated agent identity for a single request. It is derived from a
 * credential record, never from request-supplied fields.
 */
export interface Agent {
  agent_id: string;
  org_id: string;
  name?: string;
  active: boolean;
  credential_id: string;
  scopes: string[];
  allowed_ips: string[];
  auth_method: AgentAuthMethod;
}

export interface SendEmailArgs {
  to: string[];
  subject: string;
  body: string;
  reply_to?: string;
}

export interface AuditEventInput {
  org_id: string;
  agent_id: string;
  task_id: string;
  ts: string;
  tool_name: string;
  action_type: string;
  input_hash: string;
  policy_id: string;
  policy_version: string;
  decision: Decision;
  reason_human: string;
  reason_code: string;
  risk_level: RiskLevel;
  latency_ms: number;
  policy_latency_ms: number;
  execution_status: ExecutionStatus;
  approval_id: string | null;
  event_type: EventType;
  decision_event_id: string | null;
  details: Record<string, unknown>;
}

export interface AuditEvent extends AuditEventInput {
  seq: number;
  event_id: string;
  prev_hash: string;
  event_hash: string;
  created_at: string;
}

export interface VerifyReport {
  ok: boolean;
  org_id: string;
  checked: number;
  head_hash: string | null;
  first_bad_seq: number | null;
  reason: string | null;
}

export interface PolicyOutcome {
  decision: Decision;
  reason_code: string;
  reason_human: string;
  risk_level: RiskLevel;
}
