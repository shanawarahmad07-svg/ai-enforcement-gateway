export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'expired' | 'consumed';

export interface ApprovalRequest {
  approval_id: string;
  org_id: string;
  agent_id: string;
  task_id: string;
  permission_id: string;
  tool_name: string;
  action: string;
  request_hash: string;
  idempotency_key_hash: string;
  summary: Record<string, unknown>;
  status: ApprovalStatus;
  requested_at: string;
  expires_at: string;
  decided_at: string | null;
  decided_by: string | null;
  consumed_at: string | null;
  operation_id: string | null;
  decision_event_id: string | null;
}

export interface ApprovalRequestInput {
  org_id: string;
  agent_id: string;
  task_id: string;
  permission_id: string;
  tool_name: string;
  action: string;
  request_hash: string;
  idempotency_key_hash: string;
  summary: Record<string, unknown>;
}

/**
 * A request either resolves to an existing decided/pending request for the same
 * exact action, or `none` means the caller should create one.
 */
export type ApprovalResolution =
  | { kind: 'pending'; approval: ApprovalRequest }
  | { kind: 'approved'; approval: ApprovalRequest }
  | { kind: 'rejected'; approval: ApprovalRequest }
  | { kind: 'none' };
