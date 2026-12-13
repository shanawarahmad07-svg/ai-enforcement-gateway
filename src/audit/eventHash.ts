import type { AuditEvent } from '../types.ts';
import { canonicalJson } from '../util/canonical.ts';
import { sha256Hex } from '../util/hash.ts';

export const GENESIS_HASH = '0'.repeat(64);

/**
 * The hash covers every security-relevant field plus the previous event hash.
 * `seq` and `created_at` are database-assigned, so the chain intentionally does
 * not depend on them (the chain order is established by prev_hash).
 */
export function computeEventHash(event: AuditEvent, prevHash: string): string {
  return sha256Hex(
    canonicalJson({
      event_id: event.event_id,
      org_id: event.org_id,
      agent_id: event.agent_id,
      task_id: event.task_id,
      ts: event.ts,
      tool_name: event.tool_name,
      action_type: event.action_type,
      input_hash: event.input_hash,
      policy_id: event.policy_id,
      policy_version: event.policy_version,
      decision: event.decision,
      reason_human: event.reason_human,
      reason_code: event.reason_code,
      risk_level: event.risk_level,
      latency_ms: event.latency_ms,
      policy_latency_ms: event.policy_latency_ms,
      execution_status: event.execution_status,
      approval_id: event.approval_id,
      event_type: event.event_type,
      decision_event_id: event.decision_event_id,
      details: event.details,
      prev_hash: prevHash,
    }),
  );
}
