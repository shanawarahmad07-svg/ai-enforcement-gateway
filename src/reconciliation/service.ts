import type { AuditStore } from '../audit/store.ts';
import type { GmailClient } from '../downstream/gmailClient.ts';
import type { OperationStore } from '../idempotency/operations.ts';
import { appendDecisionAudit } from '../enforcement/audit.ts';

export interface ReconciliationResult {
  status_code: number;
  body: Record<string, unknown>;
}

/**
 * Resolves an ambiguous downstream outcome by asking the provider whether the
 * idempotency key produced a message. The gateway never guesses and never
 * re-sends during reconciliation.
 */
export class ReconciliationService {
  private readonly audit: AuditStore;
  private readonly operations: OperationStore;
  private readonly gmail: GmailClient;
  private readonly now: () => Date;

  constructor(deps: { audit: AuditStore; operations: OperationStore; gmail: GmailClient; now?: () => Date }) {
    this.audit = deps.audit;
    this.operations = deps.operations;
    this.gmail = deps.gmail;
    this.now = deps.now ?? (() => new Date());
  }

  async reconcile(operationId: string, orgId: string): Promise<ReconciliationResult> {
    const operation = await this.operations.get(operationId, orgId);
    if (!operation) {
      return { status_code: 404, body: { error: 'OPERATION_NOT_FOUND', operation_id: operationId } };
    }
    if (operation.status !== 'UNKNOWN' && operation.status !== 'PENDING') {
      return {
        status_code: 409,
        body: {
          error: 'OPERATION_NOT_RECONCILABLE',
          operation_id: operationId,
          status: operation.status,
        },
      };
    }

    const lookup = await this.gmail.lookup(operation.operation_id);
    if (lookup.found === null) {
      return {
        status_code: 503,
        body: {
          error: 'PROVIDER_UNAVAILABLE',
          operation_id: operation.operation_id,
          reason_code: lookup.error_code,
        },
      };
    }

    const executed = lookup.found;
    const body: Record<string, unknown> = executed
      ? {
          decision: 'ALLOW',
          authorized: true,
          executed: true,
          execution_status: 'EXECUTED',
          reason_code: 'RECONCILED_EXECUTED',
          reason_human: 'Provider lookup confirmed the message was sent. No message was re-sent.',
          event_id: operation.decision_event_id,
          provider_message_id: lookup.provider_message_id,
          operation_id: operation.operation_id,
          permission_id: operation.permission_id,
          reconciled: true,
        }
      : {
          decision: 'ALLOW',
          authorized: true,
          executed: false,
          execution_status: 'FAILED',
          reason_code: 'RECONCILED_NOT_FOUND',
          reason_human: 'Provider lookup found no message for this operation. It was not sent.',
          event_id: operation.decision_event_id,
          provider_message_id: null,
          operation_id: operation.operation_id,
          permission_id: operation.permission_id,
          reconciled: true,
        };

    let executionEvent;
    try {
      executionEvent = await appendDecisionAudit(this.audit, this.now, {
        org_id: operation.org_id,
        agent_id: operation.agent_id,
        task_id: operation.task_id,
        tool_name: operation.tool_name,
        input_hash: '',
        decision: 'ALLOW',
        reason_code: executed ? 'RECONCILED_EXECUTED' : 'RECONCILED_NOT_FOUND',
        reason_human: String(body.reason_human),
        risk_level: 'medium',
        latency_ms: 0,
        policy_latency_ms: 0,
        execution_status: executed ? 'EXECUTED' : 'FAILED',
        event_type: 'execution',
        decision_event_id: operation.decision_event_id,
        details: {
          stage: 'reconciliation',
          operation_id: operation.operation_id,
          provider_message_id: lookup.found ? lookup.provider_message_id : null,
          source: 'admin_reconciliation',
        },
      });
    } catch {
      return {
        status_code: 503,
        body: {
          error: 'AUDIT_UNAVAILABLE',
          operation_id: operation.operation_id,
          message: 'Reconciliation audit could not be written; the operation was left unchanged.',
        },
      };
    }

    const updated = await this.operations.markReconciled(operation.operation_id, orgId, {
      status: executed ? 'EXECUTED' : 'FAILED',
      response_status: executed ? 200 : 502,
      response_body: body,
      provider_message_id: lookup.found ? lookup.provider_message_id : null,
      execution_event_id: executionEvent.event_id,
    });
    if (!updated) {
      return {
        status_code: 409,
        body: { error: 'OPERATION_STATE_CHANGED', operation_id: operation.operation_id },
      };
    }

    return {
      status_code: 200,
      body: { ...body, execution_event_id: executionEvent.event_id, operation: publicOperation(updated) },
    };
  }
}

function publicOperation(operation: {
  operation_id: string;
  status: string;
  provider_message_id: string | null;
  last_reconciled_at: string | null;
}): Record<string, unknown> {
  return {
    operation_id: operation.operation_id,
    status: operation.status,
    provider_message_id: operation.provider_message_id,
    last_reconciled_at: operation.last_reconciled_at,
  };
}
