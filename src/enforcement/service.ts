import type { Agent, SendEmailArgs } from '../types.ts';
import type { GatewayConfig } from '../config.ts';
import type { AuditStore } from '../audit/store.ts';
import type { GmailClient } from '../downstream/gmailClient.ts';
import type { PermissionStore } from '../permissions/store.ts';
import type { OperationStore } from '../idempotency/operations.ts';
import type { IssuerKeyStore } from '../permissions/keyring.ts';
import type { SupervisionStore } from '../supervision/store.ts';
import type { SupervisionGate } from '../supervision/types.ts';
import type { ApprovalStore } from '../approvals/store.ts';
import type { ApprovalRequest, ApprovalResolution } from '../approvals/types.ts';
import { buildSendEmailApprovalSummary } from '../approvals/summary.ts';
import { verifySignedPermissionWithResolver } from '../permissions/crypto.ts';
import { evaluateSendEmail } from '../policy/deterministic.ts';
import { appendDecisionAudit } from './audit.ts';
import { retryDirective } from './retryPolicy.ts';
import { canonicalJson } from '../util/canonical.ts';
import { sha256Hex } from '../util/hash.ts';
import { hasScope } from '../identity/tokens.ts';

export interface EnforcementDeps {
  config: GatewayConfig;
  audit: AuditStore;
  permissions: PermissionStore;
  operations: OperationStore;
  gmail: GmailClient;
  issuerKeys: IssuerKeyStore;
  /**
   * Optional task supervision and approval gates. When absent the service keeps
   * the Phase 7 behavior, which is what the existing unit-level callers rely on.
   */
  supervision?: SupervisionStore;
  approvals?: ApprovalStore;
  /**
   * Optional final revocation check immediately before the side effect. This
   * narrows, but cannot eliminate, the window between authentication and
   * execution. A credential or agent revoked here is refused before use.
   */
  isCredentialActive?: (agent: Agent) => Promise<boolean>;
  now?: () => Date;
  log?: (level: 'info' | 'warn' | 'error', message: string, fields?: Record<string, unknown>) => void;
}

export interface SendEmailContext {
  agent: Agent;
  task_id: string;
  permission_id: string;
  idempotency_key: string;
  args: SendEmailArgs;
  input_hash: string;
  transport: 'http' | 'mcp';
  started_at: number;
  /** W3C trace id for correlation with the caller and downstream systems. */
  trace_id?: string | null;
}

export interface EnforcementOutcome {
  status_code: number;
  body: Record<string, unknown>;
}

export class EnforcementService {
  private readonly deps: EnforcementDeps;
  private readonly now: () => Date;

  constructor(deps: EnforcementDeps) {
    this.deps = deps;
    this.now = deps.now ?? (() => new Date());
  }

  async enforceSendEmail(ctx: SendEmailContext): Promise<EnforcementOutcome> {
    const { audit, permissions, operations, gmail } = this.deps;
    const startedAt = ctx.started_at;
    const baseDetails = {
      transport: ctx.transport,
      trace_id: ctx.trace_id ?? null,
      permission_id: ctx.permission_id,
      idempotency_key_hash: sha256Hex(ctx.idempotency_key),
      recipient_count: ctx.args.to.length,
      agent_credential_id: ctx.agent.credential_id,
      agent_auth_method: ctx.agent.auth_method,
    };

    if (!hasScope(ctx.agent.scopes, 'tools:send_email')) {
      return this.block(
        ctx,
        { ...baseDetails, stage: 'agent_scope' },
        403,
        'AGENT_SCOPE_DENIED',
        'The authenticated agent credential is not scoped for send_email.',
        'high',
      );
    }

    let record;
    try {
      record = await permissions.get(ctx.permission_id);
    } catch (error) {
      this.log('error', 'permission lookup failed', { error: String(error) });
      return this.block(
        ctx,
        { ...baseDetails, stage: 'permission_lookup' },
        503,
        'PERMISSION_STORE_UNAVAILABLE',
        'Permission storage is unavailable; execution is refused (fail closed).',
        'high',
      );
    }
    if (!record) {
      return this.block(
        ctx,
        baseDetails,
        403,
        'PERMISSION_NOT_FOUND',
        'No permission record exists for this permission_id.',
        'high',
      );
    }

    const now = this.now();
    const resolvedKey = await this.deps.issuerKeys.resolve(record.key_id, now);
    if (!resolvedKey.ok) {
      return this.block(
        ctx,
        { ...baseDetails, stage: 'issuer_key' },
        403,
        resolvedKey.code,
        resolvedKey.message,
        'critical',
      );
    }
    const verified = verifySignedPermissionWithResolver(
      { payload: record.payload, signature: record.signature },
      () => ({ ok: true, key: resolvedKey.key }),
      { now, checkTime: true },
    );
    if (!verified.ok) {
      return this.block(ctx, baseDetails, 403, verified.code, verified.message, 'high');
    }

    const payload = verified.payload;
    const columnsMatchPayload =
      record.org_id === payload.org_id &&
      record.agent_id === payload.agent_id &&
      record.task_id === payload.task_id &&
      record.permission === payload.permission &&
      record.key_id === payload.key_id &&
      record.issuer === payload.issuer &&
      record.actions.length === payload.actions.length &&
      record.actions.every((action, index) => action === payload.actions[index]);
    if (!columnsMatchPayload) {
      return this.block(
        ctx,
        baseDetails,
        403,
        'PERMISSION_INVALID',
        'Stored permission fields do not match the signed payload.',
        'critical',
      );
    }
    if (payload.org_id !== ctx.agent.org_id) {
      return this.block(
        ctx,
        baseDetails,
        403,
        'PERMISSION_ORG_MISMATCH',
        'Permission belongs to a different organization.',
        'critical',
      );
    }
    if (payload.agent_id !== ctx.agent.agent_id) {
      return this.block(
        ctx,
        baseDetails,
        403,
        'PERMISSION_AGENT_MISMATCH',
        'Permission is not assigned to the authenticated agent.',
        'high',
      );
    }
    if (payload.task_id !== ctx.task_id) {
      return this.block(
        ctx,
        baseDetails,
        403,
        'PERMISSION_TASK_MISMATCH',
        'Permission is bound to a different task_id.',
        'high',
      );
    }
    if (!payload.actions.includes('send_email')) {
      return this.block(
        ctx,
        baseDetails,
        403,
        'PERMISSION_ACTION_DENIED',
        'Permission does not grant send_email.',
        'high',
      );
    }

    const policyStarted = performance.now();
    const policy = evaluateSendEmail(payload);
    const policyLatency = Math.round((performance.now() - policyStarted) * 1000) / 1000;
    if (policy.decision !== 'ALLOW') {
      return this.block(
        ctx,
        { ...baseDetails, stage: 'policy_evaluation', permission: payload.permission },
        403,
        policy.reason_code,
        policy.reason_human,
        policy.risk_level,
        policyLatency,
      );
    }

    const requestHash = sha256Hex(
      canonicalJson({
        tool: 'send_email',
        task_id: ctx.task_id,
        permission_id: ctx.permission_id,
        args: ctx.args,
      }),
    );

    let approvedApproval: ApprovalRequest | null = null;
    if (this.deps.supervision) {
      let gate: SupervisionGate;
      try {
        gate = await this.deps.supervision.evaluate({
          org_id: ctx.agent.org_id,
          agent_id: ctx.agent.agent_id,
          task_id: ctx.task_id,
          tool_name: 'send_email',
          request_hash: requestHash,
          now: this.now(),
        });
      } catch (error) {
        this.log('error', 'supervision evaluation failed', { error: String(error) });
        return this.block(
          ctx,
          { ...baseDetails, stage: 'supervision' },
          503,
          'SUPERVISION_STORE_UNAVAILABLE',
          'Task supervision storage is unavailable; execution is refused (fail closed).',
          'high',
        );
      }

      if (gate.kind === 'unsupervised') {
        if (this.deps.config.requireSupervisedTask === true) {
          return this.block(
            ctx,
            { ...baseDetails, stage: 'supervision' },
            403,
            'TASK_NOT_SUPERVISED',
            'This task has no supervision record and the gateway requires one.',
            'high',
          );
        }
      } else if (gate.kind === 'blocked') {
        return this.block(
          ctx,
          { ...baseDetails, stage: 'supervision', ...gate.details },
          403,
          gate.code,
          gate.message,
          'high',
        );
      }

      if (gate.kind === 'supervised' && gate.approval_required) {
        if (!this.deps.approvals) {
          return this.block(
            ctx,
            { ...baseDetails, stage: 'approval' },
            503,
            'APPROVAL_STORE_NOT_CONFIGURED',
            'This task requires approval but no approval store is configured; execution is refused (fail closed).',
            'high',
          );
        }
        let resolution: ApprovalResolution;
        try {
          resolution = await this.deps.approvals.getOrCreate(
            {
              org_id: ctx.agent.org_id,
              agent_id: ctx.agent.agent_id,
              task_id: ctx.task_id,
              permission_id: ctx.permission_id,
              tool_name: 'send_email',
              action: 'send_email',
              request_hash: requestHash,
              idempotency_key_hash: sha256Hex(ctx.idempotency_key),
              summary: buildSendEmailApprovalSummary(ctx.args),
            },
            this.deps.config.approvalTtlSeconds ?? 900,
            this.now(),
          );
        } catch (error) {
          this.log('error', 'approval request failed', { error: String(error) });
          return this.block(
            ctx,
            { ...baseDetails, stage: 'approval' },
            503,
            'APPROVAL_STORE_UNAVAILABLE',
            'The approval store is unavailable; execution is refused (fail closed).',
            'high',
          );
        }

        if (resolution.kind === 'rejected') {
          return this.block(
            ctx,
            { ...baseDetails, stage: 'approval', approval_id: resolution.approval.approval_id },
            403,
            'APPROVAL_REJECTED',
            'A user rejected this exact action. It will not execute.',
            'high',
          );
        }
        if (resolution.kind === 'pending') {
          return this.requestApproval(ctx, baseDetails, policyLatency, requestHash, resolution.approval);
        }
        if (resolution.kind === 'approved') {
          approvedApproval = resolution.approval;
        }
      }
    }

    const claim = await operations.claim({
      org_id: ctx.agent.org_id,
      agent_id: ctx.agent.agent_id,
      task_id: ctx.task_id,
      permission_id: ctx.permission_id,
      tool_name: 'send_email',
      idempotency_key: ctx.idempotency_key,
      request_hash: requestHash,
    }).catch(async (error: unknown) => {
      this.log('error', 'idempotency claim failed', { error: String(error) });
      return null;
    });

    if (!claim) {
      return this.block(
        ctx,
        { ...baseDetails, stage: 'idempotency' },
        503,
        'IDEMPOTENCY_STORE_UNAVAILABLE',
        'The operation ledger is unavailable; execution is refused (fail closed).',
        'high',
      );
    }

    if (claim.kind === 'conflict') {
      return this.block(
        ctx,
        { ...baseDetails, stage: 'idempotency', operation_id: claim.operation.operation_id },
        409,
        'IDEMPOTENCY_KEY_REUSED',
        'This Idempotency-Key was already used with a different request payload.',
        'high',
      );
    }
    if (claim.kind === 'in_progress') {
      return this.block(
        ctx,
        { ...baseDetails, stage: 'idempotency', operation_id: claim.operation.operation_id },
        409,
        'OPERATION_IN_PROGRESS',
        'An operation with this Idempotency-Key is still in progress. Do not retry blindly.',
        'medium',
      );
    }
    if (claim.kind === 'replay') {
      // A replay does not execute, but it is still an access to a privileged
      // operation. Record it so repeated replays cannot hide from the audit log.
      const storedBody =
        claim.operation.response_body !== null && typeof claim.operation.response_body === 'object'
          ? (claim.operation.response_body as Record<string, unknown>)
          : null;
      const storedDecision =
        storedBody?.decision === 'BLOCK' || storedBody?.decision === 'REQUIRE_APPROVAL'
          ? storedBody.decision
          : 'ALLOW';
      let replayEvent = null;
      try {
        replayEvent = await appendDecisionAudit(audit, this.now, {
          org_id: ctx.agent.org_id,
          agent_id: ctx.agent.agent_id,
          task_id: ctx.task_id,
          tool_name: 'send_email',
          input_hash: ctx.input_hash,
          decision: storedDecision,
          reason_code: 'IDEMPOTENT_REPLAY',
          reason_human:
            'The stored result of an earlier operation with this Idempotency-Key was returned; nothing was executed and the provider was not contacted.',
          risk_level: 'low',
          latency_ms: performance.now() - startedAt,
          policy_latency_ms: 0,
          execution_status:
            claim.operation.status === 'EXECUTED'
              ? 'EXECUTED'
              : claim.operation.status === 'FAILED'
                ? 'FAILED'
                : 'UNKNOWN',
          event_type: 'execution',
          decision_event_id: claim.operation.decision_event_id,
          details: {
            ...baseDetails,
            stage: 'idempotent_replay',
            operation_id: claim.operation.operation_id,
            operation_status: claim.operation.status,
          },
        });
      } catch (error) {
        this.log('error', 'audit append failed for idempotent replay', { error: String(error) });
      }
      if (replayEvent === null) {
        // Returning a stored privileged result without an audit record would
        // let an audit outage hide repeated access. Fail closed instead.
        return {
          status_code: 503,
          body: {
            ...this.blockBody(
              ctx,
              'AUDIT_UNAVAILABLE',
              'Audit storage is unavailable; the stored operation result is not returned (fail closed).',
            ),
            operation_id: claim.operation.operation_id,
            idempotent_replay: false,
          },
        };
      }
      return {
        status_code: claim.operation.response_status ?? 409,
        body: {
          ...(claim.operation.response_body ?? {
            decision: 'BLOCK',
            reason_code: 'OPERATION_STATE_UNAVAILABLE',
            reason_human: 'Stored operation has no response body.',
          }),
          operation_id: claim.operation.operation_id,
          idempotent_replay: true,
          replay_event_id: replayEvent.event_id,
        },
      };
    }

    const operation = claim.operation;
    const decisionDetails = {
      ...baseDetails,
      stage: 'policy_evaluation',
      permission: payload.permission,
      operation_id: operation.operation_id,
      permission_max_uses: payload.max_uses,
    };

    // Write the decision audit BEFORE consuming a use. A crash after the audit
    // leaves an explicit PENDING decision instead of silently burning a use.
    let decisionEvent;
    try {
      decisionEvent = await appendDecisionAudit(audit, this.now, {
        org_id: ctx.agent.org_id,
        agent_id: ctx.agent.agent_id,
        task_id: ctx.task_id,
        tool_name: 'send_email',
        input_hash: ctx.input_hash,
        decision: 'ALLOW',
        reason_code: policy.reason_code,
        reason_human: policy.reason_human,
        risk_level: policy.risk_level,
        latency_ms: performance.now() - startedAt,
        policy_latency_ms: policyLatency,
        execution_status: 'PENDING',
        event_type: 'decision',
        details: decisionDetails,
      });
    } catch (error) {
      const body = this.blockBody(
        ctx,
        'AUDIT_UNAVAILABLE',
        'Audit storage is unavailable; execution is refused (fail closed).',
      );
      await operations
        .complete(operation.operation_id, { status: 'FAILED', response_status: 503, response_body: body })
        .catch(() => undefined);
      this.log('error', 'audit append failed before execution; failing closed', { error: String(error) });
      return { status_code: 503, body: { ...body, operation_id: operation.operation_id } };
    }

    if (this.deps.isCredentialActive) {
      const stillActive = await this.deps
        .isCredentialActive(ctx.agent)
        .catch((error: unknown) => {
          this.log('error', 'credential re-check failed; failing closed', { error: String(error) });
          return false;
        });
      if (!stillActive) {
        const reasonCode = 'CREDENTIAL_REVOKED_DURING_REQUEST';
        const reasonHuman =
          'The agent credential or agent was revoked or disabled before execution. Nothing was executed.';
        let failureEvent = null;
        try {
          failureEvent = await appendDecisionAudit(audit, this.now, {
            org_id: ctx.agent.org_id,
            agent_id: ctx.agent.agent_id,
            task_id: ctx.task_id,
            tool_name: 'send_email',
            input_hash: ctx.input_hash,
            decision: 'ALLOW',
            reason_code: reasonCode,
            reason_human: reasonHuman,
            risk_level: 'high',
            latency_ms: performance.now() - startedAt,
            policy_latency_ms: policyLatency,
            execution_status: 'FAILED',
            event_type: 'execution',
            decision_event_id: decisionEvent.event_id,
            details: { stage: 'final_revocation_check', operation_id: operation.operation_id },
          });
        } catch (error) {
          this.log('error', 'audit append failed for revoke-during-request', { error: String(error) });
        }
        const body = {
          ...this.blockBody(ctx, reasonCode, reasonHuman),
          event_id: decisionEvent.event_id,
          execution_event_id: failureEvent?.event_id ?? null,
        };
        await operations
          .complete(operation.operation_id, {
            status: 'FAILED',
            response_status: 403,
            response_body: body,
            decision_event_id: decisionEvent.event_id,
            execution_event_id: failureEvent?.event_id ?? null,
          })
          .catch((error: unknown) =>
            this.log('error', 'failed to complete revoked operation', { error: String(error) }),
          );
        return { status_code: 403, body };
      }
    }

    const consumed = await permissions
      .consume(
        ctx.permission_id,
        {
          org_id: ctx.agent.org_id,
          agent_id: ctx.agent.agent_id,
          task_id: ctx.task_id,
          action: 'send_email',
        },
        this.now(),
      )
      .catch(async (error: unknown) => {
        this.log('error', 'permission consumption failed', { error: String(error) });
        return null;
      });

    if (!consumed || !consumed.ok) {
      const reasonCode = consumed === null ? 'PERMISSION_STORE_UNAVAILABLE' : consumed.code;
      const reasonHuman =
        consumed === null
          ? 'Permission storage is unavailable; execution is refused (fail closed).'
          : consumed.message;
      const statusCode = consumed === null ? 503 : 403;
      let failureEvent = null;
      try {
        failureEvent = await appendDecisionAudit(audit, this.now, {
          org_id: ctx.agent.org_id,
          agent_id: ctx.agent.agent_id,
          task_id: ctx.task_id,
          tool_name: 'send_email',
          input_hash: ctx.input_hash,
          decision: 'ALLOW',
          reason_code: reasonCode,
          reason_human: reasonHuman,
          risk_level: 'high',
          latency_ms: performance.now() - startedAt,
          policy_latency_ms: policyLatency,
          execution_status: 'FAILED',
          event_type: 'execution',
          decision_event_id: decisionEvent.event_id,
          details: {
            stage: 'permission_consumption',
            operation_id: operation.operation_id,
            permission_max_uses: payload.max_uses,
          },
        });
      } catch (error) {
        this.log('error', 'audit append failed for permission-consumption failure', { error: String(error) });
      }
      const body = {
        ...this.blockBody(ctx, reasonCode, reasonHuman),
        event_id: decisionEvent.event_id,
        execution_event_id: failureEvent?.event_id ?? null,
      };
      await operations
        .complete(operation.operation_id, {
          status: 'FAILED',
          response_status: statusCode,
          response_body: body,
          decision_event_id: decisionEvent.event_id,
          execution_event_id: failureEvent?.event_id ?? null,
        })
        .catch((error: unknown) =>
          this.log('error', 'failed to complete blocked operation', { error: String(error) }),
        );
      return { status_code: statusCode, body };
    }

    if (approvedApproval !== null && this.deps.approvals) {
      let consumedApproval: ApprovalRequest | null = null;
      try {
        consumedApproval = await this.deps.approvals.consume(
          ctx.agent.org_id,
          approvedApproval.approval_id,
          this.now(),
        );
      } catch (error) {
        this.log('error', 'approval consumption failed', { error: String(error) });
      }
      if (consumedApproval === null) {
        return this.failAllowedOperation(
          ctx,
          {
            ...decisionDetails,
            stage: 'approval_consumption',
            approval_id: approvedApproval.approval_id,
          },
          policyLatency,
          decisionEvent.event_id,
          operation.operation_id,
          503,
          'APPROVAL_CONSUMPTION_FAILED',
          'The approved request could not be consumed; execution is refused (fail closed).',
        );
      }
    }

    const execution = await gmail.send(ctx.args, operation.operation_id);

    let executionEvent = null;
    try {
      executionEvent = await appendDecisionAudit(audit, this.now, {
        org_id: ctx.agent.org_id,
        agent_id: ctx.agent.agent_id,
        task_id: ctx.task_id,
        tool_name: 'send_email',
        input_hash: ctx.input_hash,
        decision: 'ALLOW',
        reason_code:
          execution.status === 'EXECUTED'
            ? 'EXECUTED'
            : execution.status === 'FAILED'
              ? 'DOWNSTREAM_FAILED'
              : 'DOWNSTREAM_UNKNOWN',
        reason_human:
          execution.status === 'EXECUTED'
            ? 'Downstream provider accepted the message.'
            : execution.status === 'FAILED'
              ? 'Downstream provider rejected the message; it was not executed.'
              : 'Downstream outcome is uncertain; do not blindly retry.',
        risk_level: 'medium',
        latency_ms: performance.now() - startedAt,
        policy_latency_ms: policyLatency,
        execution_status: execution.status,
        event_type: 'execution',
        decision_event_id: decisionEvent.event_id,
        details: {
          stage: 'downstream_execution',
          operation_id: operation.operation_id,
          permission_uses: consumed.record.uses,
          permission_max_uses: consumed.record.max_uses,
          downstream_latency_ms: execution.downstream_latency_ms,
          downstream_error_code: execution.error_code ?? null,
          provider_message_id: execution.provider_message_id ?? null,
        },
      });
    } catch (error) {
      this.log('error', 'audit append failed after downstream execution', {
        error: String(error),
        decision_event_id: decisionEvent.event_id,
        execution_status: execution.status,
      });
    }

    const executed = execution.status === 'EXECUTED';
    const body: Record<string, unknown> = {
      decision: 'ALLOW',
      authorized: true,
      executed,
      execution_status: execution.status,
      reason_code: execution.status === 'EXECUTED' ? 'EXECUTED' : (execution.error_code ?? 'DOWNSTREAM_FAILURE'),
      reason_human:
        execution.status === 'EXECUTED'
          ? 'Action authorized and confirmed executed by the downstream provider.'
          : execution.status === 'FAILED'
            ? 'Action was authorized but the downstream provider rejected it. It was not executed.'
            : 'Action was authorized but the downstream outcome is uncertain. Do not retry blindly; reconcile provider status first.',
      event_id: decisionEvent.event_id,
      execution_event_id: executionEvent?.event_id ?? null,
      provider_message_id: execution.provider_message_id ?? null,
      operation_id: operation.operation_id,
      permission_id: ctx.permission_id,
      retry: retryDirective(execution.status),
    };

    await operations
      .complete(operation.operation_id, {
        status: execution.status,
        response_status: executed ? 200 : 502,
        response_body: body,
        provider_message_id: execution.provider_message_id ?? null,
        decision_event_id: decisionEvent.event_id,
        execution_event_id: executionEvent?.event_id ?? null,
      })
      .catch((error: unknown) =>
        this.log('error', 'failed to complete operation ledger', {
          error: String(error),
          operation_id: operation.operation_id,
        }),
      );

    if (approvedApproval !== null && this.deps.approvals) {
      await this.deps.approvals
        .linkOperation(
          ctx.agent.org_id,
          approvedApproval.approval_id,
          operation.operation_id,
          decisionEvent.event_id,
        )
        .catch((error: unknown) =>
          this.log('error', 'failed to link approval to operation', {
            error: String(error),
            approval_id: approvedApproval?.approval_id,
          }),
        );
    }

    if (execution.status === 'UNKNOWN') {
      this.log('warn', 'uncertain downstream outcome', {
        decision_event_id: decisionEvent.event_id,
        operation_id: operation.operation_id,
      });
    }

    return { status_code: executed ? 200 : 502, body };
  }

  private async requestApproval(
    ctx: SendEmailContext,
    details: Record<string, unknown>,
    policyLatency: number,
    requestHash: string,
    approval: ApprovalRequest,
  ): Promise<EnforcementOutcome> {
    const reasonHuman =
      'A user must approve this exact action before it can execute. Retry the same call after approval.';
    const body: Record<string, unknown> = {
      decision: 'REQUIRE_APPROVAL',
      authorized: false,
      executed: false,
      execution_status: 'NOT_EXECUTED',
      reason_code: 'APPROVAL_REQUIRED',
      reason_human: reasonHuman,
      event_id: null,
      approval_id: approval.approval_id,
      approval_expires_at: approval.expires_at,
      permission_id: ctx.permission_id,
    };
    try {
      const event = await appendDecisionAudit(this.deps.audit, this.now, {
        org_id: ctx.agent.org_id,
        agent_id: ctx.agent.agent_id,
        task_id: ctx.task_id,
        tool_name: 'send_email',
        input_hash: ctx.input_hash,
        decision: 'REQUIRE_APPROVAL',
        reason_code: 'APPROVAL_REQUIRED',
        reason_human: reasonHuman,
        risk_level: 'medium',
        latency_ms: performance.now() - ctx.started_at,
        policy_latency_ms: policyLatency,
        execution_status: 'NOT_EXECUTED',
        event_type: 'decision',
        approval_id: approval.approval_id,
        details: {
          ...details,
          stage: 'approval',
          approval_id: approval.approval_id,
          request_hash: requestHash,
        },
      });
      body.event_id = event.event_id;
      return { status_code: 202, body };
    } catch (error) {
      this.log('error', 'audit append failed for approval request', { error: String(error) });
      return {
        status_code: 503,
        body: {
          decision: 'BLOCK',
          authorized: false,
          executed: false,
          execution_status: 'NOT_EXECUTED',
          reason_code: 'AUDIT_UNAVAILABLE',
          reason_human: 'Audit storage is unavailable; execution is refused (fail closed).',
          event_id: null,
          approval_id: approval.approval_id,
          permission_id: ctx.permission_id,
        },
      };
    }
  }

  /** Completes an already-audited ALLOW as FAILED after a pre-execution refusal. */
  private async failAllowedOperation(
    ctx: SendEmailContext,
    details: Record<string, unknown>,
    policyLatency: number,
    decisionEventId: string,
    operationId: string,
    statusCode: number,
    reasonCode: string,
    reasonHuman: string,
  ): Promise<EnforcementOutcome> {
    let failureEvent = null;
    try {
      failureEvent = await appendDecisionAudit(this.deps.audit, this.now, {
        org_id: ctx.agent.org_id,
        agent_id: ctx.agent.agent_id,
        task_id: ctx.task_id,
        tool_name: 'send_email',
        input_hash: ctx.input_hash,
        decision: 'ALLOW',
        reason_code: reasonCode,
        reason_human: reasonHuman,
        risk_level: 'high',
        latency_ms: performance.now() - ctx.started_at,
        policy_latency_ms: policyLatency,
        execution_status: 'FAILED',
        event_type: 'execution',
        decision_event_id: decisionEventId,
        details,
      });
    } catch (error) {
      this.log('error', 'audit append failed for allowed-operation failure', { error: String(error) });
    }
    const body = {
      ...this.blockBody(ctx, reasonCode, reasonHuman),
      event_id: decisionEventId,
      execution_event_id: failureEvent?.event_id ?? null,
    };
    await this.deps.operations
      .complete(operationId, {
        status: 'FAILED',
        response_status: statusCode,
        response_body: body,
        decision_event_id: decisionEventId,
        execution_event_id: failureEvent?.event_id ?? null,
      })
      .catch((error: unknown) =>
        this.log('error', 'failed to complete failed operation', {
          error: String(error),
          operation_id: operationId,
        }),
      );
    return { status_code: statusCode, body };
  }

  private async block(
    ctx: SendEmailContext,
    details: Record<string, unknown>,
    statusCode: number,
    reasonCode: string,
    reasonHuman: string,
    riskLevel: 'low' | 'medium' | 'high' | 'critical',
    policyLatency = 0,
  ): Promise<EnforcementOutcome> {
    const body = this.blockBody(ctx, reasonCode, reasonHuman);
    try {
      const event = await appendDecisionAudit(this.deps.audit, this.now, {
        org_id: ctx.agent.org_id,
        agent_id: ctx.agent.agent_id,
        task_id: ctx.task_id,
        tool_name: 'send_email',
        input_hash: ctx.input_hash,
        decision: 'BLOCK',
        reason_code: reasonCode,
        reason_human: reasonHuman,
        risk_level: riskLevel,
        latency_ms: performance.now() - ctx.started_at,
        policy_latency_ms: policyLatency,
        execution_status: 'NOT_EXECUTED',
        details,
      });
      body.event_id = event.event_id;
      return { status_code: statusCode, body };
    } catch (error) {
      this.log('error', 'audit append failed for blocked action', { error: String(error), reason_code: reasonCode });
      return {
        status_code: 503,
        body: this.blockBody(
          ctx,
          'AUDIT_UNAVAILABLE',
          'Audit storage is unavailable; execution is refused (fail closed).',
        ),
      };
    }
  }

  private blockBody(ctx: SendEmailContext, reasonCode: string, reasonHuman: string): Record<string, unknown> {
    return {
      decision: 'BLOCK',
      authorized: false,
      executed: false,
      execution_status: 'NOT_EXECUTED',
      reason_code: reasonCode,
      reason_human: reasonHuman,
      event_id: null,
      permission_id: ctx.permission_id,
      retry: retryDirective('NOT_EXECUTED'),
    };
  }

  private log(level: 'info' | 'warn' | 'error', message: string, fields?: Record<string, unknown>): void {
    if (this.deps.log) this.deps.log(level, message, fields);
    else if (level === 'error') console.error(JSON.stringify({ level, message, ...fields }));
  }
}
