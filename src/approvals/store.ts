import { randomUUID } from 'node:crypto';
import type { Database, Row } from '../db/database.ts';
import { withTenant } from '../db/tenant.ts';
import type { ApprovalRequest, ApprovalRequestInput, ApprovalResolution, ApprovalStatus } from './types.ts';

/**
 * Durable approval requests.
 *
 * Matching is by (org, agent, task, permission, tool, request_hash), not by the
 * Idempotency-Key, so an agent that retries an approved call with a fresh key
 * still resumes the same decision. The stored idempotency-key hash is retained
 * for investigation only.
 */
export class ApprovalStore {
  private readonly db: Database;

  constructor(db: Database) {
    this.db = db;
  }

  /**
   * Returns the current decision for this exact action, or creates a pending
   * request. A rejected request blocks identical retries until it expires.
   */
  async getOrCreate(
    input: ApprovalRequestInput,
    ttlSeconds: number,
    now: Date,
  ): Promise<ApprovalResolution> {
    if (!Number.isInteger(ttlSeconds) || ttlSeconds < 1) {
      throw new Error('INVALID_APPROVAL_TTL');
    }
    return withTenant(this.db, input.org_id, async (query) => {
      const rows = await query(
        `SELECT * FROM approval_requests
          WHERE org_id = $1 AND agent_id = $2 AND task_id = $3
            AND permission_id = $4 AND tool_name = $5 AND request_hash = $6
          ORDER BY requested_at DESC
          LIMIT 1
          FOR UPDATE`,
        [
          input.org_id,
          input.agent_id,
          input.task_id,
          input.permission_id,
          input.tool_name,
          input.request_hash,
        ],
      );
      const latest = rows[0] ? rowToApproval(rows[0]) : null;
      if (latest !== null && Date.parse(latest.expires_at) > now.getTime()) {
        if (latest.status === 'approved') return { kind: 'approved', approval: latest };
        if (latest.status === 'pending') return { kind: 'pending', approval: latest };
        if (latest.status === 'rejected') return { kind: 'rejected', approval: latest };
      }

      const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString();
      const inserted = await query(
        `INSERT INTO approval_requests (
           approval_id, org_id, agent_id, task_id, permission_id, tool_name, action,
           request_hash, idempotency_key_hash, summary, status, requested_at, expires_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,'pending',$11,$12)
         RETURNING *`,
        [
          randomUUID(),
          input.org_id,
          input.agent_id,
          input.task_id,
          input.permission_id,
          input.tool_name,
          input.action,
          input.request_hash,
          input.idempotency_key_hash,
          JSON.stringify(input.summary),
          now.toISOString(),
          expiresAt,
        ],
      );
      const row = inserted[0];
      if (!row) throw new Error('APPROVAL_INSERT_FAILED');
      return { kind: 'pending', approval: rowToApproval(row) };
    });
  }

  /**
   * Marks pending/approved requests whose expiry has passed as `expired`.
   *
   * Expiry is not a decision, so `decided_at`/`decided_by` stay untouched.
   * Running this before reads keeps the operator queue accurate even when the
   * background maintenance job has not run yet.
   */
  async expireStale(orgId: string, now: Date): Promise<number> {
    return withTenant(this.db, orgId, async (query) => {
      const rows = await query(
        `WITH expired AS (
           UPDATE approval_requests
              SET status = 'expired'
            WHERE org_id = $1
              AND status IN ('pending', 'approved')
              AND expires_at <= $2
            RETURNING 1
         ) SELECT count(*)::int AS count FROM expired`,
        [orgId, now.toISOString()],
      );
      return Number(rows[0]?.count ?? 0);
    });
  }

  async get(orgId: string, approvalId: string, now: Date = new Date()): Promise<ApprovalRequest | null> {
    await this.expireStale(orgId, now);
    return withTenant(this.db, orgId, async (query) => {
      const rows = await query(
        `SELECT * FROM approval_requests WHERE org_id = $1 AND approval_id = $2`,
        [orgId, approvalId],
      );
      return rows[0] ? rowToApproval(rows[0]) : null;
    });
  }

  async list(
    orgId: string,
    status: ApprovalStatus | null,
    limit: number,
    now: Date = new Date(),
  ): Promise<ApprovalRequest[]> {
    await this.expireStale(orgId, now);
    const safeLimit = Math.min(Math.max(Math.trunc(limit) || 50, 1), 500);
    return withTenant(this.db, orgId, async (query) => {
      const rows = status
        ? await query(
            `SELECT * FROM approval_requests
              WHERE org_id = $1 AND status = $2
              ORDER BY requested_at DESC LIMIT $3`,
            [orgId, status, safeLimit],
          )
        : await query(
            `SELECT * FROM approval_requests
              WHERE org_id = $1
              ORDER BY requested_at DESC LIMIT $2`,
            [orgId, safeLimit],
          );
      return rows.map(rowToApproval);
    });
  }

  /** Approves or rejects a pending, unexpired request. Returns null on a stale request. */
  async decide(
    orgId: string,
    approvalId: string,
    decision: 'approved' | 'rejected',
    decidedBy: string,
    now: Date,
  ): Promise<ApprovalRequest | null> {
    return withTenant(this.db, orgId, async (query) => {
      const rows = await query(
        `UPDATE approval_requests
            SET status = $3,
                decided_at = $4,
                decided_by = $5
          WHERE org_id = $1 AND approval_id = $2
            AND status = 'pending' AND expires_at > $4
          RETURNING *`,
        [orgId, approvalId, decision, now.toISOString(), decidedBy],
      );
      if (rows[0]) return rowToApproval(rows[0]);
      // Surface an accurate status instead of leaving an expired row "pending".
      await query(
        `UPDATE approval_requests
            SET status = 'expired'
          WHERE org_id = $1 AND approval_id = $2
            AND status IN ('pending', 'approved') AND expires_at <= $3`,
        [orgId, approvalId, now.toISOString()],
      );
      return null;
    });
  }

  /**
   * Atomically burns an approved request. Returns null if it is no longer
   * approved or has expired, which makes the caller fail closed.
   */
  async consume(orgId: string, approvalId: string, now: Date): Promise<ApprovalRequest | null> {
    return withTenant(this.db, orgId, async (query) => {
      const rows = await query(
        `UPDATE approval_requests
            SET status = 'consumed', consumed_at = $3
          WHERE org_id = $1 AND approval_id = $2
            AND status = 'approved' AND expires_at > $3
          RETURNING *`,
        [orgId, approvalId, now.toISOString()],
      );
      return rows[0] ? rowToApproval(rows[0]) : null;
    });
  }

  async linkOperation(
    orgId: string,
    approvalId: string,
    operationId: string,
    decisionEventId: string | null,
  ): Promise<void> {
    await withTenant(this.db, orgId, async (query) => {
      await query(
        `UPDATE approval_requests
            SET operation_id = $3, decision_event_id = COALESCE($4, decision_event_id)
          WHERE org_id = $1 AND approval_id = $2`,
        [orgId, approvalId, operationId, decisionEventId],
      );
    });
  }
}

function rowToApproval(row: Row): ApprovalRequest {
  return {
    approval_id: String(row.approval_id),
    org_id: String(row.org_id),
    agent_id: String(row.agent_id),
    task_id: String(row.task_id),
    permission_id: String(row.permission_id),
    tool_name: String(row.tool_name),
    action: String(row.action),
    request_hash: String(row.request_hash),
    idempotency_key_hash: String(row.idempotency_key_hash),
    summary: parseSummary(row.summary),
    status: row.status as ApprovalStatus,
    requested_at: toIso(row.requested_at),
    expires_at: toIso(row.expires_at),
    decided_at: row.decided_at === null || row.decided_at === undefined ? null : toIso(row.decided_at),
    decided_by: row.decided_by === null || row.decided_by === undefined ? null : String(row.decided_by),
    consumed_at: row.consumed_at === null || row.consumed_at === undefined ? null : toIso(row.consumed_at),
    operation_id: row.operation_id === null || row.operation_id === undefined ? null : String(row.operation_id),
    decision_event_id:
      row.decision_event_id === null || row.decision_event_id === undefined
        ? null
        : String(row.decision_event_id),
  };
}

function parseSummary(value: unknown): Record<string, unknown> {
  if (typeof value === 'string') return JSON.parse(value) as Record<string, unknown>;
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return {};
}

function toIso(value: unknown): string {
  return value instanceof Date ? value.toISOString() : new Date(String(value)).toISOString();
}
