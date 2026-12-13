import { randomUUID } from 'node:crypto';
import type { Database, Row } from '../db/database.ts';
import { setTenantContext, withTenant } from '../db/tenant.ts';

export type OperationStatus = 'PENDING' | 'EXECUTED' | 'FAILED' | 'UNKNOWN';

export interface OperationRecord {
  operation_id: string;
  org_id: string;
  agent_id: string;
  task_id: string;
  permission_id: string;
  tool_name: string;
  idempotency_key: string;
  request_hash: string;
  status: OperationStatus;
  response_status: number | null;
  response_body: Record<string, unknown> | null;
  provider_message_id: string | null;
  decision_event_id: string | null;
  execution_event_id: string | null;
  last_reconciled_at: string | null;
  created_at: string;
  updated_at: string;
}

export type ClaimResult =
  | { kind: 'new'; operation: OperationRecord }
  | { kind: 'replay'; operation: OperationRecord }
  | { kind: 'conflict'; operation: OperationRecord }
  | { kind: 'in_progress'; operation: OperationRecord };

export class OperationStore {
  private readonly db: Database;

  constructor(db: Database) {
    this.db = db;
  }

  claim(input: {
    org_id: string;
    agent_id: string;
    task_id: string;
    permission_id: string;
    tool_name: string;
    idempotency_key: string;
    request_hash: string;
  }): Promise<ClaimResult> {
    return this.db.transaction(async (query) => {
      await setTenantContext(query, input.org_id);
      const inserted = await query(
        `INSERT INTO operations (
           operation_id, org_id, agent_id, task_id, permission_id, tool_name,
           idempotency_key, request_hash, status
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'PENDING')
         ON CONFLICT (org_id, idempotency_key) DO NOTHING
         RETURNING *`,
        [
          randomUUID(),
          input.org_id,
          input.agent_id,
          input.task_id,
          input.permission_id,
          input.tool_name,
          input.idempotency_key,
          input.request_hash,
        ],
      );
      if (inserted[0]) return { kind: 'new', operation: rowToOperation(inserted[0]) };

      const rows = await query(
        `SELECT * FROM operations WHERE org_id = $1 AND idempotency_key = $2 FOR UPDATE`,
        [input.org_id, input.idempotency_key],
      );
      const row = rows[0];
      if (!row) throw new Error('OPERATION_CLAIM_LOST');

      const operation = rowToOperation(row);
      if (operation.request_hash !== input.request_hash) return { kind: 'conflict', operation };
      if (operation.status === 'PENDING') return { kind: 'in_progress', operation };
      return { kind: 'replay', operation };
    });
  }

  async complete(
    operationId: string,
    result: {
      status: Exclude<OperationStatus, 'PENDING'>;
      response_status: number;
      response_body: Record<string, unknown>;
      provider_message_id?: string | null;
      decision_event_id?: string | null;
      execution_event_id?: string | null;
    },
  ): Promise<OperationRecord> {
    const rows = await this.db.query(
      `UPDATE operations SET
         status = $1,
         response_status = $2,
         response_body = $3::jsonb,
         provider_message_id = $4,
         decision_event_id = $5,
         execution_event_id = $6,
         updated_at = now()
       WHERE operation_id = $7
       RETURNING *`,
      [
        result.status,
        result.response_status,
        JSON.stringify(result.response_body),
        result.provider_message_id ?? null,
        result.decision_event_id ?? null,
        result.execution_event_id ?? null,
        operationId,
      ],
    );
    const row = rows[0];
    if (!row) throw new Error('OPERATION_NOT_FOUND');
    return rowToOperation(row);
  }

  async markUnknown(operationId: string, orgId: string): Promise<OperationRecord | null> {
    return withTenant(this.db, orgId, async (query) => {
      const rows = await query(
        `UPDATE operations SET
           status = 'UNKNOWN',
           response_status = 502,
           response_body = '{"decision":"ALLOW","authorized":true,"executed":false,"execution_status":"UNKNOWN","reason_code":"RECONCILED_UNKNOWN","reason_human":"Operation was stuck PENDING and has been marked UNKNOWN by an administrator. Reconcile provider status before retrying."}'::jsonb,
           updated_at = now()
         WHERE operation_id = $1 AND org_id = $2 AND status = 'PENDING'
         RETURNING *`,
        [operationId, orgId],
      );
      return rows[0] ? rowToOperation(rows[0]) : null;
    });
  }

  async get(operationId: string, orgId: string): Promise<OperationRecord | null> {
    return withTenant(this.db, orgId, async (query) => {
      const rows = await query(
        `SELECT * FROM operations WHERE operation_id = $1 AND org_id = $2`,
        [operationId, orgId],
      );
      return rows[0] ? rowToOperation(rows[0]) : null;
    });
  }

  async markReconciled(
    operationId: string,
    orgId: string,
    result: {
      status: 'EXECUTED' | 'FAILED';
      response_status: number;
      response_body: Record<string, unknown>;
      provider_message_id: string | null;
      execution_event_id?: string | null;
    },
  ): Promise<OperationRecord | null> {
    return withTenant(this.db, orgId, async (query) => {
      const rows = await query(
        `UPDATE operations SET
           status = $1,
           response_status = $2,
           response_body = $3::jsonb,
           provider_message_id = COALESCE($4, provider_message_id),
           execution_event_id = COALESCE($5, execution_event_id),
           last_reconciled_at = now(),
           updated_at = now()
         WHERE operation_id = $6 AND org_id = $7 AND status IN ('PENDING','UNKNOWN')
         RETURNING *`,
        [
          result.status,
          result.response_status,
          JSON.stringify(result.response_body),
          result.provider_message_id,
          result.execution_event_id ?? null,
          operationId,
          orgId,
        ],
      );
      return rows[0] ? rowToOperation(rows[0]) : null;
    });
  }

  async listReconcilable(orgId: string, olderThan: Date, limit: number): Promise<OperationRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit) || 50, 1), 500);
    return withTenant(this.db, orgId, async (query) => {
      const rows = await query(
        `SELECT * FROM operations
         WHERE org_id = $1 AND status IN ('PENDING','UNKNOWN') AND updated_at < $2
         ORDER BY created_at ASC LIMIT $3`,
        [orgId, olderThan.toISOString(), safeLimit],
      );
      return rows.map(rowToOperation);
    });
  }

  async list(orgId: string, status: OperationStatus | null, limit: number): Promise<OperationRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit) || 50, 1), 500);
    return withTenant(this.db, orgId, async (query) => {
      const rows = status
        ? await query(
            `SELECT * FROM operations WHERE org_id = $1 AND status = $2 ORDER BY created_at DESC LIMIT $3`,
            [orgId, status, safeLimit],
          )
        : await query(`SELECT * FROM operations WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2`, [
            orgId,
            safeLimit,
          ]);
      return rows.map(rowToOperation);
    });
  }
}

function rowToOperation(row: Row): OperationRecord {
  return {
    operation_id: String(row.operation_id),
    org_id: String(row.org_id),
    agent_id: String(row.agent_id),
    task_id: String(row.task_id),
    permission_id: String(row.permission_id),
    tool_name: String(row.tool_name),
    idempotency_key: String(row.idempotency_key),
    request_hash: String(row.request_hash),
    status: row.status as OperationStatus,
    response_status: row.response_status === null ? null : Number(row.response_status),
    response_body: parseBody(row.response_body),
    provider_message_id: row.provider_message_id === null ? null : String(row.provider_message_id),
    decision_event_id: row.decision_event_id === null ? null : String(row.decision_event_id),
    execution_event_id: row.execution_event_id === null ? null : String(row.execution_event_id),
    last_reconciled_at: row.last_reconciled_at === null || row.last_reconciled_at === undefined ? null : toIso(row.last_reconciled_at),
    created_at: toIso(row.created_at),
    updated_at: toIso(row.updated_at),
  };
}

function parseBody(value: unknown): Record<string, unknown> | null {
  if (value === null || value === undefined) return null;
  if (typeof value === 'string') return JSON.parse(value) as Record<string, unknown>;
  return value as Record<string, unknown>;
}

function toIso(value: unknown): string {
  return value instanceof Date ? value.toISOString() : new Date(String(value)).toISOString();
}
