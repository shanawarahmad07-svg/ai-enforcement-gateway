import type { Database, Query, Row } from '../db/database.ts';
import { setTenantContext, withTenant } from '../db/tenant.ts';
import type {
  PermissionFailureCode,
  PermissionPayload,
  PermissionRecord,
  SignedPermission,
} from './types.ts';

export type ConsumeResult =
  | { ok: true; record: PermissionRecord }
  | { ok: false; code: PermissionFailureCode; message: string };

export class PermissionStore {
  private readonly db: Database;

  constructor(db: Database) {
    this.db = db;
  }

  async register(signed: SignedPermission): Promise<{ created: boolean; record: PermissionRecord }> {
    const payload = signed.payload;
    return withTenant(this.db, payload.org_id, async (query) => {
      const inserted = await query(
        `INSERT INTO permission_records (
           permission_id, org_id, agent_id, task_id, permission, actions, payload,
           signature, key_id, issuer, nonce, issued_at, expires_at, max_uses
         ) VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8,$9,$10,$11,$12,$13,$14)
         ON CONFLICT (permission_id) DO NOTHING
         RETURNING permission_id`,
        [
          payload.permission_id,
          payload.org_id,
          payload.agent_id,
          payload.task_id,
          payload.permission,
          JSON.stringify(payload.actions),
          JSON.stringify(payload),
          signed.signature,
          payload.key_id,
          payload.issuer,
          payload.nonce,
          payload.issued_at,
          payload.expires_at,
          payload.max_uses,
        ],
      );

      const rows = await query(`SELECT * FROM permission_records WHERE permission_id = $1`, [
        payload.permission_id,
      ]);
      const record = rows[0] ? rowToRecord(rows[0]) : null;
      if (!record) throw new Error('PERMISSION_INSERT_FAILED');
      return { created: inserted.length > 0, record };
    });
  }

  async get(permissionId: string): Promise<PermissionRecord | null> {
    const rows = await this.db.query(`SELECT * FROM permission_records WHERE permission_id = $1`, [permissionId]);
    return rows[0] ? rowToRecord(rows[0]) : null;
  }

  async revoke(permissionId: string, orgId?: string): Promise<boolean> {
    const run = async (query: Query): Promise<boolean> => {
      const rows = await query(
        `UPDATE permission_records SET revoked_at = now() WHERE permission_id = $1 AND revoked_at IS NULL RETURNING permission_id`,
        [permissionId],
      );
      return rows.length > 0;
    };
    return orgId === undefined ? run(this.db.query) : withTenant(this.db, orgId, run);
  }

  async list(orgId: string, limit: number): Promise<PermissionRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit) || 50, 1), 500);
    return withTenant(this.db, orgId, async (query) => {
      const rows = await query(
        `SELECT * FROM permission_records WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2`,
        [orgId, safeLimit],
      );
      return rows.map(rowToRecord);
    });
  }

  async consume(
    permissionId: string,
    binding: { org_id: string; agent_id: string; task_id: string; action: string },
    now: Date,
  ): Promise<ConsumeResult> {
    return this.db.transaction(async (query) => {
      await setTenantContext(query, binding.org_id);
      const rows = await query(`SELECT * FROM permission_records WHERE permission_id = $1 FOR UPDATE`, [
        permissionId,
      ]);
      const row = rows[0];
      if (!row) return failure('PERMISSION_NOT_FOUND', 'No permission record exists for this permission_id.');

      const record = rowToRecord(row);
      if (record.org_id !== binding.org_id) {
        return failure('PERMISSION_ORG_MISMATCH', 'Permission belongs to a different organization.');
      }
      if (record.agent_id !== binding.agent_id) {
        return failure('PERMISSION_AGENT_MISMATCH', 'Permission is not assigned to the authenticated agent.');
      }
      if (record.task_id !== binding.task_id) {
        return failure('PERMISSION_TASK_MISMATCH', 'Permission is bound to a different task_id.');
      }
      if (!record.actions.includes(binding.action as never)) {
        return failure('PERMISSION_ACTION_DENIED', 'Permission does not grant this action.');
      }
      if (record.revoked_at !== null) {
        return failure('PERMISSION_REVOKED', 'Permission has been revoked.');
      }
      if (Date.parse(record.expires_at) <= now.getTime()) {
        return failure('PERMISSION_EXPIRED', 'Permission has expired.');
      }
      if (record.uses >= record.max_uses) {
        return failure('PERMISSION_EXHAUSTED', 'Permission usage limit has been reached.');
      }

      const updated = await query(
        `UPDATE permission_records SET uses = uses + 1 WHERE permission_id = $1 RETURNING uses`,
        [permissionId],
      );
      record.uses = Number(updated[0]?.uses ?? record.uses + 1);
      return { ok: true, record };
    });
  }
}

function failure(code: PermissionFailureCode, message: string): ConsumeResult {
  return { ok: false, code, message };
}

function rowToRecord(row: Row): PermissionRecord {
  const payload = parseJson(row.payload) as PermissionPayload;
  const actions = Array.isArray(row.actions) ? (row.actions as string[]) : (parseJson(row.actions) as string[]);
  return {
    permission_id: String(row.permission_id),
    org_id: String(row.org_id),
    agent_id: String(row.agent_id),
    task_id: String(row.task_id),
    payload,
    signature: String(row.signature),
    key_id: String(row.key_id),
    permission: row.permission as PermissionRecord['permission'],
    actions: actions as PermissionRecord['actions'],
    issuer: String(row.issuer),
    issued_at: toIso(row.issued_at),
    expires_at: toIso(row.expires_at),
    max_uses: Number(row.max_uses),
    uses: Number(row.uses),
    revoked_at: row.revoked_at === null ? null : toIso(row.revoked_at),
    created_at: toIso(row.created_at),
  };
}

function parseJson(value: unknown): unknown {
  if (typeof value === 'string') return JSON.parse(value);
  return value;
}

function toIso(value: unknown): string {
  return value instanceof Date ? value.toISOString() : new Date(String(value)).toISOString();
}
