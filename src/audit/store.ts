import type { AuditEvent, AuditEventInput, VerifyReport } from '../types.ts';
import type { Database, Query, Row } from '../db/database.ts';
import { computeEventHash, GENESIS_HASH } from './eventHash.ts';
import { newEventId } from '../util/hash.ts';
import { setTenantContext, withTenant } from '../db/tenant.ts';

export interface AuditStore {
  append(input: AuditEventInput): Promise<AuditEvent>;
  verify(orgId: string): Promise<VerifyReport>;
  list(orgId: string, limit: number): Promise<AuditEvent[]>;
}

export class SqlAuditStore implements AuditStore {
  private readonly db: Database;
  private tail: Promise<unknown> = Promise.resolve();

  constructor(db: Database) {
    this.db = db;
  }

  append(input: AuditEventInput): Promise<AuditEvent> {
    // Serialize chain extension in-process. Cross-process safety is provided by
    // SELECT ... FOR UPDATE on the per-organization chain head row.
    const run = this.tail.then(
      () => this.appendLocked(input),
      () => this.appendLocked(input),
    );
    this.tail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private async appendLocked(input: AuditEventInput): Promise<AuditEvent> {
    return this.db.transaction(async (query) => {
      await setTenantContext(query, input.org_id);
      await query(
        `INSERT INTO audit_chain_head (org_id, last_seq, last_hash)
         VALUES ($1, 0, $2)
         ON CONFLICT (org_id) DO NOTHING`,
        [input.org_id, GENESIS_HASH],
      );

      const headRows = await query(
        `SELECT last_seq, last_hash FROM audit_chain_head WHERE org_id = $1 FOR UPDATE`,
        [input.org_id],
      );
      const head = headRows[0];
      if (!head) throw new Error('AUDIT_CHAIN_HEAD_MISSING');

      const prevHash = String(head.last_hash);
      const seq = Number(head.last_seq) + 1;
      const event: AuditEvent = {
        ...input,
        seq,
        event_id: newEventId(),
        prev_hash: prevHash,
        event_hash: '',
        created_at: input.ts,
      };
      event.event_hash = computeEventHash(event, prevHash);

      await query(
        `INSERT INTO audit_events (
           seq, event_id, org_id, agent_id, task_id, ts, tool_name, action_type,
           input_hash, policy_id, policy_version, decision, reason_human, reason_code,
           risk_level, latency_ms, policy_latency_ms, execution_status, approval_id,
           event_type, decision_event_id, details, prev_hash, event_hash
         ) VALUES (
           $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22::jsonb,$23,$24
         )`,
        [
          event.seq,
          event.event_id,
          event.org_id,
          event.agent_id,
          event.task_id,
          event.ts,
          event.tool_name,
          event.action_type,
          event.input_hash,
          event.policy_id,
          event.policy_version,
          event.decision,
          event.reason_human,
          event.reason_code,
          event.risk_level,
          event.latency_ms,
          event.policy_latency_ms,
          event.execution_status,
          event.approval_id,
          event.event_type,
          event.decision_event_id,
          JSON.stringify(event.details),
          event.prev_hash,
          event.event_hash,
        ],
      );

      await query(
        `UPDATE audit_chain_head SET last_seq = $1, last_hash = $2, updated_at = now() WHERE org_id = $3`,
        [seq, event.event_hash, input.org_id],
      );

      return event;
    });
  }

  async verify(orgId: string): Promise<VerifyReport> {
    return withTenant(this.db, orgId, (query) => this.verifyScoped(query, orgId));
  }

  private async verifyScoped(query: Query, orgId: string): Promise<VerifyReport> {
    const rows = await query(`SELECT * FROM audit_events WHERE org_id = $1 ORDER BY seq ASC`, [orgId]);
    let prevHash = GENESIS_HASH;
    let checked = 0;

    for (const row of rows) {
      const event = rowToEvent(row);
      if (event.prev_hash !== prevHash) {
        return {
          ok: false,
          org_id: orgId,
          checked,
          head_hash: prevHash,
          first_bad_seq: event.seq,
          reason: 'PREV_HASH_MISMATCH',
        };
      }
      const expected = computeEventHash(event, prevHash);
      if (expected !== event.event_hash) {
        return {
          ok: false,
          org_id: orgId,
          checked,
          head_hash: prevHash,
          first_bad_seq: event.seq,
          reason: 'EVENT_HASH_MISMATCH',
        };
      }
      prevHash = event.event_hash;
      checked++;
    }

    const headRows = await query(
      `SELECT last_seq, last_hash FROM audit_chain_head WHERE org_id = $1`,
      [orgId],
    );
    const head = headRows[0];
    if (!head) {
      return { ok: true, org_id: orgId, checked, head_hash: null, first_bad_seq: null, reason: null };
    }
    if (Number(head.last_seq) !== checked || String(head.last_hash) !== prevHash) {
      return {
        ok: false,
        org_id: orgId,
        checked,
        head_hash: prevHash,
        first_bad_seq: Number(head.last_seq) > checked ? checked + 1 : null,
        reason: 'CHAIN_HEAD_MISMATCH',
      };
    }

    return { ok: true, org_id: orgId, checked, head_hash: prevHash, first_bad_seq: null, reason: null };
  }

  async list(orgId: string, limit: number): Promise<AuditEvent[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit) || 50, 1), 500);
    return withTenant(this.db, orgId, async (query) => {
      const rows = await query(
        `SELECT * FROM audit_events WHERE org_id = $1 ORDER BY seq DESC LIMIT $2`,
        [orgId, safeLimit],
      );
      return rows.map(rowToEvent);
    });
  }
}

function rowToEvent(row: Row): AuditEvent {
  return {
    seq: Number(row.seq),
    event_id: String(row.event_id),
    org_id: String(row.org_id),
    agent_id: String(row.agent_id),
    task_id: String(row.task_id),
    ts: toIso(row.ts),
    tool_name: String(row.tool_name),
    action_type: String(row.action_type),
    input_hash: String(row.input_hash),
    policy_id: String(row.policy_id),
    policy_version: String(row.policy_version),
    decision: row.decision as AuditEvent['decision'],
    reason_human: String(row.reason_human),
    reason_code: String(row.reason_code),
    risk_level: row.risk_level as AuditEvent['risk_level'],
    latency_ms: Number(row.latency_ms),
    policy_latency_ms: Number(row.policy_latency_ms),
    execution_status: row.execution_status as AuditEvent['execution_status'],
    approval_id: row.approval_id === null ? null : String(row.approval_id),
    event_type: row.event_type as AuditEvent['event_type'],
    decision_event_id: row.decision_event_id === null ? null : String(row.decision_event_id),
    details: parseDetails(row.details),
    prev_hash: String(row.prev_hash),
    event_hash: String(row.event_hash),
    created_at: toIso(row.created_at),
  };
}

function toIso(value: unknown): string {
  return value instanceof Date ? value.toISOString() : new Date(String(value)).toISOString();
}

function parseDetails(value: unknown): Record<string, unknown> {
  if (typeof value === 'string') return JSON.parse(value) as Record<string, unknown>;
  if (typeof value === 'object' && value !== null) return value as Record<string, unknown>;
  return {};
}

export type { Query };
