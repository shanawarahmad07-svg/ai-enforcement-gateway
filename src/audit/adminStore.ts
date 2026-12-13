import type { Database, Query, Row } from '../db/database.ts';
import { canonicalJson } from '../util/canonical.ts';
import { newEventId, sha256Hex } from '../util/hash.ts';
import { GENESIS_HASH } from './eventHash.ts';

export interface AdminAuditInput {
  chain_id: string;
  org_id: string | null;
  admin_id: string;
  credential_id: string;
  action: string;
  target: string | null;
  outcome: string;
  details?: Record<string, unknown>;
  ts?: string;
}

export interface AdminAuditEvent extends AdminAuditInput {
  seq: number;
  event_id: string;
  details: Record<string, unknown>;
  ts: string;
  prev_hash: string;
  event_hash: string;
  created_at: string;
}

export interface AdminAuditReport {
  ok: boolean;
  chain_id: string;
  checked: number;
  head_hash: string | null;
  first_bad_seq: number | null;
  reason: string | null;
}

export interface AdminAuditStore {
  append(input: AdminAuditInput): Promise<AdminAuditEvent>;
  list(chainId: string, limit: number): Promise<AdminAuditEvent[]>;
  verify(chainId: string): Promise<AdminAuditReport>;
}

/**
 * Tamper-evident log for administrator actions.
 *
 * It is deliberately separate from the enforcement chain: verifying an
 * organization's decision history must not require trusting or replaying
 * administrative traffic. Each chain_id (an organization id, or "global" for
 * global administrators) is an independent hash chain.
 */
export class SqlAdminAuditStore implements AdminAuditStore {
  private readonly db: Database;
  private readonly tails = new Map<string, Promise<unknown>>();

  constructor(db: Database) {
    this.db = db;
  }

  append(input: AdminAuditInput): Promise<AdminAuditEvent> {
    const previous = this.tails.get(input.chain_id) ?? Promise.resolve();
    const run = previous.then(
      () => this.appendLocked(input),
      () => this.appendLocked(input),
    );
    this.tails.set(
      input.chain_id,
      run.then(
        () => undefined,
        () => undefined,
      ),
    );
    return run;
  }

  private async appendLocked(input: AdminAuditInput): Promise<AdminAuditEvent> {
    return this.db.transaction(async (query: Query) => {
      await query(
        `INSERT INTO admin_audit_chain_head (chain_id, last_seq, last_hash)
         VALUES ($1, 0, $2)
         ON CONFLICT (chain_id) DO NOTHING`,
        [input.chain_id, GENESIS_HASH],
      );
      const headRows = await query(
        `SELECT last_seq, last_hash FROM admin_audit_chain_head WHERE chain_id = $1 FOR UPDATE`,
        [input.chain_id],
      );
      const head = headRows[0];
      if (!head) throw new Error('ADMIN_AUDIT_CHAIN_HEAD_MISSING');

      const ts = input.ts ?? new Date().toISOString();
      const event: AdminAuditEvent = {
        ...input,
        details: input.details ?? {},
        ts,
        seq: Number(head.last_seq) + 1,
        event_id: newEventId(),
        prev_hash: String(head.last_hash),
        event_hash: '',
        created_at: ts,
      };
      event.event_hash = computeAdminEventHash(event, event.prev_hash);

      await query(
        `INSERT INTO admin_audit_events (
           chain_id, seq, event_id, org_id, admin_id, credential_id, action, target,
           outcome, details, ts, prev_hash, event_hash
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,$13)`,
        [
          event.chain_id,
          event.seq,
          event.event_id,
          event.org_id,
          event.admin_id,
          event.credential_id,
          event.action,
          event.target,
          event.outcome,
          JSON.stringify(event.details),
          event.ts,
          event.prev_hash,
          event.event_hash,
        ],
      );
      await query(
        `UPDATE admin_audit_chain_head SET last_seq = $1, last_hash = $2, updated_at = now() WHERE chain_id = $3`,
        [event.seq, event.event_hash, event.chain_id],
      );
      return event;
    });
  }

  async list(chainId: string, limit: number): Promise<AdminAuditEvent[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit) || 50, 1), 500);
    const rows = await this.db.query(
      `SELECT * FROM admin_audit_events WHERE chain_id = $1 ORDER BY seq DESC LIMIT $2`,
      [chainId, safeLimit],
    );
    return rows.map(rowToEvent);
  }

  async verify(chainId: string): Promise<AdminAuditReport> {
    const rows = await this.db.query(`SELECT * FROM admin_audit_events WHERE chain_id = $1 ORDER BY seq ASC`, [
      chainId,
    ]);
    let prevHash = GENESIS_HASH;
    let checked = 0;
    for (const row of rows) {
      const event = rowToEvent(row);
      if (event.prev_hash !== prevHash) {
        return { ok: false, chain_id: chainId, checked, head_hash: prevHash, first_bad_seq: event.seq, reason: 'PREV_HASH_MISMATCH' };
      }
      if (computeAdminEventHash(event, prevHash) !== event.event_hash) {
        return { ok: false, chain_id: chainId, checked, head_hash: prevHash, first_bad_seq: event.seq, reason: 'EVENT_HASH_MISMATCH' };
      }
      prevHash = event.event_hash;
      checked++;
    }
    const headRows = await this.db.query(
      `SELECT last_seq, last_hash FROM admin_audit_chain_head WHERE chain_id = $1`,
      [chainId],
    );
    const head = headRows[0];
    if (!head) {
      return { ok: true, chain_id: chainId, checked, head_hash: null, first_bad_seq: null, reason: null };
    }
    if (Number(head.last_seq) !== checked || String(head.last_hash) !== prevHash) {
      return { ok: false, chain_id: chainId, checked, head_hash: prevHash, first_bad_seq: Number(head.last_seq) > checked ? checked + 1 : null, reason: 'CHAIN_HEAD_MISMATCH' };
    }
    return { ok: true, chain_id: chainId, checked, head_hash: prevHash, first_bad_seq: null, reason: null };
  }
}

export function computeAdminEventHash(event: AdminAuditEvent, prevHash: string): string {
  return sha256Hex(
    canonicalJson({
      chain_id: event.chain_id,
      event_id: event.event_id,
      org_id: event.org_id,
      admin_id: event.admin_id,
      credential_id: event.credential_id,
      action: event.action,
      target: event.target,
      outcome: event.outcome,
      details: event.details,
      ts: event.ts,
      prev_hash: prevHash,
    }),
  );
}

function rowToEvent(row: Row): AdminAuditEvent {
  return {
    chain_id: String(row.chain_id),
    seq: Number(row.seq),
    event_id: String(row.event_id),
    org_id: row.org_id === null ? null : String(row.org_id),
    admin_id: String(row.admin_id),
    credential_id: String(row.credential_id),
    action: String(row.action),
    target: row.target === null ? null : String(row.target),
    outcome: String(row.outcome),
    details: parseJson(row.details),
    ts: toIso(row.ts),
    prev_hash: String(row.prev_hash),
    event_hash: String(row.event_hash),
    created_at: toIso(row.created_at),
  };
}

function parseJson(value: unknown): Record<string, unknown> {
  if (typeof value === 'string') return JSON.parse(value) as Record<string, unknown>;
  if (typeof value === 'object' && value !== null) return value as Record<string, unknown>;
  return {};
}

function toIso(value: unknown): string {
  return value instanceof Date ? value.toISOString() : new Date(String(value)).toISOString();
}

export type { Query };
