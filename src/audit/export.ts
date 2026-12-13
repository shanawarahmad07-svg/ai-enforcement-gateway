import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import type { Database } from '../db/database.ts';
import type { AuditEvent } from '../types.ts';
import { canonicalJson } from '../util/canonical.ts';

export interface AuditExportOptions {
  orgId: string;
  url: string;
  secret: string;
  batchSize?: number;
  fetchImpl?: typeof fetch;
}

export interface AuditExportResult {
  exported: number;
  checkpoint_seq: number;
  checkpoint_hash: string | null;
}

/**
 * Exports audit events to a customer-controlled HTTPS endpoint with a
 * checkpoint hash and an HMAC. Re-exporting is idempotent because the
 * checkpoint only advances after the receiver acknowledges the batch.
 *
 * This is what turns the local hash chain from "tamper-evident if the database
 * is trusted" into "tamper-evident against a database operator": a rewritten
 * chain no longer matches the externally stored checkpoint.
 */
export async function exportAuditBatch(
  db: Database,
  options: AuditExportOptions,
): Promise<AuditExportResult> {
  const batchSize = Math.min(Math.max(options.batchSize ?? 200, 1), 1000);
  const stateRows = await db.query(`SELECT last_seq FROM audit_export_state WHERE org_id = $1`, [
    options.orgId,
  ]);
  const lastSeq = Number(stateRows[0]?.last_seq ?? 0);
  const rows = await db.query(
    `SELECT * FROM audit_events WHERE org_id = $1 AND seq > $2 ORDER BY seq ASC LIMIT $3`,
    [options.orgId, lastSeq, batchSize],
  );
  if (rows.length === 0) {
    return { exported: 0, checkpoint_seq: lastSeq, checkpoint_hash: null };
  }

  const events = rows.map(rowToEvent);
  const checkpoint = events[events.length - 1];
  if (!checkpoint) return { exported: 0, checkpoint_seq: lastSeq, checkpoint_hash: null };

  const generatedAt = new Date().toISOString();
  const nonce = randomUUID();
  const payload = {
    schema: 'aeg-audit-export-v1',
    org_id: options.orgId,
    generated_at: generatedAt,
    nonce,
    checkpoint: { seq: checkpoint.seq, hash: checkpoint.event_hash },
    events,
  };
  const body = JSON.stringify(payload);
  const signature = createHmac('sha256', options.secret).update(canonicalJson(payload), 'utf8').digest('hex');

  const fetchImpl = options.fetchImpl ?? fetch;
  const response = await fetchImpl(options.url, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-aeg-org-id': options.orgId,
      'x-aeg-signature': signature,
      'x-aeg-timestamp': generatedAt,
      'x-aeg-nonce': nonce,
    },
    body,
    redirect: 'error',
    signal: AbortSignal.timeout(10_000),
  });
  if (!response.ok) {
    throw new Error(`Audit export receiver returned HTTP ${response.status}.`);
  }

  await db.query(
    `INSERT INTO audit_export_state (org_id, last_seq, last_hash, updated_at)
     VALUES ($1,$2,$3,now())
     ON CONFLICT (org_id) DO UPDATE SET
       last_seq = EXCLUDED.last_seq,
       last_hash = EXCLUDED.last_hash,
       updated_at = now()`,
    [options.orgId, checkpoint.seq, checkpoint.event_hash],
  );

  return { exported: events.length, checkpoint_seq: checkpoint.seq, checkpoint_hash: checkpoint.event_hash };
}

/**
 * Receiver-side freshness check. A signed batch is replayable by anyone who
 * captured it, so the receiver must also reject an old `generated_at` and store
 * the `nonce` to reject an exact duplicate.
 */
export function auditExportIsFresh(
  payload: unknown,
  maxAgeSeconds: number,
  now: Date = new Date(),
): boolean {
  if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) return false;
  const record = payload as Record<string, unknown>;
  if (typeof record.generated_at !== 'string') return false;
  if (typeof record.nonce !== 'string' || record.nonce.length < 16) return false;
  const generated = Date.parse(record.generated_at);
  if (!Number.isFinite(generated)) return false;
  const ageSeconds = (now.getTime() - generated) / 1000;
  // Reject future-dated batches beyond a small clock-skew allowance.
  return ageSeconds <= maxAgeSeconds && ageSeconds >= -60;
}

export type ExportReplayDecision =
  | { ok: true }
  | { ok: false; reason: 'STALE' | 'REPLAYED' | 'CAPACITY' };

/**
 * Small receiver-side guard for the freshness + nonce half of audit-export
 * replay protection. A customer endpoint can wrap it around
 * `verifyAuditExportSignature`:
 *
 *   const guard = new ExportReplayGuard(300);
 *   if (!verifyAuditExportSignature(payload, signature, secret)) reject();
 *   const decision = guard.check(payload);
 *   if (!decision.ok) reject(decision.reason);
 *
 * It stores accepted nonces for the freshness window. It is deliberately
 * in-process and bounded; multi-replica receivers should back the same check
 * with a shared store.
 */
export class ExportReplayGuard {
  private readonly seen = new Map<string, number>();
  private readonly maxAgeSeconds: number;
  private readonly maxEntries: number;

  constructor(maxAgeSeconds = 300, maxEntries = 10_000) {
    this.maxAgeSeconds = Math.max(1, Math.trunc(maxAgeSeconds));
    this.maxEntries = Math.max(1, Math.trunc(maxEntries));
  }

  check(payload: unknown, now: Date = new Date()): ExportReplayDecision {
    if (!auditExportIsFresh(payload, this.maxAgeSeconds, now)) {
      return { ok: false, reason: 'STALE' };
    }
    const record = payload as Record<string, unknown>;
    const orgId = typeof record.org_id === 'string' ? record.org_id : '';
    const nonce = record.nonce as string;
    const key = `${orgId}:${nonce}`;
    this.prune(now.getTime());
    if (this.seen.has(key)) return { ok: false, reason: 'REPLAYED' };
    if (this.seen.size >= this.maxEntries) return { ok: false, reason: 'CAPACITY' };
    this.seen.set(key, now.getTime() + this.maxAgeSeconds * 1_000);
    return { ok: true };
  }

  private prune(nowMs: number): void {
    for (const [key, expiresAt] of this.seen) {
      if (expiresAt <= nowMs) this.seen.delete(key);
    }
  }
}

export function verifyAuditExportSignature(
  payload: unknown,
  signature: string,
  secret: string,
): boolean {
  const expected = createHmac('sha256', secret).update(canonicalJson(payload), 'utf8').digest();
  const provided = Buffer.from(signature, 'hex');
  if (provided.length !== expected.length) return false;
  return timingSafeEqual(provided, expected);
}

function rowToEvent(row: Record<string, unknown>): AuditEvent {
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
