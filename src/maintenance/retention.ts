import type { Database } from '../db/database.ts';

export interface RetentionConfig {
  nonceRetentionHours: number;
  operationRetentionDays: number;
  rateLimitRetentionMinutes: number;
  /** Decided approvals (rejected/expired/consumed) are purged after this many days. */
  approvalRetentionDays?: number;
}

export interface RetentionReport {
  request_nonces: number;
  operations: number;
  rate_limit_buckets: number;
  approvals_expired: number;
  approval_requests: number;
}

/**
 * Deletes only derived/operational records. Audit events and administrator
 * audit events are never deleted here: doing so would break their hash chains.
 * Export audit records before applying any external retention policy.
 */
export async function runRetention(
  db: Database,
  config: RetentionConfig,
  now: Date = new Date(),
): Promise<RetentionReport> {
  const nonceCutoff = new Date(now.getTime() - config.nonceRetentionHours * 60 * 60 * 1000).toISOString();
  const operationCutoff = new Date(
    now.getTime() - config.operationRetentionDays * 24 * 60 * 60 * 1000,
  ).toISOString();
  const bucketCutoff = new Date(
    now.getTime() - config.rateLimitRetentionMinutes * 60 * 1000,
  ).toISOString();
  const approvalCutoff = new Date(
    now.getTime() - (config.approvalRetentionDays ?? 30) * 24 * 60 * 60 * 1000,
  ).toISOString();

  const nonces = await db.query(
    `WITH deleted AS (
       DELETE FROM request_nonces WHERE expires_at < $1 RETURNING 1
     ) SELECT count(*)::int AS count FROM deleted`,
    [nonceCutoff],
  );
  const operations = await db.query(
    `WITH deleted AS (
       DELETE FROM operations
       WHERE status IN ('EXECUTED', 'FAILED') AND updated_at < $1
       RETURNING 1
     ) SELECT count(*)::int AS count FROM deleted`,
    [operationCutoff],
  );
  const buckets = await db.query(
    `WITH deleted AS (
       DELETE FROM rate_limit_buckets WHERE reset_at < $1 RETURNING 1
     ) SELECT count(*)::int AS count FROM deleted`,
    [bucketCutoff],
  );
  const approvalsExpired = await db.query(
    `WITH expired AS (
       UPDATE approval_requests
          SET status = 'expired'
        WHERE status IN ('pending', 'approved') AND expires_at < $1
        RETURNING 1
     ) SELECT count(*)::int AS count FROM expired`,
    [now.toISOString()],
  );
  const approvals = await db.query(
    `WITH deleted AS (
       DELETE FROM approval_requests
        WHERE status IN ('rejected', 'expired', 'consumed') AND expires_at < $1
        RETURNING 1
     ) SELECT count(*)::int AS count FROM deleted`,
    [approvalCutoff],
  );

  return {
    request_nonces: Number(nonces[0]?.count ?? 0),
    operations: Number(operations[0]?.count ?? 0),
    rate_limit_buckets: Number(buckets[0]?.count ?? 0),
    approvals_expired: Number(approvalsExpired[0]?.count ?? 0),
    approval_requests: Number(approvals[0]?.count ?? 0),
  };
}
