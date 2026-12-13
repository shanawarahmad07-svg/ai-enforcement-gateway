-- Phase 4: production hardening.
--
-- This migration adds tenant-scoped administrators, shared rate limiting,
-- a separate tamper-evident administrator action log, external audit export
-- checkpoints and provider reconciliation metadata.

-- NULL means a global administrator. A non-NULL value restricts the
-- credential to a single organization.
ALTER TABLE admin_credentials ADD COLUMN IF NOT EXISTS org_id text;

-- Shared fixed-window rate limiting. One row per key, updated atomically so
-- multiple gateway replicas enforce the same limit.
CREATE TABLE IF NOT EXISTS rate_limit_buckets (
  key        text PRIMARY KEY,
  count      integer NOT NULL CHECK (count >= 0),
  reset_at   timestamptz NOT NULL
);

CREATE INDEX IF NOT EXISTS rate_limit_buckets_reset_idx ON rate_limit_buckets (reset_at);

-- Administrator actions get their own hash chain. They are not mixed into the
-- enforcement chain because enforcement verification must stay scoped to the
-- organization's decision history.
CREATE TABLE IF NOT EXISTS admin_audit_chain_head (
  chain_id   text PRIMARY KEY,
  last_seq   bigint NOT NULL DEFAULT 0,
  last_hash  char(64) NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS admin_audit_events (
  chain_id       text NOT NULL,
  seq            bigint NOT NULL,
  event_id       uuid NOT NULL UNIQUE,
  org_id         text,
  admin_id       text NOT NULL,
  credential_id  uuid NOT NULL,
  action         text NOT NULL,
  target         text,
  outcome        text NOT NULL,
  details        jsonb NOT NULL DEFAULT '{}'::jsonb,
  ts             timestamptz NOT NULL,
  prev_hash      char(64) NOT NULL,
  event_hash     char(64) NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (chain_id, seq)
);

CREATE INDEX IF NOT EXISTS admin_audit_events_chain_ts_idx ON admin_audit_events (chain_id, ts DESC);

-- External audit export checkpoint. The checkpoint hash is exported with the
-- batch so a customer-controlled store can detect later chain rewrites.
CREATE TABLE IF NOT EXISTS audit_export_state (
  org_id      text PRIMARY KEY,
  last_seq    bigint NOT NULL DEFAULT 0,
  last_hash   char(64),
  updated_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE operations ADD COLUMN IF NOT EXISTS last_reconciled_at timestamptz;
