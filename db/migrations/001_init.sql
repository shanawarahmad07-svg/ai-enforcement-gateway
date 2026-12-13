-- Phase 1 audit schema. Append-only by application convention.
-- NOTE: database-level UPDATE/DELETE are not revoked in Phase 1, so this is
-- tamper-EVIDENT (hash chain) but not tamper-PROOF. See DEVELOPMENT_STATUS.md.

CREATE TABLE IF NOT EXISTS audit_chain_head (
  org_id      text PRIMARY KEY,
  last_seq    bigint NOT NULL DEFAULT 0,
  last_hash   char(64) NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_events (
  seq               bigint NOT NULL,
  event_id          uuid NOT NULL UNIQUE,
  org_id            text NOT NULL,
  agent_id          text NOT NULL,
  task_id           text NOT NULL,
  ts                timestamptz NOT NULL,
  tool_name         text NOT NULL,
  action_type       text NOT NULL,
  input_hash        char(64) NOT NULL,
  policy_id         text NOT NULL,
  policy_version    text NOT NULL,
  decision          text NOT NULL CHECK (decision IN ('ALLOW', 'BLOCK', 'REQUIRE_APPROVAL')),
  reason_human      text NOT NULL,
  reason_code       text NOT NULL,
  risk_level        text NOT NULL CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
  latency_ms        integer NOT NULL CHECK (latency_ms >= 0),
  policy_latency_ms double precision NOT NULL CHECK (policy_latency_ms >= 0),
  execution_status  text NOT NULL CHECK (execution_status IN ('PENDING', 'NOT_EXECUTED', 'EXECUTED', 'FAILED', 'UNKNOWN')),
  approval_id       text,
  event_type        text NOT NULL CHECK (event_type IN ('decision', 'execution')),
  decision_event_id uuid,
  details           jsonb NOT NULL DEFAULT '{}'::jsonb,
  prev_hash         char(64) NOT NULL,
  event_hash        char(64) NOT NULL,
  created_at        timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, seq)
);

CREATE INDEX IF NOT EXISTS audit_events_org_ts_idx    ON audit_events (org_id, ts DESC);
CREATE INDEX IF NOT EXISTS audit_events_org_agent_idx ON audit_events (org_id, agent_id);
CREATE INDEX IF NOT EXISTS audit_events_task_idx      ON audit_events (task_id);
CREATE INDEX IF NOT EXISTS audit_events_decision_idx  ON audit_events (decision_event_id);
