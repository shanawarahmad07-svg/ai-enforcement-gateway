-- Phase 2: signed permission records and idempotent operation ledger.

CREATE TABLE IF NOT EXISTS permission_records (
  permission_id  uuid PRIMARY KEY,
  org_id         text NOT NULL,
  agent_id       text NOT NULL,
  task_id        text NOT NULL,
  permission     text NOT NULL CHECK (permission IN ('draft_only', 'send_allowed')),
  actions        jsonb NOT NULL,
  payload        jsonb NOT NULL,
  signature      text NOT NULL,
  key_id         text NOT NULL,
  issuer         text NOT NULL,
  nonce          text NOT NULL,
  issued_at      timestamptz NOT NULL,
  expires_at     timestamptz NOT NULL,
  max_uses       integer NOT NULL CHECK (max_uses >= 1 AND max_uses <= 1000),
  uses           integer NOT NULL DEFAULT 0 CHECK (uses >= 0),
  revoked_at     timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now(),
  CHECK (uses <= max_uses)
);

CREATE INDEX IF NOT EXISTS permission_records_org_idx        ON permission_records (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS permission_records_agent_task_idx ON permission_records (agent_id, task_id);

CREATE TABLE IF NOT EXISTS operations (
  operation_id       uuid PRIMARY KEY,
  org_id             text NOT NULL,
  agent_id           text NOT NULL,
  task_id            text NOT NULL,
  permission_id      uuid NOT NULL,
  tool_name          text NOT NULL,
  idempotency_key    text NOT NULL,
  request_hash       char(64) NOT NULL,
  status             text NOT NULL CHECK (status IN ('PENDING', 'EXECUTED', 'FAILED', 'UNKNOWN')),
  response_status    integer,
  response_body      jsonb,
  provider_message_id text,
  decision_event_id  uuid,
  execution_event_id uuid,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS operations_org_status_idx ON operations (org_id, status, created_at DESC);
