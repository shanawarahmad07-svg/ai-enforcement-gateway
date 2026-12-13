-- Phase 8: task supervision and explicit approval gates.
--
-- A supervised task records the user's original objective, the agent executing
-- it, and the limits the user set. Supervision is opt-in per task: when no row
-- exists the gateway keeps the Phase 7 behavior unless REQUIRE_SUPERVISED_TASK
-- is enabled. When a row exists, the enforcement service applies the limits and
-- any approval requirement before it consumes a permission or executes.
--
-- approval_requests stores one row per distinct proposed action. A retried call
-- with the same tool/arguments reuses the pending request instead of spamming a
-- new one. The summary contains a bounded preview of the proposed message so a
-- human can approve it; it is not written to the enforcement audit chain.

CREATE TABLE IF NOT EXISTS supervised_tasks (
  org_id                  text NOT NULL,
  task_id                 text NOT NULL,
  agent_id                text NOT NULL,
  objective               text NOT NULL,
  status                  text NOT NULL DEFAULT 'active'
                            CHECK (status IN ('active', 'completed', 'cancelled')),
  max_tool_calls          integer CHECK (max_tool_calls IS NULL OR max_tool_calls >= 1),
  max_duration_seconds    integer CHECK (max_duration_seconds IS NULL OR max_duration_seconds >= 1),
  approval_actions        jsonb NOT NULL DEFAULT '[]'::jsonb,
  repetition_threshold    integer NOT NULL DEFAULT 3
                            CHECK (repetition_threshold >= 2 AND repetition_threshold <= 100),
  created_at              timestamptz NOT NULL DEFAULT now(),
  updated_at              timestamptz NOT NULL DEFAULT now(),
  completed_at            timestamptz,
  PRIMARY KEY (org_id, task_id)
);

CREATE INDEX IF NOT EXISTS supervised_tasks_agent_idx
  ON supervised_tasks (org_id, agent_id, created_at DESC);

CREATE TABLE IF NOT EXISTS approval_requests (
  approval_id           uuid PRIMARY KEY,
  org_id                text NOT NULL,
  agent_id              text NOT NULL,
  task_id               text NOT NULL,
  permission_id         uuid NOT NULL,
  tool_name             text NOT NULL,
  action                text NOT NULL,
  request_hash          char(64) NOT NULL,
  idempotency_key_hash  char(64) NOT NULL,
  summary               jsonb NOT NULL,
  status                text NOT NULL DEFAULT 'pending'
                          CHECK (status IN ('pending', 'approved', 'rejected', 'expired', 'consumed')),
  requested_at          timestamptz NOT NULL DEFAULT now(),
  expires_at            timestamptz NOT NULL,
  decided_at            timestamptz,
  decided_by            text,
  consumed_at           timestamptz,
  operation_id          uuid,
  decision_event_id     uuid,
  CHECK (expires_at > requested_at)
);

CREATE INDEX IF NOT EXISTS approval_requests_match_idx
  ON approval_requests (org_id, task_id, tool_name, request_hash, requested_at DESC);

CREATE INDEX IF NOT EXISTS approval_requests_list_idx
  ON approval_requests (org_id, status, requested_at DESC);

-- Defense in depth, matching migration 005. Application checks remain the
-- primary tenant boundary; these policies confine a non-superuser role that
-- pins aeg.tenant_id with SET LOCAL.
ALTER TABLE supervised_tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE supervised_tasks FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS supervised_tasks_tenant ON supervised_tasks;
CREATE POLICY supervised_tasks_tenant ON supervised_tasks
  USING (
    current_setting('aeg.tenant_id', true) IS NULL
    OR current_setting('aeg.tenant_id', true) = ''
    OR org_id = current_setting('aeg.tenant_id', true)
  )
  WITH CHECK (
    current_setting('aeg.tenant_id', true) IS NULL
    OR current_setting('aeg.tenant_id', true) = ''
    OR org_id = current_setting('aeg.tenant_id', true)
  );

ALTER TABLE approval_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_requests FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS approval_requests_tenant ON approval_requests;
CREATE POLICY approval_requests_tenant ON approval_requests
  USING (
    current_setting('aeg.tenant_id', true) IS NULL
    OR current_setting('aeg.tenant_id', true) = ''
    OR org_id = current_setting('aeg.tenant_id', true)
  )
  WITH CHECK (
    current_setting('aeg.tenant_id', true) IS NULL
    OR current_setting('aeg.tenant_id', true) = ''
    OR org_id = current_setting('aeg.tenant_id', true)
  );
