-- Phase 5: defense-in-depth tenant isolation with PostgreSQL row-level security.
--
-- Application checks remain the primary boundary. These policies add a second
-- boundary for code paths that pin a tenant with:
--
--   SELECT set_config('aeg.tenant_id', '<org>', true);
--
-- The policies are permissive when the setting is absent or empty so that
-- migrations, global administrators and maintenance tasks keep working. They
-- are FORCEd so the table owner (the application role) is also subject to them.

ALTER TABLE permission_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE permission_records FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS permission_records_tenant ON permission_records;
CREATE POLICY permission_records_tenant ON permission_records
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

ALTER TABLE operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE operations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS operations_tenant ON operations;
CREATE POLICY operations_tenant ON operations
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

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_events_tenant ON audit_events;
CREATE POLICY audit_events_tenant ON audit_events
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

ALTER TABLE audit_chain_head ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_chain_head FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_chain_head_tenant ON audit_chain_head;
CREATE POLICY audit_chain_head_tenant ON audit_chain_head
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

ALTER TABLE agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE agents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS agents_tenant ON agents;
CREATE POLICY agents_tenant ON agents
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
