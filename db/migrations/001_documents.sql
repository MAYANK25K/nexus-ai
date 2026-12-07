-- Step 3: one tenant table, protected by forced row-level security.
-- Runs as nexus_owner (setup does SET ROLE before this file).
CREATE TABLE IF NOT EXISTS app.documents (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL,
    title       text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE app.documents ENABLE ROW LEVEL SECURITY;
-- FORCE means even the table's owner obeys the policy.
ALTER TABLE app.documents FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON app.documents;
CREATE POLICY tenant_isolation ON app.documents TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON app.documents TO nexus_app;
