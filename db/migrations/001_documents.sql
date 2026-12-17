-- Documents, and the pattern that every tenant table here follows: the database itself hides the rows of other
-- companies (row-level security). A forgotten WHERE in the app then shows nothing instead of somebody else's data.
CREATE TABLE IF NOT EXISTS app.documents (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   uuid NOT NULL,
    title       text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE app.documents ENABLE ROW LEVEL SECURITY;
-- Without FORCE the owner of the table would still see everything.
ALTER TABLE app.documents FORCE ROW LEVEL SECURITY;

-- The app says which tenant it works for with set_config('app.tenant_id', ...). If it says nothing, the setting is
-- NULL, no row matches, and the query returns nothing.
DROP POLICY IF EXISTS tenant_isolation ON app.documents;
CREATE POLICY tenant_isolation ON app.documents TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

GRANT SELECT, INSERT, UPDATE, DELETE ON app.documents TO nexus_app;
