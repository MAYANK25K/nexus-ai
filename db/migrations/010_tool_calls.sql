-- One row for every call at the tool gateway, also for refused ones. Only ids and codes, never what was asked or
-- answered. audit_seq points to the matching event in the tenant's audit log.
CREATE TABLE IF NOT EXISTS app.tool_calls (
    id             uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL,
    actor_id       uuid NOT NULL,
    session_id     uuid NOT NULL,
    correlation_id uuid,
    agent          text CHECK (agent ~ '^[A-Z][A-Z0-9_]{0,38}$'),        -- NULL: no such agent
    tool           text CHECK (tool ~ '^[A-Z][A-Z0-9_]{0,38}$'),         -- NULL: no such tool
    kind           text CHECK (kind IN ('READ', 'ACTION')),
    outcome        text NOT NULL CHECK (outcome IN ('OK', 'PROPOSED', 'DENIED', 'REJECTED')),
    code           text CHECK (code ~ '^[A-Z0-9_]{1,40}$'),
    risk           text CHECK (risk IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    target_id      uuid,
    audit_seq      bigint NOT NULL CHECK (audit_seq >= 1),
    created_at     timestamptz NOT NULL DEFAULT now(),
    CHECK ((outcome IN ('OK', 'PROPOSED')) = (code IS NULL)),
    CHECK ((outcome = 'PROPOSED') = (risk IS NOT NULL AND target_id IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS tool_calls_tenant_time ON app.tool_calls (tenant_id, created_at);

ALTER TABLE app.tool_calls ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.tool_calls FORCE ROW LEVEL SECURITY;

-- The application may add and read the rows of its tenant. Without UPDATE and DELETE it cannot clean up after itself.
DROP POLICY IF EXISTS tenant_isolation ON app.tool_calls;
CREATE POLICY tenant_isolation ON app.tool_calls TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
REVOKE ALL ON app.tool_calls FROM nexus_app;
GRANT SELECT, INSERT ON app.tool_calls TO nexus_app;
