-- Phase 2b: one row per tool gateway call (TOOL-01, TOOL-03). Runs as nexus_owner.
-- Codes and ids only: no argument values, no tool output, no secrets. The matching audit event sits in the tenant's
-- audit chain at audit_seq, written in the same transaction.
CREATE TABLE IF NOT EXISTS app.tool_calls (
    id             uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL,
    actor_id       uuid NOT NULL,
    session_id     uuid NOT NULL,
    correlation_id uuid,
    agent          text CHECK (agent ~ '^[A-Z][A-Z0-9_]{0,38}$'),        -- NULL: the agent was unknown
    tool           text CHECK (tool ~ '^[A-Z][A-Z0-9_]{0,38}$'),         -- NULL: the tool was unknown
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

-- Runtime role: its own tenant's rows, insert and read only. No UPDATE or DELETE grant: the record is append-only.
DROP POLICY IF EXISTS tenant_isolation ON app.tool_calls;
CREATE POLICY tenant_isolation ON app.tool_calls TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
REVOKE ALL ON app.tool_calls FROM nexus_app;
GRANT SELECT, INSERT ON app.tool_calls TO nexus_app;
