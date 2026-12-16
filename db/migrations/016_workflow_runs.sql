-- Incidents, and the one run that belongs to each. A run can only move like this:
--   REPORTED -> ROUTED -> INVESTIGATED -> AWAITING_APPROVAL -> EXECUTING -> VERIFIED | FAILED | UNKNOWN
--   AWAITING_APPROVAL -> REJECTED | EXPIRED          UNKNOWN -> VERIFIED | FAILED
-- The trigger refuses every other move, also for the owner of the table. Together with the foreign keys this means that
-- a bug in the Python code cannot bring a run to EXECUTING without a person's approval.

CREATE TABLE IF NOT EXISTS app.incidents (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES app.tenants (id),
    reporter_id uuid NOT NULL,
    title       text NOT NULL CHECK (length(title) BETWEEN 1 AND 120),
    description text NOT NULL CHECK (length(description) <= 4000),
    status      text NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'CLOSED')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, reporter_id) REFERENCES app.memberships (tenant_id, user_id)
);
CREATE INDEX IF NOT EXISTS incidents_tenant_reporter ON app.incidents (tenant_id, reporter_id);

-- Needed for the foreign key below: the execution of a run has to belong to the approval of that same run.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'executions_id_approval_tenant_key') THEN
        ALTER TABLE app.executions ADD CONSTRAINT executions_id_approval_tenant_key UNIQUE (id, approval_id, tenant_id);
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS app.workflow_runs (
    id             uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL,
    incident_id    uuid NOT NULL UNIQUE,
    state          text NOT NULL DEFAULT 'REPORTED'
                   CHECK (state IN ('REPORTED', 'ROUTED', 'INVESTIGATED', 'AWAITING_APPROVAL', 'EXECUTING',
                                    'VERIFIED', 'FAILED', 'UNKNOWN', 'REJECTED', 'EXPIRED')),
    route          text CHECK (route ~ '^[A-Z][A-Z0-9_]{0,38}$'),          -- where the router sent it
    service        text CHECK (service ~ '^[a-z][a-z0-9-]{1,39}$'),        -- chosen by the IT operator
    environment    text CHECK (environment IN ('NONPROD', 'PRODUCTION')),
    observed_state text CHECK (observed_state IN ('RUNNING', 'DEGRADED', 'STOPPED', 'UNKNOWN')),
    recommendation text CHECK (recommendation IN ('RESTART', 'NO_ACTION', 'NO_EVIDENCE')),
    citations      uuid[] NOT NULL DEFAULT '{}' CHECK (cardinality(citations) <= 5),  -- runbook chunk ids
    approval_id    uuid,
    execution_id   uuid,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, incident_id) REFERENCES app.incidents (tenant_id, id),
    FOREIGN KEY (approval_id, tenant_id) REFERENCES app.approval_requests (id, tenant_id),
    FOREIGN KEY (execution_id, approval_id, tenant_id) REFERENCES app.executions (id, approval_id, tenant_id),
    CHECK ((state IN ('AWAITING_APPROVAL', 'EXECUTING', 'VERIFIED', 'FAILED', 'UNKNOWN', 'REJECTED', 'EXPIRED'))
           = (approval_id IS NOT NULL)),
    CHECK ((state IN ('EXECUTING', 'VERIFIED', 'FAILED', 'UNKNOWN')) = (execution_id IS NOT NULL)),
    CHECK (state IN ('REPORTED', 'ROUTED') OR recommendation IS NOT NULL),
    CHECK (approval_id IS NULL OR (recommendation = 'RESTART' AND cardinality(citations) >= 1))  -- needs a source
);

CREATE OR REPLACE FUNCTION app.workflow_runs_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state <> 'REPORTED' OR NEW.approval_id IS NOT NULL OR NEW.execution_id IS NOT NULL THEN
            RAISE EXCEPTION 'a workflow run starts as REPORTED' USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.incident_id <> OLD.incident_id
       OR NEW.created_at <> OLD.created_at
       OR (OLD.approval_id IS NOT NULL AND NEW.approval_id IS DISTINCT FROM OLD.approval_id)
       OR (OLD.execution_id IS NOT NULL AND NEW.execution_id IS DISTINCT FROM OLD.execution_id) THEN
        RAISE EXCEPTION 'workflow run identity is immutable' USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- The manager decides on these findings, so nobody may change them afterwards.
    IF OLD.state NOT IN ('REPORTED', 'ROUTED')
       AND (NEW.route IS DISTINCT FROM OLD.route OR NEW.service IS DISTINCT FROM OLD.service
            OR NEW.environment IS DISTINCT FROM OLD.environment OR NEW.observed_state IS DISTINCT FROM OLD.observed_state
            OR NEW.recommendation IS DISTINCT FROM OLD.recommendation OR NEW.citations IS DISTINCT FROM OLD.citations) THEN
        RAISE EXCEPTION 'workflow findings are immutable' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT ((OLD.state = 'REPORTED' AND NEW.state = 'ROUTED')
            OR (OLD.state = 'ROUTED' AND NEW.state = 'INVESTIGATED')
            OR (OLD.state = 'INVESTIGATED' AND NEW.state = 'AWAITING_APPROVAL')
            OR (OLD.state = 'AWAITING_APPROVAL' AND NEW.state IN ('EXECUTING', 'REJECTED', 'EXPIRED'))
            OR (OLD.state = 'EXECUTING' AND NEW.state IN ('VERIFIED', 'FAILED', 'UNKNOWN'))
            OR (OLD.state = 'UNKNOWN' AND NEW.state IN ('VERIFIED', 'FAILED'))) THEN
        RAISE EXCEPTION 'workflow transition not allowed' USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS workflow_runs_guard ON app.workflow_runs;
CREATE TRIGGER workflow_runs_guard BEFORE INSERT OR UPDATE ON app.workflow_runs
    FOR EACH ROW EXECUTE FUNCTION app.workflow_runs_guard();

-- A closed incident stays closed, and nobody can change what was reported.
CREATE OR REPLACE FUNCTION app.incidents_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.reporter_id <> OLD.reporter_id
       OR NEW.title <> OLD.title OR NEW.description <> OLD.description OR NEW.created_at <> OLD.created_at
       OR (OLD.status = 'CLOSED' AND NEW.status <> 'CLOSED') THEN
        RAISE EXCEPTION 'incident change not allowed' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS incidents_guard ON app.incidents;
CREATE TRIGGER incidents_guard BEFORE UPDATE ON app.incidents FOR EACH ROW EXECUTE FUNCTION app.incidents_guard();

ALTER TABLE app.incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.incidents FORCE ROW LEVEL SECURITY;
ALTER TABLE app.workflow_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.workflow_runs FORCE ROW LEVEL SECURITY;

-- The application sees only the rows of its tenant. It cannot delete, and can update only the columns listed here.
DROP POLICY IF EXISTS tenant_isolation ON app.incidents;
CREATE POLICY tenant_isolation ON app.incidents TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
REVOKE ALL ON app.incidents FROM nexus_app;
GRANT SELECT, INSERT ON app.incidents TO nexus_app;
GRANT UPDATE (status) ON app.incidents TO nexus_app;

DROP POLICY IF EXISTS tenant_isolation ON app.workflow_runs;
CREATE POLICY tenant_isolation ON app.workflow_runs TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
REVOKE ALL ON app.workflow_runs FROM nexus_app;
GRANT SELECT, INSERT ON app.workflow_runs TO nexus_app;
GRANT UPDATE (state, route, service, environment, observed_state, recommendation, citations, approval_id, execution_id,
              updated_at) ON app.workflow_runs TO nexus_app;
