-- One run budget for the whole run (TOOL-04; decision D-33). Runs as nexus_owner.
-- The supervisor's RunBudget spans the whole run, also across requests (investigate, then request-action), so what a
-- run has spent is stored with it. The counters only grow: a separate trigger refuses any decrease, even for the
-- owner, so a run cannot get its budget back by rewriting its row. The run guard of 019 is redefined here with one
-- addition: an update that changes nothing but the spent counters is allowed while the run has no approval yet
-- (REPORTED, ROUTED, INVESTIGATED). Every other rule stays as in 016 and 019.

ALTER TABLE app.workflow_runs ADD COLUMN IF NOT EXISTS spent_iterations integer NOT NULL DEFAULT 0
    CHECK (spent_iterations BETWEEN 0 AND 10000000);
ALTER TABLE app.workflow_runs ADD COLUMN IF NOT EXISTS spent_tool_calls integer NOT NULL DEFAULT 0
    CHECK (spent_tool_calls BETWEEN 0 AND 10000000);
ALTER TABLE app.workflow_runs ADD COLUMN IF NOT EXISTS spent_tokens integer NOT NULL DEFAULT 0
    CHECK (spent_tokens BETWEEN 0 AND 10000000);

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
    -- The findings are written once, on the move to INVESTIGATED, and never rewritten afterwards.
    IF OLD.state NOT IN ('REPORTED', 'ROUTED')
       AND (NEW.route IS DISTINCT FROM OLD.route OR NEW.service IS DISTINCT FROM OLD.service
            OR NEW.environment IS DISTINCT FROM OLD.environment OR NEW.observed_state IS DISTINCT FROM OLD.observed_state
            OR NEW.recommendation IS DISTINCT FROM OLD.recommendation OR NEW.citations IS DISTINCT FROM OLD.citations) THEN
        RAISE EXCEPTION 'workflow findings are immutable' USING ERRCODE = 'insufficient_privilege';
    END IF;
    -- Recording what the run spent (020) is the one change allowed without a move, and only before an approval.
    IF NEW.state = OLD.state AND OLD.state IN ('REPORTED', 'ROUTED', 'INVESTIGATED')
       AND (NEW.route, NEW.service, NEW.environment, NEW.observed_state, NEW.recommendation, NEW.citations,
            NEW.approval_id, NEW.execution_id, NEW.stop_code)
           IS NOT DISTINCT FROM (OLD.route, OLD.service, OLD.environment, OLD.observed_state, OLD.recommendation,
                                 OLD.citations, OLD.approval_id, OLD.execution_id, OLD.stop_code) THEN
        NEW.updated_at := now();
        RETURN NEW;
    END IF;
    IF NOT ((OLD.state = 'REPORTED' AND NEW.state = 'ROUTED')
            OR (OLD.state = 'ROUTED' AND NEW.state = 'INVESTIGATED')
            OR (OLD.state = 'INVESTIGATED' AND NEW.state = 'AWAITING_APPROVAL')
            OR (OLD.state IN ('REPORTED', 'ROUTED', 'INVESTIGATED') AND NEW.state = 'STOPPED')
            OR (OLD.state = 'AWAITING_APPROVAL' AND NEW.state IN ('EXECUTING', 'REJECTED', 'EXPIRED'))
            OR (OLD.state = 'EXECUTING' AND NEW.state IN ('VERIFIED', 'FAILED', 'UNKNOWN'))
            OR (OLD.state = 'UNKNOWN' AND NEW.state IN ('VERIFIED', 'FAILED'))) THEN
        RAISE EXCEPTION 'workflow transition not allowed' USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION app.workflow_runs_spend_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.spent_iterations <> 0 OR NEW.spent_tool_calls <> 0 OR NEW.spent_tokens <> 0 THEN
            RAISE EXCEPTION 'a workflow run starts with nothing spent' USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.spent_iterations < OLD.spent_iterations OR NEW.spent_tool_calls < OLD.spent_tool_calls
       OR NEW.spent_tokens < OLD.spent_tokens THEN
        RAISE EXCEPTION 'a run budget is never given back' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS workflow_runs_spend_guard ON app.workflow_runs;
CREATE TRIGGER workflow_runs_spend_guard BEFORE INSERT OR UPDATE ON app.workflow_runs
    FOR EACH ROW EXECUTE FUNCTION app.workflow_runs_spend_guard();

GRANT UPDATE (spent_iterations, spent_tool_calls, spent_tokens) ON app.workflow_runs TO nexus_app;
