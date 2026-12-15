-- Run budgets (TOOL-04; decision D-32). Runs as nexus_owner.
-- A run that passes its iteration, tool-call or token budget ends as STOPPED with a stable stop_code
-- (BUDGET_ITERATIONS, BUDGET_TOOL_CALLS or BUDGET_TOKENS). Only a run that has not asked for an approval can be
-- stopped (REPORTED, ROUTED or INVESTIGATED), so a stopped run never has an approval or an execution, and STOPPED is
-- final. Every other move stays as in 016_workflow_runs.sql.

ALTER TABLE app.workflow_runs ADD COLUMN IF NOT EXISTS stop_code text;

DO $$
DECLARE c record;
BEGIN
    FOR c IN SELECT conname FROM pg_constraint
             WHERE conrelid = 'app.workflow_runs'::regclass AND contype = 'c'
               AND (conname IN ('workflow_runs_state_check', 'workflow_runs_state_recommendation_check', 'workflow_runs_stop_code_check')
                    OR (pg_get_constraintdef(oid) LIKE '%EXPIRED%' AND pg_get_constraintdef(oid) NOT LIKE '%approval_id%')
                    OR (pg_get_constraintdef(oid) LIKE '%recommendation IS NOT NULL%' AND pg_get_constraintdef(oid) NOT LIKE '%approval_id%'))
    LOOP
        EXECUTE format('ALTER TABLE app.workflow_runs DROP CONSTRAINT %I', c.conname);
    END LOOP;
END $$;

ALTER TABLE app.workflow_runs ADD CONSTRAINT workflow_runs_state_check
    CHECK (state IN ('REPORTED', 'ROUTED', 'INVESTIGATED', 'AWAITING_APPROVAL', 'EXECUTING', 'VERIFIED', 'FAILED',
                     'UNKNOWN', 'REJECTED', 'EXPIRED', 'STOPPED'));
ALTER TABLE app.workflow_runs ADD CONSTRAINT workflow_runs_state_recommendation_check
    CHECK (state IN ('REPORTED', 'ROUTED', 'STOPPED') OR recommendation IS NOT NULL);
ALTER TABLE app.workflow_runs ADD CONSTRAINT workflow_runs_stop_code_check
    CHECK ((state = 'STOPPED') = (stop_code IS NOT NULL)
           AND (stop_code IS NULL OR stop_code IN ('BUDGET_ITERATIONS', 'BUDGET_TOOL_CALLS', 'BUDGET_TOKENS')));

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
DROP TRIGGER IF EXISTS workflow_runs_guard ON app.workflow_runs;
CREATE TRIGGER workflow_runs_guard BEFORE INSERT OR UPDATE ON app.workflow_runs
    FOR EACH ROW EXECUTE FUNCTION app.workflow_runs_guard();

GRANT UPDATE (stop_code) ON app.workflow_runs TO nexus_app;
