-- Phase 2b: audit anchor writer state (AUD-12, decisions D-16 and D-25). Runs as nexus_owner.
-- The anchors themselves live OUTSIDE the database (see nexus_api/audit/anchor.py). These tables only record
-- whether each run succeeded, so a failed period stays visible and high and critical executions can pause.
CREATE TABLE IF NOT EXISTS app.audit_anchor_runs (
    run_id       uuid PRIMARY KEY,
    started_at   timestamptz NOT NULL,
    finished_at  timestamptz NOT NULL,
    period_start timestamptz NOT NULL,                       -- the anchor period this run covers (one hour)
    period_end   timestamptz NOT NULL CHECK (period_end > period_start),
    status       text NOT NULL CHECK (status IN ('OK', 'FAILED')),
    attempts     integer NOT NULL CHECK (attempts BETWEEN 1 AND 20),
    chains       integer NOT NULL CHECK (chains >= 0),       -- how many chain heads the anchor held
    error_code   text CHECK (error_code ~ '^[A-Z0-9_]{1,40}$'),
    CHECK ((status = 'OK') = (error_code IS NULL))
);
CREATE INDEX IF NOT EXISTS audit_anchor_runs_period ON app.audit_anchor_runs (period_start);

-- One row. created_at starts the 6-hour clock on a fresh install, so "never anchored" also pauses (fail closed).
CREATE TABLE IF NOT EXISTS app.audit_anchor_state (
    id               boolean PRIMARY KEY DEFAULT true CHECK (id),
    created_at       timestamptz NOT NULL DEFAULT now(),
    last_success_at  timestamptz,
    first_failure_at timestamptz,                             -- start of the current outage, NULL when healthy
    paused           boolean NOT NULL DEFAULT false           -- set by the writer; readers ALSO check the age
);
-- The owner has no policy, so forced row security is lifted for the one seed insert and restored straight after
-- (this script runs as one implicit transaction). Re-running it inserts nothing and changes nothing.
ALTER TABLE app.audit_anchor_state NO FORCE ROW LEVEL SECURITY;
INSERT INTO app.audit_anchor_state (id) VALUES (true) ON CONFLICT (id) DO NOTHING;

ALTER TABLE app.audit_anchor_runs  ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.audit_anchor_runs  FORCE ROW LEVEL SECURITY;
ALTER TABLE app.audit_anchor_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.audit_anchor_state FORCE ROW LEVEL SECURITY;

-- Writer: nexus_auth. It already reads every chain head and appends to the platform chain (008_audit.sql), so the
-- anchor job adds no new reach into tenant data. It may insert runs and update the state row; never delete.
DROP POLICY IF EXISTS anchor_writer ON app.audit_anchor_runs;
CREATE POLICY anchor_writer ON app.audit_anchor_runs TO nexus_auth USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS anchor_writer ON app.audit_anchor_state;
CREATE POLICY anchor_writer ON app.audit_anchor_state TO nexus_auth USING (true) WITH CHECK (id);
GRANT SELECT, INSERT ON app.audit_anchor_runs TO nexus_auth;
GRANT SELECT, UPDATE (last_success_at, first_failure_at, paused) ON app.audit_anchor_state TO nexus_auth;

-- Readers: the verifier lists unanchored periods; the runtime role (future execution worker) checks the pause.
-- Neither table holds tenant data: run ids, times, counts and codes only.
DROP POLICY IF EXISTS anchor_read ON app.audit_anchor_runs;
CREATE POLICY anchor_read ON app.audit_anchor_runs FOR SELECT TO nexus_audit_verify USING (true);
DROP POLICY IF EXISTS anchor_read ON app.audit_anchor_state;
CREATE POLICY anchor_read ON app.audit_anchor_state FOR SELECT TO nexus_audit_verify, nexus_app USING (true);
GRANT SELECT ON app.audit_anchor_runs TO nexus_audit_verify;
GRANT SELECT ON app.audit_anchor_state TO nexus_audit_verify, nexus_app;
