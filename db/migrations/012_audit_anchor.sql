-- Did the hourly copy of the audit record work? The copies themselves are kept outside the database, see
-- nexus_api/audit/anchor.py. These tables only note each run, so that high-risk fixes can stop when copies fail.
CREATE TABLE IF NOT EXISTS app.audit_anchor_runs (
    run_id       uuid PRIMARY KEY,
    started_at   timestamptz NOT NULL,
    finished_at  timestamptz NOT NULL,
    period_start timestamptz NOT NULL,                       -- the hour this run belongs to
    period_end   timestamptz NOT NULL CHECK (period_end > period_start),
    status       text NOT NULL CHECK (status IN ('OK', 'FAILED')),
    attempts     integer NOT NULL CHECK (attempts BETWEEN 1 AND 20),
    chains       integer NOT NULL CHECK (chains >= 0),       -- how many chains were in the copy
    error_code   text CHECK (error_code ~ '^[A-Z0-9_]{1,40}$'),
    CHECK ((status = 'OK') = (error_code IS NULL))
);
CREATE INDEX IF NOT EXISTS audit_anchor_runs_period ON app.audit_anchor_runs (period_start);

-- Always exactly one row. created_at starts the 6-hour clock on a new system that has no copy yet.
CREATE TABLE IF NOT EXISTS app.audit_anchor_state (
    id               boolean PRIMARY KEY DEFAULT true CHECK (id),
    created_at       timestamptz NOT NULL DEFAULT now(),
    last_success_at  timestamptz,
    first_failure_at timestamptz,                             -- when the current trouble began, or NULL
    paused           boolean NOT NULL DEFAULT false           -- readers check the age of last_success_at as well
);
-- Forced row security would stop the owner from adding that row, so it is off for this one insert and comes back
-- below. The whole file is one transaction, so nobody ever sees the table unprotected.
ALTER TABLE app.audit_anchor_state NO FORCE ROW LEVEL SECURITY;
INSERT INTO app.audit_anchor_state (id) VALUES (true) ON CONFLICT (id) DO NOTHING;

ALTER TABLE app.audit_anchor_runs  ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.audit_anchor_runs  FORCE ROW LEVEL SECURITY;
ALTER TABLE app.audit_anchor_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.audit_anchor_state FORCE ROW LEVEL SECURITY;

-- nexus_auth writes the copies, because it can already read every chain (008_audit.sql). It cannot delete a run, so a
-- failure stays visible.
DROP POLICY IF EXISTS anchor_writer ON app.audit_anchor_runs;
CREATE POLICY anchor_writer ON app.audit_anchor_runs TO nexus_auth USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS anchor_writer ON app.audit_anchor_state;
CREATE POLICY anchor_writer ON app.audit_anchor_state TO nexus_auth USING (true) WITH CHECK (id);
GRANT SELECT, INSERT ON app.audit_anchor_runs TO nexus_auth;
GRANT SELECT, UPDATE (last_success_at, first_failure_at, paused) ON app.audit_anchor_state TO nexus_auth;

-- The auditor reads both tables. The app reads only the state, to know whether high-risk fixes must wait.
DROP POLICY IF EXISTS anchor_read ON app.audit_anchor_runs;
CREATE POLICY anchor_read ON app.audit_anchor_runs FOR SELECT TO nexus_audit_verify USING (true);
DROP POLICY IF EXISTS anchor_read ON app.audit_anchor_state;
CREATE POLICY anchor_read ON app.audit_anchor_state FOR SELECT TO nexus_audit_verify, nexus_app USING (true);
GRANT SELECT ON app.audit_anchor_runs TO nexus_audit_verify;
GRANT SELECT ON app.audit_anchor_state TO nexus_audit_verify, nexus_app;
