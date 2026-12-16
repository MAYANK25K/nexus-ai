-- The job queue. How a job moves through it is explained in apps/api/nexus_api/job_queue.py.
CREATE TABLE IF NOT EXISTS app.jobs (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        uuid NOT NULL,
    kind             text NOT NULL,
    payload          jsonb NOT NULL DEFAULT '{}',
    status           text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'succeeded', 'dead')),
    attempts         int  NOT NULL DEFAULT 0,
    max_attempts     int  NOT NULL DEFAULT 3 CHECK (max_attempts >= 1),
    run_after        timestamptz NOT NULL DEFAULT now(),
    lease_expires_at timestamptz,
    locked_by        text,
    last_error_code  text,
    idempotency_key  text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS jobs_queued_idx  ON app.jobs (run_after) WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS jobs_running_idx ON app.jobs (lease_expires_at) WHERE status = 'running';

ALTER TABLE app.jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.jobs FORCE ROW LEVEL SECURITY;

-- The application sees the jobs of one tenant, the one it has set for this transaction.
DROP POLICY IF EXISTS tenant_isolation ON app.jobs;
CREATE POLICY tenant_isolation ON app.jobs TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE ON app.jobs TO nexus_app;

-- The claim role has to look at the jobs of every tenant, because it learns the tenant from the job it finds. So row
-- security lets it through, and the column list below keeps the payload and the idempotency key hidden from it.
DROP POLICY IF EXISTS claim_all ON app.jobs;
CREATE POLICY claim_all ON app.jobs TO nexus_job_claim USING (true) WITH CHECK (true);
REVOKE ALL ON app.jobs FROM nexus_job_claim;
GRANT SELECT (id, tenant_id, kind, status, attempts, max_attempts, run_after, lease_expires_at, locked_by, created_at)
    ON app.jobs TO nexus_job_claim;
GRANT UPDATE (status, attempts, run_after, lease_expires_at, locked_by, last_error_code)
    ON app.jobs TO nexus_job_claim;
