-- Phase 2b: executions of approved actions (APR-04, APR-09, APR-10, RLS-WORKER; decision D-27). Runs as nexus_owner.
-- One execution row per approval. It is created, together with its job (the outbox row in app.jobs), in the same
-- transaction that consumes the approval. Status moves only along:
--   QUEUED -> RUNNING | FAILED      RUNNING -> SUCCEEDED | FAILED | UNKNOWN      UNKNOWN -> SUCCEEDED | FAILED
-- SUCCEEDED and FAILED are final. UNKNOWN never goes back to QUEUED or RUNNING: an unknown outcome is reconciled
-- against the real state, never run again blindly.

-- An execution must belong to the same tenant as its approval: a composite key makes that a foreign key.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'approval_requests_id_tenant_key') THEN
        ALTER TABLE app.approval_requests ADD CONSTRAINT approval_requests_id_tenant_key UNIQUE (id, tenant_id);
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS app.executions (
    id               uuid PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES app.tenants (id),
    approval_id      uuid NOT NULL UNIQUE,                                   -- one execution per approval
    job_id           uuid NOT NULL UNIQUE,                                   -- its outbox row in app.jobs
    status           text NOT NULL DEFAULT 'QUEUED'
                     CHECK (status IN ('QUEUED', 'RUNNING', 'SUCCEEDED', 'FAILED', 'UNKNOWN')),
    attempts         int  NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 1), -- dispatched at most once
    worker_id        text CHECK (worker_id ~ '^[A-Za-z0-9_.:-]{1,64}$'),
    lease_expires_at timestamptz,
    observed_before  bigint,                                                 -- real state marker read before dispatch
    outcome_code     text CHECK (outcome_code ~ '^[A-Z0-9_]{1,40}$'),
    created_at       timestamptz NOT NULL DEFAULT now(),
    started_at       timestamptz,
    finished_at      timestamptz,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (approval_id, tenant_id) REFERENCES app.approval_requests (id, tenant_id),
    CHECK ((status = 'QUEUED') = (started_at IS NULL) OR status = 'FAILED'),
    CHECK (status IN ('QUEUED', 'RUNNING') OR outcome_code IS NOT NULL),
    CHECK (status IN ('SUCCEEDED', 'FAILED') = (finished_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS executions_open ON app.executions (status, lease_expires_at)
    WHERE status IN ('RUNNING', 'UNKNOWN');

-- Guards that hold even for the owner: identity columns never change, only the transitions above, final is final.
CREATE OR REPLACE FUNCTION app.executions_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.approval_id <> OLD.approval_id
       OR NEW.job_id <> OLD.job_id OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'execution identity is immutable' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT ((OLD.status = 'QUEUED' AND NEW.status IN ('RUNNING', 'FAILED'))
            OR (OLD.status = 'RUNNING' AND NEW.status IN ('SUCCEEDED', 'FAILED', 'UNKNOWN'))
            OR (OLD.status = 'UNKNOWN' AND NEW.status IN ('SUCCEEDED', 'FAILED'))) THEN
        RAISE EXCEPTION 'execution transition not allowed' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.attempts < OLD.attempts OR NEW.observed_before IS DISTINCT FROM OLD.observed_before
                                       AND OLD.observed_before IS NOT NULL THEN
        RAISE EXCEPTION 'execution history is immutable' USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.updated_at := now();
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS executions_guard ON app.executions;
CREATE TRIGGER executions_guard BEFORE UPDATE ON app.executions
    FOR EACH ROW EXECUTE FUNCTION app.executions_guard();

ALTER TABLE app.executions ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.executions FORCE ROW LEVEL SECURITY;

-- Runtime role (API and worker): its own tenant only. No DELETE; UPDATE only on the lifecycle columns.
DROP POLICY IF EXISTS tenant_isolation ON app.executions;
CREATE POLICY tenant_isolation ON app.executions TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT ON app.executions TO nexus_app;
GRANT UPDATE (status, attempts, worker_id, lease_expires_at, observed_before, outcome_code, started_at, finished_at,
              updated_at) ON app.executions TO nexus_app;

-- The claim role finds work across tenants for the reconciler: ids, tenant, status and lease only. It changes nothing;
-- every change is made as nexus_app with the tenant taken from the row.
DROP POLICY IF EXISTS claim_read ON app.executions;
CREATE POLICY claim_read ON app.executions FOR SELECT TO nexus_job_claim USING (true);
REVOKE ALL ON app.executions FROM nexus_job_claim;
GRANT SELECT (id, tenant_id, status, lease_expires_at, updated_at) ON app.executions TO nexus_job_claim;
