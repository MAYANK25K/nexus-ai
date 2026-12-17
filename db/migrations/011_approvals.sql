-- Requests for permission to run one action. The application checks the rules first (approvals/service.py). This file
-- repeats the most important ones, so that a bug in the application cannot break them.
CREATE TABLE IF NOT EXISTS app.approval_requests (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES app.tenants (id),
    requested_by uuid NOT NULL REFERENCES app.users (id),
    action       jsonb NOT NULL,
    action_hash  text NOT NULL CHECK (action_hash ~ '^[0-9a-f]{64}$'),
    risk         text NOT NULL CHECK (risk IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    environment  text NOT NULL CHECK (environment IN ('NONPROD', 'PRODUCTION')),
    status       text NOT NULL DEFAULT 'PENDING'
                 CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    decided_by   uuid REFERENCES app.users (id),
    decided_at   timestamptz,
    consumed_at  timestamptz,
    CHECK (decided_by <> requested_by),                                            -- nobody says yes to themselves
    CHECK (expires_at > created_at),
    CHECK ((status IN ('APPROVED', 'REJECTED')) = (decided_by IS NOT NULL AND decided_at IS NOT NULL)),
    CHECK (consumed_at IS NULL OR status = 'APPROVED')                             -- only a yes can be used
);
CREATE INDEX IF NOT EXISTS approval_requests_tenant_status ON app.approval_requests (tenant_id, status);

-- A grant does not stop the owner of the table, a trigger does. What was asked cannot be edited, an answer cannot be
-- changed, and a used approval stays used.
CREATE OR REPLACE FUNCTION app.approval_requests_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.requested_by <> OLD.requested_by
       OR NEW.action <> OLD.action OR NEW.action_hash <> OLD.action_hash OR NEW.risk <> OLD.risk
       OR NEW.environment <> OLD.environment OR NEW.expires_at <> OLD.expires_at OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'approval content is immutable' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NEW.status <> OLD.status AND OLD.status <> 'PENDING' THEN
        RAISE EXCEPTION 'approval already final' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at THEN
        RAISE EXCEPTION 'approval already consumed' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.decided_by IS NOT NULL AND (NEW.decided_by IS DISTINCT FROM OLD.decided_by
                                       OR NEW.decided_at IS DISTINCT FROM OLD.decided_at) THEN
        RAISE EXCEPTION 'decision already recorded' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS approval_requests_guard ON app.approval_requests;
CREATE TRIGGER approval_requests_guard BEFORE UPDATE ON app.approval_requests
    FOR EACH ROW EXECUTE FUNCTION app.approval_requests_guard();

ALTER TABLE app.approval_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.approval_requests FORCE ROW LEVEL SECURITY;

-- The application sees one tenant. Approvals of other tenants do not exist for it.
DROP POLICY IF EXISTS tenant_isolation ON app.approval_requests;
CREATE POLICY tenant_isolation ON app.approval_requests TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
-- It may fill in the decision, but it cannot delete a request or touch the action and its hash.
GRANT SELECT, INSERT ON app.approval_requests TO nexus_app;
GRANT UPDATE (status, decided_by, decided_at, consumed_at) ON app.approval_requests TO nexus_app;
