-- The audit record. Each company has its own chain of events. One more chain, with an id of only zeros, holds the
-- events that belong to no company. The app computes the hashes, so the secret key never reaches the database.
CREATE TABLE IF NOT EXISTS app.audit_events (
    chain_id       uuid NOT NULL,
    seq            bigint NOT NULL CHECK (seq >= 1),
    occurred_at    timestamptz NOT NULL,
    actor_id       uuid,
    action         text NOT NULL CHECK (action ~ '^[A-Z][A-Z0-9_]{1,59}$'),
    target_type    text CHECK (target_type ~ '^[a-z][a-z_]{0,39}$'),
    target_id      uuid,
    correlation_id uuid,
    payload        jsonb NOT NULL DEFAULT '{}'::jsonb,
    payload_sha256 text NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    prev_hash      text NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
    event_hash     text NOT NULL CHECK (event_hash ~ '^[0-9a-f]{64}$'),
    prev_mac       text NOT NULL CHECK (prev_mac ~ '^[0-9a-f]{64}$'),
    mac            text NOT NULL CHECK (mac ~ '^[0-9a-f]{64}$'),
    key_id         text NOT NULL CHECK (key_id ~ '^[a-z0-9_-]{1,20}$'),
    PRIMARY KEY (chain_id, seq)
);

-- The newest event of each chain. A writer locks this row first, so two events can never get the same number.
CREATE TABLE IF NOT EXISTS app.audit_chain_heads (
    chain_id  uuid PRIMARY KEY,
    last_seq  bigint NOT NULL DEFAULT 0,
    last_hash text NOT NULL DEFAULT repeat('0', 64),
    last_mac  text NOT NULL DEFAULT repeat('0', 64)
);

-- Events can be added but not changed or deleted. An administrator could remove this trigger, so it only stops
-- accidents and the app roles. The hash chain and the signed copies outside the database are the real protection.
CREATE OR REPLACE FUNCTION app.audit_events_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is insert-only' USING ERRCODE = 'insufficient_privilege';
END $$;
DROP TRIGGER IF EXISTS audit_events_no_update ON app.audit_events;
CREATE TRIGGER audit_events_no_update BEFORE UPDATE OR DELETE ON app.audit_events
    FOR EACH ROW EXECUTE FUNCTION app.audit_events_immutable();
DROP TRIGGER IF EXISTS audit_events_no_truncate ON app.audit_events;
CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON app.audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION app.audit_events_immutable();

ALTER TABLE app.audit_events      ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.audit_events      FORCE ROW LEVEL SECURITY;
ALTER TABLE app.audit_chain_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.audit_chain_heads FORCE ROW LEVEL SECURITY;

-- Sign-in writes to any chain, because it works before a company is chosen.
DROP POLICY IF EXISTS auth_all ON app.audit_events;
CREATE POLICY auth_all ON app.audit_events TO nexus_auth USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS auth_all ON app.audit_chain_heads;
CREATE POLICY auth_all ON app.audit_chain_heads TO nexus_auth USING (true) WITH CHECK (true);
GRANT SELECT, INSERT ON app.audit_events TO nexus_auth;
GRANT SELECT, INSERT, UPDATE ON app.audit_chain_heads TO nexus_auth;

-- The app sees and writes only the chain of the current company.
DROP POLICY IF EXISTS tenant_isolation ON app.audit_events;
CREATE POLICY tenant_isolation ON app.audit_events TO nexus_app
    USING (chain_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (chain_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS tenant_isolation ON app.audit_chain_heads;
CREATE POLICY tenant_isolation ON app.audit_chain_heads TO nexus_app
    USING (chain_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (chain_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
GRANT SELECT, INSERT ON app.audit_events TO nexus_app;
GRANT SELECT, INSERT, UPDATE ON app.audit_chain_heads TO nexus_app;

-- The auditor reads every chain and writes nothing.
DROP POLICY IF EXISTS verify_read ON app.audit_events;
CREATE POLICY verify_read ON app.audit_events FOR SELECT TO nexus_audit_verify USING (true);
DROP POLICY IF EXISTS verify_read ON app.audit_chain_heads;
CREATE POLICY verify_read ON app.audit_chain_heads FOR SELECT TO nexus_audit_verify USING (true);
GRANT SELECT ON app.audit_events, app.audit_chain_heads TO nexus_audit_verify;
