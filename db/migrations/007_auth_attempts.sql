-- Phase 2, step 4: failed attempts for the rate limit (AUTH-04). Runs as nexus_owner.
-- The key is a SHA-256 of "<kind>:<value>", so the table holds no email addresses or IP addresses in clear.
CREATE TABLE IF NOT EXISTS app.auth_attempts (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind       text NOT NULL CHECK (kind IN ('LOGIN_ACCOUNT', 'LOGIN_IP', 'USER_SECRET', 'RESET_IP')),
    key_hash   text NOT NULL CHECK (key_hash ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS auth_attempts_key_idx ON app.auth_attempts (key_hash, created_at);

ALTER TABLE app.auth_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.auth_attempts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS auth_all ON app.auth_attempts;
CREATE POLICY auth_all ON app.auth_attempts TO nexus_auth USING (true) WITH CHECK (true);
-- DELETE here only: a successful login clears that account's failures, and old rows are pruned.
GRANT SELECT, INSERT, DELETE ON app.auth_attempts TO nexus_auth;
