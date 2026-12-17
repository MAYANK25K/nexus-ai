-- Wrong passwords and codes, counted by identity/ratelimit.py to stop guessing.
-- The key is the SHA-256 of "<kind>:<value>", so no email or IP address is readable here.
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
-- DELETE is allowed here, unlike in the other sign-in tables: a right password clears the failures of that account, and
-- failures older than a day are removed.
GRANT SELECT, INSERT, DELETE ON app.auth_attempts TO nexus_auth;
