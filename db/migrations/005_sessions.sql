-- Phase 2, step 2: sessions and one-time tokens. Runs as nexus_owner.
-- Only a SHA-256 of each random token is stored, so a database leak does not hand out working sessions or reset links.
CREATE TABLE IF NOT EXISTS app.sessions (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        uuid NOT NULL REFERENCES app.users (id),
    tenant_id      uuid NOT NULL REFERENCES app.tenants (id),
    token_hash     text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL,
    revoked_at     timestamptz,
    revoked_reason text
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON app.sessions (user_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS app.auth_tokens (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    purpose    text NOT NULL CHECK (purpose IN ('RESET', 'VERIFY')),
    user_id    uuid NOT NULL REFERENCES app.users (id),
    token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz
);

ALTER TABLE app.sessions    ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.sessions    FORCE ROW LEVEL SECURITY;
ALTER TABLE app.auth_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.auth_tokens FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS auth_all ON app.sessions;
CREATE POLICY auth_all ON app.sessions TO nexus_auth USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS auth_all ON app.auth_tokens;
CREATE POLICY auth_all ON app.auth_tokens TO nexus_auth USING (true) WITH CHECK (true);
-- No DELETE: sessions and tokens are revoked or used, never erased (history stays for the audit step).
GRANT SELECT, INSERT, UPDATE ON app.sessions, app.auth_tokens TO nexus_auth;
