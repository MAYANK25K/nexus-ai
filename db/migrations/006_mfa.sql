-- The phone as second proof (TOTP), and the recovery codes for a lost phone.
-- The server needs the phone secret itself to compute codes, so it is encrypted and not hashed. The key is the setting
-- NEXUS_MFA_KEY and never enters the database. Recovery codes are only compared, so a SHA-256 is enough for them.
ALTER TABLE app.sessions ADD COLUMN IF NOT EXISTS mfa_verified_at timestamptz;

CREATE TABLE IF NOT EXISTS app.mfa_factors (
    user_id        uuid PRIMARY KEY REFERENCES app.users (id),
    secret_enc     bytea NOT NULL,
    status         text NOT NULL CHECK (status IN ('PENDING', 'ACTIVE', 'REVOKED')),
    created_at     timestamptz NOT NULL DEFAULT now(),
    activated_at   timestamptz,
    -- the 30-second step of the last accepted code; only a newer one is accepted, so no code works twice
    last_used_step bigint NOT NULL DEFAULT 0,
    CHECK (status <> 'ACTIVE' OR activated_at IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS app.recovery_codes (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    uuid NOT NULL REFERENCES app.users (id),
    code_hash  text NOT NULL UNIQUE CHECK (code_hash ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    used_at    timestamptz
);
CREATE INDEX IF NOT EXISTS recovery_codes_user_idx ON app.recovery_codes (user_id) WHERE used_at IS NULL;

-- Things the user or the admins should be told about. Nothing sends these messages yet.
CREATE TABLE IF NOT EXISTS app.identity_events (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind       text NOT NULL CHECK (kind IN ('MFA_ENROLLED', 'RECOVERY_CODE_USED')),
    user_id    uuid NOT NULL REFERENCES app.users (id),
    notify     text NOT NULL CHECK (notify IN ('USER', 'USER_AND_ORG_ADMINS')),
    created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE app.mfa_factors     ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.mfa_factors     FORCE ROW LEVEL SECURITY;
ALTER TABLE app.recovery_codes  ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.recovery_codes  FORCE ROW LEVEL SECURITY;
ALTER TABLE app.identity_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.identity_events FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS auth_all ON app.mfa_factors;
CREATE POLICY auth_all ON app.mfa_factors TO nexus_auth USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS auth_all ON app.recovery_codes;
CREATE POLICY auth_all ON app.recovery_codes TO nexus_auth USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS auth_all ON app.identity_events;
CREATE POLICY auth_all ON app.identity_events TO nexus_auth USING (true) WITH CHECK (true);
-- No DELETE, and events cannot be changed either.
GRANT SELECT, INSERT, UPDATE ON app.mfa_factors, app.recovery_codes TO nexus_auth;
GRANT SELECT, INSERT ON app.identity_events TO nexus_auth;
