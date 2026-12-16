-- When the password was last typed again in this session. Sensitive actions want it to be less than 5 minutes ago.
ALTER TABLE app.sessions ADD COLUMN IF NOT EXISTS reauth_at timestamptz;

-- An admin resets the sign-in code of somebody who lost the phone. It waits for a day, so the owner of the account can
-- notice and cancel it. The two checks at the end also hold if the program has a bug: nobody resets themselves, and a
-- reset always has some delay.
CREATE TABLE IF NOT EXISTS app.mfa_resets (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      uuid NOT NULL REFERENCES app.tenants (id),
    target_user_id uuid NOT NULL REFERENCES app.users (id),
    requested_by   uuid NOT NULL REFERENCES app.users (id),
    requested_at   timestamptz NOT NULL DEFAULT now(),
    effective_at   timestamptz NOT NULL,
    status         text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'CANCELLED', 'COMPLETED')),
    closed_by      uuid REFERENCES app.users (id),
    closed_at      timestamptz,
    CHECK (requested_by <> target_user_id),
    CHECK (effective_at > requested_at)
);
-- At most one open reset per user.
CREATE UNIQUE INDEX IF NOT EXISTS mfa_resets_one_pending ON app.mfa_resets (target_user_id) WHERE status = 'PENDING';

ALTER TABLE app.mfa_resets ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.mfa_resets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS auth_all ON app.mfa_resets;
CREATE POLICY auth_all ON app.mfa_resets TO nexus_auth USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE ON app.mfa_resets TO nexus_auth;

ALTER TABLE app.identity_events DROP CONSTRAINT IF EXISTS identity_events_kind_check;
ALTER TABLE app.identity_events ADD CONSTRAINT identity_events_kind_check CHECK (kind IN (
    'MFA_ENROLLED', 'RECOVERY_CODE_USED', 'MFA_RESET_REQUESTED', 'MFA_RESET_CANCELLED', 'MFA_RESET_COMPLETED'));
