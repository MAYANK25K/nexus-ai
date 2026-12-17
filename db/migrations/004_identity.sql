-- Organisations (tenants), people (users) and who belongs where with which role (memberships).
-- The users table holds password hashes, so only the sign-in code (role nexus_auth) may open it. The rest of the
-- program runs as nexus_app and has no access to it at all.
CREATE TABLE IF NOT EXISTS app.tenants (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    status     text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS app.users (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email         text NOT NULL UNIQUE CHECK (email = lower(email) AND length(email) <= 254),
    password_hash text NOT NULL,
    status        text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS app.memberships (
    tenant_id  uuid NOT NULL REFERENCES app.tenants (id),
    user_id    uuid NOT NULL REFERENCES app.users (id),
    role       text NOT NULL CHECK (role IN ('EMPLOYEE', 'IT_OPERATOR', 'MANAGER', 'ORG_ADMIN', 'AUDITOR')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id)
);

ALTER TABLE app.tenants     ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.tenants     FORCE ROW LEVEL SECURITY;
ALTER TABLE app.users       ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.users       FORCE ROW LEVEL SECURITY;
ALTER TABLE app.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.memberships FORCE ROW LEVEL SECURITY;

-- At login nobody knows the tenant yet, so nexus_auth has to see all rows of these three tables.
DROP POLICY IF EXISTS auth_all ON app.tenants;
CREATE POLICY auth_all ON app.tenants TO nexus_auth USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS auth_all ON app.users;
CREATE POLICY auth_all ON app.users TO nexus_auth USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS auth_all ON app.memberships;
CREATE POLICY auth_all ON app.memberships TO nexus_auth USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE ON app.tenants, app.users, app.memberships TO nexus_auth;

-- nexus_app may read its own tenant and change nothing, so a bug elsewhere in the program cannot hand out roles.
DROP POLICY IF EXISTS tenant_isolation ON app.memberships;
CREATE POLICY tenant_isolation ON app.memberships TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
GRANT SELECT ON app.memberships TO nexus_app;
DROP POLICY IF EXISTS tenant_isolation ON app.tenants;
CREATE POLICY tenant_isolation ON app.tenants TO nexus_app
    USING (id = nullif(current_setting('app.tenant_id', true), '')::uuid);
GRANT SELECT ON app.tenants TO nexus_app;
