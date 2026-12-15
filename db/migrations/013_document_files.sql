-- Phase 3 groundwork: uploaded files wait here, QUARANTINED, until the sandboxed parser has run (FILE-01, FILE-02).
-- Runs as nexus_owner (setup does SET ROLE before this file). No file content and no client file name is stored.
CREATE TABLE IF NOT EXISTS app.document_files (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL,
    sha256      text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size        bigint NOT NULL CHECK (size >= 0),
    media_type  text,
    status      text NOT NULL CHECK (status IN ('QUARANTINED', 'PARSED', 'REJECTED')),
    reason      text CHECK (reason ~ '^[A-Z0-9_]{1,40}$'),
    created_at  timestamptz NOT NULL DEFAULT now(),
    parsed_at   timestamptz
);

ALTER TABLE app.document_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.document_files FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON app.document_files;
CREATE POLICY tenant_isolation ON app.document_files TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- No DELETE: a quarantined file's record stays for the audit trail.
GRANT SELECT, INSERT, UPDATE ON app.document_files TO nexus_app;
