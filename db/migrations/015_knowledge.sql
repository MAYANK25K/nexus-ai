-- Phase 3: departments, document versions and searchable chunks (RAG-01, RAG-02, RAG-03; threats T12, T15).
-- Runs as nexus_owner (setup creates the vector extension in schema app first, as the bootstrap superuser).
--
-- Department isolation lives in the database: a RESTRICTIVE policy on documents, document_versions and chunks lets
-- nexus_app see or write a row only if the user named in app.user_id is a member of the row's department. The service
-- sets app.user_id from the validated session; it never sends a list of departments, so a bug that computes the wrong
-- list in Python cannot widen what the query returns. Foreign keys carry tenant_id and department_id, so a chunk can
-- never point at a version of another department or tenant.

CREATE TABLE IF NOT EXISTS app.departments (
    id         uuid PRIMARY KEY,
    tenant_id  uuid NOT NULL REFERENCES app.tenants (id),
    name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name),
    UNIQUE (tenant_id, id)
);

-- A department member must be a member of the tenant (foreign key to memberships).
CREATE TABLE IF NOT EXISTS app.department_members (
    tenant_id     uuid NOT NULL,
    department_id uuid NOT NULL,
    user_id       uuid NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, department_id, user_id),
    FOREIGN KEY (tenant_id, department_id) REFERENCES app.departments (tenant_id, id),
    FOREIGN KEY (tenant_id, user_id) REFERENCES app.memberships (tenant_id, user_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS department_members_user ON app.department_members (tenant_id, user_id);

-- Documents gain a department. NULL is the pre-Phase-3 shape: such a document has no versions, no chunks and no
-- download (the composite keys below need a department), so it only shows a title inside its tenant.
ALTER TABLE app.documents ADD COLUMN IF NOT EXISTS department_id uuid;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'documents_department_fk') THEN
        ALTER TABLE app.documents ADD CONSTRAINT documents_department_fk
            FOREIGN KEY (tenant_id, department_id) REFERENCES app.departments (tenant_id, id);
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS documents_tenant_id_department ON app.documents (tenant_id, id, department_id);

CREATE TABLE IF NOT EXISTS app.document_versions (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL,
    document_id   uuid NOT NULL,
    department_id uuid NOT NULL,
    version       integer NOT NULL CHECK (version >= 1),
    status        text NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'APPROVED', 'RETIRED')),
    content       text NOT NULL CHECK (length(content) BETWEEN 1 AND 5242880),
    sha256        text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    embedder      text NOT NULL CHECK (embedder ~ '^[a-z0-9][a-z0-9._:-]{0,79}$'),  -- search uses only its own model's vectors
    file_id       uuid REFERENCES app.document_files (id),
    author_id     uuid REFERENCES app.users (id),   -- NULL: imported by a platform tool (tools/seed_runbook.py)
    approver_id   uuid REFERENCES app.users (id),
    approved_at   timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (document_id, version),
    UNIQUE (tenant_id, id, department_id),
    FOREIGN KEY (tenant_id, document_id, department_id) REFERENCES app.documents (tenant_id, id, department_id),
    CHECK (approver_id IS NULL OR approver_id IS DISTINCT FROM author_id),  -- publication needs a second person (T15)
    CHECK ((status = 'DRAFT') = (approver_id IS NULL AND approved_at IS NULL))
);
-- At most one APPROVED version per document: approving a new one retires the old one in the same transaction.
CREATE UNIQUE INDEX IF NOT EXISTS document_versions_one_approved ON app.document_versions (document_id)
    WHERE status = 'APPROVED';

-- Content, hash, author and placement never change; status only moves DRAFT -> APPROVED -> RETIRED. Holds for the owner too.
CREATE OR REPLACE FUNCTION app.document_versions_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.document_id <> OLD.document_id
       OR NEW.department_id <> OLD.department_id OR NEW.version <> OLD.version OR NEW.content <> OLD.content
       OR NEW.sha256 <> OLD.sha256 OR NEW.embedder <> OLD.embedder OR NEW.file_id IS DISTINCT FROM OLD.file_id
       OR NEW.author_id IS DISTINCT FROM OLD.author_id OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'document version content is immutable' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF NOT ((OLD.status = NEW.status) OR (OLD.status = 'DRAFT' AND NEW.status = 'APPROVED')
            OR (OLD.status = 'APPROVED' AND NEW.status = 'RETIRED')) THEN
        RAISE EXCEPTION 'document version status cannot move that way' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.approver_id IS NOT NULL AND (NEW.approver_id IS DISTINCT FROM OLD.approver_id
                                        OR NEW.approved_at IS DISTINCT FROM OLD.approved_at) THEN
        RAISE EXCEPTION 'approval already recorded' USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS document_versions_guard ON app.document_versions;
CREATE TRIGGER document_versions_guard BEFORE UPDATE ON app.document_versions
    FOR EACH ROW EXECUTE FUNCTION app.document_versions_guard();

-- 768 dimensions: the deterministic test embedder and nomic-embed-text (the default Ollama model) both produce 768.
CREATE TABLE IF NOT EXISTS app.chunks (
    id                  uuid PRIMARY KEY,
    tenant_id           uuid NOT NULL,
    department_id       uuid NOT NULL,
    document_version_id uuid NOT NULL,
    ordinal             integer NOT NULL CHECK (ordinal >= 0),
    text                text NOT NULL CHECK (length(text) BETWEEN 1 AND 4000),
    tsv                 tsvector GENERATED ALWAYS AS (to_tsvector('english'::regconfig, text)) STORED,
    embedding           app.vector(768) NOT NULL,
    UNIQUE (document_version_id, ordinal),
    FOREIGN KEY (tenant_id, document_version_id, department_id)
        REFERENCES app.document_versions (tenant_id, id, department_id)
);
CREATE INDEX IF NOT EXISTS chunks_tsv ON app.chunks USING gin (tsv);
CREATE INDEX IF NOT EXISTS chunks_scope ON app.chunks (tenant_id, department_id);
-- No approximate vector index on purpose: exact search inside the filtered set (SECURITY_ARCHITECTURE.md).

ALTER TABLE app.departments        ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.departments        FORCE ROW LEVEL SECURITY;
ALTER TABLE app.department_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.department_members FORCE ROW LEVEL SECURITY;
ALTER TABLE app.document_versions  ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.document_versions  FORCE ROW LEVEL SECURITY;
ALTER TABLE app.chunks             ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.chunks             FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON app.departments;
CREATE POLICY tenant_isolation ON app.departments TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS tenant_isolation ON app.department_members;
CREATE POLICY tenant_isolation ON app.department_members TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS tenant_isolation ON app.document_versions;
CREATE POLICY tenant_isolation ON app.document_versions TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS tenant_isolation ON app.chunks;
CREATE POLICY tenant_isolation ON app.chunks TO nexus_app
    USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

-- The department predicate (RAG-01, RAG-02). RESTRICTIVE: it is ANDed with tenant_isolation, never ORed.
DROP POLICY IF EXISTS department_isolation ON app.documents;
CREATE POLICY department_isolation ON app.documents AS RESTRICTIVE TO nexus_app
    USING (department_id IS NULL OR EXISTS (
        SELECT 1 FROM app.department_members dm
        WHERE dm.tenant_id = documents.tenant_id AND dm.department_id = documents.department_id
          AND dm.user_id = nullif(current_setting('app.user_id', true), '')::uuid))
    WITH CHECK (department_id IS NULL OR EXISTS (
        SELECT 1 FROM app.department_members dm
        WHERE dm.tenant_id = documents.tenant_id AND dm.department_id = documents.department_id
          AND dm.user_id = nullif(current_setting('app.user_id', true), '')::uuid));
DROP POLICY IF EXISTS department_isolation ON app.document_versions;
CREATE POLICY department_isolation ON app.document_versions AS RESTRICTIVE TO nexus_app
    USING (EXISTS (
        SELECT 1 FROM app.department_members dm
        WHERE dm.tenant_id = document_versions.tenant_id AND dm.department_id = document_versions.department_id
          AND dm.user_id = nullif(current_setting('app.user_id', true), '')::uuid))
    WITH CHECK (EXISTS (
        SELECT 1 FROM app.department_members dm
        WHERE dm.tenant_id = document_versions.tenant_id AND dm.department_id = document_versions.department_id
          AND dm.user_id = nullif(current_setting('app.user_id', true), '')::uuid));
DROP POLICY IF EXISTS department_isolation ON app.chunks;
CREATE POLICY department_isolation ON app.chunks AS RESTRICTIVE TO nexus_app
    USING (EXISTS (
        SELECT 1 FROM app.department_members dm
        WHERE dm.tenant_id = chunks.tenant_id AND dm.department_id = chunks.department_id
          AND dm.user_id = nullif(current_setting('app.user_id', true), '')::uuid))
    WITH CHECK (EXISTS (
        SELECT 1 FROM app.department_members dm
        WHERE dm.tenant_id = chunks.tenant_id AND dm.department_id = chunks.department_id
          AND dm.user_id = nullif(current_setting('app.user_id', true), '')::uuid));

-- Grants: no DELETE of versions or chunks (history stays for T15 recovery), chunks are write-once, and a version can
-- only change its status and approval columns.
GRANT SELECT, INSERT ON app.departments TO nexus_app;
GRANT SELECT, INSERT, DELETE ON app.department_members TO nexus_app;
GRANT SELECT, INSERT ON app.document_versions TO nexus_app;
GRANT UPDATE (status, approver_id, approved_at) ON app.document_versions TO nexus_app;
GRANT SELECT, INSERT ON app.chunks TO nexus_app;
