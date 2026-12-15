"""Create the database roles and apply the migrations. Safe to run again and again.

Run:  python -m db.setup
"""
import os
from pathlib import Path

import psycopg
from langgraph.checkpoint.postgres import PostgresSaver
from psycopg import sql
from psycopg.rows import dict_row

from db.conn import admin_kwargs, connect_admin, load_env

MIGRATIONS = Path(__file__).resolve().parent / "migrations"


def run() -> None:
    load_env()
    app_password = os.environ["NEXUS_APP_PASSWORD"]
    with connect_admin() as conn:
        conn.autocommit = True
        existing = {r[0] for r in conn.execute("SELECT rolname FROM pg_roles")}
        if "nexus_owner" not in existing:
            # Owns the tables. Cannot log in: only setup uses it, through SET ROLE.
            conn.execute("CREATE ROLE nexus_owner NOLOGIN NOSUPERUSER NOBYPASSRLS")
        if "nexus_app" not in existing:
            conn.execute("CREATE ROLE nexus_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE")
        if "nexus_checkpoint" not in existing:
            conn.execute("CREATE ROLE nexus_checkpoint LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE")
        if "nexus_job_claim" not in existing:
            conn.execute("CREATE ROLE nexus_job_claim LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE")
        if "nexus_audit_verify" not in existing:
            # Reads the audit chains for verification (AUD-01). Writes nothing anywhere.
            conn.execute("CREATE ROLE nexus_audit_verify LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE")
        if "nexus_auth" not in existing:
            # The identity module: users, tenants, memberships. No rights on tenant data or checkpoints.
            conn.execute("CREATE ROLE nexus_auth LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE")
        conn.execute("ALTER ROLE nexus_checkpoint NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE")
        conn.execute("ALTER ROLE nexus_auth LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE")
        conn.execute(sql.SQL("ALTER ROLE nexus_auth PASSWORD {}").format(sql.Literal(os.environ["NEXUS_AUTH_PASSWORD"])))
        conn.execute("ALTER ROLE nexus_audit_verify LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE")
        conn.execute(sql.SQL("ALTER ROLE nexus_audit_verify PASSWORD {}").format(
            sql.Literal(os.environ["NEXUS_AUDIT_VERIFY_PASSWORD"])))
        conn.execute("ALTER ROLE nexus_job_claim NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE")
        conn.execute(
            sql.SQL("ALTER ROLE nexus_job_claim PASSWORD {}").format(sql.Literal(os.environ["NEXUS_JOB_CLAIM_PASSWORD"]))
        )
        conn.execute(
            sql.SQL("ALTER ROLE nexus_checkpoint PASSWORD {}").format(
                sql.Literal(os.environ["NEXUS_CHECKPOINT_PASSWORD"])
            )
        )
        # Re-assert the safe attributes on every run, in case someone changed them by hand.
        # (Role passwords cannot be sent as query parameters, so the value is quoted safely instead.)
        conn.execute("ALTER ROLE nexus_app NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE")
        conn.execute(sql.SQL("ALTER ROLE nexus_app PASSWORD {}").format(sql.Literal(app_password)))
        conn.execute("CREATE SCHEMA IF NOT EXISTS app AUTHORIZATION nexus_owner")
        conn.execute("GRANT USAGE ON SCHEMA app TO nexus_app")
        conn.execute("ALTER ROLE nexus_app SET search_path = app")
        conn.execute("GRANT USAGE ON SCHEMA app TO nexus_auth")  # after CREATE SCHEMA above: a fresh database has no schema yet
        conn.execute("ALTER ROLE nexus_auth SET search_path = app")
        conn.execute("GRANT USAGE ON SCHEMA app TO nexus_audit_verify")
        conn.execute("ALTER ROLE nexus_audit_verify SET search_path = app")
        conn.execute("GRANT USAGE ON SCHEMA app TO nexus_job_claim")
        conn.execute("ALTER ROLE nexus_job_claim SET search_path = app")
        conn.execute("CREATE SCHEMA IF NOT EXISTS checkpoints AUTHORIZATION nexus_owner")
        conn.execute("ALTER ROLE nexus_checkpoint SET search_path = checkpoints")
        apply_sql(conn, "001_documents.sql")
        create_checkpoint_tables()  # the saver's own migration, run by the owner, never by the service
        apply_sql(conn, "002_checkpoints_security.sql")
        apply_sql(conn, "003_jobs.sql")
        apply_sql(conn, "004_identity.sql")
        apply_sql(conn, "005_sessions.sql")
        apply_sql(conn, "006_mfa.sql")
        apply_sql(conn, "007_auth_attempts.sql")
        apply_sql(conn, "008_audit.sql")
        apply_sql(conn, "009_mfa_reset.sql")
        apply_sql(conn, "010_tool_calls.sql")
        apply_sql(conn, "011_approvals.sql")
        apply_sql(conn, "012_audit_anchor.sql")
        apply_sql(conn, "013_document_files.sql")
        apply_sql(conn, "014_executions.sql")
        # pgvector is not a trusted extension, so the bootstrap superuser creates it, inside schema app so the
        # runtime roles (search_path = app) resolve the vector type and operators.
        conn.execute("CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA app")
        # A database made before Phase 3 may already have the extension in another schema (for example public);
        # then CREATE ... IF NOT EXISTS does nothing, so move it where the runtime roles look for it.
        if conn.execute("SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace "
                        "WHERE e.extname = 'vector'").fetchone()[0] != "app":
            conn.execute("ALTER EXTENSION vector SET SCHEMA app")
        apply_sql(conn, "015_knowledge.sql")
        apply_sql(conn, "016_workflow_runs.sql")
        apply_sql(conn, "017_approval_expiry_sweep.sql")
        apply_sql(conn, "019_run_budgets.sql")
        apply_sql(conn, "020_run_spend.sql")


def apply_sql(conn, name: str) -> None:
    conn.execute("SET ROLE nexus_owner")
    conn.execute((MIGRATIONS / name).read_text(encoding="utf-8"))
    conn.execute("RESET ROLE")


def create_checkpoint_tables() -> None:
    """Create the LangGraph checkpoint tables as nexus_owner, inside the checkpoints schema."""
    # The saver wants prepare_threshold=0 and dict rows; autocommit lets it run its own migrations.
    with psycopg.connect(**admin_kwargs(), autocommit=True, prepare_threshold=0, row_factory=dict_row) as conn:
        conn.execute("SET ROLE nexus_owner")
        conn.execute("SET search_path = checkpoints")
        PostgresSaver(conn).setup()


if __name__ == "__main__":
    run()
    print("database ready")
