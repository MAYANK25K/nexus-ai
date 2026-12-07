"""Create the database roles and apply the migrations. Safe to run again and again.

Run:  python -m db.setup
"""
import os
from pathlib import Path

from psycopg import sql

from db.conn import connect_admin, load_env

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
        # Role passwords cannot be sent as query parameters, so the value is quoted safely instead.
        # Re-assert the safe attributes on every run, in case someone changed them by hand.
        conn.execute("ALTER ROLE nexus_app NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE")
        conn.execute(sql.SQL("ALTER ROLE nexus_app PASSWORD {}").format(sql.Literal(app_password)))
        conn.execute("CREATE SCHEMA IF NOT EXISTS app AUTHORIZATION nexus_owner")
        conn.execute("GRANT USAGE ON SCHEMA app TO nexus_app")
        conn.execute("ALTER ROLE nexus_app SET search_path = app")
        for path in sorted(MIGRATIONS.glob("*.sql")):
            conn.execute("SET ROLE nexus_owner")
            conn.execute(path.read_text(encoding="utf-8"))
            conn.execute("RESET ROLE")


if __name__ == "__main__":
    run()
    print("database ready")
