"""Where the database settings come from, and small helpers to connect."""
import os
from pathlib import Path

import psycopg
import psycopg.conninfo

ROOT = Path(__file__).resolve().parent.parent


def load_env(path: Path = ROOT / ".env") -> None:
    """Read KEY=VALUE lines from .env. A variable that is already set in the environment wins."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip())


def kwargs_for(user: str, password: str, dbname: str = "") -> dict:
    load_env()
    return {
        "host": os.environ.get("POSTGRES_HOST", "127.0.0.1"),
        "port": int(os.environ.get("POSTGRES_PORT", "5433")),
        "dbname": dbname or os.environ.get("POSTGRES_DB", "nexus"),
        "user": user,
        "password": password,
        "connect_timeout": 5,
    }


def connect(user: str, password: str, dbname: str = "") -> psycopg.Connection:
    return psycopg.connect(**kwargs_for(user, password, dbname))


def conninfo_for(user: str, password: str) -> str:
    """The same settings as one string, which is what a connection pool wants. It holds the password: never log it."""
    return psycopg.conninfo.make_conninfo(**kwargs_for(user, password))


def admin_kwargs() -> dict:
    load_env()
    return kwargs_for(os.environ.get("POSTGRES_USER", "nexus_admin"), os.environ["POSTGRES_PASSWORD"])


def connect_admin() -> psycopg.Connection:
    """The superuser. Row security does not apply to it, so only setup, backups and tests may use it."""
    load_env()
    return connect(os.environ.get("POSTGRES_USER", "nexus_admin"), os.environ["POSTGRES_PASSWORD"])


def connect_app() -> psycopg.Connection:
    """The role of the running app, which only sees the rows of the current tenant."""
    load_env()
    return connect("nexus_app", os.environ["NEXUS_APP_PASSWORD"])
