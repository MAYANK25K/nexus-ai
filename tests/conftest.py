"""Shared test setup. Real settings come from .env when present; CI has no .env, so the audit key is random per run."""
import os
import secrets

from db.conn import load_env

load_env()
os.environ.setdefault("NEXUS_AUDIT_KEY", secrets.token_hex(32))
os.environ.setdefault("NEXUS_AUDIT_KEY_ID", "k1")
