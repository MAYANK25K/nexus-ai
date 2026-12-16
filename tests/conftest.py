"""Shared test setup. Real settings come from .env when present. CI has no .env, so the tests use one fixed key that
only tests know: a random key per run made a second run on the same database fail (old events, MAC_MISMATCH)."""
import hashlib
import os

from db.conn import load_env

load_env()
os.environ.setdefault("NEXUS_AUDIT_KEY", hashlib.sha256(b"nexus tests only, never a real key").hexdigest())
os.environ.setdefault("NEXUS_AUDIT_KEY_ID", "k1")
