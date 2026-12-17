"""Shared test setup: settings come from .env if there is one.

CI has none, so the tests fall back to a fixed audit key. It must not be random: on the second run against the same
database the events of the first run would look forged.
"""
import hashlib
import os

from db.conn import load_env

load_env()
os.environ.setdefault("NEXUS_AUDIT_KEY", hashlib.sha256(b"nexus tests only, never a real key").hexdigest())
os.environ.setdefault("NEXUS_AUDIT_KEY_ID", "k1")
