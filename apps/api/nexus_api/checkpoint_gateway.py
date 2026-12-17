"""The only way to save and load LangGraph checkpoints (the saved state of an agent conversation).

Callers name a tenant and a conversation. The thread id is built here, so no caller can ask for somebody else's thread.
A test fails if another module imports the PostgreSQL saver. The running app does not use this store: its state is in
the workflow_runs table. Background: decision D-01 in docs/SECURITY_DECISIONS.md.
"""
import os

# LangGraph reads this once, when it is first imported, so it has to stand above those imports. It stops saved data
# from creating arbitrary Python objects when it is loaded.
os.environ["LANGGRAPH_STRICT_MSGPACK"] = "true"

import uuid
from contextlib import contextmanager

from langgraph.checkpoint.base import empty_checkpoint
from langgraph.checkpoint.postgres import PostgresSaver
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from nexus_api.secure_serde import build_serializer, validate_state


def _reset(conn):
    # Runs when a connection goes back to the pool. It wipes the tenant, so the next user of it starts with none.
    conn.execute("DISCARD ALL")
    conn.execute("SET search_path = checkpoints")


def _configure(conn):
    conn.execute("SET search_path = checkpoints")


class CheckpointGateway:
    def __init__(self, conninfo: str, key: bytes, max_size: int = 4):
        self._serde = build_serializer(key)
        self._pool = ConnectionPool(
            conninfo,
            min_size=1,
            max_size=max_size,
            open=True,
            reset=_reset,
            configure=_configure,
            # No prepared statements: DISCARD ALL in _reset would delete them.
            kwargs={"autocommit": True, "prepare_threshold": None, "row_factory": dict_row},
        )

    def close(self):
        self._pool.close()

    @staticmethod
    def _thread_id(tenant_id, conversation_id) -> str:
        # uuid.UUID() refuses everything else, so nobody can smuggle in a ":" and reach another tenant.
        return f"{uuid.UUID(str(tenant_id))}:{uuid.UUID(str(conversation_id))}"

    @contextmanager
    def _session(self, tenant_id, conversation_id):
        thread_id = self._thread_id(tenant_id, conversation_id)
        with self._pool.connection() as conn:
            conn.execute("SELECT set_config('app.tenant_id', %s, false)", (str(uuid.UUID(str(tenant_id))),))
            saver = PostgresSaver(conn, serde=self._serde)
            config = {"configurable": {"thread_id": thread_id, "checkpoint_ns": ""}}
            yield saver, config

    def save(self, tenant_id, conversation_id, values: dict):
        validate_state(values)
        checkpoint = empty_checkpoint()
        checkpoint["channel_values"] = dict(values)
        # The saver stores a list or dict once per version and ignores a second one with the same version. So every save
        # needs a version of its own, or loading would return the old lists next to the new simple values.
        checkpoint["channel_versions"] = {k: checkpoint["id"] for k in values}
        with self._session(tenant_id, conversation_id) as (saver, config):
            return saver.put(config, checkpoint, {}, dict(checkpoint["channel_versions"]))

    def load(self, tenant_id, conversation_id):
        """The saved values, or None. Another tenant's conversation looks exactly like a missing one."""
        with self._session(tenant_id, conversation_id) as (saver, config):
            found = saver.get_tuple(config)
        return None if found is None else found.checkpoint["channel_values"]

    def delete(self, tenant_id, conversation_id):
        with self._session(tenant_id, conversation_id) as (saver, config):
            saver.delete_thread(config["configurable"]["thread_id"])

    def connection_context_for_tests(self):
        """Lets a test look at a connection after it was used."""
        return self._pool.connection()
