"""The ONLY door to LangGraph checkpoints (decision D-01).

Rules this file enforces:
- It is the only module allowed to import the PostgreSQL saver (tested by CKPT-06).
- Callers give a tenant and a conversation. They never give a thread ID: we build it.
- The tenant is set for the session, the saver runs, and the connection is wiped (DISCARD ALL)
  before it goes back to the pool, so the next caller starts with nothing.
- Data is encrypted, and saved state may hold only IDs and codes.
"""
import os

# Must be set BEFORE langgraph is imported: blocks crafted object payloads when loading.
os.environ["LANGGRAPH_STRICT_MSGPACK"] = "true"

import uuid
from contextlib import contextmanager

from langgraph.checkpoint.base import empty_checkpoint
from langgraph.checkpoint.postgres import PostgresSaver
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from nexus_api.secure_serde import build_serializer, validate_state


def _reset(conn):
    # Runs every time a connection goes back to the pool.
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
            # prepare_threshold=None: prepared statements would not survive DISCARD ALL.
            kwargs={"autocommit": True, "prepare_threshold": None, "row_factory": dict_row},
        )

    def close(self):
        self._pool.close()

    @staticmethod
    def _thread_id(tenant_id, conversation_id) -> str:
        # uuid.UUID() raises on anything that is not a real UUID, so a ":" cannot be smuggled in.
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
        checkpoint["channel_versions"] = {k: "1" for k in values}
        with self._session(tenant_id, conversation_id) as (saver, config):
            return saver.put(config, checkpoint, {}, dict(checkpoint["channel_versions"]))

    def load(self, tenant_id, conversation_id):
        """Return the saved values as a dict, or None if there is nothing this tenant may see."""
        with self._session(tenant_id, conversation_id) as (saver, config):
            found = saver.get_tuple(config)
        return None if found is None else found.checkpoint["channel_values"]

    def delete(self, tenant_id, conversation_id):
        with self._session(tenant_id, conversation_id) as (saver, config):
            saver.delete_thread(config["configurable"]["thread_id"])

    def connection_context_for_tests(self):
        """Used only by tests to look at a pooled connection after use."""
        return self._pool.connection()
