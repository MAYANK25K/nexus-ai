"""Who may see which knowledge.

Call scope() first in every transaction that touches documents. Row security in the database reads the two settings it
makes: the tenant, and the user whose departments count. We never send a list of departments ourselves, so a bug here
cannot widen what the database returns.
"""
import uuid

from nexus_api.identity import permissions


class KnowledgeError(Exception):
    """Carries a short code such as NOT_FOUND or LEAK_BLOCKED, never text from a document."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def scope(conn, tenant_id: uuid.UUID, user_id: uuid.UUID) -> None:
    """Tell the database who is asking. The setting ends with the transaction, so it cannot leak into the next one."""
    if not isinstance(tenant_id, uuid.UUID) or not isinstance(user_id, uuid.UUID):
        raise KnowledgeError("BAD_CONTEXT")
    conn.execute("SELECT set_config('app.tenant_id', %s, true), set_config('app.user_id', %s, true)",
                 (str(tenant_id), str(user_id)))


def require(conn, tenant_id: uuid.UUID, user_id: uuid.UUID, permission: str) -> str:
    """Check one permission against the role stored right now, and return the role. The role in the session may be old:
    an admin could have changed it a second ago."""
    row = conn.execute("SELECT role FROM memberships WHERE tenant_id = %s AND user_id = %s",
                       (tenant_id, user_id)).fetchone()
    if row is None:
        raise KnowledgeError("NOT_A_MEMBER")
    if permission not in permissions.ROLE_PERMISSIONS.get(row[0], frozenset()):
        raise KnowledgeError("FORBIDDEN")
    return row[0]


def departments_of(conn, tenant_id: uuid.UUID, user_id: uuid.UUID) -> frozenset:
    """Used to double-check search results and downloads without relying on the row security of those tables."""
    rows = conn.execute("SELECT department_id FROM department_members WHERE tenant_id = %s AND user_id = %s",
                        (tenant_id, user_id)).fetchall()
    return frozenset(r[0] for r in rows)
