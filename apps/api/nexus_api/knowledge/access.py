"""Who may see which knowledge: tenant and user context for row security, and the per-request permission recheck.

Every knowledge query runs inside a transaction that first calls scope(): app.tenant_id selects the tenant
(tenant_isolation policies) and app.user_id selects the departments (department_isolation policies, migration 015).
The service never passes a list of departments to the database; the policy derives it from department_members.
"""
import uuid

from nexus_api.identity import permissions


class KnowledgeError(Exception):
    """A stable code only: NOT_A_MEMBER, FORBIDDEN, NOT_FOUND, LEAK_BLOCKED, ... Never document text."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def scope(conn, tenant_id: uuid.UUID, user_id: uuid.UUID) -> None:
    """Transaction-local context. Both values must be UUIDs: a missing user sees no department at all."""
    if not isinstance(tenant_id, uuid.UUID) or not isinstance(user_id, uuid.UUID):
        raise KnowledgeError("BAD_CONTEXT")
    conn.execute("SELECT set_config('app.tenant_id', %s, true), set_config('app.user_id', %s, true)",
                 (str(tenant_id), str(user_id)))


def require(conn, tenant_id: uuid.UUID, user_id: uuid.UUID, permission: str) -> str:
    """Re-read the user's role from memberships in this transaction and check one permission (RAG-02).
    A role cached in a session object is never trusted here. Returns the role."""
    row = conn.execute("SELECT role FROM memberships WHERE tenant_id = %s AND user_id = %s",
                       (tenant_id, user_id)).fetchone()
    if row is None:
        raise KnowledgeError("NOT_A_MEMBER")
    if permission not in permissions.ROLE_PERMISSIONS.get(row[0], frozenset()):
        raise KnowledgeError("FORBIDDEN")
    return row[0]


def departments_of(conn, tenant_id: uuid.UUID, user_id: uuid.UUID) -> frozenset:
    """The user's departments, read independently of the policies on documents and chunks (a second check)."""
    rows = conn.execute("SELECT department_id FROM department_members WHERE tenant_id = %s AND user_id = %s",
                        (tenant_id, user_id)).fetchall()
    return frozenset(r[0] for r in rows)
