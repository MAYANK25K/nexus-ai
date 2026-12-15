"""Permission catalog (Decision D-03). MFA is required by PERMISSION, not by role name.

`requires_mfa` is True for every approval decision, every kind of management, agent settings, tracing policy
and audit access. tests/test_mfa.py compares the flagged set with a reviewed golden list (MFA-09), so a new
privileged permission cannot slip in unflagged. The full role matrix tests come in step 2.4 (AUTHZ-01).
"""

# permission -> requires_mfa
PERMISSIONS: dict[str, bool] = {
    "incident.report": False,
    "incident.read_own": False,
    "knowledge.read": False,
    "incident.read": False,
    "incident.investigate": False,
    "action.request": False,
    "approval.decide.nonprod": True,
    "approval.decide.production": True,
    "user.manage": True,
    "role.manage": True,
    "department.manage": True,
    "document.manage": True,
    "agent.settings": True,
    "tracing.policy": True,
    "audit.read": True,
    "audit.export": True,
}

_EMPLOYEE = {"incident.report", "incident.read_own", "knowledge.read"}
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "EMPLOYEE": frozenset(_EMPLOYEE),
    "IT_OPERATOR": frozenset(_EMPLOYEE | {"incident.read", "incident.investigate", "action.request", "approval.decide.nonprod"}),
    "MANAGER": frozenset(_EMPLOYEE | {"incident.read", "approval.decide.production"}),
    "ORG_ADMIN": frozenset(_EMPLOYEE | {"user.manage", "role.manage", "department.manage", "document.manage",
                                        "agent.settings", "tracing.policy"}),
    "AUDITOR": frozenset(_EMPLOYEE | {"audit.read", "audit.export"}),
}


def requires_mfa(permission: str) -> bool:
    """Unknown permissions count as flagged: fail closed."""
    return PERMISSIONS.get(permission, True)


def flagged() -> frozenset[str]:
    return frozenset(p for p, f in PERMISSIONS.items() if f)
