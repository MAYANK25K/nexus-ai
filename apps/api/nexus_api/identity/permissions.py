"""Who may do what. The phone code belongs to the permission and not to the role, so a new role cannot forget it.

tests/test_mfa.py holds a second copy of PERMISSIONS on purpose: adding or changing one means editing both, which
makes somebody think about the flag.
"""

# permission -> does it need the phone code?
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
    """A permission nobody has heard of counts as a dangerous one."""
    return PERMISSIONS.get(permission, True)


def flagged() -> frozenset[str]:
    return frozenset(p for p, f in PERMISSIONS.items() if f)
