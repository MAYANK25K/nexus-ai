"""Run the verifier and raise SEV1 on any finding (AUD-09). The alert body holds chain ids, sequence numbers and codes."""
from ops.alerts import Alert, AlertChannel

from nexus_api.audit.chain import AuditKeys, Problem, verify

MAX_LISTED = 20


def verify_and_alert(conn, keys: AuditKeys, channel: AlertChannel, chain_id=None) -> list[Problem]:
    """Returns the problems. If there are any, a SEV1 alert is sent; AlertDeliveryError propagates, never swallowed."""
    problems = verify(conn, keys, chain_id)
    if problems:
        lines = [f"chain={p.chain_id} seq={p.seq} code={p.code}" for p in problems[:MAX_LISTED]]
        if len(problems) > MAX_LISTED:
            lines.append(f"... and {len(problems) - MAX_LISTED} more")
        channel.send(Alert("SEV1", "Audit chain verification failed", "\n".join(lines)))
    return problems
