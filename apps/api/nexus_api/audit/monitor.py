"""Check the audit record and alert somebody if it was changed."""
import logging

from ops.alerts import Alert, AlertChannel

from nexus_api.audit.chain import AuditKeys, Problem, verify

log = logging.getLogger("nexus.audit.monitor")

MAX_LISTED = 20


def verify_and_alert(conn, keys: AuditKeys, channel: AlertChannel, chain_id=None) -> list[Problem]:
    """Returns what was found. If the alert cannot be sent, the AlertDeliveryError goes to the caller on purpose."""
    problems = verify(conn, keys, chain_id)
    if problems:
        for p in problems[:MAX_LISTED]:  # log first: if the alert cannot be sent, this is all anybody will see
            log.error("audit chain %s is damaged at event %d: %s", p.chain_id, p.seq, p.code)
        lines = [f"chain={p.chain_id} seq={p.seq} code={p.code}" for p in problems[:MAX_LISTED]]
        if len(problems) > MAX_LISTED:
            lines.append(f"... and {len(problems) - MAX_LISTED} more")
        channel.send(Alert("SEV1", "Audit chain verification failed", "\n".join(lines)))
    return problems
