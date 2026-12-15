"""Verify every audit chain as nexus_audit_verify and raise SEV1 on any finding (AUD-01, AUD-09).

Run nightly, after every restore and before every audit export:
    python tools/verify_audit_chain.py
Exit codes: 0 intact, 2 tampering found (alert sent), 3 tampering found AND the alert could not be delivered.
"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "apps" / "api")]

from db.conn import connect, load_env  # noqa: E402
from nexus_api.audit.chain import AuditKeys  # noqa: E402
from nexus_api.audit.monitor import verify_and_alert  # noqa: E402
from ops.alerts import AlertChannel, AlertDeliveryError  # noqa: E402


def main() -> int:
    load_env()
    with connect("nexus_audit_verify", os.environ["NEXUS_AUDIT_VERIFY_PASSWORD"]) as conn:
        conn.autocommit = True
        try:
            problems = verify_and_alert(conn, AuditKeys.from_env(), AlertChannel.from_env())
        except AlertDeliveryError:
            print("audit chain: TAMPERING FOUND and the SEV1 alert could NOT be delivered", file=sys.stderr)
            return 3
    if problems:
        for p in problems:
            print(f"chain={p.chain_id} seq={p.seq} code={p.code}", file=sys.stderr)
        return 2
    print("audit chain: intact")
    return 0


if __name__ == "__main__":
    sys.exit(main())
