"""Write one audit anchor: the head of every chain, to NEXUS_AUDIT_ANCHOR_DIR (AUD-12, D-25).

Run it every hour from the scheduler (Task Scheduler on the laptop, cron on a server):
    python tools/write_audit_anchor.py [--base-delay SECONDS]
It connects as nexus_auth (NEXUS_AUTH_PASSWORD). A failed write is retried (bounded backoff), recorded, audited as
ANCHOR_FAILED and alerted as SEV2; after 6 hours without success high and critical executions pause (SEV1).

Exit codes:
    0  anchor written
    2  anchor NOT written: recorded, audited and alerted
    3  alert(s) could not be delivered (the run itself is recorded and audited; check the log)
    1  unexpected error, for example the database is unreachable: nothing was recorded
"""
import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "apps" / "api")]

from db.conn import connect, load_env  # noqa: E402
from nexus_api.audit.anchor import BASE_DELAY, MAX_DELAY, DirectoryAnchorStore, run_anchor  # noqa: E402
from nexus_api.audit.chain import AuditKeys  # noqa: E402
from ops.alerts import AlertChannel  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Write one audit anchor (AUD-12).")
    parser.add_argument("--base-delay", type=float, default=BASE_DELAY,
                        help="first retry delay in seconds; doubles per retry, capped at %s" % MAX_DELAY)
    args = parser.parse_args(argv)
    if not 0 <= args.base_delay <= MAX_DELAY:
        parser.error("--base-delay must be between 0 and %s" % MAX_DELAY)
    load_env()
    with connect("nexus_auth", os.environ["NEXUS_AUTH_PASSWORD"]) as conn:
        conn.autocommit = True
        result = run_anchor(conn, AuditKeys.from_env(), DirectoryAnchorStore.from_env(), AlertChannel.from_env(),
                            base_delay=args.base_delay)
    summary = (f"run={result.run_id} attempts={result.attempts} chains={result.chains} code={result.error_code} "
               f"paused={result.paused}")
    if not result.alerts_delivered:
        print(f"audit anchor: ALERT NOT DELIVERED {summary}", file=sys.stderr)
        return 3
    if not result.ok:
        print(f"audit anchor: FAILED {summary}", file=sys.stderr)
        return 2
    print(f"audit anchor: written {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
