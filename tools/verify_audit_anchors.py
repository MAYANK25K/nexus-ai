"""For auditors: check the audit record against the signed copies kept outside the database.

    python tools/verify_audit_anchors.py --anchors <folder> --trust-list <file.json>
                                         [--database NAME] [--chain UUID] [--with-hmac-key]

It only reads, with the login nexus_audit_verify, and needs no secret audit key. Get the trust list from the owner, not
from the folder with the copies. Use --database to check a database that was restored from a backup. --with-hmac-key is
for the owner, who has the key, and checks the second fingerprint too.

Exit codes:
    0  everything matches; events newer than the last copy are counted but not proven
    2  TAMPERING: a chain is broken or does not match a trusted copy
    4  no tampering seen, but copies were refused or there is no trusted copy, so nothing is proven
    1  it could not run: wrong arguments, unreadable trust list, no database
"""
import argparse
import os
import sys
import uuid
from pathlib import Path

import psycopg

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "apps" / "api")]

from db.conn import connect, load_env  # noqa: E402
from nexus_api.audit.chain import AuditKeys  # noqa: E402
from nexus_api.audit.signing import AnchorKeyError, load_trust_list  # noqa: E402
from nexus_api.audit.verifier import EXIT_ERROR, read_anchor_dir, verify_against_anchors  # noqa: E402

MAX_LISTED = 50


def _ts(value) -> str:
    return value.strftime("%Y-%m-%dT%H:%MZ") if value else "never"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Verify the audit chains against signed anchors (AUD-07, AUD-08).")
    parser.add_argument("--anchors", required=True, help="folder with anchors-YYYY-MM-DD.jsonl files")
    parser.add_argument("--trust-list", required=True, help="JSON trust list of anchor signing public keys")
    parser.add_argument("--database", default="", help="database name (default POSTGRES_DB)")
    parser.add_argument("--chain", type=uuid.UUID, default=None, help="check only this chain id")
    parser.add_argument("--with-hmac-key", action="store_true", help="also check MACs with NEXUS_AUDIT_KEY")
    args = parser.parse_args(argv)
    load_env()
    try:
        trusted = load_trust_list(args.trust_list)
        records, rejected = read_anchor_dir(args.anchors)
        keys = AuditKeys.from_env() if args.with_hmac_key else None
        with connect("nexus_audit_verify", os.environ["NEXUS_AUDIT_VERIFY_PASSWORD"], args.database) as conn:
            conn.autocommit = True
            report = verify_against_anchors(conn, records, trusted, keys, args.chain, rejected)
    except AnchorKeyError as exc:
        print(f"audit anchors: trust list or key problem: {exc.code}", file=sys.stderr)
        return EXIT_ERROR
    except (OSError, KeyError, RuntimeError, psycopg.Error) as exc:  # no folder, setting or database
        print(f"audit anchors: cannot run: {type(exc).__name__}", file=sys.stderr)
        return EXIT_ERROR

    print(f"trusted anchors: {report.trusted_anchors} (first {_ts(report.first_anchor)}, "
          f"last {_ts(report.last_anchor)}); rejected: {len(report.rejected)}")
    for c in report.chains[:MAX_LISTED]:
        anchored = "NOT ANCHORED" if c.last_anchored_seq is None else f"last anchored seq={c.last_anchored_seq}"
        print(f"chain={c.chain_id} events={c.events} {anchored} unanchored_events={c.unanchored_events}")
    for start, end in report.unanchored_periods[:MAX_LISTED]:
        print(f"unanchored period {_ts(start)} to {_ts(end)}")
    for r in report.rejected[:MAX_LISTED]:
        print(f"REJECTED anchor {r.where} run={r.run_id or '-'} code={r.code}", file=sys.stderr)
    for f in report.findings[:MAX_LISTED]:
        print(f"TAMPERING chain={f.chain_id} seq={f.seq} code={f.code}", file=sys.stderr)
    print(f"totals: chains={len(report.chains)} unanchored_periods={len(report.unanchored_periods)} "
          f"rejected={len(report.rejected)} findings={len(report.findings)} (at most {MAX_LISTED} of each listed)")
    code = report.exit_code
    print({0: "audit anchors: every chain matches the trusted anchors",
           2: "audit anchors: TAMPERING FOUND",
           4: "audit anchors: no tampering seen, but anchors were rejected or none is trusted"}[code],
          file=sys.stdout if code == 0 else sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
