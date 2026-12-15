"""Compare the audit chains in the database with the signed anchors (Phase 7, AUD-07, AUD-08; decision D-35).

Someone with database access AND the audit HMAC key (an insider) can rewrite a whole chain so that it is internally
consistent: every hash and MAC recomputed. chain.verify() cannot see that. The anchors can: each one is a signed copy
of every chain head (chain id, seq, event hash, MAC) written outside the database every hour, and the rewrite changes
the event hash at every anchored position.

verify_against_anchors():
1. recomputes the chains (chain.verify; without the HMAC key unless one is given, so an auditor needs no secret);
2. checks the signature of every anchor record against a trust list obtained separately (signing.load_trust_list);
   unsigned anchors, unknown keys and bad signatures are rejected and never used for the comparison;
3. compares every head in every trusted anchor with the event at that position in the database;
4. reports per chain the last anchored sequence number and how many newer events are not anchored yet, and lists the
   hourly periods that have no trusted anchor between the first and the last trusted one.
"""
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from nexus_api.audit import chain
from nexus_api.audit.signing import check_signature

PERIOD = timedelta(hours=1)

# Exit codes of tools/verify_audit_anchors.py, here so tests and the tool agree.
EXIT_OK = 0
EXIT_ERROR = 1        # bad arguments, unreadable trust list, database unreachable
EXIT_TAMPERED = 2     # the database disagrees with a trusted anchor, or a chain is broken
EXIT_ANCHORS = 4      # no tampering seen, but some anchors were rejected or none is trusted at all


@dataclass(frozen=True)
class Finding:
    chain_id: uuid.UUID
    seq: int
    code: str  # chain.Problem codes, or ANCHOR_HASH_MISMATCH, ANCHOR_MAC_MISMATCH, ANCHORED_EVENT_MISSING


@dataclass(frozen=True)
class Rejected:
    where: str   # "<file>:<line>"
    run_id: str  # as written in the record, or "" (never trusted, only shown)
    code: str    # MALFORMED, UNREADABLE, UNSIGNED, UNKNOWN_ALG, UNTRUSTED_KEY, BAD_SIGNATURE


@dataclass(frozen=True)
class ChainStatus:
    chain_id: uuid.UUID
    events: int
    last_anchored_seq: Optional[int]  # None: no trusted anchor covers this chain
    unanchored_events: int


@dataclass
class Report:
    findings: list = field(default_factory=list)
    rejected: list = field(default_factory=list)
    chains: list = field(default_factory=list)
    trusted_anchors: int = 0
    first_anchor: Optional[datetime] = None
    last_anchor: Optional[datetime] = None
    unanchored_periods: list = field(default_factory=list)  # (start, end) hours with no trusted anchor

    @property
    def exit_code(self) -> int:
        if self.findings:
            return EXIT_TAMPERED
        if self.rejected or self.trusted_anchors == 0:
            return EXIT_ANCHORS
        return EXIT_OK


def read_anchor_dir(directory) -> tuple[list, list]:
    """(records, rejected) from <dir>/anchors-*.jsonl. A line that is not JSON is listed as UNREADABLE, never dropped
    silently: it can be a torn last line after a crash, or an anchor someone damaged."""
    directory = Path(directory)
    if not directory.is_dir():
        raise FileNotFoundError("anchor folder not found")
    records, rejected = [], []
    for path in sorted(directory.glob("anchors-*.jsonl")):
        for number, raw in enumerate(path.read_bytes().splitlines(), start=1):
            if not raw.strip():
                continue
            try:
                records.append((f"{path.name}:{number}", json.loads(raw.decode("ascii"))))
            except (ValueError, UnicodeDecodeError):
                rejected.append(Rejected(f"{path.name}:{number}", "", "UNREADABLE"))
    return records, rejected


def _parse_time(value) -> datetime:
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(timezone.utc)


def _parse_heads(record) -> Optional[list]:
    """[(chain_id, seq, event_hash, mac)] or None if the (already signature-checked) record is malformed."""
    try:
        out = []
        for h in record["heads"]:
            seq = h["seq"]
            if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
                return None
            out.append((uuid.UUID(str(h["chain_id"])), seq, str(h["event_hash"]), str(h["mac"])))
        return out
    except (KeyError, TypeError, ValueError):
        return None


def verify_against_anchors(conn, records, trusted: dict, keys: Optional[chain.AuditKeys] = None,
                           chain_id: Optional[uuid.UUID] = None, rejected=None) -> Report:
    """`records` is a list of (where, record). `conn` can read audit_events and audit_chain_heads (nexus_audit_verify).
    With chain_id only that chain is checked (anchors of other chains are still signature-checked)."""
    report = Report(rejected=list(rejected or []))
    report.findings = [Finding(p.chain_id, p.seq, p.code) for p in chain.verify(conn, keys, chain_id)]

    anchored = []  # (anchored_at, chain_id, seq, event_hash, mac)
    periods = set()
    for where, record in records:
        code = check_signature(record, trusted)
        heads = _parse_heads(record) if code is None else None
        if code is None:
            try:
                anchored_at, period_start = _parse_time(record["anchored_at"]), _parse_time(record["period_start"])
            except (KeyError, TypeError, ValueError):
                heads = None
        if code is None and heads is None:
            code = "MALFORMED"  # signed by a trusted key but not a valid record: still never used
        if code is not None:
            run_id = record.get("run_id") if isinstance(record, dict) else ""
            report.rejected.append(Rejected(where, str(run_id or "")[:36], code))
            continue
        report.trusted_anchors += 1
        periods.add(period_start)
        report.first_anchor = min(filter(None, (report.first_anchor, anchored_at)))
        report.last_anchor = max(filter(None, (report.last_anchor, anchored_at)))
        anchored.extend((anchored_at, cid, seq, h, m) for cid, seq, h, m in heads if chain_id in (None, cid))

    rows = conn.execute("SELECT chain_id, seq, event_hash, mac FROM audit_events "
                        "WHERE (%s::uuid IS NULL OR chain_id = %s)", (chain_id, chain_id)).fetchall()
    events = {(r[0], r[1]): (r[2], r[3]) for r in rows}
    counts = {}
    for cid, _ in events:
        counts[cid] = counts.get(cid, 0) + 1
    for cid, in conn.execute("SELECT chain_id FROM audit_chain_heads WHERE (%s::uuid IS NULL OR chain_id = %s)",
                             (chain_id, chain_id)).fetchall():
        counts.setdefault(cid, 0)

    last_anchored = {}
    seen = set()
    for _, cid, seq, event_hash, mac in sorted(anchored, key=lambda a: (str(a[1]), a[2], a[0])):
        last_anchored[cid] = max(seq, last_anchored.get(cid, 0))
        if (cid, seq, event_hash, mac) in seen:
            continue  # the same head in several hourly anchors: one finding is enough
        seen.add((cid, seq, event_hash, mac))
        expected = (chain.GENESIS, chain.GENESIS) if seq == 0 else events.get((cid, seq))
        if expected is None:
            report.findings.append(Finding(cid, seq, "ANCHORED_EVENT_MISSING"))  # cut off, or the chain is gone
        elif expected[0] != event_hash:
            report.findings.append(Finding(cid, seq, "ANCHOR_HASH_MISMATCH"))   # rewritten, even with the real key
        elif expected[1] != mac:
            report.findings.append(Finding(cid, seq, "ANCHOR_MAC_MISMATCH"))

    for cid in sorted(set(counts) | set(last_anchored), key=str):
        n, last = counts.get(cid, 0), last_anchored.get(cid)
        report.chains.append(ChainStatus(cid, n, last, max(0, n - (last or 0))))

    if periods:
        hour, end = min(periods), max(periods)
        while hour < end:
            if hour not in periods:
                report.unanchored_periods.append((hour, hour + PERIOD))
            hour += PERIOD
    return report
