"""Once an hour, copy the newest entry of every audit chain to a place outside the database.

Somebody who takes over the database can rewrite the audit record, but not these copies. If no copy could be written
for 6 hours, high-risk fixes stop until it works again, because nobody could prove afterwards what happened.
The copies are signed in signing.py and compared with the database in verifier.py. Why it works this way: decision D-25
in docs/SECURITY_DECISIONS.md.
"""
import json
import logging
import os
import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional, Protocol

import psycopg

from ops.alerts import Alert, AlertChannel, AlertDeliveryError

from nexus_api.audit.chain import CODE, PLATFORM_CHAIN, AuditKeys, append
from nexus_api.audit.signing import AnchorKeyError, AnchorSigner

log = logging.getLogger("nexus.audit.anchor")

PERIOD = timedelta(hours=1)
PAUSE_AFTER = timedelta(hours=6)
MAX_ATTEMPTS = 4                  # per run; the next hourly run starts over
BASE_DELAY = 2.0                  # seconds, doubled after each failure: 2, 4, 8
MAX_DELAY = 60.0
RECORD_VERSION = 1
SIGNER_FROM_ENV = object()  # needed because None already means "do not sign"


class AnchorWriteError(Exception):
    """The copy was not written. Holds only a short code, because it ends up in the audit record and in an alert."""

    def __init__(self, code: str):
        self.code = code if CODE.match(code or "") else "WRITE_FAILED"
        super().__init__(self.code)


class AnchorStore(Protocol):
    def write(self, record: dict) -> None:
        """Return only when the record is safely on disk. Raise in every other case."""


class DirectoryAnchorStore:
    """Appends one JSON line per run to anchors-YYYY-MM-DD.jsonl in the folder NEXUS_AUDIT_ANCHOR_DIR.

    A missing folder is an error and is never created here. Otherwise a typo in the setting would quietly send the
    copies to the wrong place. A folder on the same computer is fine for development, but it is no outside proof.
    """

    def __init__(self, directory: Optional[os.PathLike | str]):
        self.directory = Path(directory) if directory else None

    @classmethod
    def from_env(cls) -> "DirectoryAnchorStore":
        return cls(os.environ.get("NEXUS_AUDIT_ANCHOR_DIR", "").strip() or None)

    def write(self, record: dict) -> None:
        if self.directory is None:
            raise AnchorWriteError("NOT_CONFIGURED")
        if not self.directory.is_dir():
            raise AnchorWriteError("DIR_MISSING")
        line = (json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")
        path = self.directory / f"anchors-{record['period_start'][:10]}.jsonl"
        created = not path.exists()
        try:
            fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
            try:
                # A crash or a full disk can leave half a line. Start a new one, or this record would be glued to it and
                # nobody could read either.
                if os.lseek(fd, 0, os.SEEK_END) > 0:
                    os.lseek(fd, -1, os.SEEK_END)
                    if os.read(fd, 1) != b"\n":
                        line = b"\n" + line
                if os.write(fd, line) != len(line):
                    raise AnchorWriteError("SHORT_WRITE")
                os.fsync(fd)
            finally:
                os.close(fd)
            if created and os.name != "nt":  # on Linux the folder must be synced too
                dfd = os.open(self.directory, os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
        except OSError as exc:
            raise AnchorWriteError("OS_ERROR") from exc

    def read_all(self) -> list[dict]:
        """Every readable record, oldest file first. For tests: auditors use read_anchor_dir() in verifier.py, which
        also reports the lines it could not read."""
        if self.directory is None or not self.directory.is_dir():
            return []
        records = []
        for path in sorted(self.directory.glob("anchors-*.jsonl")):
            for raw in path.read_text(encoding="ascii").splitlines():
                try:
                    records.append(json.loads(raw))
                except ValueError:
                    continue
        return records


class SigningStore:
    """Signs each record and hands it to the real store. Without a usable key it refuses, so that an unsigned copy is
    never written by accident."""

    def __init__(self, store: AnchorStore, signer: Optional[AnchorSigner], broken_code: Optional[str] = None):
        self.store, self.signer, self.broken_code = store, signer, broken_code

    def write(self, record: dict) -> None:
        if self.signer is None:
            raise AnchorWriteError(self.broken_code or "SIGNING_KEY_ERROR")
        self.store.write(self.signer.sign(record))


def signing_store(store: AnchorStore, signer=SIGNER_FROM_ENV) -> AnchorStore:
    """Wrap a store so that its records are signed. signer=None means unsigned on purpose, which tests use."""
    if signer is SIGNER_FROM_ENV:
        try:
            signer = AnchorSigner.from_env()
        except AnchorKeyError as exc:
            log.error("audit anchor signing key unusable: %s", exc.code)
            return SigningStore(store, None, exc.code)
        if signer is None:
            if os.environ.get("NEXUS_ENV", "local") != "local":  # only a developer may work without a key
                log.error("audit anchor signing key is not set: anchors are not written")
                return SigningStore(store, None, "SIGNING_KEY_MISSING")
            log.warning("NEXUS_AUDIT_ANCHOR_SIGNING_KEY_FILE is not set: anchors are written UNSIGNED and verifiers "
                        "will reject them")
    return store if signer is None else SigningStore(store, signer)


@dataclass(frozen=True)
class AnchorResult:
    run_id: uuid.UUID
    ok: bool
    attempts: int
    chains: int
    error_code: Optional[str]
    paused: bool         # after this run
    newly_paused: bool
    resumed: bool
    alerts_delivered: bool


def backoff_delay(attempt: int, base: float = BASE_DELAY, cap: float = MAX_DELAY) -> float:
    """Seconds to wait after failed attempt number `attempt`, counted from 1."""
    return min(cap, base * (2 ** (attempt - 1)))


def _error_code(exc: Exception) -> str:
    if isinstance(exc, AnchorWriteError):
        return exc.code
    code = re.sub(r"[^A-Z0-9_]", "", type(exc).__name__.upper())[:40]  # the class name only, the text may hold data
    return code or "WRITE_FAILED"


def write_with_retry(store: AnchorStore, record: dict, *, max_attempts: int = MAX_ATTEMPTS, base_delay: float = BASE_DELAY,
                     max_delay: float = MAX_DELAY, sleep: Callable[[float], None] = time.sleep) -> tuple:
    """Returns (ok, attempts, error_code)."""
    if not 1 <= max_attempts <= 20:
        raise ValueError("max_attempts must be between 1 and 20")
    code = None
    for attempt in range(1, max_attempts + 1):
        try:
            store.write(record)
            return True, attempt, None
        except Exception as exc:  # whatever a store raises, the copy was not written
            code = _error_code(exc)
            log.warning("audit anchor write attempt %d failed: %s", attempt, code)
        if attempt < max_attempts:
            sleep(backoff_delay(attempt, base_delay, max_delay))
    return False, max_attempts, code


def _utc(value: datetime) -> datetime:
    return value.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return _utc(value).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def build_record(run_id: uuid.UUID, anchored_at: datetime, heads) -> dict:
    period_start = _utc(anchored_at).replace(minute=0, second=0, microsecond=0)
    return {
        "v": RECORD_VERSION, "run_id": str(run_id), "anchored_at": _iso(anchored_at),
        "period_start": _iso(period_start), "period_end": _iso(period_start + PERIOD),
        "heads": [{"chain_id": str(cid), "seq": seq, "event_hash": h, "mac": m} for cid, seq, h, m in heads],
        "signed": False,  # AnchorSigner.sign() changes this and adds the signature
    }


def run_anchor(conn, keys: AuditKeys, store: AnchorStore, channel: AlertChannel, *, now: Optional[datetime] = None,
               sleep: Callable[[float], None] = time.sleep, max_attempts: int = MAX_ATTEMPTS,
               base_delay: float = BASE_DELAY, max_delay: float = MAX_DELAY, signer=SIGNER_FROM_ENV) -> AnchorResult:
    """Write one copy, record how it went, and alert somebody if it failed.

    `conn` must be an autocommit connection of nexus_auth. Tests pass `now` to move the clock.
    A database error is not caught, since nothing could be recorded anyway. An alert that could not be sent is
    reported in alerts_delivered, because the run itself is already stored at that point.
    """
    started = now or conn.execute("SELECT now()").fetchone()[0]
    run_id = uuid.uuid4()
    heads = conn.execute(
        "SELECT chain_id, last_seq, last_hash, last_mac FROM audit_chain_heads ORDER BY chain_id").fetchall()
    record = build_record(run_id, started, heads)
    ok, attempts, code = write_with_retry(signing_store(store, signer), record, max_attempts=max_attempts, base_delay=base_delay,
                                          max_delay=max_delay, sleep=sleep)
    finished = now or conn.execute("SELECT now()").fetchone()[0]
    period_start = datetime.fromisoformat(record["period_start"].replace("Z", "+00:00"))
    resumed = newly_paused = was_paused = False
    with conn.transaction():
        state = conn.execute("SELECT created_at, last_success_at, first_failure_at, paused FROM audit_anchor_state "
                             "WHERE id FOR UPDATE").fetchone()
        if state is None:
            raise RuntimeError("audit anchor state row is missing (run db/setup.py)")
        created_at, last_success_at, first_failure_at, was_paused = state
        conn.execute(
            "INSERT INTO audit_anchor_runs (run_id, started_at, finished_at, period_start, period_end, status, attempts, "
            "chains, error_code) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (run_id, started, finished, period_start, period_start + PERIOD, "OK" if ok else "FAILED", attempts,
             len(heads), code))
        if ok:
            resumed = first_failure_at is not None or was_paused
            conn.execute("UPDATE audit_anchor_state SET last_success_at = %s, first_failure_at = NULL, paused = false "
                         "WHERE id", (started,))
            if resumed:
                outage = int((finished - first_failure_at).total_seconds() // 60) if first_failure_at else 0
                append(conn, keys, PLATFORM_CHAIN, "ANCHOR_RESUMED", target_type="audit_anchor_run", target_id=run_id,
                       payload={"attempts": attempts, "was_paused": was_paused, "outage_minutes": outage})
            paused = False
        else:
            since = last_success_at or created_at
            paused = was_paused or finished - since >= PAUSE_AFTER
            newly_paused = paused and not was_paused
            conn.execute("UPDATE audit_anchor_state SET first_failure_at = coalesce(first_failure_at, %s), paused = %s "
                         "WHERE id", (started, paused))
            append(conn, keys, PLATFORM_CHAIN, "ANCHOR_FAILED", target_type="audit_anchor_run", target_id=run_id,
                   payload={"code": code, "attempts": attempts, "chains": len(heads)})
            if newly_paused:
                append(conn, keys, PLATFORM_CHAIN, "ANCHOR_PAUSED", target_type="audit_anchor_run", target_id=run_id,
                       payload={"hours_since_success": int((finished - since).total_seconds() // 3600)})

    alerts = []
    if not ok:
        alerts.append(Alert("SEV2", "Audit anchor write failed",
                            f"run={run_id} code={code} attempts={attempts} chains={len(heads)} "
                            f"period={record['period_start']} paused={paused}"))
    if newly_paused:
        alerts.append(Alert("SEV1", "High and critical executions paused: no audit anchor for 6 hours",
                            f"run={run_id} code={code} last_success={_iso(last_success_at) if last_success_at else 'never'}"))
    if resumed and was_paused:
        alerts.append(Alert("SEV3", "Audit anchoring resumed; high and critical executions unpaused", f"run={run_id}"))
    delivered = True
    for alert in alerts:
        try:
            channel.send(alert)
        except AlertDeliveryError:
            delivered = False  # send() has logged it
    return AnchorResult(run_id, ok, attempts, len(heads), code, paused, newly_paused, resumed, delivered)


def high_risk_executions_paused(conn, now: Optional[datetime] = None) -> bool:
    """True when no new HIGH or CRITICAL fix may start.

    The age of the last good copy is checked here as well. If the writer has crashed, nobody sets the flag, but the
    copies still get too old. When the state cannot be read at all, the answer is "paused".
    """
    try:
        row = conn.execute(
            "SELECT paused OR coalesce(%s::timestamptz, now()) - coalesce(last_success_at, created_at) >= %s "
            "FROM audit_anchor_state WHERE id", (now, PAUSE_AFTER)).fetchone()
    except psycopg.Error:
        log.error("anchor state unreadable: treating high-risk executions as paused")
        return True
    return True if row is None else bool(row[0])


def unanchored_periods(conn) -> list[tuple[datetime, datetime]]:
    """Hours in which every run failed. An hour without any run is not listed, because nothing was recorded for it."""
    return [(r[0], r[1]) for r in conn.execute(
        "SELECT period_start, period_end FROM audit_anchor_runs GROUP BY period_start, period_end "
        "HAVING bool_and(status = 'FAILED') ORDER BY period_start").fetchall()]
