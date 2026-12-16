"""Audit anchor writer (AUD-12; decisions D-02, D-16, D-25).

Every hour (the scheduler runs tools/write_audit_anchor.py) the head of each chain (chain_id, seq, event_hash, mac)
is written to a location OUTSIDE the database. Someone who later rewrites the database can then only rewrite history
after the last anchor.

If the write fails:
1. the job retries a bounded number of times with doubling, capped delays;
2. the run is recorded as FAILED, so its period shows as unanchored (unanchored_periods);
3. ANCHOR_FAILED is audited on the platform chain (ids, codes and integers only);
4. a SEV2 alert is sent (D-25: one missed anchor is not yet an incident, but someone must look today);
5. once no anchor has succeeded for 6 hours, the state is paused, ANCHOR_PAUSED is audited and a SEV1 alert is sent.
   high_risk_executions_paused() is then True and the execution worker must refuse new HIGH and CRITICAL actions.
A later success clears the pause and audits ANCHOR_RESUMED.

high_risk_executions_paused() also checks the AGE of the last success itself, so a writer that stopped running
(crashed scheduler, no failures recorded) still pauses after 6 hours. A fresh install counts from the migration time.

Where anchors live outside development is decision D-13 (open, Phase 7). Since Phase 7 (D-35) every record is signed
with the Ed25519 key in NEXUS_AUDIT_ANCHOR_SIGNING_KEY_FILE (audit/signing.py). Without that setting records are
written with "signed": false and a warning is logged; the verifier (audit/verifier.py) rejects such records. A key
that is configured but cannot be loaded fails every write (fail closed, through the normal failure path).
DirectoryAnchorStore is the development store: a local folder, NOT independent of this machine.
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
PAUSE_AFTER = timedelta(hours=6)  # D-16
MAX_ATTEMPTS = 4                  # one try and three retries in a run; the next hourly run starts over
BASE_DELAY = 2.0                  # seconds: 2, 4, 8 ... capped at MAX_DELAY
MAX_DELAY = 60.0
RECORD_VERSION = 1
SIGNER_FROM_ENV = object()  # run_anchor default: load the signing key from the environment


class AnchorWriteError(Exception):
    """A store could not write the anchor. Carries a short code only (it goes into the audit log and the alert)."""

    def __init__(self, code: str):
        self.code = code if CODE.match(code or "") else "WRITE_FAILED"
        super().__init__(self.code)


class AnchorStore(Protocol):
    def write(self, record: dict) -> None:
        """Durably store one anchor record, or raise. Returning means the record is on stable storage."""


class DirectoryAnchorStore:
    """Development store: appends one JSON line per run to <dir>/anchors-YYYY-MM-DD.jsonl and fsyncs it.

    The folder comes from NEXUS_AUDIT_ANCHOR_DIR. If it is unset or missing, every write fails (fail closed), and that
    failure goes through the normal path: audited, alerted, and after 6 hours high-risk work pauses. The folder is not
    created on demand, so a typo in the setting cannot quietly anchor into the wrong place.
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
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
            try:
                if os.write(fd, line) != len(line):
                    raise AnchorWriteError("SHORT_WRITE")
                os.fsync(fd)
            finally:
                os.close(fd)
            if created and os.name != "nt":  # make the new file's directory entry durable too (POSIX only)
                dfd = os.open(self.directory, os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
        except OSError as exc:
            raise AnchorWriteError("OS_ERROR") from exc

    def read_all(self) -> list[dict]:
        """Every record, oldest file first. A torn last line (crash mid-write) is skipped, never trusted."""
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
    """Signs each record, then hands it to the real store. With a broken key every write fails with its code."""

    def __init__(self, store: AnchorStore, signer: Optional[AnchorSigner], broken_code: Optional[str] = None):
        self.store, self.signer, self.broken_code = store, signer, broken_code

    def write(self, record: dict) -> None:
        if self.signer is None:
            raise AnchorWriteError(self.broken_code or "SIGNING_KEY_ERROR")
        self.store.write(self.signer.sign(record))


def signing_store(store: AnchorStore, signer=SIGNER_FROM_ENV) -> AnchorStore:
    """Wrap a store so records are signed. signer=None means unsigned on purpose (tests, or no key configured)."""
    if signer is SIGNER_FROM_ENV:
        try:
            signer = AnchorSigner.from_env()
        except AnchorKeyError as exc:
            log.error("audit anchor signing key unusable: %s", exc.code)
            return SigningStore(store, None, exc.code)
        if signer is None:
            if os.environ.get("NEXUS_ENV", "local") != "local":  # outside a developer machine: fail closed (D-35)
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
    paused: bool         # state after this run
    newly_paused: bool
    resumed: bool
    alerts_delivered: bool


def backoff_delay(attempt: int, base: float = BASE_DELAY, cap: float = MAX_DELAY) -> float:
    """Delay after failed attempt number `attempt` (1-based): base, 2*base, 4*base ... never more than cap."""
    return min(cap, base * (2 ** (attempt - 1)))


def _error_code(exc: Exception) -> str:
    if isinstance(exc, AnchorWriteError):
        return exc.code
    code = re.sub(r"[^A-Z0-9_]", "", type(exc).__name__.upper())[:40]  # a class name, never the message
    return code or "WRITE_FAILED"


def write_with_retry(store: AnchorStore, record: dict, *, max_attempts: int = MAX_ATTEMPTS, base_delay: float = BASE_DELAY,
                     max_delay: float = MAX_DELAY, sleep: Callable[[float], None] = time.sleep) -> tuple:
    """Returns (ok, attempts, error_code). Any exception from a store counts as a failed attempt."""
    if not 1 <= max_attempts <= 20:
        raise ValueError("max_attempts must be between 1 and 20")
    code = None
    for attempt in range(1, max_attempts + 1):
        try:
            store.write(record)
            return True, attempt, None
        except Exception as exc:  # a pluggable store may raise anything; all of it is a failed write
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
        "signed": False,  # AnchorSigner.sign() sets True and adds alg, key_id and sig (D-35)
    }


def run_anchor(conn, keys: AuditKeys, store: AnchorStore, channel: AlertChannel, *, now: Optional[datetime] = None,
               sleep: Callable[[float], None] = time.sleep, max_attempts: int = MAX_ATTEMPTS,
               base_delay: float = BASE_DELAY, max_delay: float = MAX_DELAY, signer=SIGNER_FROM_ENV) -> AnchorResult:
    """One anchor run. `conn` is an autocommit connection as nexus_auth. `now` is for tests; default is database time.
    `signer` defaults to the key in the environment (see signing_store); pass an AnchorSigner, or None for unsigned.

    Database errors propagate (nothing can be recorded then; the age check still pauses after 6 hours).
    Alert delivery trouble does not: the run is already recorded and audited, and alerts_delivered says what happened.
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
            delivered = False  # send() already logged it; the run itself is recorded and audited
    return AnchorResult(run_id, ok, attempts, len(heads), code, paused, newly_paused, resumed, delivered)


def high_risk_executions_paused(conn, now: Optional[datetime] = None) -> bool:
    """True when new HIGH and CRITICAL actions must not start (D-16). Works as nexus_app, nexus_auth or the verifier.

    Paused when the writer set the flag OR when the last success (or the install, if never) is 6 hours old or more,
    so a writer that silently stopped still pauses. A missing state row or a database error also counts as paused.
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
    """Periods where every recorded run failed. Hours with no run at all (writer not running) are not listed here;
    the age check in high_risk_executions_paused covers that case."""
    return [(r[0], r[1]) for r in conn.execute(
        "SELECT period_start, period_end FROM audit_anchor_runs GROUP BY period_start, period_end "
        "HAVING bool_and(status = 'FAILED') ORDER BY period_start").fetchall()]
