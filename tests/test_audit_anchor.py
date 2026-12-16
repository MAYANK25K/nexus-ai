"""Writing the hourly copy to a folder, and trying again when that fails. No database needed."""
import json
import os
import uuid
from datetime import datetime, timezone

import pytest

from nexus_api.audit import anchor

AT = datetime(2026, 12, 15, 10, 42, 7, 123456, tzinfo=timezone.utc)
HEADS = [(uuid.UUID(int=0), 7, "a" * 64, "b" * 64), (uuid.uuid4(), 3, "c" * 64, "d" * 64)]


class FailingStore:
    def __init__(self, fail_times=10**6, exc=None):
        self.fail_times, self.calls, self.written = fail_times, 0, []
        self.exc = exc or anchor.AnchorWriteError("REMOTE_DOWN")

    def write(self, record):
        self.calls += 1
        if self.calls <= self.fail_times:
            raise self.exc
        self.written.append(record)


def test_record_holds_heads_ids_and_hashes_only():
    run_id = uuid.uuid4()
    rec = anchor.build_record(run_id, AT, HEADS)
    assert rec["run_id"] == str(run_id) and rec["signed"] is False
    assert rec["period_start"] == "2026-12-15T10:00:00.000000Z" and rec["period_end"] == "2026-12-15T11:00:00.000000Z"
    assert rec["heads"][0] == {"chain_id": str(uuid.UUID(int=0)), "seq": 7, "event_hash": "a" * 64, "mac": "b" * 64}
    assert len(rec["heads"]) == 2


def test_directory_store_appends_one_fsynced_json_line_per_run(tmp_path, monkeypatch):
    synced, real_fsync = [], os.fsync
    monkeypatch.setattr(anchor.os, "fsync", lambda fd: (synced.append(fd), real_fsync(fd)))
    store = anchor.DirectoryAnchorStore(tmp_path)
    first, second = anchor.build_record(uuid.uuid4(), AT, HEADS), anchor.build_record(uuid.uuid4(), AT, HEADS[:1])
    store.write(first)
    store.write(second)
    lines = (tmp_path / "anchors-2026-12-15.jsonl").read_text(encoding="ascii").splitlines()
    assert [json.loads(x) for x in lines] == [first, second]  # the second write did not replace the first
    assert len(synced) >= 2, "every write must be fsynced before it counts as anchored"
    assert store.read_all() == [first, second]


def test_directory_store_skips_a_torn_last_line(tmp_path):
    store = anchor.DirectoryAnchorStore(tmp_path)
    rec = anchor.build_record(uuid.uuid4(), AT, HEADS)
    store.write(rec)
    with open(tmp_path / "anchors-2026-12-15.jsonl", "a", encoding="ascii") as f:
        f.write('{"v":1,"run_id":"trunc')
    assert store.read_all() == [rec]


def test_a_torn_line_does_not_swallow_the_next_record(tmp_path, monkeypatch):
    store = anchor.DirectoryAnchorStore(tmp_path)
    first, second = anchor.build_record(uuid.uuid4(), AT, HEADS), anchor.build_record(uuid.uuid4(), AT, HEADS)
    real_write, calls = os.write, []

    def disk_full_once(fd, data):
        calls.append(len(data))
        return real_write(fd, data[:20] if len(calls) == 1 else data)

    monkeypatch.setattr(anchor.os, "write", disk_full_once)
    assert anchor.write_with_retry(store, first, sleep=lambda s: None) == (True, 2, None)
    store.write(second)
    assert store.read_all() == [first, second], "a run that says OK must have left a readable record"


def test_directory_store_fails_closed_when_unset_or_missing(tmp_path, monkeypatch):
    monkeypatch.delenv("NEXUS_AUDIT_ANCHOR_DIR", raising=False)
    rec = anchor.build_record(uuid.uuid4(), AT, HEADS)
    with pytest.raises(anchor.AnchorWriteError) as exc:
        anchor.DirectoryAnchorStore.from_env().write(rec)
    assert exc.value.code == "NOT_CONFIGURED"
    monkeypatch.setenv("NEXUS_AUDIT_ANCHOR_DIR", str(tmp_path / "typo"))
    with pytest.raises(anchor.AnchorWriteError) as exc:
        anchor.DirectoryAnchorStore.from_env().write(rec)
    assert exc.value.code == "DIR_MISSING" and not (tmp_path / "typo").exists(), "never created on demand"
    monkeypatch.setenv("NEXUS_AUDIT_ANCHOR_DIR", str(tmp_path))
    anchor.DirectoryAnchorStore.from_env().write(rec)
    assert (tmp_path / "anchors-2026-12-15.jsonl").exists()


def test_directory_store_reports_os_errors_as_a_code(tmp_path, monkeypatch):
    def broken(*a, **k):
        raise PermissionError("secret path detail")
    monkeypatch.setattr(anchor.os, "open", broken)
    with pytest.raises(anchor.AnchorWriteError) as exc:
        anchor.DirectoryAnchorStore(tmp_path).write(anchor.build_record(uuid.uuid4(), AT, HEADS))
    assert exc.value.code == "OS_ERROR" and "secret" not in str(exc.value)


def test_retry_uses_bounded_doubling_backoff_then_gives_up():
    sleeps, store = [], FailingStore()
    ok, attempts, code = anchor.write_with_retry(store, {}, max_attempts=6, base_delay=2, max_delay=10, sleep=sleeps.append)
    assert (ok, attempts, code) == (False, 6, "REMOTE_DOWN")
    assert store.calls == 6 and sleeps == [2, 4, 8, 10, 10], "doubles, capped, no sleep after the last attempt"
    with pytest.raises(ValueError):
        anchor.write_with_retry(store, {}, max_attempts=0)
    with pytest.raises(ValueError):
        anchor.write_with_retry(store, {}, max_attempts=21)


def test_retry_stops_at_the_first_success():
    sleeps, store = [], FailingStore(fail_times=2)
    assert anchor.write_with_retry(store, {"x": 1}, sleep=sleeps.append) == (True, 3, None)
    assert store.written == [{"x": 1}] and sleeps == [2.0, 4.0]


def test_any_store_exception_is_a_failure_with_a_safe_code():
    store = FailingStore(exc=RuntimeError("password=hunter2 in a message"))
    ok, _, code = anchor.write_with_retry(store, {}, max_attempts=1, sleep=lambda s: None)
    assert not ok and code == "RUNTIMEERROR"
    assert anchor.AnchorWriteError("free text!").code == "WRITE_FAILED"
