"""Phase 7: signed anchors and the auditor's verifier, without a database (AUD-07, AUD-14 trust list; D-35).

The chain rows come from a small in-memory stand-in for the two audit tables, built with the real hash and MAC
functions, so the comparison logic is tested on its own. tests/test_audit_verifier_db.py does the same on PostgreSQL.
"""
import base64
import copy
import hashlib
import json
import secrets
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from Crypto.PublicKey import ECC  # nosec B413

from nexus_api.audit import anchor, chain, signing, verifier

ROOT = Path(__file__).resolve().parent.parent
AT = datetime(2026, 12, 1, 10, 5, tzinfo=timezone.utc)
KEYS = chain.AuditKeys("k1", {"k1": secrets.token_bytes(32)})


def new_signer():
    pem = ECC.generate(curve="Ed25519").export_key(format="PEM").encode()
    return signing.AnchorSigner.from_pem(pem)


def trust(*signers):
    return {s.key_id: signing.eddsa.import_public_key(s.public_raw) for s in signers}


class FakeDb:
    """audit_events and audit_chain_heads for chain.verify and verifier.verify_against_anchors."""

    def __init__(self):
        self.events = []  # full rows in chain.verify's column order
        self.heads = {}   # chain_id -> [last_seq, last_hash, last_mac]

    def append(self, cid, action="THING_DONE", keys=KEYS):
        seq, prev_hash, prev_mac = self.heads.get(cid, [0, chain.GENESIS, chain.GENESIS])
        seq += 1
        payload = {}
        psha = hashlib.sha256(chain.canonical(payload)).hexdigest()
        at = AT + timedelta(seconds=seq)
        fields = chain.event_fields(cid, seq, at, None, action, None, None, None, psha, keys.current_id)
        h, m = chain.link_hash(fields, prev_hash), chain.link_mac(keys.current, fields, prev_mac)
        self.events.append((cid, seq, at, None, action, None, None, None, payload, psha, prev_hash, h, prev_mac, m,
                            keys.current_id))
        self.heads[cid] = [seq, h, m]

    def rewrite(self, cid, keys=KEYS):
        """The insider: same chain, every action changed, every hash and MAC recomputed with the REAL key."""
        old = [e for e in self.events if e[0] == cid]
        self.events = [e for e in self.events if e[0] != cid]
        self.heads.pop(cid)
        for _ in old:
            self.append(cid, "REWRITTEN", keys)

    def head_rows(self):
        return [(cid, *v) for cid, v in self.heads.items()]

    def execute(self, sql, args=()):
        cid = args[0] if args else None
        pick = [e for e in self.events if cid in (None, e[0])]
        if "FROM audit_events" in sql and "payload" in sql:
            rows = sorted(pick, key=lambda e: (str(e[0]), e[1]))
        elif "FROM audit_events" in sql:
            rows = [(e[0], e[1], e[11], e[13]) for e in pick]
        elif "last_seq" in sql:
            rows = [r for r in self.head_rows() if cid in (None, r[0])]
        else:
            rows = [(r[0],) for r in self.head_rows() if cid in (None, r[0])]
        return type("Cursor", (), {"fetchall": lambda self_: rows})()


def anchor_now(db, signer, at=AT):
    record = anchor.build_record(uuid.uuid4(), at, db.head_rows())
    return signer.sign(record) if signer else record


def run(db, records, trusted, **kw):
    return verifier.verify_against_anchors(db, [(f"r{i}", r) for i, r in enumerate(records)], trusted, **kw)


# ---- signatures and the trust list ----------------------------------------------------------------------------
def test_signed_record_verifies_and_carries_key_id_and_alg():
    s = new_signer()
    rec = anchor_now(FakeDb(), s)
    assert rec["signed"] is True and rec["alg"] == "ed25519" and rec["key_id"] == s.key_id
    assert s.key_id == hashlib.sha256(s.public_raw).hexdigest()[:16]
    assert signing.check_signature(rec, trust(s)) is None
    assert "sig" not in anchor.build_record(uuid.uuid4(), AT, [])  # build_record itself stays unsigned


def test_any_change_to_a_signed_record_breaks_the_signature():
    s, db = new_signer(), FakeDb()
    db.append(uuid.uuid4())
    rec = anchor_now(db, s)
    for change in (lambda r: r["heads"][0].update(seq=99), lambda r: r["heads"][0].update(event_hash="0" * 64),
                   lambda r: r.update(period_start="2020-01-01T00:00:00.000000Z"), lambda r: r["heads"].clear()):
        bad = copy.deepcopy(rec)
        change(bad)
        assert signing.check_signature(bad, trust(s)) == "BAD_SIGNATURE"


def test_unknown_key_unsigned_and_wrong_alg_are_rejected():
    ours, theirs = new_signer(), new_signer()
    rec = anchor_now(FakeDb(), theirs)
    assert signing.check_signature(rec, trust(ours)) == "UNTRUSTED_KEY"
    # relabelling the forged record with our key id does not help: the signature is checked with OUR public key
    assert signing.check_signature({**rec, "key_id": ours.key_id}, trust(ours)) == "BAD_SIGNATURE"
    assert signing.check_signature(anchor_now(FakeDb(), None), trust(ours)) == "UNSIGNED"
    assert signing.check_signature({**anchor_now(FakeDb(), ours), "alg": "none"}, trust(ours)) == "UNKNOWN_ALG"
    assert signing.check_signature("junk", trust(ours)) == "MALFORMED"
    assert signing.check_signature({**anchor_now(FakeDb(), ours), "sig": "x"}, trust(ours)) == "BAD_SIGNATURE"


def test_trust_list_loads_and_refuses_bad_files(tmp_path):
    s = new_signer()
    good = tmp_path / "trust.json"
    good.write_text(json.dumps({"version": 1, "keys": [s.trust_entry()]}))
    assert set(signing.load_trust_list(good)) == {s.key_id}
    other = new_signer().trust_entry()
    cases = {"TRUST_LIST_FINGERPRINT": {"version": 1, "keys": [{**s.trust_entry(), "public_key": other["public_key"]}]},
             "TRUST_LIST_EMPTY": {"version": 1, "keys": []},
             "TRUST_LIST_FORMAT": {"keys": [s.trust_entry()]},
             "TRUST_LIST_KEY": {"version": 1, "keys": [{**s.trust_entry(), "public_key": "!!"}]}}
    for code, data in cases.items():
        path = tmp_path / f"{code}.json"
        path.write_text(json.dumps(data))
        with pytest.raises(signing.AnchorKeyError) as err:
            signing.load_trust_list(path)
        assert err.value.code == code
    with pytest.raises(signing.AnchorKeyError):
        signing.load_trust_list(tmp_path / "missing.json")


def test_signer_refuses_non_ed25519_or_public_keys():
    for pem in (ECC.generate(curve="P-256").export_key(format="PEM"),
                ECC.generate(curve="Ed25519").public_key().export_key(format="PEM"), "not a key"):
        with pytest.raises(signing.AnchorKeyError):
            signing.AnchorSigner.from_pem(pem.encode())
    assert "PRIVATE" not in repr(new_signer())


# ---- the writer signs -----------------------------------------------------------------------------------------
class ListStore:
    def __init__(self):
        self.records = []

    def write(self, record):
        self.records.append(record)


def test_signing_store_signs_from_env_and_fails_closed_on_a_broken_key(tmp_path, monkeypatch):
    rec = anchor.build_record(uuid.uuid4(), AT, [])
    monkeypatch.delenv("NEXUS_AUDIT_ANCHOR_SIGNING_KEY_FILE", raising=False)
    plain = ListStore()
    anchor.signing_store(plain).write(rec)
    assert plain.records[0]["signed"] is False  # no key configured: unsigned, and every verifier rejects it

    from tools_keygen import keygen  # noqa: E402  (tools/anchor_signing_key.py, imported by path below)
    signer = keygen(tmp_path / "k", "pw")
    monkeypatch.setenv("NEXUS_AUDIT_ANCHOR_SIGNING_KEY_FILE", str(tmp_path / "k" / "anchor_signing_private.pem"))
    monkeypatch.setenv("NEXUS_AUDIT_ANCHOR_SIGNING_KEY_PASSPHRASE", "pw")
    signed = ListStore()
    anchor.signing_store(signed).write(rec)
    trusted = signing.load_trust_list(tmp_path / "k" / "anchor_trust_list.json")
    assert signed.records[0]["key_id"] == signer.key_id and signing.check_signature(signed.records[0], trusted) is None

    for path, passphrase, code in ((tmp_path / "k" / "anchor_signing_private.pem", "wrong", "SIGNING_KEY_UNREADABLE"),
                                   (tmp_path / "nope.pem", "pw", "SIGNING_KEY_MISSING")):
        monkeypatch.setenv("NEXUS_AUDIT_ANCHOR_SIGNING_KEY_FILE", str(path))
        monkeypatch.setenv("NEXUS_AUDIT_ANCHOR_SIGNING_KEY_PASSPHRASE", passphrase)
        store = ListStore()
        ok, attempts, got = anchor.write_with_retry(anchor.signing_store(store), rec, max_attempts=2,
                                                    sleep=lambda s: None)
        assert (ok, got, store.records) == (False, code, [])  # nothing written unsigned by accident


def test_keygen_never_overwrites(tmp_path):
    from tools_keygen import keygen
    keygen(tmp_path, "pw")
    with pytest.raises(FileExistsError):
        keygen(tmp_path, "pw")


# ---- comparison with the anchors (AUD-07 logic) -----------------------------------------------------------------
def test_intact_chain_matches_and_newer_events_are_reported_unanchored():
    s, db, a, b = new_signer(), FakeDb(), uuid.uuid4(), uuid.uuid4()
    for _ in range(3):
        db.append(a)
    first = anchor_now(db, s)
    db.append(a)
    db.append(b)
    rep = run(db, [first], trust(s), keys=KEYS)
    assert rep.findings == [] and rep.rejected == [] and rep.exit_code == verifier.EXIT_OK
    status = {c.chain_id: c for c in rep.chains}
    assert (status[a].last_anchored_seq, status[a].unanchored_events) == (3, 1)
    assert (status[b].last_anchored_seq, status[b].unanchored_events) == (None, 1)


def test_rewrite_with_the_real_key_passes_the_chain_check_but_not_the_anchors():
    s, db, a = new_signer(), FakeDb(), uuid.uuid4()
    for _ in range(4):
        db.append(a)
    rec = anchor_now(db, s)
    db.rewrite(a)
    assert chain.verify(db, KEYS) == []  # the insider's rewrite is internally perfect
    rep = run(db, [rec], trust(s), keys=KEYS)
    assert [(f.seq, f.code) for f in rep.findings] == [(4, "ANCHOR_HASH_MISMATCH")]
    assert rep.exit_code == verifier.EXIT_TAMPERED


def test_cut_off_tail_and_missing_chain_are_caught():
    s, db, a = new_signer(), FakeDb(), uuid.uuid4()
    for _ in range(3):
        db.append(a)
    rec = anchor_now(db, s)
    db.events = [e for e in db.events if e[1] < 3]
    db.heads[a] = [2, db.events[-1][11], db.events[-1][13]]  # head moved back too: the chain check alone is happy
    assert chain.verify(db, KEYS) == []
    assert [f.code for f in run(db, [rec], trust(s)).findings] == ["ANCHORED_EVENT_MISSING"]
    db.events, db.heads = [], {}
    assert [f.code for f in run(db, [rec], trust(s)).findings] == ["ANCHORED_EVENT_MISSING"]


def test_untrusted_anchor_is_never_used_even_if_it_matches_a_rewrite():
    ours, forger, db, a = new_signer(), new_signer(), FakeDb(), uuid.uuid4()
    db.append(a)
    genuine = anchor_now(db, ours)
    db.rewrite(a)
    forged = anchor_now(db, forger)  # signed over the rewritten heads with the forger's own key
    only_forged = run(db, [forged], trust(ours))
    assert [r.code for r in only_forged.rejected] == ["UNTRUSTED_KEY"] and only_forged.trusted_anchors == 0
    assert only_forged.exit_code == verifier.EXIT_ANCHORS
    both = run(db, [genuine, forged], trust(ours))
    assert [f.code for f in both.findings] == ["ANCHOR_HASH_MISMATCH"] and both.exit_code == verifier.EXIT_TAMPERED


def test_signed_but_altered_anchor_is_rejected_not_compared():
    s, db, a = new_signer(), FakeDb(), uuid.uuid4()
    db.append(a)
    rec = anchor_now(db, s)
    rec["heads"][0]["event_hash"] = "f" * 64
    rep = run(db, [rec], trust(s))
    assert rep.findings == [] and [r.code for r in rep.rejected] == ["BAD_SIGNATURE"]
    assert rep.exit_code == verifier.EXIT_ANCHORS


def test_unanchored_hours_between_trusted_anchors_are_listed():
    s, db = new_signer(), FakeDb()
    db.append(uuid.uuid4())
    recs = [anchor_now(db, s, AT), anchor_now(db, s, AT + timedelta(hours=3))]
    rep = run(db, recs, trust(s))
    hours = [start.hour for start, _ in rep.unanchored_periods]
    assert hours == [11, 12] and rep.exit_code == verifier.EXIT_OK


def test_no_trusted_anchor_at_all_is_not_a_pass():
    db = FakeDb()
    db.append(uuid.uuid4())
    assert run(db, [], trust(new_signer())).exit_code == verifier.EXIT_ANCHORS


def test_read_anchor_dir_lists_unreadable_lines(tmp_path):
    s = new_signer()
    store = anchor.DirectoryAnchorStore(tmp_path)
    store.write(anchor_now(FakeDb(), s))
    with open(next(tmp_path.glob("anchors-*.jsonl")), "ab") as f:
        f.write(b'{"torn":')
    records, rejected = verifier.read_anchor_dir(tmp_path)
    assert len(records) == 1 and [r.code for r in rejected] == ["UNREADABLE"]
    with pytest.raises(FileNotFoundError):
        verifier.read_anchor_dir(tmp_path / "missing")


def test_cli_usage_errors_exit_1(tmp_path):
    out = subprocess.run([sys.executable, str(ROOT / "tools" / "verify_audit_anchors.py"), "--anchors", str(tmp_path),
                          "--trust-list", str(tmp_path / "missing.json")], capture_output=True, text=True, timeout=60)
    assert out.returncode == 1 and "TRUST_LIST_UNREADABLE" in out.stderr


@pytest.fixture(autouse=True)
def _keygen_module(monkeypatch):
    """Make tools/anchor_signing_key.py importable as tools_keygen (tools/ is not a package)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("tools_keygen", ROOT / "tools" / "anchor_signing_key.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setitem(sys.modules, "tools_keygen", module)


def test_trust_entry_is_public_only():
    s = new_signer()
    entry = s.trust_entry()
    assert set(entry) == {"fingerprint", "public_key"} and len(base64.b64decode(entry["public_key"])) == 32


def test_without_a_signing_key_anchors_are_refused_outside_a_developer_machine(tmp_path, monkeypatch):
    monkeypatch.delenv("NEXUS_AUDIT_ANCHOR_SIGNING_KEY_FILE", raising=False)
    written = []

    class Plain:
        def write(self, record):
            written.append(record)

    monkeypatch.setenv("NEXUS_ENV", "local")
    anchor.signing_store(Plain()).write({"n": 1})
    assert written == [{"n": 1}]  # local development: written unsigned, with a warning
    for env in ("ci", "staging", "production"):
        monkeypatch.setenv("NEXUS_ENV", env)
        with pytest.raises(anchor.AnchorWriteError) as failed:
            anchor.signing_store(Plain()).write({"n": 2})
        assert "SIGNING_KEY_MISSING" in str(failed.value)
    assert len(written) == 1
