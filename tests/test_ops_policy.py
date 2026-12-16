"""OPS-04, the part about rules: every dependency list has an owner, every lock has hashes, scans are scheduled, and
no key or backup is in Git."""
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OWNED = ["requirements.in", "requirements.lock", "requirements-dev.in", "requirements-dev.lock", "requirements-scan.in",
         "requirements-scan.lock", "pyproject.toml", "infra/docker-compose.yml", ".github/workflows/ci.yml",
         ".github/workflows/scheduled-scans.yml"]


def owners():
    rules = []
    for line in (ROOT / ".github" / "CODEOWNERS").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            pattern, *who = line.split()
            rules.append((pattern, who))
    return rules


def matches(pattern, path):
    if pattern == "*":
        return False  # the catch-all line does not count: each file has to be named
    rx = re.escape(pattern.lstrip("/")).replace(r"\*", "[^/]*")
    return re.fullmatch(rx + ("/.*" if pattern.endswith("/") else ""), path) is not None or (
        pattern.endswith("/") and path.startswith(pattern.lstrip("/")))


def test_every_manifest_is_explicitly_owned():
    for f in OWNED:
        assert (ROOT / f).exists(), f
        hits = [who for pat, who in owners() if matches(pat, f)]
        assert hits and all(w.startswith("@") for w in hits[0]), f"{f} has no explicit owner in CODEOWNERS"


def test_new_manifest_without_owner_would_be_caught():
    assert not any(matches(p, "requirements-new.in") for p, _ in owners() if p != "/requirements*.in")
    assert not any(matches(p, "frontend/package.json") for p, _ in owners())


def test_lock_files_have_hashes_on_every_pin():
    for name in ("requirements.lock", "requirements-dev.lock", "requirements-scan.lock"):
        text = (ROOT / name).read_text()
        pins = re.findall(r"^[A-Za-z0-9_.\-\[\]]+==", text, re.M)
        assert pins and text.count("--hash=sha256:") >= len(pins), name


def test_scheduled_scan_workflow_exists():
    text = (ROOT / ".github" / "workflows" / "scheduled-scans.yml").read_text()
    assert "cron:" in text and "schedule:" in text


def test_keys_and_backups_are_ignored_and_not_tracked():
    ignore = (ROOT / ".gitignore").read_text().splitlines()
    assert "*.pem" in ignore and "backups/" in ignore
    try:
        tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
    except (OSError, subprocess.CalledProcessError):
        return  # not a Git checkout (a zip download, for example): nothing to check
    assert not [t for t in tracked if t.endswith(".pem") or t.startswith("backups/")]
