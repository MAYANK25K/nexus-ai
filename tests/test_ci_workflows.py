"""The CI files must follow our own supply-chain rules.

A scanner that someone can swap behind our back is worse than none, so these tests read the workflow files and fail
when a rule is broken.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


def test_workflows_exist():
    names = {p.name for p in WORKFLOWS}
    assert {"ci.yml", "scheduled-scans.yml"} <= names


def test_every_action_is_pinned_by_full_commit_sha():
    # A tag can be moved to different code afterwards (it happened to trivy-action in 2026). A commit hash cannot.
    for path in WORKFLOWS:
        for line in path.read_text(encoding="utf-8").splitlines():
            m = re.search(r"uses:\s*(\S+)", line)
            if m and not m.group(1).startswith("./"):
                assert re.search(r"@[0-9a-f]{40}$", m.group(1)), f"{path.name}: not SHA-pinned: {m.group(1)}"


def test_default_permissions_are_read_only():
    for path in WORKFLOWS:
        text = path.read_text(encoding="utf-8")
        assert re.search(r"^permissions:\s*\n\s+contents:\s*read\s*$", text, re.M), f"{path.name}: no read-only default"
        assert not re.search(r":\s*write\b", text), f"{path.name}: grants write access"


def test_no_pull_request_target():
    # pull_request_target runs code from a fork while holding our secrets, a well-known way to steal them.
    for path in WORKFLOWS:
        assert "pull_request_target" not in path.read_text(encoding="utf-8")


def test_ci_runs_on_pull_requests_and_has_all_scanners():
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "pull_request:" in text
    for needle in ["pytest", "check_traceability.py", "bandit", "semgrep", "pip_audit", "trivy-action", "gitleaks-action"]:
        assert needle in text, f"ci.yml is missing {needle}"


def test_trivy_is_not_the_compromised_version():
    for path in WORKFLOWS:
        text = path.read_text(encoding="utf-8")
        assert "0.69.4" not in text.replace("# 0.69.4 was the malicious binary", "")


def test_scheduled_scan_exists():
    assert "schedule:" in (ROOT / ".github" / "workflows" / "scheduled-scans.yml").read_text(encoding="utf-8")


def test_scanner_lock_has_hashes():
    text = (ROOT / "requirements-scan.lock").read_text(encoding="utf-8")
    assert "bandit==" in text and "semgrep==" in text
    pkgs = re.findall(r"^[A-Za-z0-9_.\-\[\]]+==", text, re.M)
    assert len(pkgs) == text.count("--hash=sha256:") or text.count("--hash=sha256:") >= len(pkgs)


def test_ci_database_job_uses_digest_pinned_image_and_must_not_skip():
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert re.search(r"image:\s*pgvector/pgvector:pg16@sha256:[0-9a-f]{64}", text)
    assert 'REQUIRE_DB: "1"' in text


def test_the_same_action_is_pinned_to_the_same_commit_in_every_workflow():
    # ci.yml once fell back to trivy-action 0.35.0 while scheduled-scans.yml had 0.36.0. Two pins for one action mean
    # one of the two scans runs an older scanner than we think.
    pins = {}
    for path in WORKFLOWS:
        for line in path.read_text(encoding="utf-8").splitlines():
            m = re.search(r"uses:\s*(\S+)@([0-9a-f]{40})", line)
            if m:
                pins.setdefault(m.group(1), {}).setdefault(m.group(2), []).append(path.name)
    assert pins, "no pinned action found: the pattern above is wrong"
    for action, commits in pins.items():
        assert len(commits) == 1, f"{action} is pinned to different commits: {commits}"


def test_the_ci_database_image_is_the_one_in_docker_compose():
    # Dependabot only updates the compose file, so the copy in ci.yml is changed by hand and can be forgotten.
    pattern = r"image:\s*(pgvector/pgvector:\S+@sha256:[0-9a-f]{64})"
    ci = re.search(pattern, (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    compose = re.search(pattern, (ROOT / "infra" / "docker-compose.yml").read_text(encoding="utf-8"))
    assert ci and compose, "the database image line was not found"
    assert ci.group(1) == compose.group(1), "ci.yml and infra/docker-compose.yml use different database images"


def test_every_test_file_that_needs_the_database_runs_in_the_database_job():
    # A test file that needs PostgreSQL is skipped in the plain test job. If the database job does not list it, it
    # never runs in CI at all.
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    needing = sorted(p.name for p in (ROOT / "tests").glob("test_*.py")
                     if "REQUIRE_DB" in p.read_text(encoding="utf-8") and p.name != "test_ci_workflows.py")
    assert len(needing) > 10
    assert not [name for name in needing if f"tests/{name}" not in ci], "missing from the database job"
