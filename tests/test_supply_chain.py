"""The project must install the same way on every computer (OPS-04 in docs/SECURITY_TEST_PLAN.md).

These tests only read files, so they need no database and no network.
"""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCKS = ["requirements.lock", "requirements-dev.lock"]


def lock_entries(path):
    """Map each pinned package line of a lock file to its whole block (the hashes and the "via" lines)."""
    text = (ROOT / path).read_text(encoding="utf-8")
    blocks = re.split(r"\n(?=[A-Za-z0-9_.\-\[\]]+==)", text)
    return {b.splitlines()[0]: b for b in blocks if re.match(r"[A-Za-z0-9_.\-\[\]]+==", b)}


def test_lock_files_exist_and_are_not_empty():
    for name in LOCKS:
        assert len(lock_entries(name)) > 5, f"{name} looks empty"


def test_every_locked_package_has_a_hash():
    # Without a hash, a tampered copy of the package could be installed and nobody would notice.
    for name in LOCKS:
        missing = [pkg for pkg, block in lock_entries(name).items() if "--hash=sha256:" not in block]
        assert not missing, f"{name}: no hash for {missing}"


def test_every_locked_package_is_pinned_to_one_exact_version():
    for name in LOCKS:
        for line in (ROOT / name).read_text(encoding="utf-8").splitlines():
            if line and not line.startswith((" ", "#", "-")):
                assert "==" in line, f"{name}: not pinned: {line}"


def test_phase0_pins_are_present():
    locked = lock_entries("requirements.lock")
    # langgraph-checkpoint-postgres, langgraph-sdk and langsmith were moved for decision D-22 (orjson to meteorjson).
    wanted = {"langgraph": "1.2.25", "langgraph-checkpoint": "4.3.2", "langgraph-checkpoint-postgres": "3.3.0",
              "langgraph-sdk": "0.4.17", "langsmith": "0.16.12"}
    for pkg, version in wanted.items():
        assert any(line.startswith(f"{pkg}=={version}") for line in locked), f"{pkg} {version} missing"


def test_compose_does_not_use_floating_latest_tag():
    compose = (ROOT / "infra" / "docker-compose.yml").read_text(encoding="utf-8")
    assert ":latest" not in compose


def test_database_port_is_bound_to_this_computer_only():
    compose = (ROOT / "infra" / "docker-compose.yml").read_text(encoding="utf-8")
    assert '"127.0.0.1:' in compose, "database port must not be open to the network"


def test_secrets_are_ignored_by_git_and_have_no_default_password():
    assert ".env" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    compose = (ROOT / "infra" / "docker-compose.yml").read_text(encoding="utf-8")
    assert "POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?" in compose


def test_database_image_is_pinned_by_digest():
    compose = (ROOT / "infra" / "docker-compose.yml").read_text(encoding="utf-8")
    assert re.search(r"image:\s*\S+@sha256:[0-9a-f]{64}", compose), "pin the image by its sha256 digest"


def test_unpatched_orjson_stays_out_of_the_lock():
    # Decision D-22: orjson 3.13.0 has four known advisories (PYSEC-2026-4403 to 4406) and no fixed release. Our
    # dependencies now use the meteorjson fork. If a new dependency brings orjson back, read D-22 before accepting.
    for name in LOCKS:
        assert not re.search(r"^orjson==", (ROOT / name).read_text(encoding="utf-8"), re.M), f"{name}: orjson is back"


def test_web_packages_are_exact_hashed_and_run_no_install_scripts():
    web = ROOT / "apps" / "web"
    package = json.loads((web / "package.json").read_text(encoding="utf-8"))
    for name, version in {**package["dependencies"], **package["devDependencies"]}.items():
        assert re.fullmatch(r"\d+\.\d+\.\d+", version), f"{name} is not pinned to one version: {version}"
    locked = json.loads((web / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    assert len(locked) > 20
    for path, entry in locked.items():
        if path:
            assert entry["resolved"].startswith("https://registry.npmjs.org/"), path
            assert entry["integrity"].startswith("sha512-"), path
    assert "ignore-scripts=true" in (web / ".npmrc").read_text(encoding="utf-8").splitlines()


def test_the_portals_never_turn_text_into_html_or_keep_secrets_in_the_browser():
    """WEB-02. The browser policy blocks these as well; this test keeps them out of the source in the first place."""
    files = [p for p in (ROOT / "apps" / "web" / "src").rglob("*.ts*") if ".test." not in p.name]
    assert len(files) > 10
    for path in files:
        text = path.read_text(encoding="utf-8")
        for bad in ("dangerouslySetInnerHTML", "innerHTML", "eval(", "new Function", "localStorage", "sessionStorage",
                    "document.cookie", "http://", "https://"):
            assert bad not in text, f"{bad} in {path.name}"


def env_example_settings():
    """The names in .env.example, also the ones that are commented out (optional settings)."""
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    return set(re.findall(r"^#?\s*([A-Z][A-Z0-9_]+)=", text, re.M))


def settings_read_by_the_code():
    """Names the program reads from the environment, as quoted text in the code. tools/demo.py only writes .env."""
    found = {}
    for folder in ("apps", "worker", "tools", "db", "ops"):
        for path in (ROOT / folder).rglob("*.py"):
            if path.name == "demo.py" or "node_modules" in path.parts:
                continue
            for name in re.findall(r"""["']((?:NEXUS|POSTGRES)_[A-Z0-9_]+)["']""", path.read_text(encoding="utf-8")):
                found.setdefault(name, path.name)
    return found


def test_every_setting_in_env_example_is_read_by_the_code():
    # A setting that nothing reads makes a beginner believe it does something. This is how OLLAMA_MODEL got in.
    read = settings_read_by_the_code()
    names = env_example_settings()
    assert len(names) > 30 and len(read) > 30, "the patterns above found too little"
    assert not sorted(names - set(read)), "in .env.example but read by no code"


def test_every_setting_the_code_reads_is_in_env_example():
    missing = sorted(set(settings_read_by_the_code()) - env_example_settings())
    assert not missing, f"read by the code but not in .env.example: {missing}"


def test_requirements_in_pins_every_package_to_the_version_in_the_lock():
    # Project rule: requirements.in has exact pins only. The lock is generated from it, so the two must agree.
    locked = lock_entries("requirements.lock")
    lines = (ROOT / "requirements.in").read_text(encoding="utf-8").splitlines()
    wanted = [line for line in (raw.split("#")[0].strip() for raw in lines) if line]
    assert len(wanted) > 10
    for line in wanted:
        match = re.fullmatch(r"([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?==(\d[\w.]*)", line)
        assert match, f"requirements.in: not an exact pin: {line}"
        name, version = match.groups()
        in_lock = any(entry.lower().startswith(f"{name.lower()}=={version}") for entry in locked)
        assert in_lock, f"{line}: the lock has another version"
