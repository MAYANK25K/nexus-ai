"""Run the demo on your own computer. Needs Docker Desktop running.

    python tools/demo.py setup     prepare .env, start the database, create the tables and the demo accounts
    python tools/demo.py start     run the website at http://127.0.0.1:8000/  (Ctrl+C stops it)
    python tools/demo.py verify    check the audit chain and compare it with a signed copy kept outside the database
    python tools/demo.py passwords give the five demo accounts new passwords and print them
    python tools/demo.py stop      stop the demo database (its data is kept)

`setup` is safe to run again. In .env it only fills settings that are missing or empty; it never changes a value you
set and never prints a secret. The demo accounts' passwords are printed once. Everything runs on this computer only:
no cloud service, no payment.

The demo has its OWN database (Docker project "nexus-demo", port 5434) and anchor folder, so it never mixes with a
development or test database. Set NEXUS_DEMO_PORT to use another port.
"""
import os
import secrets
import shutil
import shutil
import subprocess  # nosec B404
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "apps" / "api"), str(ROOT / "tools")]

ENV_FILE = ROOT / ".env"
WEB_ORIGIN = "http://127.0.0.1:8000"
PASSWORDS = ("POSTGRES_PASSWORD", "NEXUS_APP_PASSWORD", "NEXUS_CHECKPOINT_PASSWORD", "NEXUS_JOB_CLAIM_PASSWORD",
             "NEXUS_AUTH_PASSWORD", "NEXUS_AUDIT_VERIFY_PASSWORD", "NEXUS_AUDIT_ANCHOR_SIGNING_KEY_PASSPHRASE")
HEX_KEYS = ("NEXUS_CHECKPOINT_KEY", "NEXUS_AUDIT_KEY", "NEXUS_MFA_KEY", "NEXUS_CSRF_KEY",
            "NEXUS_LANGSMITH_PSEUDONYM_KEY")
FOLDERS = {"NEXUS_AUDIT_ANCHOR_DIR": "anchors", "NEXUS_UPLOAD_DIR": "uploads_quarantine", "NEXUS_BACKUP_DIR": "backups"}
SIGNING_KEY = "NEXUS_AUDIT_ANCHOR_SIGNING_KEY_FILE"


def defaults() -> dict:
    values = {name: secrets.token_urlsafe(24) for name in PASSWORDS}
    values.update({name: secrets.token_hex(32) for name in HEX_KEYS})
    values.update({name: (ROOT / folder).as_posix() for name, folder in FOLDERS.items()})
    values.update({"POSTGRES_PORT": "5433", "NEXUS_AUDIT_KEY_ID": "k1", "NEXUS_WEB_ORIGIN": WEB_ORIGIN,
                   SIGNING_KEY: (ROOT / "keys" / "anchor_signing_private.pem").as_posix()})
    return values


def fill_env(path: Path = ENV_FILE, template: Path = ROOT / ".env.example", values: dict | None = None) -> list[str]:
    """Add the missing or empty settings to `path` (created from `template`). Returns the NAMES it filled."""
    values = values or defaults()
    source = path if path.exists() else template
    lines = source.read_text(encoding="utf-8").splitlines()
    seen, filled = set(), []
    for i, line in enumerate(lines):
        key, sep, value = line.partition("=")
        key = key.strip()
        if not sep or key.startswith("#"):
            continue
        seen.add(key)
        if not value.strip() and key in values:
            lines[i] = f"{key}={values[key]}"
            filled.append(key)
    missing = [key for key in values if key not in seen]
    if missing:
        lines += ["", "# added by tools/demo.py setup"] + [f"{key}={values[key]}" for key in missing]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return filled + missing


def isolate() -> None:
    """Point every command at the demo's own database and anchor folder, whatever .env says for development."""
    os.environ["COMPOSE_PROJECT_NAME"] = "nexus-demo"
    os.environ["POSTGRES_PORT"] = os.environ.get("NEXUS_DEMO_PORT") or "5434"
    os.environ["NEXUS_AUDIT_ANCHOR_DIR"] = (ROOT / "anchors" / "demo").as_posix()


def load() -> None:
    from db.conn import load_env
    isolate()  # before reading .env: values already in the environment win over the file
    load_env(ENV_FILE)


def trust_list() -> Path:
    return Path(os.environ[SIGNING_KEY]).parent / "anchor_trust_list.json"


def build_portals() -> bool:
    """Install the locked packages and build apps/web. False when Node.js is missing: the plain pages still work."""
    npm = shutil.which("npm")
    if npm is None:
        return False
    for argv in (("ci", "--no-audit"), ("run", "build")):
        if subprocess.run([npm, *argv], cwd=ROOT / "apps" / "web", check=False).returncode != 0:  # nosec B603
            raise SystemExit("the portals could not be built; see the message above")
    return True


def compose(*argv: str) -> None:
    run("docker", "compose", "--env-file", str(ENV_FILE), "-f", str(ROOT / "infra" / "docker-compose.yml"), *argv)


def stop() -> None:
    load()
    compose("stop")


def run(*argv: str) -> None:
    done = subprocess.run(list(argv), cwd=ROOT, check=False)  # nosec B603
    if done.returncode != 0:
        raise SystemExit(f"stopped: '{' '.join(argv[:3])} ...' failed with code {done.returncode}")


def setup() -> None:
    sys.stdout.reconfigure(line_buffering=True)  # keep our step lines in order with the tools' output
    if shutil.which("docker") is None:
        raise SystemExit("Docker is not installed or not on PATH. Install and start Docker Desktop first.")
    filled = fill_env()
    print(f"[1/6] .env ready ({len(filled)} settings filled in)")
    load()
    for name, folder in FOLDERS.items():
        Path(os.environ.get(name) or ROOT / folder).mkdir(parents=True, exist_ok=True)
    make_signing_key()
    print("[2/6] folders and anchor signing key ready")
    compose("up", "-d", "--wait", "db")
    print("[3/6] database is running")
    run(sys.executable, "-m", "db.setup")
    print("[4/6] tables and roles ready")
    run(sys.executable, str(ROOT / "tools" / "seed_demo.py"))
    print("[5/6] demo accounts ready")
    print("[6/6] website built" if build_portals() else
          "[6/6] Node.js was not found, so only the plain pages at /ui/login will work. Install Node.js 22 or newer "
          "and run setup again for the full website")
    print("Now run:  python tools/demo.py start")
    print("Lost the passwords? python tools/demo.py passwords")


def make_signing_key() -> None:
    key_file = Path(os.environ[SIGNING_KEY])
    if key_file.exists():
        return
    from anchor_signing_key import keygen
    keygen(key_file.parent, os.environ["NEXUS_AUDIT_ANCHOR_SIGNING_KEY_PASSPHRASE"])


def start() -> None:
    load()
    os.environ["NEXUS_WEB_ORIGIN"] = WEB_ORIGIN  # the browser must use exactly this address
    os.environ["NEXUS_AUDIT_TRUST_LIST"] = str(trust_list())  # the key made by setup
    from nexus_api.web.__main__ import main as web_main
    print(f"Open {WEB_ORIGIN}/   (Ctrl+C to stop)")
    web_main([])


def verify() -> None:
    load()
    run(sys.executable, str(ROOT / "tools" / "verify_audit_chain.py"))
    run(sys.executable, str(ROOT / "tools" / "write_audit_anchor.py"))
    run(sys.executable, str(ROOT / "tools" / "verify_audit_anchors.py"), "--anchors",
        os.environ["NEXUS_AUDIT_ANCHOR_DIR"], "--trust-list", str(trust_list()))


def passwords() -> None:
    """For the demo accounts only (the .test addresses that seed_demo makes). Uses the normal password reset, so it is
    audited and signs the account out everywhere."""
    load()
    from nexus_api.identity.sessions import SessionService
    from seed_demo import ACCOUNTS, DEFAULT_DOMAIN
    service = SessionService()
    for local, role in ACCOUNTS:
        email, password = f"{local}@{DEFAULT_DOMAIN}", secrets.token_urlsafe(18)
        token = service.request_reset(email)
        done = bool(token) and service.reset_password(token, password)
        print(f"{role:<12} {email:<32} " + (f"password={password}" if done else "(not created yet: run setup)"))


def main(argv=None) -> int:
    commands = {"setup": setup, "start": start, "verify": verify, "passwords": passwords, "stop": stop}
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0] not in commands:
        print(__doc__)
        return 1
    commands[args[0]]()
    return 0


if __name__ == "__main__":
    sys.exit(main())
