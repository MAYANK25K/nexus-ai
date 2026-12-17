"""Run the demo on your own computer. Docker Desktop must be running.

    python tools/demo.py setup       first time: settings, database, tables, demo accounts, website
    python tools/demo.py start       every day: starts the database if needed, then the website at
                                     http://127.0.0.1:8000/  (Ctrl+C stops the website)
    python tools/demo.py verify      check the audit record from outside the website
    python tools/demo.py passwords   give the five demo accounts new passwords and print them
    python tools/demo.py stop        stop the demo database (its data stays; start brings it back)

setup is safe to run again. It only fills settings that are missing or empty in .env, never changes one you set and
never prints a secret. The demo account passwords are printed once. Everything stays on this computer.

The demo has its own database (Docker project "nexus-demo", port 5434) and its own anchor folder, so it never mixes
with a development or test database. To use another port, set NEXUS_DEMO_PORT before every command.
"""
import json
import os
import secrets
import shutil
import socket
import subprocess  # nosec B404
import sys
import urllib.request
from pathlib import Path

if sys.version_info < (3, 11):  # the code below uses newer syntax and would fail with a confusing TypeError
    raise SystemExit(f"Python 3.11 or newer is needed, this is {sys.version_info[0]}.{sys.version_info[1]}. "
                     "Install a newer Python from python.org, then create the virtual environment again.")

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "apps" / "api"), str(ROOT / "tools")]

ENV_FILE = ROOT / ".env"
WEB_ORIGIN = "http://127.0.0.1:8000"
PASSWORDS = ("POSTGRES_PASSWORD", "NEXUS_APP_PASSWORD", "NEXUS_CHECKPOINT_PASSWORD", "NEXUS_JOB_CLAIM_PASSWORD",
             "NEXUS_AUTH_PASSWORD", "NEXUS_AUDIT_VERIFY_PASSWORD", "NEXUS_AUDIT_ANCHOR_SIGNING_KEY_PASSPHRASE")
HEX_KEYS = ("NEXUS_AUDIT_KEY", "NEXUS_MFA_KEY", "NEXUS_CSRF_KEY", "NEXUS_LANGSMITH_PSEUDONYM_KEY")
FOLDERS = {"NEXUS_AUDIT_ANCHOR_DIR": "anchors", "NEXUS_UPLOAD_DIR": "uploads_quarantine", "NEXUS_BACKUP_DIR": "backups"}
SIGNING_KEY = "NEXUS_AUDIT_ANCHOR_SIGNING_KEY_FILE"
DEMO_PORT = "5434"
WEB_PORT = 8000  # fixed in nexus_api.web.__main__
NOT_SET_UP = "The demo is not set up yet. Run this first:  python tools/demo.py setup"


def defaults() -> dict:
    values = {name: secrets.token_urlsafe(24) for name in PASSWORDS}
    values.update({name: secrets.token_hex(32) for name in HEX_KEYS})
    values.update({name: (ROOT / folder).as_posix() for name, folder in FOLDERS.items()})
    values.update({"POSTGRES_PORT": "5433", "NEXUS_AUDIT_KEY_ID": "k1", "NEXUS_WEB_ORIGIN": WEB_ORIGIN,
                   SIGNING_KEY: (ROOT / "keys" / "anchor_signing_private.pem").as_posix()})
    return values


def fill_env(path: Path = ENV_FILE, template: Path = ROOT / ".env.example", values: dict | None = None) -> list[str]:
    """Fill the missing or empty settings in `path`, starting from `template` if it does not exist yet. Returns the
    names of what it filled, never the values."""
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
    """Send every command to the demo's own database and anchor folder, whatever .env says for development."""
    port = os.environ.get("NEXUS_DEMO_PORT") or DEMO_PORT
    if not port.isdigit():
        raise SystemExit(f"NEXUS_DEMO_PORT must be a number such as 5440, not '{port}'.")
    os.environ["POSTGRES_PORT"] = port
    # Another port means another database, so a second copy of the project on this computer keeps its own data.
    os.environ["COMPOSE_PROJECT_NAME"] = "nexus-demo" if port == DEMO_PORT else f"nexus-demo-{port}"
    os.environ["NEXUS_AUDIT_ANCHOR_DIR"] = (ROOT / "anchors" / "demo").as_posix()


def load() -> None:
    from db.conn import load_env
    isolate()  # first, because load_env() never overrides a value that is already set
    load_env(ENV_FILE)


def trust_list() -> Path:
    return Path(os.environ[SIGNING_KEY]).parent / "anchor_trust_list.json"


def port_in_use(port: int) -> bool:
    with socket.socket() as probe:
        probe.settimeout(1)
        return probe.connect_ex(("127.0.0.1", port)) == 0


def need_docker() -> None:
    """Stop with a plain message if Docker is missing, or installed but not started (the usual beginner problem)."""
    docker = shutil.which("docker")
    if docker is None:
        raise SystemExit("Docker is not installed or not on PATH. Install Docker Desktop from docker.com, start it, "
                         "then run this command again.")
    try:
        ask = [docker, "version", "--format", "{{.Server.Version}}"]
        answers = subprocess.run(ask, capture_output=True, timeout=60, check=False).returncode == 0  # nosec B603
    except subprocess.TimeoutExpired:
        answers = False
    if not answers:
        raise SystemExit("Docker is installed but not running. Open Docker Desktop and wait until it says the engine "
                         "is running (this can take a minute), then run this command again.")


def need_setup() -> None:
    """For commands that need what setup made: the .env file and the anchor signing key."""
    if not ENV_FILE.exists():
        raise SystemExit(NOT_SET_UP)
    load()
    key = os.environ.get(SIGNING_KEY)
    if not key or not Path(key).exists():
        raise SystemExit(NOT_SET_UP)


def build_portals() -> bool:
    """Install the locked packages and build apps/web. False if Node.js is missing; the plain pages still work."""
    npm = shutil.which("npm")
    if npm is None:
        return False
    for argv in (("ci", "--no-audit"), ("run", "build")):
        if subprocess.run([npm, *argv], cwd=ROOT / "apps" / "web", check=False).returncode != 0:  # nosec B603
            raise SystemExit("The website could not be built; the messages above say why. If npm complains about the "
                             "Node.js version, install Node.js 22 or newer. Everything else is ready: you can already "
                             "run  python tools/demo.py start  and open the plain pages at /ui/login.")
    return True


def compose(*argv: str) -> None:
    run("docker", "compose", "--env-file", str(ENV_FILE), "-f", str(ROOT / "infra" / "docker-compose.yml"), *argv,
        what=f"'docker compose {argv[0]}'")


def stop() -> None:
    if not ENV_FILE.exists():
        print("Nothing to stop: the demo was never set up.")
        return
    need_docker()
    load()
    compose("stop")
    print("The demo database is stopped and its data is kept. To use the demo again, run:  "
          "python tools/demo.py start")


def run(*argv: str, what: str = "", hint: str = "") -> None:
    """Run a program and stop with a readable message if it fails. Its own output is already on the screen."""
    done = subprocess.run(list(argv), cwd=ROOT, check=False)  # nosec B603
    if done.returncode != 0:
        raise SystemExit(f"Stopped: {what or argv[0]} failed (code {done.returncode}). The lines above say why. "
                         f"{hint}".strip())


def start_database() -> None:
    try:
        compose("up", "-d", "--wait", "db")
    except SystemExit:
        port = os.environ["POSTGRES_PORT"]
        if port_in_use(int(port)):
            raise SystemExit(f"The database could not start: port {port} on this computer is used by another program. "
                             "Close that program, or pick a free number and run this command again (PowerShell: "
                             "$env:NEXUS_DEMO_PORT = '5440'). Use the same number for start, verify and stop."
                             ) from None
        raise SystemExit("The database could not start. The Docker message above says why. Is Docker Desktop fully "
                         "started? Then run this command again.") from None


def ensure_database() -> None:
    """Docker must be up. Starts the demo database if it is stopped, for example after a restart of the computer."""
    need_docker()
    start_database()


def setup() -> None:
    sys.stdout.reconfigure(line_buffering=True)  # so our step lines do not jump behind the output of docker and npm
    need_docker()
    filled = fill_env()
    print(f"[1/6] .env ready ({len(filled)} settings filled in)")
    load()
    for name, folder in FOLDERS.items():
        Path(os.environ.get(name) or ROOT / folder).mkdir(parents=True, exist_ok=True)
    make_signing_key()
    print("[2/6] folders and anchor signing key ready")
    start_database()
    print("[3/6] database is running")
    run(sys.executable, "-m", "db.setup", what="creating the tables",
        hint="If it says 'password authentication failed', an older demo database is still there from before you "
             "deleted .env. To start again from nothing (this deletes the demo data):  docker compose --env-file .env "
             f"-p {os.environ['COMPOSE_PROJECT_NAME']} -f infra/docker-compose.yml down -v   and then run setup again.")
    print("[4/6] tables and roles ready")
    failed = None
    try:
        print("[5/6] website built" if build_portals() else
              "[5/6] Node.js was not found, so only the plain pages at /ui/login will work. Install Node.js 22 or newer "
              "and run setup again for the full website")
    except SystemExit as exc:
        failed = exc  # the accounts are still worth having: the plain pages work without the website
    # Last on purpose: the passwords are shown only once, and the long output of npm would push them off the screen.
    run(sys.executable, str(ROOT / "tools" / "seed_demo.py"), what="creating the demo accounts")
    print("[6/6] demo accounts ready. Write the passwords above down now, they are shown only once")
    if failed:
        raise failed
    print("Now run:  python tools/demo.py start")
    print("Lost the passwords? python tools/demo.py passwords")


def make_signing_key() -> None:
    key_file = Path(os.environ[SIGNING_KEY])
    if key_file.exists():
        return
    from anchor_signing_key import keygen
    keygen(key_file.parent, os.environ["NEXUS_AUDIT_ANCHOR_SIGNING_KEY_PASSPHRASE"])


def ai_status() -> str:
    """One line that says which AI will answer, so that a setting with a typing mistake is noticed right away."""
    from nexus_api.workflow.llm import OllamaChat, llm_from_env
    try:
        model = llm_from_env()
    except ValueError as exc:
        raise SystemExit(f"The AI settings in .env are not right: {exc}") from None
    if not isinstance(model, OllamaChat):
        return "AI: simple rules play its part (no real model)"
    try:
        tags = os.environ["NEXUS_OLLAMA_URL"].strip().rstrip("/") + "/api/tags"  # OllamaChat has checked that it is http
        with urllib.request.urlopen(tags, timeout=5) as answer:  # nosec B310
            names = [m["name"] for m in json.load(answer)["models"]]
    except (OSError, ValueError, KeyError, TypeError):
        return f"AI: {model.model} on Ollama, but Ollama does not answer. Open the Ollama app, then try a check."
    if model.model not in names and f"{model.model}:latest" not in names:
        return f"AI: {model.model} on Ollama, but this model is not downloaded. Run:  ollama pull {model.model}"
    return f"AI: {model.model} on Ollama"


def tracing_status() -> str:
    from nexus_api.observability.langsmith.runtime import tracer_from_env
    tracer = tracer_from_env()
    if tracer.client is not None:
        return f"Tracing: on ({tracer.policy.value}, to LangSmith)"
    if os.environ.get("NEXUS_LANGSMITH_API_KEY", "").strip():
        return "Tracing: off, although there is a LangSmith key. Compare your .env with docs/RUN_IT.md, part 6"
    return "Tracing: off"


def start() -> None:
    need_setup()
    ensure_database()
    if port_in_use(WEB_PORT):
        raise SystemExit(f"Port {WEB_PORT} is already in use. Most likely the demo is still running in another "
                         "window: stop it there with Ctrl+C. Otherwise another program uses that port.")
    os.environ["NEXUS_WEB_ORIGIN"] = WEB_ORIGIN  # the server accepts form posts only from exactly this address
    os.environ["NEXUS_AUDIT_TRUST_LIST"] = str(trust_list())  # the public key that setup made
    sys.stdout.reconfigure(line_buffering=True)
    print(ai_status())
    print(tracing_status())
    from nexus_api.web.__main__ import main as web_main
    print(f"Open {WEB_ORIGIN}/   (Ctrl+C to stop)")
    web_main([])


def verify() -> None:
    need_setup()
    ensure_database()
    run(sys.executable, str(ROOT / "tools" / "verify_audit_chain.py"))
    run(sys.executable, str(ROOT / "tools" / "write_audit_anchor.py"))
    run(sys.executable, str(ROOT / "tools" / "verify_audit_anchors.py"), "--anchors",
        os.environ["NEXUS_AUDIT_ANCHOR_DIR"], "--trust-list", str(trust_list()))


def passwords() -> None:
    """New passwords for the demo accounts only (the .test addresses). It uses the normal password reset, so the change
    is audited and the account is signed out everywhere."""
    need_setup()
    ensure_database()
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
    try:
        commands[args[0]]()
    except ModuleNotFoundError as exc:
        print(f"A Python package is missing: {exc.name}. Is the virtual environment active? Then run:\n"
              "  python -m pip install --require-hashes -r requirements.lock")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
