"""tools/demo.py: setting up .env must never change a value the owner set and never show a secret."""
import ast
import io
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import demo  # noqa: E402


def settings(path):
    pairs = [line.partition("=") for line in path.read_text(encoding="utf-8").splitlines()
             if "=" in line and not line.startswith("#")]
    return {k: v for k, _, v in pairs}


def test_a_new_env_file_gets_every_setting_the_demo_needs(tmp_path):
    env = tmp_path / ".env"
    demo.fill_env(env, ROOT / ".env.example")
    got = settings(env)
    for name in demo.PASSWORDS + demo.HEX_KEYS + tuple(demo.FOLDERS) + (demo.SIGNING_KEY, "NEXUS_AUDIT_KEY_ID"):
        assert got.get(name), name
    assert all(len(bytes.fromhex(got[name])) == 32 for name in demo.HEX_KEYS)
    assert len({got[name] for name in demo.PASSWORDS + demo.HEX_KEYS}) == len(demo.PASSWORDS + demo.HEX_KEYS)


def test_values_already_set_are_kept_and_a_second_run_changes_nothing(tmp_path):
    env = tmp_path / ".env"
    env.write_text("POSTGRES_PASSWORD=my-own-value\nNEXUS_AUDIT_KEY=\nOTHER=kept\n# NEXUS_MFA_KEY=commented\n",
                   encoding="utf-8")
    filled = demo.fill_env(env, ROOT / ".env.example")
    got = settings(env)
    assert got["POSTGRES_PASSWORD"] == "my-own-value" and got["OTHER"] == "kept"
    assert got["NEXUS_AUDIT_KEY"] and got["NEXUS_MFA_KEY"]
    assert "POSTGRES_PASSWORD" not in filled and "NEXUS_AUDIT_KEY" in filled
    assert all(got[name] not in filled for name in demo.HEX_KEYS)  # names are returned, never values
    before = env.read_text(encoding="utf-8")
    assert demo.fill_env(env, ROOT / ".env.example") == [] and env.read_text(encoding="utf-8") == before


def test_the_folders_it_fills_with_secrets_are_ignored_by_git():
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for folder in ("keys/", "anchors/", "backups/", "uploads_quarantine/", ".env"):
        assert folder in ignored, folder


def test_an_unknown_command_only_prints_the_help(capsys):
    assert demo.main(["delete-everything"]) == 1
    assert "setup" in capsys.readouterr().out


def test_the_demo_never_uses_the_development_database(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("POSTGRES_PORT=5433\nNEXUS_AUDIT_ANCHOR_DIR=C:/dev-anchors\n", encoding="utf-8")
    monkeypatch.setattr(demo, "ENV_FILE", env)
    monkeypatch.setattr(os, "environ", os.environ.copy())  # nothing leaks into the other tests
    for name in ("POSTGRES_PORT", "NEXUS_AUDIT_ANCHOR_DIR", "COMPOSE_PROJECT_NAME", "NEXUS_DEMO_PORT"):
        os.environ.pop(name, None)
    demo.load()
    assert os.environ["POSTGRES_PORT"] == "5434" and os.environ["COMPOSE_PROJECT_NAME"] == "nexus-demo"
    assert os.environ["NEXUS_AUDIT_ANCHOR_DIR"].endswith("/anchors/demo")


def test_setup_goes_on_without_node_and_stops_on_a_failed_build(monkeypatch):
    monkeypatch.setattr(demo.shutil, "which", lambda name: None)
    assert demo.build_portals() is False
    calls = []

    class Done:
        returncode = 0
    monkeypatch.setattr(demo.shutil, "which", lambda name: "npm")
    monkeypatch.setattr(demo.subprocess, "run", lambda argv, **kw: calls.append(argv[1:]) or Done)
    assert demo.build_portals() is True
    assert calls == [["ci", "--no-audit"], ["run", "build"]], "locked packages, never a plain install"
    Done.returncode = 1
    with pytest.raises(SystemExit):
        demo.build_portals()


def test_no_module_is_imported_twice_in_the_demo_tools():
    for name in ("demo.py", "seed_demo.py"):
        tree = ast.parse((ROOT / "tools" / name).read_text(encoding="utf-8"))
        imported = [alias.name for node in tree.body if isinstance(node, ast.Import) for alias in node.names]
        assert len(imported) == len(set(imported)), (name, imported)


class Answer:
    def __init__(self, returncode):
        self.returncode = returncode


def say(excinfo) -> str:
    return str(excinfo.value)


def test_docker_missing_or_not_started_gets_a_plain_message(monkeypatch):
    monkeypatch.setattr(demo.shutil, "which", lambda name: None)
    with pytest.raises(SystemExit) as gone:
        demo.need_docker()
    assert "not installed" in say(gone)
    monkeypatch.setattr(demo.shutil, "which", lambda name: "docker")
    monkeypatch.setattr(demo.subprocess, "run", lambda argv, **kw: Answer(1))  # the engine does not answer
    with pytest.raises(SystemExit) as gone:
        demo.need_docker()
    assert "installed but not running" in say(gone) and "Docker Desktop" in say(gone)
    monkeypatch.setattr(demo.subprocess, "run", lambda argv, **kw: Answer(0))
    demo.need_docker()


def test_setup_checks_docker_before_it_touches_anything(monkeypatch, tmp_path):
    touched = []
    monkeypatch.setattr(demo, "need_docker", lambda: (_ for _ in ()).throw(SystemExit("Docker is not running")))
    monkeypatch.setattr(demo, "fill_env", lambda *a, **kw: touched.append("env"))
    with pytest.raises(SystemExit):
        demo.setup()
    assert touched == [], "no .env is written while Docker is unusable"


def test_start_before_setup_says_to_run_setup(monkeypatch, tmp_path):
    monkeypatch.setattr(os, "environ", os.environ.copy())
    monkeypatch.setattr(demo, "ENV_FILE", tmp_path / "missing.env")
    with pytest.raises(SystemExit) as gone:
        demo.start()
    assert "python tools/demo.py setup" in say(gone)
    env = tmp_path / ".env"
    env.write_text("NEXUS_AUDIT_ANCHOR_SIGNING_KEY_FILE=" + (tmp_path / "no-key.pem").as_posix() + "\n", encoding="utf-8")
    monkeypatch.setattr(demo, "ENV_FILE", env)
    os.environ.pop("NEXUS_AUDIT_ANCHOR_SIGNING_KEY_FILE", None)
    for command in (demo.start, demo.verify, demo.passwords):
        with pytest.raises(SystemExit) as gone:
            command()
        assert "python tools/demo.py setup" in say(gone), command.__name__


def test_start_brings_a_stopped_database_back_before_the_website(monkeypatch):
    calls = []
    monkeypatch.setattr(os, "environ", os.environ.copy())
    os.environ[demo.SIGNING_KEY] = "keys/anchor_signing_private.pem"
    monkeypatch.setattr(demo, "need_setup", lambda: calls.append("setup-files"))
    monkeypatch.setattr(demo, "need_docker", lambda: calls.append("docker"))
    monkeypatch.setattr(demo, "start_database", lambda: calls.append("database"))
    monkeypatch.setattr(demo, "port_in_use", lambda port: False)
    import nexus_api.web.__main__ as web
    monkeypatch.setattr(web, "main", lambda argv: calls.append("website"))
    demo.start()
    assert calls == ["setup-files", "docker", "database", "website"]


def test_verify_and_passwords_also_start_the_database_first(monkeypatch):
    calls = []
    monkeypatch.setattr(demo, "need_setup", lambda: None)
    monkeypatch.setattr(demo, "ensure_database", lambda: calls.append("database") or (_ for _ in ()).throw(SystemExit("x")))
    for command in (demo.verify, demo.passwords):
        with pytest.raises(SystemExit):
            command()
    assert calls == ["database", "database"], "nothing runs before the database is up"


def test_a_busy_website_port_is_named(monkeypatch):
    monkeypatch.setattr(demo, "need_setup", lambda: None)
    monkeypatch.setattr(demo, "ensure_database", lambda: None)
    monkeypatch.setattr(demo, "port_in_use", lambda port: True)
    with pytest.raises(SystemExit) as gone:
        demo.start()
    assert f"Port {demo.WEB_PORT} is already in use" in say(gone) and "Ctrl+C" in say(gone)


def test_stop_tells_how_to_come_back(monkeypatch, tmp_path, capsys):
    env = tmp_path / ".env"
    env.write_text("POSTGRES_PORT=5434\n", encoding="utf-8")
    monkeypatch.setattr(os, "environ", os.environ.copy())
    monkeypatch.setattr(demo, "ENV_FILE", env)
    monkeypatch.setattr(demo, "need_docker", lambda: None)
    monkeypatch.setattr(demo, "compose", lambda *argv: None)
    demo.stop()
    assert "demo.py start" in capsys.readouterr().out


def test_a_busy_database_port_is_named_with_a_way_out(monkeypatch):
    monkeypatch.setattr(os, "environ", os.environ.copy())
    os.environ["POSTGRES_PORT"] = "5434"
    monkeypatch.setattr(demo, "compose", lambda *argv: (_ for _ in ()).throw(SystemExit("stopped")))
    monkeypatch.setattr(demo, "port_in_use", lambda port: True)
    with pytest.raises(SystemExit) as gone:
        demo.start_database()
    assert "port 5434" in say(gone) and "NEXUS_DEMO_PORT" in say(gone)
    monkeypatch.setattr(demo, "port_in_use", lambda port: False)
    with pytest.raises(SystemExit) as gone:
        demo.start_database()
    assert "Docker message above" in say(gone)


def test_port_in_use_sees_a_listening_socket():
    import socket
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        port = server.getsockname()[1]
        assert demo.port_in_use(port) is True
    assert demo.port_in_use(port) is False


def test_a_failed_step_says_which_step_and_what_to_do(monkeypatch):
    monkeypatch.setattr(demo.subprocess, "run", lambda argv, **kw: Answer(3))
    with pytest.raises(SystemExit) as gone:
        demo.run("tool", what="creating the tables", hint="Try this.")
    assert "creating the tables" in say(gone) and "code 3" in say(gone) and "Try this." in say(gone)


def test_stop_without_setup_does_nothing_and_says_so(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(demo, "ENV_FILE", tmp_path / "missing.env")
    monkeypatch.setattr(demo, "need_docker", lambda: pytest.fail("docker must not be asked"))
    demo.stop()
    assert "never set up" in capsys.readouterr().out


def test_a_bad_demo_port_and_an_old_python_are_explained(monkeypatch):
    monkeypatch.setattr(os, "environ", os.environ.copy())
    os.environ["NEXUS_DEMO_PORT"] = "five"
    with pytest.raises(SystemExit) as gone:
        demo.isolate()
    assert "NEXUS_DEMO_PORT must be a number" in say(gone)
    import importlib.util
    monkeypatch.setattr(sys, "version_info", (3, 9, 18, "final", 0))
    spec = importlib.util.spec_from_file_location("demo_old_python", ROOT / "tools" / "demo.py")
    with pytest.raises(SystemExit) as gone:
        spec.loader.exec_module(importlib.util.module_from_spec(spec))
    assert "Python 3.11 or newer" in say(gone) and "3.9" in say(gone)


def test_a_missing_package_is_explained_not_shown_as_a_traceback(monkeypatch, capsys):
    def broken():
        raise ModuleNotFoundError("No module named 'psycopg'", name="psycopg")
    monkeypatch.setattr(demo, "setup", broken)
    assert demo.main(["setup"]) == 1
    out = capsys.readouterr().out
    assert "psycopg" in out and "virtual environment" in out and "requirements.lock" in out


def test_seed_demo_explains_a_missing_setting_and_an_unreachable_database(monkeypatch, capsys):
    import psycopg
    import seed_demo
    monkeypatch.setattr(os, "environ", os.environ.copy())
    monkeypatch.setattr(seed_demo, "load_env", lambda *a, **kw: None)
    for name in ("NEXUS_AUTH_PASSWORD", "NEXUS_APP_PASSWORD", "NEXUS_AUDIT_KEY"):
        os.environ.pop(name, None)
    assert seed_demo.main([]) == 2
    err = capsys.readouterr().err
    assert "NEXUS_AUTH_PASSWORD" in err and "demo.py setup" in err
    for name in ("NEXUS_AUTH_PASSWORD", "NEXUS_APP_PASSWORD", "NEXUS_AUDIT_KEY"):
        os.environ[name] = "x"

    def no_database(*args, **kwargs):
        raise psycopg.OperationalError("connection refused")
    monkeypatch.setattr(seed_demo, "seed", no_database)
    assert seed_demo.main([]) == 2
    err = capsys.readouterr().err
    assert "Cannot reach the database" in err and "Docker Desktop" in err and "refused" not in err


@pytest.fixture
def no_ai_settings(monkeypatch):
    monkeypatch.setattr(os, "environ", {k: v for k, v in os.environ.items()
                                        if not k.startswith(("NEXUS_LLM", "NEXUS_OLLAMA", "NEXUS_CHAT", "NEXUS_LANGSMITH"))
                                        and k != "NEXUS_ENV"})


def test_start_says_which_ai_answers(no_ai_settings, monkeypatch):
    assert "simple rules" in demo.ai_status()
    os.environ.update(NEXUS_LLM="ollama", NEXUS_OLLAMA_URL="http://127.0.0.1:11434", NEXUS_CHAT_MODEL="llama3.1:8b")
    asked = []

    def ollama(names):
        def urlopen(url, timeout):
            asked.append(url)
            return io.BytesIO(json.dumps({"models": [{"name": n} for n in names]}).encode())
        return urlopen
    monkeypatch.setattr(demo.urllib.request, "urlopen", ollama(["llama3.1:8b"]))
    assert demo.ai_status() == "AI: llama3.1:8b on Ollama"
    assert asked == ["http://127.0.0.1:11434/api/tags"]
    monkeypatch.setattr(demo.urllib.request, "urlopen", ollama(["mistral:latest"]))
    assert "ollama pull llama3.1:8b" in demo.ai_status()
    monkeypatch.setattr(demo.urllib.request, "urlopen", lambda *a, **kw: (_ for _ in ()).throw(OSError("refused")))
    assert "does not answer" in demo.ai_status()


def test_a_half_filled_ai_setting_is_explained(no_ai_settings):
    os.environ["NEXUS_LLM"] = "ollama"
    with pytest.raises(SystemExit) as gone:
        demo.ai_status()
    assert "NEXUS_CHAT_MODEL" in say(gone)


def test_start_says_whether_tracing_is_on_and_never_shows_the_key(no_ai_settings):
    assert demo.tracing_status() == "Tracing: off"
    os.environ["NEXUS_LANGSMITH_API_KEY"] = "a-made-up-key"
    assert "although there is a LangSmith key" in demo.tracing_status()
    os.environ.update(NEXUS_ENV="staging", NEXUS_LANGSMITH_SAMPLING="1.0", NEXUS_LANGSMITH_POLICY="redacted_content",
                      NEXUS_LANGSMITH_PSEUDONYM_KEY="00" * 32)
    assert demo.tracing_status().startswith("Tracing: on (redacted_content")
    assert "made-up" not in demo.tracing_status()


def test_another_port_is_another_database_and_never_the_usual_one(monkeypatch):
    monkeypatch.setattr(os, "environ", os.environ.copy())
    os.environ.pop("NEXUS_DEMO_PORT", None)
    demo.isolate()
    assert (os.environ["POSTGRES_PORT"], os.environ["COMPOSE_PROJECT_NAME"]) == ("5434", "nexus-demo")
    os.environ["NEXUS_DEMO_PORT"] = "5440"
    demo.isolate()
    assert (os.environ["POSTGRES_PORT"], os.environ["COMPOSE_PROJECT_NAME"]) == ("5440", "nexus-demo-5440")


@pytest.mark.parametrize("website_fails", [False, True])
def test_the_passwords_come_last_and_also_when_the_website_cannot_be_built(monkeypatch, tmp_path, website_fails):
    monkeypatch.setattr(os, "environ", os.environ.copy())
    for name in demo.FOLDERS:
        os.environ[name] = str(tmp_path / name)
    for name in ("need_docker", "fill_env", "load", "make_signing_key", "start_database"):
        monkeypatch.setattr(demo, name, lambda *a, **kw: [])
    os.environ["COMPOSE_PROJECT_NAME"] = "nexus-demo"
    steps = []
    monkeypatch.setattr(demo, "run", lambda *argv, what="", hint="": steps.append(what))

    def build():
        steps.append("website")
        if website_fails:
            raise SystemExit("The website could not be built")
        return True
    monkeypatch.setattr(demo, "build_portals", build)
    monkeypatch.setattr(sys.stdout, "reconfigure", lambda **kw: None, raising=False)
    if website_fails:
        with pytest.raises(SystemExit) as gone:
            demo.setup()
        assert "could not be built" in say(gone)
    else:
        demo.setup()
    assert steps == ["creating the tables", "website", "creating the demo accounts"]
