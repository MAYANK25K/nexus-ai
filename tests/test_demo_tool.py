"""tools/demo.py: setting up .env must never change a value the owner set and never show a secret."""
import ast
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
