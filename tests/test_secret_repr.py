"""Crashes and failing tests print objects. Settings must not show their passwords and keys there."""
import uuid

import pytest

from nexus_api.audit.chain import AuditKeys
from nexus_api.observability.langsmith.config import LangSmithSettings
from nexus_api.web.security import WebSettings
from ops.alerts import AlertChannel
from ops.pg import PgSettings

MARK = uuid.uuid4().hex  # stands in for the secret

CASES = {
    "database password": lambda: PgSettings("docker", "", "127.0.0.1", "5433", "nexus_admin", MARK, "nexus"),
    "github token": lambda: AlertChannel(github_token=MARK),
    "mail password": lambda: AlertChannel(smtp_password=MARK),
    "langsmith key": lambda: LangSmithSettings(api_key=MARK),
    "pseudonym key": lambda: LangSmithSettings(pseudonym_key=MARK.encode()),
    "audit key": lambda: AuditKeys("k1", {"k1": MARK.encode()}),
    "csrf key": lambda: WebSettings(origin="http://127.0.0.1:8000", csrf_key=MARK.encode()),
}


@pytest.mark.parametrize("name", CASES)
def test_settings_never_print_their_secret(name):
    obj = CASES[name]()
    assert MARK in str(vars(obj))  # the secret is in the object
    assert MARK not in repr(obj) and MARK not in f"{obj}"  # but is not printed
