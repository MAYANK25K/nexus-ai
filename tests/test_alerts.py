"""Alerts reach a person, and a failed alert is never silent. Uses the fake servers in fake_alert_servers.py."""
import logging
import smtplib
import ssl

import pytest

from fake_alert_servers import FakeGitHub, FakeSMTP
from ops.alerts import Alert, AlertChannel, AlertDeliveryError, dead_job_alert


@pytest.fixture
def gh():
    s = FakeGitHub()
    yield s
    s.close()


@pytest.fixture
def smtp():
    s = FakeSMTP()
    yield s
    s.close()


def test_alert_creates_a_labelled_github_issue(gh):
    ch = AlertChannel(github_repo="o/r", github_token="tok", github_api=gh.url)
    out = ch.send(Alert("SEV2", "Synthetic alert", "code=TEST"))
    assert out == {"github_issue": 1}
    issue = gh.issues[0]
    assert issue["path"] == "/repos/o/r/issues" and issue["auth"] == "Bearer tok"
    assert "security-alert" in issue["labels"] and issue["title"].startswith("[SEV2]")


def test_alert_sends_email(smtp):
    ch = AlertChannel(smtp_host="127.0.0.1", smtp_port=smtp.port, smtp_starttls=False, mail_from="a@x.test", mail_to="b@x.test")
    assert ch.send(Alert("SEV3", "Mail alert", "code=MAIL")) == {"email": True}
    assert "Mail alert" in smtp.messages[0] and "code=MAIL" in smtp.messages[0]


def test_the_mail_server_must_prove_who_it_is_before_it_gets_the_password(monkeypatch):
    steps = []

    class Server:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def starttls(self, context=None):
            steps.append(context is not None and context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED)

        def login(self, user, password):
            steps.append("login")

        def send_message(self, message):
            pass

    monkeypatch.setattr(smtplib, "SMTP", Server)
    AlertChannel(smtp_host="mail.test", smtp_user="u", smtp_password="p", mail_from="a@x.test",
                 mail_to="b@x.test").send(Alert("SEV3", "x", "y"))
    assert steps == [True, "login"]


def test_only_a_clear_0_turns_mail_encryption_off_and_empty_settings_mean_the_default(monkeypatch):
    for value, on in (("0", False), ("1", True), ("true", True), ("", True)):
        monkeypatch.setenv("NEXUS_ALERT_SMTP_STARTTLS", value)
        assert AlertChannel.from_env().smtp_starttls is on, value
    monkeypatch.setenv("NEXUS_ALERT_SMTP_PORT", "")
    monkeypatch.setenv("NEXUS_ALERT_GITHUB_API", "")
    assert (AlertChannel.from_env().smtp_port, AlertChannel.from_env().github_api) == (587, "https://api.github.com")


def test_one_channel_failing_does_not_hide_the_alert(smtp, caplog):
    ch = AlertChannel(github_repo="o/r", github_token="t", github_api="http://127.0.0.1:9",  # nothing listens there
                      smtp_host="127.0.0.1", smtp_port=smtp.port, smtp_starttls=False, mail_from="a@x.test", mail_to="b@x.test")
    with caplog.at_level(logging.WARNING, "nexus.alerts"):
        assert ch.send(Alert("SEV2", "x", "y")) == {"email": True}
    assert "github_issue:ConnectError" in caplog.text or "github_issue:ConnectTimeout" in caplog.text


def test_alert_never_dropped_silently():
    with pytest.raises(AlertDeliveryError):
        AlertChannel().send(Alert("SEV2", "x", "y"))  # nothing configured
    with pytest.raises(AlertDeliveryError):
        AlertChannel(github_repo="o/r", github_token="t", github_api="http://127.0.0.1:9").send(Alert("SEV2", "x", "y"))


def test_github_error_status_counts_as_failure():
    s = FakeGitHub(status=403)
    try:
        with pytest.raises(AlertDeliveryError):
            AlertChannel(github_repo="o/r", github_token="t", github_api=s.url).send(Alert("SEV2", "x", "y"))
    finally:
        s.close()


def test_dead_job_hook_alerts_and_survives_alert_failure(gh):
    class Job:
        id, kind, tenant_id, attempts = "j1", "triage", "t1", 3

    dead_job_alert(AlertChannel(github_repo="o/r", github_token="t", github_api=gh.url))(Job())
    assert "j1" in gh.issues[0]["body"]
    dead_job_alert(AlertChannel())(Job())  # no channel: must not raise
