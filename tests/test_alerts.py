"""Alerts reach a person, and a failed alert is never silent. Uses the fake servers in fake_alert_servers.py."""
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


def test_one_channel_failing_does_not_hide_the_alert(smtp):
    ch = AlertChannel(github_repo="o/r", github_token="t", github_api="http://127.0.0.1:9",  # nothing listens there
                      smtp_host="127.0.0.1", smtp_port=smtp.port, smtp_starttls=False, mail_from="a@x.test", mail_to="b@x.test")
    assert ch.send(Alert("SEV2", "x", "y")) == {"email": True}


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
