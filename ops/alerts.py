"""Tell a person that something is wrong: a GitHub issue, an email, or both.

Every channel that is set up is tried. If none of them worked, send() raises, because a security alert must not
disappear quietly. The GitHub repository has to be a private one: anybody can read the issues of a public one.
"""
import logging
import os
import smtplib
import ssl
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Optional

import httpx

from ops.logs import Safe

log = logging.getLogger("nexus.alerts")


class AlertDeliveryError(Exception):
    pass


@dataclass(frozen=True)
class Alert:
    severity: str  # SEV1 is the worst, see docs/INCIDENT_RESPONSE.md
    title: str
    body: str      # ids and codes only, because it leaves our system


@dataclass(frozen=True)
class AlertChannel:
    github_repo: str = ""            # "owner/name"
    github_token: str = field(default="", repr=False)  # needs only "Issues: write" on that repository
    github_api: str = "https://api.github.com"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = field(default="", repr=False)
    smtp_starttls: bool = True
    mail_from: str = ""
    mail_to: str = ""

    @classmethod
    def from_env(cls) -> "AlertChannel":
        e = os.environ.get
        return cls(
            github_repo=e("NEXUS_ALERT_GITHUB_REPO", ""), github_token=e("NEXUS_ALERT_GITHUB_TOKEN", ""),
            github_api=e("NEXUS_ALERT_GITHUB_API") or "https://api.github.com",
            smtp_host=e("NEXUS_ALERT_SMTP_HOST", ""), smtp_port=int(e("NEXUS_ALERT_SMTP_PORT") or 587),
            smtp_user=e("NEXUS_ALERT_SMTP_USER", ""), smtp_password=e("NEXUS_ALERT_SMTP_PASSWORD", ""),
            smtp_starttls=e("NEXUS_ALERT_SMTP_STARTTLS", "1") != "0",  # only a clear 0 turns encryption off
            mail_from=e("NEXUS_ALERT_MAIL_FROM", ""), mail_to=e("NEXUS_ALERT_MAIL_TO", ""),
        )

    def send(self, alert: Alert) -> dict:
        delivered, errors = {}, {}
        if self.github_repo and self.github_token:
            try:
                resp = httpx.post(
                    f"{self.github_api}/repos/{self.github_repo}/issues", timeout=10,
                    headers={"Authorization": f"Bearer {self.github_token}", "Accept": "application/vnd.github+json"},
                    json={"title": f"[{alert.severity}] {alert.title}", "body": alert.body,
                          "labels": ["security-alert", alert.severity.lower()]},
                )
                resp.raise_for_status()
                delivered["github_issue"] = resp.json().get("number")
            except Exception as exc:
                errors["github_issue"] = type(exc).__name__
        if self.smtp_host and self.mail_to:
            try:
                msg = EmailMessage()
                msg["Subject"], msg["From"], msg["To"] = f"[{alert.severity}] {alert.title}", self.mail_from, self.mail_to
                msg.set_content(alert.body)
                with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as smtp:
                    if self.smtp_starttls:
                        # Without a context Python does not check who the server is, and we are about to send a password.
                        smtp.starttls(context=ssl.create_default_context())
                    if self.smtp_user:
                        smtp.login(self.smtp_user, self.smtp_password)
                    smtp.send_message(msg)
                delivered["email"] = True
            except Exception as exc:
                errors["email"] = type(exc).__name__
        why = ",".join(f"{channel}:{kind}" for channel, kind in errors.items()) or "no channel configured"
        if delivered and errors:  # somebody was told, but a broken channel must not stay unnoticed
            log.warning("an alert channel is broken: %s", Safe(why))
        if not delivered:
            log.error("ALERT NOT DELIVERED (%s): %s %s", Safe(why), alert.severity, Safe(alert.title))
            raise AlertDeliveryError(f"no channel delivered the alert: {errors or 'none configured'}")
        return delivered


def dead_job_alert(channel: AlertChannel):
    """For JobQueue(on_dead=...). An alert that cannot be sent must not stop the worker."""
    def on_dead(job):
        try:
            channel.send(Alert("SEV3", "Job moved to dead-letter",
                               f"job={job.id} kind={job.kind} tenant={job.tenant_id} attempts={job.attempts}"))
        except AlertDeliveryError:
            pass  # send() has logged it
    return on_dead
