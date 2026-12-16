"""The alert channel (OPS-05): a private GitHub issue labelled `security-alert`, plus email.

Both are optional, and each one that is configured is tried. If NOTHING could be delivered, send() raises,
because a security alert must never be dropped silently.
"""
import logging
import os
import smtplib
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
    severity: str  # SEV1 to SEV4, see docs/INCIDENT_RESPONSE.md
    title: str
    body: str      # ids and codes only: never customer data or secrets


@dataclass(frozen=True)
class AlertChannel:
    github_repo: str = ""            # "owner/name"
    github_token: str = field(default="", repr=False)           # fine-grained token with Issues: write on that one repository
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
            github_api=e("NEXUS_ALERT_GITHUB_API", "https://api.github.com"),
            smtp_host=e("NEXUS_ALERT_SMTP_HOST", ""), smtp_port=int(e("NEXUS_ALERT_SMTP_PORT", "587")),
            smtp_user=e("NEXUS_ALERT_SMTP_USER", ""), smtp_password=e("NEXUS_ALERT_SMTP_PASSWORD", ""),
            smtp_starttls=e("NEXUS_ALERT_SMTP_STARTTLS", "1") == "1",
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
                        smtp.starttls()
                    if self.smtp_user:
                        smtp.login(self.smtp_user, self.smtp_password)
                    smtp.send_message(msg)
                delivered["email"] = True
            except Exception as exc:
                errors["email"] = type(exc).__name__
        if not delivered:
            why = ",".join(f"{channel}:{kind}" for channel, kind in errors.items()) or "no channel configured"
            log.error("ALERT NOT DELIVERED (%s): %s %s", Safe(why), alert.severity, Safe(alert.title))  # code-authored
            raise AlertDeliveryError(f"no channel delivered the alert: {errors or 'none configured'}")
        return delivered


def dead_job_alert(channel: AlertChannel):
    """A callback for JobQueue(on_dead=...): QUEUE-04 'raises an alert'. Never lets alert trouble break the worker."""
    def on_dead(job):
        try:
            channel.send(Alert("SEV3", "Job moved to dead-letter",
                               f"job={job.id} kind={job.kind} tenant={job.tenant_id} attempts={job.attempts}"))
        except AlertDeliveryError:
            pass  # already logged as an error by send()
    return on_dead
