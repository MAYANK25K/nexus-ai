"""One process for the periodic work (decision D-30).

    python -m nexus_api.scheduler [--once]      (needs PYTHONPATH=apps/api;. and a filled .env)

Jobs, each on its own interval with a little jitter, so several copies do not hit the database in the same second:
    execution   run queued executions until the queue is idle     every 5 s
    reconciler  expired leases -> UNKNOWN, resolve UNKNOWN         every 30 s
    mfa_resets  complete MFA resets whose delay has passed         every 60 s
    approvals   expire PENDING approvals past expires_at           every 60 s
    anchor      write the audit anchor (AUD-12)                    every hour

Every job runs isolated: an exception is caught, logged as a code (the exception class only, never its message, which
could carry data) and does not stop the others. The first failure of a streak is passed to on_failure (an alert); the
streak ends with the next success. SIGINT and SIGTERM stop the loop after the job that is running. `--once` runs every
job once, in the order above, and exits with 1 if any of them failed (for tests and cron).
Clock and sleep are injectable, so tests never wait.
"""
import argparse
import logging
import os
import random
import signal
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

log = logging.getLogger("nexus.scheduler")

JITTER = 0.1  # +/- 10 percent of the interval
MAX_EXECUTIONS_PER_TICK = 100  # one busy queue must not starve the other jobs


class JobFailure(Exception):
    """A job that finished but did not do its work. `code` is stable text; `alerted` means the job already alerted."""

    def __init__(self, code: str, alerted: bool = False):
        super().__init__(code)
        self.code, self.alerted = code, alerted


@dataclass
class Job:
    name: str
    fn: Callable[[], object]
    interval: float
    next_due: float = 0.0
    failures: int = 0  # length of the current streak


@dataclass(frozen=True)
class Outcome:
    name: str
    ok: bool
    code: Optional[str]


def failure_code(exc: BaseException) -> str:
    if isinstance(exc, JobFailure):
        return exc.code
    return "JOB_ERROR_" + type(exc).__name__.upper()[:40]


@dataclass
class Scheduler:
    jobs: list[Job]
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    rng: Callable[[], float] = random.random
    on_failure: Optional[Callable[[str, str], None]] = None  # (job name, code); first failure of a streak only
    stopped: threading.Event = field(default_factory=threading.Event)

    def __post_init__(self):
        names = [j.name for j in self.jobs]
        if len(set(names)) != len(names) or any(j.interval <= 0 for j in self.jobs):
            raise ValueError("job names must be unique and intervals positive")

    def stop(self, *_args) -> None:
        self.stopped.set()

    def _run_job(self, job: Job) -> Outcome:
        try:
            job.fn()
        except Exception as exc:  # isolation: nothing a job does may stop the others (KeyboardInterrupt still passes)
            code = failure_code(exc)
            job.failures += 1
            log.error("job %s failed: %s (streak %d)", job.name, code, job.failures)
            if job.failures == 1 and self.on_failure and not (isinstance(exc, JobFailure) and exc.alerted):
                try:
                    self.on_failure(job.name, code)
                except Exception as alert_exc:
                    log.error("alert for job %s failed: %s", job.name, failure_code(alert_exc))
            return Outcome(job.name, False, code)
        if job.failures:
            log.info("job %s recovered after %d failures", job.name, job.failures)
        job.failures = 0
        return Outcome(job.name, True, None)

    def run_once(self) -> list[Outcome]:
        """Every job, once, in order, whatever its interval (--once)."""
        return [self._run_job(j) for j in self.jobs]

    def tick(self) -> list[Outcome]:
        """Run the jobs that are due, in order, and schedule each one's next run."""
        outcomes = []
        for job in self.jobs:
            now = self.clock()
            if now < job.next_due:
                continue
            outcomes.append(self._run_job(job))
            spread = job.interval * JITTER * (2 * self.rng() - 1)
            job.next_due = self.clock() + job.interval + spread
        return outcomes

    def run_forever(self) -> None:
        while not self.stopped.is_set():
            self.tick()
            if self.stopped.is_set():
                break
            wait = max(0.0, min(j.next_due for j in self.jobs) - self.clock())
            self.sleep(wait)


# ---- the real jobs --------------------------------------------------------------------------------------------
def build_jobs(executor=None, anchor_store=None, channel=None) -> tuple[list[Job], Callable[[], None]]:
    """The five production jobs and a function that closes what they opened. The default executor is the
    SIMULATED restart server (in this process); a real integration replaces it in Phase 4."""
    from db.conn import conninfo_for, connect
    from nexus_api.approvals.service import ApprovalService
    from nexus_api.audit.anchor import DirectoryAnchorStore, run_anchor
    from nexus_api.audit.chain import AuditKeys
    from nexus_api.execution.executor import SimulatedRestartExecutor
    from nexus_api.execution.worker import ExecutionWorker, Reconciler
    from nexus_api.identity.mfa import MfaService
    from nexus_api.job_queue import JobQueue
    from nexus_api.tools.simulated_mcp import SimulatedMcpServer
    from ops.alerts import AlertChannel

    env = os.environ
    executor = executor or SimulatedRestartExecutor(SimulatedMcpServer(), timeout_seconds=5)
    channel = channel or AlertChannel.from_env()
    mfa = MfaService()
    approvals = ApprovalService(mfa)
    queue = JobQueue(conninfo_for("nexus_app", env["NEXUS_APP_PASSWORD"]),
                     conninfo_for("nexus_job_claim", env["NEXUS_JOB_CLAIM_PASSWORD"]))
    worker = ExecutionWorker(queue, approvals, executor, f"scheduler-{os.getpid()}", lease_seconds=60)
    reconciler = Reconciler(executor)

    def execution() -> None:
        for _ in range(MAX_EXECUTIONS_PER_TICK):  # until idle
            if worker.run_once() is None:
                return

    def anchor() -> None:
        with connect("nexus_auth", env["NEXUS_AUTH_PASSWORD"]) as conn:
            conn.autocommit = True
            result = run_anchor(conn, AuditKeys.from_env(), anchor_store or DirectoryAnchorStore.from_env(), channel)
        if not result.ok:
            raise JobFailure("ANCHOR_NOT_WRITTEN", alerted=True)  # run_anchor audited and alerted already

    jobs = [Job("execution", execution, 5), Job("reconciler", reconciler.run, 30),
            Job("mfa_resets", mfa.complete_due_mfa_resets, 60), Job("approvals", approvals.expire_pending, 60),
            Job("anchor", anchor, 3600)]
    return jobs, queue.close


def alert_on_failure(channel) -> Callable[[str, str], None]:
    from ops.alerts import Alert

    def send(name: str, code: str) -> None:
        channel.send(Alert("SEV3", f"scheduler job {name} failed", f"job={name} code={code}"))  # codes only
    return send


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run NEXUS periodic jobs.")
    parser.add_argument("--once", action="store_true", help="run every job once and exit (1 if any failed)")
    args = parser.parse_args(argv)
    from ops.logs import setup_logging
    setup_logging()  # JSON lines without secrets or personal data (LOG-01)
    from db.conn import load_env
    from ops.alerts import AlertChannel
    load_env()
    channel = AlertChannel.from_env()
    jobs, close = build_jobs(channel=channel)
    sched = Scheduler(jobs, on_failure=alert_on_failure(channel))
    sched.sleep = sched.stopped.wait  # wakes at once on a signal
    try:
        if args.once:
            return 0 if all(o.ok for o in sched.run_once()) else 1
        signal.signal(signal.SIGINT, sched.stop)
        signal.signal(signal.SIGTERM, sched.stop)
        log.info("scheduler started")
        sched.run_forever()
        log.info("scheduler stopped")
        return 0
    finally:
        close()


if __name__ == "__main__":
    sys.exit(main())
