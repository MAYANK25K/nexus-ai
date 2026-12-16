"""The clock of NEXUS: runs the small jobs that nobody clicks on, like "run what was approved" or "close requests that
nobody answered". The list with the intervals is in build_jobs().

    python -m nexus_api.scheduler          runs until you press Ctrl+C
    python -m nexus_api.scheduler --once   runs each job one time, handy for a quick check

For the demo you do not need to start this. The website already runs the same jobs in the background, and it has to: the
simulated services live in its memory, and a second process would restart its own private copy."""
import argparse
import logging
import os
import random
import signal
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable, Optional

log = logging.getLogger("nexus.scheduler")

JITTER = 0.1  # each wait is up to 10 percent shorter or longer, so that two copies drift apart
STOP_CHECK_SECONDS = 0.5
MAX_EXECUTIONS_PER_TICK = 100  # then the other jobs get their turn


class JobFailure(Exception):
    """A job ran but could not do its work. alerted=True means it already told somebody, so we do not alert again."""

    def __init__(self, code: str, alerted: bool = False):
        super().__init__(code)
        self.code, self.alerted = code, alerted


@dataclass
class Job:
    name: str
    fn: Callable[[], object]
    interval: float
    next_due: float = 0.0
    failures: int = 0  # in a row


@dataclass(frozen=True)
class Outcome:
    name: str
    ok: bool
    code: Optional[str]


def wait_or_stop(stopped: threading.Event, seconds: float) -> None:
    """Sleep, but notice Ctrl+C. Windows delivers it only when a wait ends, so one long wait would keep the window frozen
    for seconds. Many short waits do not."""
    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0 and not stopped.wait(min(left, STOP_CHECK_SECONDS)):
        pass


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
    on_failure: Optional[Callable[[str, str], None]] = None  # gets (job name, code)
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
        except Exception as exc:
            # One broken job must not stop the others. We log only the type of the error, because its text could
            # contain customer data. The alert goes out on the first failure, not again every few seconds.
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
        """Every job one time, due or not."""
        return [self._run_job(j) for j in self.jobs]

    def tick(self) -> list[Outcome]:
        """Run the jobs whose time has come."""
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


def build_jobs(executor=None, anchor_store=None, channel=None) -> tuple[list[Job], Callable[[], None]]:
    """The real jobs with their intervals in seconds, and a function that closes the database connections.

    The imports are in here so that the tests of the loop above need no database settings."""
    from db.conn import conninfo_for, connect
    from nexus_api.approvals.service import ApprovalService
    from nexus_api.audit.anchor import DirectoryAnchorStore, run_anchor
    from nexus_api.audit.chain import AuditKeys
    from nexus_api.execution.executor import SimulatedRestartExecutor
    from nexus_api.execution.worker import ExecutionWorker, Reconciler
    from nexus_api.identity.mfa import MfaService
    from nexus_api.job_queue import JobQueue
    from nexus_api.tools.simulated_mcp import SimulatedMcpServer
    from ops.alerts import AlertChannel, dead_job_alert

    env = os.environ
    executor = executor or SimulatedRestartExecutor(SimulatedMcpServer(), timeout_seconds=5)
    channel = channel or AlertChannel.from_env()
    mfa = MfaService()
    approvals = ApprovalService(mfa)
    queue = JobQueue(conninfo_for("nexus_app", env["NEXUS_APP_PASSWORD"]),
                     conninfo_for("nexus_job_claim", env["NEXUS_JOB_CLAIM_PASSWORD"]),
                     on_dead=dead_job_alert(channel))
    # The process id is not enough: in containers every copy can be process 1. With equal names one copy could close a
    # job that the other one is holding.
    name = f"scheduler-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    worker = ExecutionWorker(queue, approvals, executor, name, lease_seconds=60)
    reconciler = Reconciler(executor)

    def execution() -> None:
        for _ in range(MAX_EXECUTIONS_PER_TICK):
            if worker.run_once() is None:
                return

    def anchor() -> None:
        with connect("nexus_auth", env["NEXUS_AUTH_PASSWORD"]) as conn:
            conn.autocommit = True
            result = run_anchor(conn, AuditKeys.from_env(), anchor_store or DirectoryAnchorStore.from_env(), channel)
        if not result.ok:
            raise JobFailure("ANCHOR_NOT_WRITTEN", alerted=True)  # run_anchor sent its own alert

    jobs = [Job("execution", execution, 5), Job("reconciler", reconciler.run, 30),
            Job("mfa_resets", mfa.complete_due_mfa_resets, 60), Job("approvals", approvals.expire_pending, 60),
            Job("anchor", anchor, 3600)]
    return jobs, queue.close


def alert_on_failure(channel) -> Callable[[str, str], None]:
    from ops.alerts import Alert

    def send(name: str, code: str) -> None:
        channel.send(Alert("SEV3", f"scheduler job {name} failed", f"job={name} code={code}"))
    return send


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run NEXUS periodic jobs.")
    parser.add_argument("--once", action="store_true", help="run every job once and exit (1 if any failed)")
    args = parser.parse_args(argv)
    from ops.logs import setup_logging
    setup_logging()
    from db.conn import load_env
    from ops.alerts import AlertChannel
    load_env()
    channel = AlertChannel.from_env()
    jobs, close = build_jobs(channel=channel)
    sched = Scheduler(jobs, on_failure=alert_on_failure(channel))
    sched.sleep = lambda seconds: wait_or_stop(sched.stopped, seconds)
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
