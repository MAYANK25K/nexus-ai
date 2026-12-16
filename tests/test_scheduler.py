"""The loop of the scheduler, with a fake clock and a fake sleep, so nothing here waits and no database is needed."""
import pytest

from nexus_api import scheduler as sch
from nexus_api.scheduler import Job, JobFailure, Scheduler


class FakeTime:
    def __init__(self):
        self.t = 1000.0
        self.slept = []

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.t += seconds


def make(jobs, ft=None, rng=lambda: 0.5, on_failure=None):
    ft = ft or FakeTime()
    return Scheduler(jobs, clock=ft.now, sleep=ft.sleep, rng=rng, on_failure=on_failure), ft


def recorder(log, name, boom=None):
    def fn():
        log.append(name)
        if boom:
            raise boom
    return Job(name, fn, 10)


def test_jobs_run_in_the_given_order():
    log = []
    s, _ = make([recorder(log, "a"), recorder(log, "b"), recorder(log, "c")])
    s.tick()
    assert log == ["a", "b", "c"]


def test_a_failing_job_does_not_stop_the_others_or_the_loop():
    log = []
    s, _ = make([recorder(log, "a"), recorder(log, "b", RuntimeError("secret customer data")), recorder(log, "c")])
    out = s.tick()
    assert log == ["a", "b", "c"]
    assert [(o.name, o.ok) for o in out] == [("a", True), ("b", False), ("c", True)]
    # and the next rounds still run everything
    s2, ft = make([recorder(log, "x", ValueError("boom")), recorder(log, "y")])
    log.clear()
    for _ in range(3):
        s2.tick()
        ft.t += 100
    assert log == ["x", "y"] * 3


def test_failure_code_is_the_class_only_never_the_message(caplog):
    s, _ = make([recorder([], "a", RuntimeError("password=hunter2 jane@example.com"))])
    with caplog.at_level("INFO", logger="nexus.scheduler"):
        out = s.tick()
    assert out[0].code == "JOB_ERROR_RUNTIMEERROR"
    assert "hunter2" not in caplog.text and "jane@example.com" not in caplog.text
    assert "Traceback" not in caplog.text


def test_alert_only_on_the_first_failure_of_a_streak_and_again_after_recovery():
    state = {"fail": True}
    alerts = []

    def flaky():
        if state["fail"]:
            raise OSError("down")
    s, ft = make([Job("j", flaky, 10)], on_failure=lambda n, c: alerts.append((n, c)))
    for _ in range(3):
        s.tick()
        ft.t += 20
    assert alerts == [("j", "JOB_ERROR_OSERROR")]
    state["fail"] = False
    s.tick()
    ft.t += 20
    state["fail"] = True
    s.tick()
    assert len(alerts) == 2


def test_a_job_that_already_alerted_is_not_alerted_twice():
    alerts = []

    def anchor():
        raise JobFailure("ANCHOR_NOT_WRITTEN", alerted=True)
    s, _ = make([Job("anchor", anchor, 10)], on_failure=lambda n, c: alerts.append(n))
    assert s.tick()[0].code == "ANCHOR_NOT_WRITTEN"
    assert alerts == []


def test_a_broken_alert_hook_does_not_stop_anything():
    log = []

    def bad(*_):
        raise RuntimeError("smtp down")
    s, _ = make([recorder(log, "a", RuntimeError("x")), recorder(log, "b")], on_failure=bad)
    s.tick()
    assert log == ["a", "b"]


def test_each_job_runs_on_its_own_interval():
    log = []
    fast, slow = Job("fast", lambda: log.append("f"), 10), Job("slow", lambda: log.append("s"), 100)
    s, ft = make([fast, slow])
    for _ in range(25):
        s.tick()
        ft.t += 10
    assert log.count("f") == 25 or log.count("f") >= 23
    assert log.count("s") == 3  # after 0, 100 and 200 seconds. rng is 0.5, which means no jitter


def test_not_due_means_not_run():
    log = []
    s, ft = make([recorder(log, "a")])
    s.tick()
    ft.t += 5  # interval is 10
    assert s.tick() == [] and log == ["a"]


def test_jitter_moves_the_next_run_within_ten_percent():
    j = Job("a", lambda: None, 100)
    low, ft = make([j], rng=lambda: 0.0)
    low.tick()
    assert j.next_due == pytest.approx(ft.t + 90)
    j2 = Job("a", lambda: None, 100)
    high, ft2 = make([j2], rng=lambda: 1.0)
    high.tick()
    assert j2.next_due == pytest.approx(ft2.t + 110)


def test_run_forever_sleeps_until_the_next_job_and_stops_on_signal():
    log = []
    s, ft = make([Job("a", lambda: log.append(ft.t), 30)])

    def sleep_then_stop(seconds):
        ft.sleep(seconds)
        if len(ft.slept) == 3:
            s.stop()
    s.sleep = sleep_then_stop
    s.run_forever()
    assert ft.slept == [30, 30, 30] and len(log) == 3  # stop is seen right after the third sleep


def test_ctrl_c_is_noticed_within_half_a_second(monkeypatch):
    """On Windows a signal only arrives between two waits, so no single wait may be long."""
    s, ft = make([])
    waits = []

    class Stopped:
        def wait(self, seconds):
            waits.append(seconds)
            ft.t += seconds
            return len(waits) == 3  # Ctrl+C during the third wait

    monkeypatch.setattr(sch.time, "monotonic", ft.now)
    sch.wait_or_stop(Stopped(), 3600)
    assert waits == [0.5, 0.5, 0.5]
    waits.clear()
    waits.extend([0] * 3)  # nobody stops it this time
    sch.wait_or_stop(Stopped(), 1.25)
    assert waits[3:] == [0.5, 0.5, 0.25]


def test_main_uses_the_wait_that_notices_ctrl_c(monkeypatch):
    waited = []
    monkeypatch.setattr(sch, "build_jobs", lambda **kw: ([Job("a", lambda: None, 10)], lambda: None))
    monkeypatch.setattr(sch.signal, "signal", lambda *a: None)

    def wait(stopped, seconds):
        waited.append(seconds)
        stopped.set()

    monkeypatch.setattr(sch, "wait_or_stop", wait)
    assert sch.main([]) == 0 and len(waited) == 1


def test_stop_during_a_job_finishes_that_job_and_ends_the_loop():
    log = []
    s, ft = make([])
    s.jobs = [Job("a", lambda: (log.append("a"), s.stop()), 10), Job("b", lambda: log.append("b"), 10)]
    s.run_forever()
    assert log == ["a", "b"] and ft.slept == []  # the round is finished, then it stops without sleeping


def test_once_runs_every_job_exactly_once_even_if_not_due_and_reports_failures():
    log = []
    jobs = [recorder(log, "a"), recorder(log, "b", RuntimeError("x")), recorder(log, "c")]
    jobs[0].next_due = 10 ** 9  # not due for a long time, --once does not care
    s, ft = make(jobs)
    out = s.run_once()
    assert log == ["a", "b", "c"] and [o.ok for o in out] == [True, False, True] and ft.slept == []


@pytest.mark.parametrize("fail,expected", [(False, 0), (True, 1)])
def test_main_once_exit_code(monkeypatch, fail, expected):
    log = []
    jobs = [recorder(log, "a"), recorder(log, "b", RuntimeError("x") if fail else None)]
    closed = []
    monkeypatch.setattr(sch, "build_jobs", lambda **kw: (jobs, lambda: closed.append(1)))
    monkeypatch.setattr(sch, "alert_on_failure", lambda ch: (lambda n, c: None))
    assert sch.main(["--once"]) == expected
    assert log == ["a", "b"] and closed == [1]


def test_duplicate_names_and_bad_intervals_are_refused():
    with pytest.raises(ValueError):
        Scheduler([Job("a", lambda: None, 1), Job("a", lambda: None, 1)])
    with pytest.raises(ValueError):
        Scheduler([Job("a", lambda: None, 0)])
