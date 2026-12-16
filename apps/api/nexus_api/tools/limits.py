"""Three brakes for tools: a time limit, a limit on calls per minute, and a circuit breaker.

The counters live in the memory of this process. Two API processes count separately, and a restart forgets everything.
The clock is passed in, so the tests can jump ahead instead of waiting.
"""
import threading
from dataclasses import dataclass

CLOSED, OPEN, HALF_OPEN = "CLOSED", "OPEN", "HALF_OPEN"
OK, ERROR, TIMEOUT = "OK", "ERROR", "TIMEOUT"


class RateLimiter:
    """At most `limit` calls in each window of `window` seconds. The count starts again with every window, so around the
    border twice as many can pass in a short time. Good enough to stop a loop."""

    def __init__(self, clock):
        self._clock = clock
        self._lock = threading.Lock()
        self._windows: dict = {}  # key -> [start of the window, calls so far]

    def allow(self, key, limit: int, window: float) -> bool:
        now = self._clock()
        with self._lock:
            slot = self._windows.get(key)
            if slot is None or now - slot[0] >= window:
                slot = self._windows[key] = [now, 0]
            if slot[1] >= limit:
                return False
            slot[1] += 1
            return True


@dataclass
class _Breaker:
    state: str = CLOSED
    failures: int = 0
    since: float = 0.0  # when it opened, or when the last trial call started


class CircuitBreaker:
    """Like a fuse. CLOSED lets calls through. After `threshold` failures in a row it is OPEN and refuses at once, so a
    broken tool is left alone. After `cooldown` seconds one trial call may pass (HALF_OPEN) and decides what comes next.

    The methods return the state changes, because the caller writes them to the audit log."""

    def __init__(self, clock):
        self._clock = clock
        self._lock = threading.Lock()
        self._items: dict = {}

    def state(self, key) -> str:
        with self._lock:
            return self._items.get(key, _Breaker()).state

    def before_call(self, key, cooldown: float) -> tuple[bool, list[str]]:
        """May this call go through, and which states changed."""
        with self._lock:
            b = self._items.setdefault(key, _Breaker())
            if b.state == CLOSED:
                return True, []
            if self._clock() - b.since >= cooldown:
                # Also from HALF_OPEN: if the program failed during the trial call, nobody ever told us how it ended, and
                # the tool would stay blocked until a restart.
                changes = [HALF_OPEN] if b.state == OPEN else []
                b.state, b.since = HALF_OPEN, self._clock()
                return True, changes
            return False, []  # still cooling down, or the trial call is on its way

    def success(self, key) -> list[str]:
        with self._lock:
            b = self._items.setdefault(key, _Breaker())
            was = b.state
            b.state, b.failures = CLOSED, 0
            return [CLOSED] if was != CLOSED else []

    def failure(self, key, threshold: int) -> list[str]:
        with self._lock:
            b = self._items.setdefault(key, _Breaker())
            b.failures += 1
            if b.state == HALF_OPEN or (b.state == CLOSED and b.failures >= threshold):
                b.state, b.since = OPEN, self._clock()
                return [OPEN]
            return []


def run_with_deadline(fn, seconds: float):
    """Wait at most `seconds` for fn(). Returns (OK, value), (ERROR, None) or (TIMEOUT, None).

    Python cannot stop a thread. A call that hangs goes on in the background after we gave up, so a real tool needs its
    own network timeout too. The rate limit and the breaker only slow down how fast such threads add up."""
    box: dict = {}
    done = threading.Event()

    def target():
        try:
            box["value"] = fn()
        except BaseException:  # also sys.exit() in a tool, otherwise there is neither a value nor an error
            box["error"] = True
        finally:
            done.set()

    threading.Thread(target=target, daemon=True, name="tool-handler").start()
    if not done.wait(seconds):
        return TIMEOUT, None
    if "error" in box:
        return ERROR, None
    return OK, box["value"]
