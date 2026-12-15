"""Tool limits (TOOL-02, threat T17): timeout, rate limit and circuit breaker. Pure logic, no database.

All state is IN PROCESS memory, per (tenant, tool) key: one tenant's failures or traffic can never open the breaker or
use the rate limit of another tenant. With several API processes each keeps its own counters (so the real limit is the
setting times the number of processes), and a restart forgets them. A shared store is a later step.

Time comes from an injected clock (monotonic seconds) so tests never sleep. The only real waiting is the handler
deadline in run_with_deadline.
"""
import threading
from dataclasses import dataclass

CLOSED, OPEN, HALF_OPEN = "CLOSED", "OPEN", "HALF_OPEN"
OK, ERROR, TIMEOUT = "OK", "ERROR", "TIMEOUT"


class RateLimiter:
    """Fixed window: at most `limit` calls per key in each window of `window` seconds."""

    def __init__(self, clock):
        self._clock = clock
        self._lock = threading.Lock()
        self._windows: dict = {}  # key -> [window_start, count]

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
    opened_at: float = 0.0
    probing: bool = False


class CircuitBreaker:
    """CLOSED -> OPEN after `threshold` consecutive failures. OPEN rejects fast until `cooldown` has passed, then the
    next call becomes the single HALF_OPEN probe (other calls are still rejected while it runs). A good probe closes
    the breaker, a bad one opens it again for a new cool-down. Every method returns the state changes it made, so the
    caller can audit them."""

    def __init__(self, clock):
        self._clock = clock
        self._lock = threading.Lock()
        self._items: dict = {}

    def state(self, key) -> str:
        with self._lock:
            return self._items.get(key, _Breaker()).state

    def before_call(self, key, cooldown: float) -> tuple[bool, list[str]]:
        """(allowed, state changes)."""
        with self._lock:
            b = self._items.setdefault(key, _Breaker())
            if b.state == CLOSED:
                return True, []
            if b.state == OPEN and self._clock() - b.opened_at >= cooldown:
                b.state, b.probing = HALF_OPEN, True
                return True, [HALF_OPEN]
            return False, []  # OPEN in cool-down, or a probe is already running

    def success(self, key) -> list[str]:
        with self._lock:
            b = self._items.setdefault(key, _Breaker())
            was = b.state
            b.state, b.failures, b.probing = CLOSED, 0, False
            return [CLOSED] if was != CLOSED else []

    def failure(self, key, threshold: int) -> list[str]:
        with self._lock:
            b = self._items.setdefault(key, _Breaker())
            b.failures += 1
            b.probing = False
            if b.state == HALF_OPEN or (b.state == CLOSED and b.failures >= threshold):
                b.state, b.opened_at = OPEN, self._clock()
                return [OPEN]
            return []


def run_with_deadline(fn, seconds: float):
    """Run fn() with a deadline. Returns (OK, value), (ERROR, None) or (TIMEOUT, None); the exception is not kept.

    The call runs in a daemon thread. Python cannot kill a thread, so a timed-out handler may keep running in the
    background until it returns on its own: the circuit breaker is what bounds how many such threads pile up."""
    box: dict = {}
    done = threading.Event()

    def target():
        try:
            box["value"] = fn()
        except Exception:
            box["error"] = True
        finally:
            done.set()

    threading.Thread(target=target, daemon=True, name="tool-handler").start()
    if not done.wait(seconds):
        return TIMEOUT, None
    if "error" in box:
        return ERROR, None
    return OK, box["value"]
