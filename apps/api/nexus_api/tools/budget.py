"""How much one run may do: assistant steps, tool calls and tokens.

Without this, a confused model or a retry button could keep asking a model forever, and somebody pays for that. Charge
before the work, not after it. Once a limit is hit the budget stays stopped, so a caller that forgets to check cannot
carry on with another counter.
"""
import threading
from dataclasses import dataclass, field

BUDGET_ITERATIONS, BUDGET_TOOL_CALLS, BUDGET_TOKENS = "BUDGET_ITERATIONS", "BUDGET_TOOL_CALLS", "BUDGET_TOKENS"
BUDGET_CODES = frozenset({BUDGET_ITERATIONS, BUDGET_TOOL_CALLS, BUDGET_TOKENS})


class BudgetExceeded(Exception):
    """Carries only the code of the budget that ran out."""

    @property
    def code(self) -> str:
        return self.args[0]


def estimate_tokens(text: str) -> int:
    """A rough guess: one token for every four characters. Fine for English, too low for many other languages."""
    return max(1, (len(text) + 3) // 4)


@dataclass
class RunBudget:
    max_iterations: int = 10
    max_tool_calls: int = 10
    max_tokens: int = 20000
    iterations: int = field(default=0, init=False)
    tool_calls: int = field(default=0, init=False)
    tokens: int = field(default=0, init=False)
    stopped: str | None = field(default=None, init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False, compare=False)

    def __post_init__(self):
        for name in ("max_iterations", "max_tool_calls", "max_tokens"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10_000_000:
                raise ValueError("budget invalid: " + name)

    def _charge(self, counter: str, amount: int, maximum: int, code: str) -> None:
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0:
            raise ValueError("budget charge invalid")
        with self._lock:
            if self.stopped is not None:
                raise BudgetExceeded(self.stopped)
            if getattr(self, counter) + amount > maximum:
                self.stopped = code
                raise BudgetExceeded(code)
            setattr(self, counter, getattr(self, counter) + amount)

    def charge_iteration(self) -> None:
        self._charge("iterations", 1, self.max_iterations, BUDGET_ITERATIONS)

    def charge_tool_call(self) -> None:
        self._charge("tool_calls", 1, self.max_tool_calls, BUDGET_TOOL_CALLS)

    def charge_tokens(self, amount: int) -> None:
        self._charge("tokens", amount, self.max_tokens, BUDGET_TOKENS)

    def restore(self, iterations: int, tool_calls: int, tokens: int) -> "RunBudget":
        """Start from what this run spent in earlier requests. Only for a fresh budget."""
        for value in (iterations, tool_calls, tokens):
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10_000_000:
                raise ValueError("budget restore invalid")
        with self._lock:
            if self.iterations or self.tool_calls or self.tokens or self.stopped:
                raise ValueError("budget already in use")
            self.iterations, self.tool_calls, self.tokens = iterations, tool_calls, tokens
        return self

    def snapshot(self) -> dict:
        return {"iterations": self.iterations, "tool_calls": self.tool_calls, "tokens": self.tokens}
