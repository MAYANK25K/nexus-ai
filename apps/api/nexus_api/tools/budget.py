"""Run budgets (TOOL-04, threat T19): a hard cap on how much one run may do, whatever a model or injected text asks.

A RunBudget is model-agnostic: it counts iterations (agent steps), tool calls and tokens, and raises BudgetExceeded with
a stable code the moment a cap would be passed. The caller (the workflow, later the real supervisor) charges it:
- charge_iteration() before every agent step,
- charge_tool_call() on every gateway call (the gateway does this itself when it is given the budget),
- charge_tokens(n) with the tokens a model call used or is about to use (real count, or an estimate such as
  estimate_tokens for the fake model).
Once exceeded the budget stays stopped: every later charge raises the same code, so a run cannot carry on after a stop.
Nothing here holds text: only integers and codes.
"""
import threading
from dataclasses import dataclass, field

BUDGET_ITERATIONS, BUDGET_TOOL_CALLS, BUDGET_TOKENS = "BUDGET_ITERATIONS", "BUDGET_TOOL_CALLS", "BUDGET_TOKENS"
BUDGET_CODES = frozenset({BUDGET_ITERATIONS, BUDGET_TOOL_CALLS, BUDGET_TOKENS})


class BudgetExceeded(Exception):
    """Carries a stable code only."""

    @property
    def code(self) -> str:
        return self.args[0]


def estimate_tokens(text: str) -> int:
    """A deterministic stand-in for a tokenizer: about one token per four characters, at least one."""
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
        """Carry on a run's budget across requests: start from what the run has already spent (stored with the run).
        Only a fresh budget may be restored; a run that already spent more than a cap stops at its next charge."""
        for value in (iterations, tool_calls, tokens):
            if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10_000_000:
                raise ValueError("budget restore invalid")
        with self._lock:
            if self.iterations or self.tool_calls or self.tokens or self.stopped:
                raise ValueError("budget already in use")
            self.iterations, self.tool_calls, self.tokens = iterations, tool_calls, tokens
        return self

    def snapshot(self) -> dict:
        """Integers only (safe for an audit payload)."""
        return {"iterations": self.iterations, "tool_calls": self.tool_calls, "tokens": self.tokens}
