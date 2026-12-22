"""The work budget of one scan. Every loop whose length the file chooses pays for it here, so a
crafted file runs out of steps instead of hanging the scan. Running out is never clean: evaluate()
reports that profile UNANALYZABLE and keeps what was found."""

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import TypeVar

T = TypeVar("T")

# shortcut: one step is roughly 1-3 microseconds of CPython, so this is tens of seconds at worst;
# a model that needs more can be scanned with --budget
DEFAULT_BUDGET = 10_000_000


# characters kept of a folded or reported name, note or error; longer than any seed
MAX_NAME = 1000


def elide(name: str) -> str:
    """A text of at most MAX_NAME characters: both ends of a longer one. classify_name
    (resolver.py) reads only the ends, so the class is the same."""
    if len(name) <= MAX_NAME:
        return name
    return f"{name[: MAX_NAME // 2 - 1]}\u2026{name[-MAX_NAME // 2 :]}"


class BudgetExceeded(Exception):
    pass


class Budget:
    def __init__(self, limit: int = DEFAULT_BUDGET, total: int | None = None) -> None:
        self.left = limit
        self.message = f"analysis budget exceeded ({total or limit:,} steps for the scan)"
        self.total = total or limit
        self.exceeded = False

    def spend(self, steps: int = 1) -> None:
        """Raises when it cannot pay, and then takes nothing: the work was not done, and what is
        left must still report what was found."""
        if steps > self.left:
            self.exceeded = True
            raise BudgetExceeded(self.message)
        self.left -= steps

    def take(self, items: Sequence[T], cost: int) -> Sequence[T]:
        """The leading items this budget pays for, at `cost` steps each."""
        n = min(len(items), max(self.left, 0) // cost)
        self.left -= n * cost
        self.exceeded |= n < len(items)
        return items[:n]

    @contextmanager
    def part(self, share: int, of: int) -> Iterator["Budget"]:
        """A child that may use share/of what is left; what it does not use comes back."""
        start = max(self.left, 0) * share // of
        child = Budget(start, self.total)
        try:
            yield child
        finally:
            self.left -= start - child.left
            self.exceeded |= child.exceeded
