"""Turn, token and cost budget for one tool loop, and the ledger that enforces it.

WHY: a loop that can call a model again whenever it likes has no natural end
and no natural price. Every loop therefore runs against a ``Budget`` with three
hard caps (turns, tokens, USD) and a wrap-up reserve: near the end the tools
are withdrawn and the model gets its remaining turns to report what it has,
instead of being cut off mid-thought with nothing written down.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..model_registry import get_pricing

_WRAP_UP_FRACTION = 0.9


@dataclass(frozen=True)
class Budget:
    max_turns: int = 30
    max_tokens: int = 400_000  # input + output, summed over the loop
    max_cost_usd: float = 2.0
    wrap_up_turns: int = 1  # final turns run without tools
    max_output_tokens: int = 4096  # per reply

    def __post_init__(self) -> None:
        if self.max_turns < 1 or self.max_tokens < 1 or self.max_cost_usd <= 0:
            raise ValueError("a budget needs at least one turn, one token and a positive cost cap")
        if not 0 <= self.wrap_up_turns < self.max_turns:
            raise ValueError("wrap_up_turns must be smaller than max_turns")


@dataclass(frozen=True)
class TurnUsage:
    model: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    priced: bool


@dataclass
class Ledger:
    budget: Budget
    turns: list[TurnUsage] = field(default_factory=list)

    def record(self, model: str, input_tokens: int, output_tokens: int) -> TurnUsage:
        in_price, out_price = get_pricing(model)
        usage = TurnUsage(
            model=model,
            input_tokens=max(0, input_tokens),
            output_tokens=max(0, output_tokens),
            cost_usd=(input_tokens * in_price + output_tokens * out_price) / 1000.0,
            priced=bool(in_price or out_price),
        )
        self.turns.append(usage)
        return usage

    @property
    def tokens(self) -> int:
        return sum(t.input_tokens + t.output_tokens for t in self.turns)

    @property
    def cost_usd(self) -> float:
        return sum(t.cost_usd for t in self.turns)

    def exhausted(self) -> str:
        """Which hard cap is spent, or ``""`` while there is budget left."""
        if len(self.turns) >= self.budget.max_turns:
            return "turns"
        if self.tokens >= self.budget.max_tokens:
            return "tokens"
        if self.cost_usd >= self.budget.max_cost_usd:
            return "cost"
        return ""

    def wrapping_up(self) -> bool:
        """True once the next reply should be a report, not more tool calls."""
        b = self.budget
        return (
            b.max_turns - len(self.turns) <= b.wrap_up_turns
            or self.tokens >= b.max_tokens * _WRAP_UP_FRACTION
            or self.cost_usd >= b.max_cost_usd * _WRAP_UP_FRACTION
        )

    def as_dict(self) -> dict[str, Any]:
        """The record stored with a run: what was spent against what was allowed."""
        return {
            "turns": len(self.turns),
            "input_tokens": sum(t.input_tokens for t in self.turns),
            "output_tokens": sum(t.output_tokens for t in self.turns),
            "cost_usd": round(self.cost_usd, 6),
            # An unpriced model spends tokens the cost cap cannot see.
            "unpriced_turns": sum(1 for t in self.turns if not t.priced),
            "models": sorted({t.model for t in self.turns}),
            "budget": {
                "max_turns": self.budget.max_turns,
                "max_tokens": self.budget.max_tokens,
                "max_cost_usd": self.budget.max_cost_usd,
            },
        }
