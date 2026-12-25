"""Changes made behind the interpreter's back: nested functions and aliases."""

from __future__ import annotations

from typing import Any

from .python_module import text, walk
from .python_names import (
    augmented_names,
    body_writes,
    comprehension_writes,
    nested_writes,
    returned_names,
)
from .values import CLEAN, NO_CONST, TAINTED, UNKNOWN, Val, join

_SINGLETONS = (CLEAN, UNKNOWN, TAINTED)


class SharedMixin:
    """Requires: env, pinned, _escape."""

    env: dict[str, Val]
    pinned: set[str]

    def _e_lambda(self, node: Any) -> Val:
        self._share_with_nested(node)
        return UNKNOWN

    def _e_list_comprehension(self, node: Any) -> Val:
        """Not evaluated, but what it may write is no longer provably clean."""
        direct, through_items = comprehension_writes(node)
        for name in direct | {n for n in through_items if self._holds_mutables(n)}:
            if name in self.env and self.env[name].const is NO_CONST:
                self.env[name] = self._doubted(self.env[name])
        return UNKNOWN

    _e_set_comprehension = _e_dictionary_comprehension = _e_list_comprehension
    _e_generator_expression = _e_list_comprehension

    def _share_with_loop(self, node: Any, iterable: Any, source: Val) -> None:
        """A loop variable is the element itself: writing through it changes the iterable."""
        written, handed = body_writes(node.child_by_field_name("body"))
        items = getattr(source.container, "items", None)
        mutable = items is None or any(item.container is not None for item in items)
        touched = written | (handed if mutable else set())
        if items is not None and mutable:
            touched |= augmented_names(node.child_by_field_name("body"))  # ``p += [x]`` grows in place
        left = node.child_by_field_name("left")
        if not touched & {text(n) for n in walk(left) if n.type == "identifier"}:
            return
        for name in {text(n) for n in walk(iterable) if n.type == "identifier"}:
            if name in self.env:
                self.env[name] = self._doubted(self.env[name])

    def _holds_mutables(self, name: str) -> bool:
        items = getattr(getattr(self.env.get(name), "container", None), "items", None)
        return items is None or any(item.container is not None for item in items)

    def _share_with_nested(self, node: Any) -> None:
        """A nested function may write these whenever it runs: never proven clean again."""
        written, handed = nested_writes(node)
        # A returned list or dict can be changed by whoever called for it.
        returned = returned_names(node)
        written |= {n for n in returned if n not in self.env or self.env[n].container is not None}
        # A string or number literal cannot be changed by a function it is handed to.
        written |= {n for n in handed if n not in self.env or self.env[n].const is NO_CONST}
        for name in written:
            self.pinned.add(name)
            if name in self.env:
                self.env[name] = self._doubted(self.env[name])

    def _doubted(self, val: Val) -> Val:
        """The same value, no longer provably clean; a list or dict keeps its aliases."""
        if val.container is None:
            return join(val, UNKNOWN)
        self._escape([val])
        return val

    def _replace(self, name: str, value: Val) -> None:
        """Store a change made in place: every alias of the object sees it."""
        old = self.env.get(name)
        if old is not None and old.const is NO_CONST and not any(old is s for s in _SINGLETONS):
            for alias in [k for k, v in self.env.items() if v is old]:
                self.env[alias] = value
        self.env[name] = value
