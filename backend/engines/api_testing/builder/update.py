"""Updates: find one that the owner sees persist, and change the same fields again for an attack."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from dataclasses import replace
from typing import Any

import httpx

from engines.api_testing.builder.catalog import Catalog
from engines.api_testing.builder.core import FactoryCore
from engines.api_testing.builder.factory import GENERIC
from engines.api_testing.builder.model import (
    Change,
    NotRun,
    NotRunReason,
    OperationShape,
    PreparedRequest,
    Source,
)
from engines.api_testing.builder.mutation import select_change
from engines.api_testing.builder.plan import Plan
from engines.api_testing.builder.send import Accepted, Confirm, Sender
from engines.api_testing.identities import IdentitySession

_MAX_FIELDS_TRIED = 3

# ``(the change sent, the answer)``: did the owner's read-back show it?
Persisted = Callable[[Change, httpx.Response], Awaitable[bool]]


def _confirming(persisted: Persisted, change: Change) -> Confirm:
    async def confirm(_request: PreparedRequest, response: httpx.Response) -> bool:
        return await persisted(change, response)

    return confirm


class UpdateFactory(FactoryCore):
    def __init__(self, catalog: Catalog, sender: Sender, environment: str | None) -> None:
        super().__init__(catalog, sender, environment)
        self._accepted: dict[tuple[str, str], Accepted] = {}  # by method and item address
        # The last one by method and template: which fields persist is a matter of the route.
        self._persisted: dict[tuple[str, str], Accepted] = {}

    def change_for(self, method: str, item: str, current: Mapping[str, Any] | None) -> Change | NotRun:
        """New values for the fields that were seen to persist. ``current``: the object as just read.

        Never re-chosen from what built the accepted request: a generic or a lower-trusted body
        can be accepted for a change the described shape names, and changing any other field
        would show a vulnerable target as one that refused.
        """
        plan = self._plan(method, item, current)
        if isinstance(plan, NotRun):
            return plan
        done = self._accepted.get((method, item)) or self._persisted.get((method, plan.template))
        if done is None or done.change is None:
            change = self._select(plan, method, item, current)
        elif done.changed_from is None:
            change = GENERIC.change_for(method, item, current)
        else:
            change = select_change(done.changed_from, current, only=done.change.values)
        if isinstance(change, NotRun):
            self.sender.note(plan.shape, change)
        return change

    def _from_shape(self, plan: Plan) -> OperationShape | None:
        """The shape a change is chosen from; None: the generic change."""
        return None if plan.generic_only or not plan.shape.body else plan.shape

    def _select(
        self, plan: Plan, method: str, item: str, current: Mapping[str, Any] | None,
        skip: frozenset[str] = frozenset(),
    ) -> Change | NotRun:  # fmt: skip
        source = self._from_shape(plan)
        if source is None:
            return GENERIC.change_for(method, item, current)
        return select_change(source, current, skip)

    async def establish_update(
        self,
        method: str,
        item: str,
        who: IdentitySession,
        current: Mapping[str, Any] | None,
        persisted: Persisted,
    ) -> Accepted | NotRun:
        """The owner's update, accepted and visible on read-back.

        Another field when one did not stick, and the generic body when none of the shape's does.
        """
        plan = self._plan(method, item, current)
        if isinstance(plan, NotRun):
            return plan
        self._accepted.pop((method, item), None)
        skip: frozenset[str] = frozenset()
        failed: NotRun | None = None
        for _ in range(1 if plan.generic_only else _MAX_FIELDS_TRIED):
            change = self._select(plan, method, item, current, skip)
            if isinstance(change, NotRun):
                failed = failed or change
                break
            result = await self._write(plan, who, current, change, persisted)
            if isinstance(result, Accepted):
                return self._remember(plan, item, result, change, self._from_shape(plan))
            failed = result
            if failed.reason is not NotRunReason.NOT_PERSISTED:
                return failed
            skip |= frozenset(change.values)
        assert failed is not None  # the loop runs at least once
        if not plan.generic_only and failed.source is not Source.GENERIC:
            change = GENERIC.change_for(method, item, current)
            result = await self._write_generic(plan, who, current, change, persisted)
            if isinstance(result, Accepted):
                return self._remember(plan, item, result, change, None)
        self.sender.note(plan.shape, failed)
        return failed

    def _remember(
        self, plan: Plan, item: str, result: Accepted, change: Change, source: OperationShape | None
    ) -> Accepted:
        done = replace(result, change=change, changed_from=source)
        self._accepted[(plan.method, item)] = self._persisted[(plan.method, plan.template)] = done
        return done

    async def _write(
        self, plan: Plan, who: IdentitySession, current: Mapping[str, Any] | None,
        change: Change, persisted: Persisted,
    ) -> Accepted | NotRun:  # fmt: skip
        ready = await self._ready(plan, who, current, frozenset(change.values))
        if isinstance(ready, NotRun):
            return ready
        url, gathered = ready
        result = await self.sender.establish(
            plan.shape, who, gathered.inputs, fallbacks=plan.fallbacks,
            confirm=_confirming(persisted, change),
            generic=await GENERIC.update(plan.method, url, who, current, change), overlay=change.values,
        )  # fmt: skip
        return self._explained(plan, result, gathered)

    async def _write_generic(
        self, plan: Plan, who: IdentitySession, current: Mapping[str, Any] | None,
        change: Change, persisted: Persisted,
    ) -> Accepted | NotRun:  # fmt: skip
        ready = await self._ready(plan, who, current, frozenset())
        if isinstance(ready, NotRun):
            return ready
        request = await GENERIC.update(plan.method, ready[0], who, current, change)
        return await self.sender.establish_generic(plan.shape, who, request, _confirming(persisted, change))
