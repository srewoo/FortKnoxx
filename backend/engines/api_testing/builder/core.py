"""What building and updating share: the plan, the ids it needs, the address, the refusals."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from engines.api_testing.builder.address import filled_address
from engines.api_testing.builder.catalog import Catalog
from engines.api_testing.builder.depends import Resolver
from engines.api_testing.builder.inputs import Gathered, gather
from engines.api_testing.builder.model import AttemptRecord, NotRun, NotRunReason
from engines.api_testing.builder.plan import Plan, plan_for
from engines.api_testing.builder.send import Accepted, Sender
from engines.api_testing.identities import IdentitySession


class FactoryCore:
    resolver: Resolver  # set by the factory, which knows how to create and delete

    def __init__(self, catalog: Catalog, sender: Sender, environment: str | None) -> None:
        self.catalog, self.sender, self.environment = catalog, sender, environment

    @property
    def records(self) -> list[AttemptRecord]:
        return self.sender.records

    @property
    def possibly_left(self) -> list[str]:
        """Addresses of creates that may have made something whose id is unknown."""
        return self.sender.possibly_left

    def _plan(self, method: str, url: str, current: Mapping[str, Any] | None = None) -> Plan | NotRun:
        plan = plan_for(self.catalog, self.environment, method, url, current)
        if isinstance(plan, NotRun):
            self.sender.note(Plan(method, url, plan.template, {}, [], None, plan.reason).shape, plan)
        return plan

    async def _gather(
        self, plan: Plan, who: IdentitySession, chain: tuple[str, ...] = (), **known: Any
    ) -> Gathered | NotRun:
        found = await gather(plan, who, self.resolver, chain or (plan.template.rstrip("/"),), **known)
        if isinstance(found, NotRun):
            self.sender.note(plan.shape, found)
        return found

    def _address(self, plan: Plan, gathered: Gathered) -> str | NotRun:
        url = filled_address(plan, gathered)
        if isinstance(url, NotRun):
            self.sender.note(plan.shape, url)
        return url

    def _explained(self, plan: Plan, result: Accepted | NotRun, gathered: Gathered) -> Accepted | NotRun:
        """ "No id for this field" becomes why there is none."""
        if isinstance(result, Accepted) or result.reason is not NotRunReason.UNRESOLVED_DEPENDENCY:
            return result
        why = next((gathered.blocked[f] for f in result.fields if f in gathered.blocked), result.reason)
        explained = result.model_copy(update={"reason": why})
        self.sender.note(plan.shape, explained)
        return explained

    async def _ready(
        self, plan: Plan, who: IdentitySession, current: Mapping[str, Any] | None, wanted: frozenset[str]
    ) -> tuple[str, Gathered] | NotRun:
        gathered = await self._gather(plan, who, current=current, wanted=wanted)
        if isinstance(gathered, NotRun):
            return gathered
        url = self._address(plan, gathered)
        return url if isinstance(url, NotRun) else (url, gathered)
