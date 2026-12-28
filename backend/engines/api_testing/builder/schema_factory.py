"""The request factory that builds from shapes, within the rules of ``plan`` and ``safety``.

``establish_*`` sends the legitimate request and repairs it until it is accepted.
``create``, ``update`` and ``delete`` only build: a control or an attack is the
accepted request with the check's change.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from engines.api_testing.builder.catalog import Catalog
from engines.api_testing.builder.depends import Resolver
from engines.api_testing.builder.factory import GENERIC
from engines.api_testing.builder.inputs import Gathered
from engines.api_testing.builder.model import Change, NotRun, NotRunReason, PreparedRequest
from engines.api_testing.builder.mutation import marker_names
from engines.api_testing.builder.plan import Plan
from engines.api_testing.builder.recipe import Recipe
from engines.api_testing.builder.send import Accepted, Sender
from engines.api_testing.builder.update import UpdateFactory
from engines.api_testing.context import ContextEngine
from engines.api_testing.identities import IdentitySession


class SchemaFactory(UpdateFactory):
    def __init__(
        self,
        catalog: Catalog,
        sender: Sender,
        *,
        environment: str | None,
        context: ContextEngine | None = None,
    ) -> None:
        super().__init__(catalog, sender, environment)
        self.resolver = Resolver(catalog, context, self._create_parent, self.delete)

    async def cleanup(self) -> list[str]:
        """Removes the objects created to fill dependencies; returns those that stay."""
        return await self.resolver.cleanup()

    def marker_fields(self, collection: str, marker: str) -> tuple[str, ...] | NotRun:
        """Where a create can carry ``marker``. ``NotRun``: nothing is built for this collection."""
        plan = self._plan("POST", collection)
        if isinstance(plan, NotRun):
            return plan
        reason = plan.generic_only
        names = () if reason else marker_names(plan.shape, marker)
        if names:
            return names
        why = NotRun(method="POST", template=plan.template, reason=reason or NotRunReason.NO_MUTABLE_FIELD)
        self.sender.note(plan.shape, why)
        return why

    def _build(
        self, plan: Plan, who: IdentitySession, gathered: Gathered, overlay: Mapping[str, Any] | None = None
    ) -> PreparedRequest | None:
        """None: only the generic request is to be had."""
        role = who.identity.role
        if plan.generic_only:
            self.sender.note(plan.shape, NotRun(method=plan.method, template=plan.template,
                                                reason=plan.generic_only))  # fmt: skip
            return None
        if self.sender.uses_generic(role, plan.method, plan.template):
            return None
        recipe = self.sender.recipe(role, plan.method, plan.template) or Recipe(plan.shape)
        request = recipe.build(self.catalog.base_url, gathered.inputs, overlay)
        if isinstance(request, NotRun):
            self.sender.note(plan.shape, request)
            return None
        return request

    async def create(
        self, collection: str, who: IdentitySession, extra: Mapping[str, Any] | None = None
    ) -> PreparedRequest | NotRun:
        plan = self._plan("POST", collection)
        if isinstance(plan, NotRun):
            return plan
        gathered = await self._gather(plan, who)
        if isinstance(gathered, NotRun):
            return gathered
        url = self._address(plan, gathered)
        if isinstance(url, NotRun):
            return url
        return self._build(plan, who, gathered, extra) or await GENERIC.create(url, who, extra)

    async def update(
        self,
        method: str,
        item: str,
        who: IdentitySession,
        current: Mapping[str, Any] | None,
        change: Change,
    ) -> PreparedRequest | NotRun:
        """Whatever the caller's role, an established item gets the owner's accepted request."""
        plan = self._plan(method, item, current)
        if isinstance(plan, NotRun):
            return plan
        if done := self._accepted.get((method, item)):
            return done.replay(self.catalog.base_url, change.values)
        gathered = await self._gather(plan, who, current=current, wanted=frozenset(change.values))
        if isinstance(gathered, NotRun):
            return gathered
        url = self._address(plan, gathered)
        if isinstance(url, NotRun):
            return url
        built = self._build(plan, who, gathered, change.values)
        return built or await GENERIC.update(method, url, who, current, change)

    async def delete(self, item: str, who: IdentitySession) -> PreparedRequest | NotRun:
        plan = self._plan("DELETE", item)
        if isinstance(plan, NotRun):
            return plan
        gathered = await self._gather(plan, who)
        if isinstance(gathered, NotRun):
            return gathered
        url = self._address(plan, gathered)
        if isinstance(url, NotRun):
            return url
        return self._build(plan, who, gathered) or await GENERIC.delete(url, who)

    async def establish_create(
        self,
        collection: str,
        who: IdentitySession,
        extra: Mapping[str, Any] | None = None,
        *,
        chain: tuple[str, ...] = (),
        generic: Mapping[str, Any] | None = None,
    ) -> Accepted | NotRun:
        """``generic``: the body the check would have sent without a builder, tried last."""
        plan = self._plan("POST", collection)
        if isinstance(plan, NotRun):
            return plan
        gathered = await self._gather(plan, who, chain)
        if isinstance(gathered, NotRun):
            return gathered
        url = self._address(plan, gathered)
        if isinstance(url, NotRun):
            return url
        last = await GENERIC.create(url, who, extra)
        if generic is not None:
            last = last.model_copy(update={"json_body": dict(generic)})
        result = await self.sender.establish(
            plan.shape, who, gathered.inputs, fallbacks=plan.fallbacks, generic=last, overlay=extra
        )
        return self._explained(plan, result, gathered)

    async def _create_parent(
        self, url: str, who: IdentitySession, chain: tuple[str, ...]
    ) -> Accepted | NotRun:
        return await self.establish_create(url, who, chain=chain)
