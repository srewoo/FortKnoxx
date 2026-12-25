"""Send the legitimate request: at most three attempts, repaired from what the application says.

Only legitimate requests go through here. A control or an attack replays the
accepted one with the check's change, so that nothing the target says can
shape an attack.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import quote

import httpx

from engines.api_testing.builder.classify import Outcome, classify, created_id, redirected_to
from engines.api_testing.builder.generate import Inputs
from engines.api_testing.builder.model import (
    AttemptRecord,
    Change,
    NotRun,
    NotRunReason,
    OperationShape,
    PreparedRequest,
    Source,
    ValueSource,
)
from engines.api_testing.builder.recipe import Draft, Recipe
from engines.api_testing.builder.reject import named_fields, summary
from engines.api_testing.builder.repair import repair
from engines.api_testing.builder.wire import send_prepared, sent_values
from engines.api_testing.evidence import Step
from engines.api_testing.identities import IdentitySession

MAX_ATTEMPTS = 3
MAX_BUILD_REQUESTS = 300
_REASONS = {
    Outcome.NOT_AUTHORISED: NotRunReason.NOT_AUTHORISED,
    Outcome.DEPENDENCY: NotRunReason.UNRESOLVED_DEPENDENCY,
    Outcome.BUDGET: NotRunReason.BUDGET,
    Outcome.SERVER_ERROR: NotRunReason.SERVER_ERROR,
    Outcome.NO_RESPONSE: NotRunReason.NO_RESPONSE,
    Outcome.REDIRECTED: NotRunReason.REDIRECTED,
}
# After these, another body would be refused just the same, or must not be sent at all.
_FINAL = frozenset(
    {Outcome.NOT_AUTHORISED, Outcome.DEPENDENCY, Outcome.BUDGET, Outcome.NO_RESPONSE, Outcome.REDIRECTED}
)

Confirm = Callable[[PreparedRequest, httpx.Response], Awaitable[bool]]


@dataclass
class Budget:
    """Extra requests one scan may spend on finding bodies that are accepted."""

    left: int = MAX_BUILD_REQUESTS

    def take(self) -> bool:
        if self.left <= 0:
            return False
        self.left -= 1
        return True


@dataclass(frozen=True)
class Accepted:
    request: PreparedRequest  # the frozen legitimate request
    status: int
    response: httpx.Response
    created_id: str | None
    attempts: int
    step: Step
    change: Change | None = None  # what an accepted update wrote
    draft: Draft | None = None  # None: the generic body
    changed_from: OperationShape | None = None  # where ``change`` was chosen; None: generic

    def replay(self, base_url: str, values: Mapping[str, Any]) -> PreparedRequest | NotRun:
        """The accepted request with other values: same fields, content type and address."""
        if self.draft is not None:
            return self.draft.changed(values).prepare(base_url)
        sources = self.request.value_sources | dict.fromkeys(values, ValueSource.CHECK)
        body = {**self.request.json_body, **values}
        return self.request.model_copy(update={"json_body": body, "value_sources": sources})


@dataclass
class _Trial:
    """One ``establish`` call in progress."""

    who: IdentitySession
    inputs: Inputs
    overlay: Mapping[str, Any]
    queue: list[Recipe]
    attempts: int = 0
    failure: NotRun | None = None
    final: bool = False
    retried: set[Outcome] = field(default_factory=set)


def _known_fields(recipe: Recipe, request: PreparedRequest) -> set[str]:
    """Names from the shape or the check. Never one an answer put forward: it could name data."""
    roots = {path.split(".")[0] for path in recipe.added}
    sent = {name.split(":")[-1] for name in request.value_sources}
    return recipe.declared() | {name for name in sent if name.split(".")[0] not in roots}


class Sender:
    def __init__(
        self,
        base_url: str,
        budget: Budget | None = None,
        natural_keys: Mapping[str, tuple[str, ...]] | None = None,
    ) -> None:
        self.base_url, self.budget = base_url.rstrip("/"), budget or Budget()
        self.natural_keys = dict(natural_keys or {})  # collection template to item-route names
        self.records: list[AttemptRecord] = []
        self.possibly_left: list[str] = []  # creates that may have made something with no known id
        self._worked: dict[tuple[str, str, str], Recipe | None] = {}  # None: the generic body

    def recipe(self, role: str, method: str, template: str) -> Recipe | None:
        """What was accepted before for this role and operation."""
        return self._worked.get((role, method, template))

    async def establish(
        self,
        shape: OperationShape,
        who: IdentitySession,
        inputs: Inputs | None = None,
        *,
        fallbacks: Sequence[OperationShape] = (),
        generic: PreparedRequest | None = None,
        confirm: Confirm | None = None,
        overlay: Mapping[str, Any] | None = None,
    ) -> Accepted | NotRun:
        """``fallbacks``: shapes of less trusted sources. ``confirm``: did an update persist."""
        key = (who.identity.role, shape.method, shape.template)
        queue = [Recipe(shape), *(Recipe(s) for s in fallbacks)]
        if key in self._worked:
            known = self._worked[key]
            queue = [known] if known else []
        trial = _Trial(who, inputs or Inputs(), overlay or {}, queue)
        result = await self._attempts(trial, shape, key, confirm)
        if result is None and generic is not None and not trial.final:
            result = await self._generic(trial, shape, key, generic, confirm)
        if result is None:
            result = trial.failure or NotRun(
                method=shape.method, template=shape.template, reason=NotRunReason.NO_SHAPE
            )
        self.note(shape, result)
        return result

    async def establish_generic(
        self, shape: OperationShape, who: IdentitySession, request: PreparedRequest, confirm: Confirm
    ) -> Accepted | NotRun:
        """Only the generic body, after the shapes had nothing that worked. The caller notes a failure."""
        trial = _Trial(who, Inputs(), {}, [])
        key = (who.identity.role, shape.method, shape.template)
        result = await self._generic(trial, shape, key, request, confirm)
        if result is None:
            assert trial.failure is not None  # set by every refusal
            return trial.failure
        if isinstance(result, Accepted):
            self.note(shape, result)
        return result

    def uses_generic(self, role: str, method: str, template: str) -> bool:
        """Whether only the generic body was accepted for this role and operation."""
        key = (role, method, template)
        return key in self._worked and self._worked[key] is None

    def note(self, shape: OperationShape, result: Accepted | NotRun) -> None:
        if isinstance(result, Accepted):
            done = AttemptRecord(
                method=shape.method, template=shape.template, status_kind="built",
                http_status=result.status, source=result.request.shape_source, attempts=result.attempts,
            )  # fmt: skip
        else:
            done = AttemptRecord(
                method=shape.method, template=shape.template, status_kind="not_run", reason=result.reason,
                http_status=result.status, message=result.message, fields=result.fields,
                source=result.source, attempts=result.attempts,
            )  # fmt: skip
        self.records.append(done)

    async def _attempts(
        self, trial: _Trial, shape: OperationShape, key: tuple[str, str, str], confirm: Confirm | None
    ) -> Accepted | NotRun | None:
        """None: no shape was accepted; ``trial.failure`` says why."""
        while trial.queue and trial.attempts < MAX_ATTEMPTS:
            recipe = trial.queue[0]
            draft = recipe.draft(trial.inputs, trial.overlay)
            request = draft.prepare(self.base_url) if isinstance(draft, Draft) else draft
            if isinstance(request, NotRun):
                trial.failure = trial.failure or request
                trial.queue.pop(0)
                continue
            if not self.budget.take():
                trial.failure = self._failed(shape, trial, NotRunReason.BUDGET, recipe.shape.source)
                return None
            trial.attempts += 1
            resp, step = await send_prepared(trial.who, request)
            outcome = classify(resp, shape.template)
            self._note_left(shape, request, resp, outcome)
            if outcome is Outcome.ACCEPTED:
                result = await self._accepted(trial, shape, request, resp, step, confirm)
                if not isinstance(result, Accepted):
                    return result
                self._worked[key] = recipe  # only once it is known to work
                return replace(result, draft=draft if isinstance(draft, Draft) else None)
            self._reject(trial, shape, recipe, request, resp, outcome)
        return None

    async def _generic(
        self, trial: _Trial, shape: OperationShape, key: tuple[str, str, str],
        request: PreparedRequest, confirm: Confirm | None,
    ) -> Accepted | NotRun | None:  # fmt: skip
        """What the check sent before there was a builder: never counted against the budget."""
        trial.attempts += 1
        resp, step = await send_prepared(trial.who, request)
        outcome = classify(resp, shape.template)
        self._note_left(shape, request, resp, outcome)
        if outcome is Outcome.ACCEPTED:
            result = await self._accepted(trial, shape, request, resp, step, confirm)
            if isinstance(result, Accepted):
                self._worked[key] = None
            return result
        if trial.failure is None:
            trial.failure = self._failed(
                shape, trial, _REASONS.get(outcome, NotRunReason.REJECTED_BY_VALIDATION), Source.GENERIC, resp
            )
        else:
            trial.failure = trial.failure.model_copy(update={"attempts": trial.attempts})
        return None

    async def _accepted(
        self, trial: _Trial, shape: OperationShape, request: PreparedRequest,
        resp: httpx.Response, step: Step, confirm: Confirm | None,
    ) -> Accepted | NotRun:  # fmt: skip
        if confirm and not await confirm(request, resp):
            return self._failed(shape, trial, NotRunReason.NOT_PERSISTED, request.shape_source, resp)
        rid = None
        if request.method == "POST":
            keys = self.natural_keys.get(shape.template.rstrip("/"), ())
            rid = created_id(resp, request.url.split("?")[0], keys)
            if rid is None and not shape.template.rstrip("/").endswith("}"):
                self.possibly_left.append(request.url)
        return Accepted(request, resp.status_code, resp, rid, trial.attempts, step)

    def _note_left(
        self, shape: OperationShape, request: PreparedRequest, resp: httpx.Response | None, outcome: Outcome
    ) -> None:
        if request.method != "POST" or shape.template.rstrip("/").endswith("}"):
            return
        if outcome in (Outcome.SERVER_ERROR, Outcome.NO_RESPONSE):
            self.possibly_left.append(request.url)
        elif outcome is Outcome.REDIRECTED and resp is not None:
            # Named, never deleted: a redirect can just as well point at a record that was there before.
            collection = request.url.split("?")[0]
            member = redirected_to(resp, collection)
            self.possibly_left.append(f"{collection}/{quote(member, safe='')}" if member else request.url)

    def _failed(
        self, shape: OperationShape, trial: _Trial, reason: NotRunReason, source: Source,
        resp: httpx.Response | None = None, message: str = "", fields: Sequence[str] = (),
    ) -> NotRun:  # fmt: skip
        return NotRun(
            method=shape.method, template=shape.template, reason=reason, source=source,
            status=resp.status_code if resp is not None else None, message=message,
            fields=list(fields), attempts=trial.attempts,
        )  # fmt: skip

    def _reject(
        self, trial: _Trial, shape: OperationShape, recipe: Recipe, request: PreparedRequest,
        resp: httpx.Response | None, outcome: Outcome,
    ) -> None:  # fmt: skip
        """Record why, and put what to try next at the head of the queue."""
        text = resp.text if resp is not None else ""
        known = _known_fields(recipe, request)
        named = named_fields(text, known) if outcome is Outcome.REJECTED else []
        trial.failure = self._failed(
            shape, trial, _REASONS.get(outcome, NotRunReason.REJECTED_BY_VALIDATION), recipe.shape.source,
            resp, summary(text, sent_values(request, trial.inputs, trial.overlay), known), named,
        )  # fmt: skip
        trial.final = outcome in _FINAL
        if trial.final:
            trial.queue.clear()
            return
        repaired = repair(trial.retried, recipe, request, named, outcome)
        if repaired:
            trial.queue[0] = repaired
        elif outcome in (Outcome.REJECTED, Outcome.UNSUPPORTED_TYPE, Outcome.CONFLICT):
            trial.queue.pop(0)
        else:
            trial.queue.clear()
