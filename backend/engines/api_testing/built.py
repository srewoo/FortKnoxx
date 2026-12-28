"""Creates and updates through the request builder (ADR-023), for a scan that has it switched on.

Without a factory on the scan's ledger nothing here runs, and the checks send
what they always sent. With one, the legitimate request is built from what is
known about the route; wherever that gives nothing, the check's own request is
sent as before, so a route is never tested less than it was.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from engines.api_testing.builder.model import NotRun, NotRunReason, Source
from engines.api_testing.builder.wire import send_prepared
from engines.api_testing.created_object import Creation, Made
from engines.api_testing.egress import EgressBlocked
from engines.api_testing.evidence import Step
from engines.api_testing.identities import IdentitySession
from engines.specialized.write_access_probe import _BENIGN

if TYPE_CHECKING:
    from engines.api_testing.created import CreatedObjects

# The create may have happened although nothing said so.
_MAYBE_MADE = frozenset({NotRunReason.SERVER_ERROR, NotRunReason.NO_RESPONSE, NotRunReason.REDIRECTED})
# The builder stopped before the check's own request was tried.
_OWN_REQUEST_UNTRIED = frozenset({NotRunReason.UNRESOLVED_DEPENDENCY, NotRunReason.BUDGET})
_BODY_REJECTED = (400, 409, 413, 415, 422)
_EXCLUDED = "not run: this route is excluded from testing by a request override"
_UNANSWERED_MADE = (
    "the create was not answered with success, so the object holding its marker was not deleted"
)


def _set_on_purpose(body: dict[str, Any], tag: str) -> dict[str, Any]:
    """The fields a check added to the everyday body: the ones its verdict is about."""
    return {k: v for k, v in body.items() if k not in _BENIGN or v not in (tag, _BENIGN[k])}


async def _maybe_made(ledger: CreatedObjects, made: Made, failed: NotRun) -> Creation:
    why = f"not run: the create failed ({failed.reason.value})"
    rid, readable, _ = await ledger._search(made)  # noqa: SLF001 - the ledger's own bookkeeping
    if rid:
        ledger._leave(made, rid, _UNANSWERED_MADE)  # noqa: SLF001
    elif readable and failed.reason is NotRunReason.SERVER_ERROR:
        ledger.pending.remove(made)  # an error answer, and the listing does not have it
    return Creation(None, None, [], why)


async def create(ledger: CreatedObjects, made: Made, body: dict[str, Any]) -> Creation | None:
    """None: send the check's own request, as a scan without the builder does."""
    factory = ledger.factory
    fields = factory.marker_fields(made.collection_url, made.tag)
    if isinstance(fields, NotRun):
        if fields.reason is not NotRunReason.EXCLUDED_BY_USER:
            return None
        ledger.pending.remove(made)
        return Creation(None, None, [], _EXCLUDED)
    extra = _set_on_purpose(body, made.tag) | dict.fromkeys(fields, made.tag)
    try:
        result = await factory.establish_create(made.collection_url, made.session, extra, generic=body)
    except EgressBlocked:
        ledger.pending.remove(made)  # refused here: nothing was sent
        raise
    if not isinstance(result, NotRun):
        return await ledger._identify(made, result.response, result.step)  # noqa: SLF001
    if result.attempts == 0 or result.reason in _OWN_REQUEST_UNTRIED:
        return None
    if result.reason in _MAYBE_MADE:
        return await _maybe_made(ledger, made, result)
    ledger.pending.remove(made)
    status = f"HTTP {result.status}" if result.status else result.reason.value
    why = f"not run: the application accepted no request for this route ({status})"
    return Creation(None, None, [], why, refused=True)


async def write(
    ledger: CreatedObjects | None, label: str, writer: IdentitySession, method: str, made: Made
) -> tuple[str, Step] | None:
    """One built update that changes a single field. None: send the check's own body."""
    factory = getattr(ledger, "factory", None)
    if factory is None:
        return None
    current = made.record or None
    change = factory.change_for(method, made.url, current)
    if isinstance(change, NotRun) or not change.marker:
        return None
    request = await factory.update(method, made.url, writer, current, change)
    if isinstance(request, NotRun) or request.shape_source is Source.GENERIC:
        return None
    resp, step = await send_prepared(writer, request, label)
    if resp is not None and resp.status_code in _BODY_REJECTED:
        return None  # the described body was turned down: the check's own body gets its turn
    return change.marker, step


def report(factory: Any, left: list[str]) -> dict[str, Any]:
    """What the builder did in one scan, for the scan's summary. No request or answer text.

    ``not_built`` is not "not tested": such a route was sent the check's own request, as before.
    """
    latest: dict[tuple[str, str], Any] = {}
    for record in factory.records:
        key = (record.method, record.template)
        if record.status_kind == "built" or latest.get(key, record).status_kind != "built":
            latest[key] = record
    not_run = [
        {"method": m, "template": t, "reason": str(r.reason.value if r.reason else "")}
        for (m, t), r in sorted(latest.items())
        if r.status_kind != "built"
    ]
    return {
        "operations_seen": len(latest),
        "operations_built": len(latest) - len(not_run),
        "not_built": not_run[:200],
        "not_built_total": len(not_run),
        "possibly_left": sorted({*factory.possibly_left, *left})[:200],
    }
