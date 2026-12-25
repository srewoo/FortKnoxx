"""What may be done with one operation, decided before anything is built."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from engines.api_testing.builder.catalog import Catalog
from engines.api_testing.builder.model import NotRun, NotRunReason, OperationShape, Override, Source
from engines.api_testing.builder.observed import observed_shape
from engines.api_testing.builder.safety import has_side_effect, refuses_target


@dataclass(frozen=True)
class Plan:
    method: str
    url: str
    template: str
    values: dict[str, str]  # ids the address already holds
    shapes: list[OperationShape]
    override: Override | None
    # Set when only the generic request may be sent, and why.
    generic_only: NotRunReason | None = None

    @property
    def shape(self) -> OperationShape:
        """What to build from; a shape that builds nothing when only the generic request may be sent."""
        if self.generic_only is None:
            return self.shapes[0]
        return OperationShape(method=self.method, template=self.template, source=Source.GENERIC,
                              blocker=self.generic_only)  # fmt: skip

    @property
    def fallbacks(self) -> list[OperationShape]:
        return [] if self.generic_only else self.shapes[1:]


def _with_observed(
    shapes: list[OperationShape], method: str, template: str,
    current: Mapping[str, Any] | None, allowed: bool,
) -> list[OperationShape]:  # fmt: skip
    """The object read back stands last. Beside a described shape it must not add a side effect:
    that would take the described shape away too."""
    if current is None or method == "DELETE":
        return shapes
    seen = observed_shape(method, template, current)
    if not seen.body or not seen.body.schema_["properties"]:
        return shapes
    if shapes and not allowed and has_side_effect(template, [seen]):
        return shapes
    return [*shapes, seen]


def plan_for(
    catalog: Catalog, environment: str | None, method: str, url: str,
    current: Mapping[str, Any] | None = None,
) -> Plan | NotRun:  # fmt: skip
    """``NotRun``: nothing at all may be sent."""
    template, values = catalog.locate(url, method)
    override = catalog.override(method, template)
    refused = None
    if refuses_target(environment):
        refused = NotRunReason.PRODUCTION_TARGET
    elif override and override.excluded:
        refused = NotRunReason.EXCLUDED_BY_USER
    if refused:
        return NotRun(method=method, template=template, reason=refused)
    allowed = bool(override and override.allow_side_effect)
    shapes = _with_observed(catalog.candidates(method, template), method, template, current, allowed)
    reason = None
    if not shapes:
        reason = NotRunReason.NO_SHAPE
    elif has_side_effect(template, shapes) and not allowed:
        reason = NotRunReason.SIDE_EFFECT_NAME
    return Plan(method, url, template, values, shapes, override, reason)
