"""Every source's shapes as one view, and which route an address belongs to.

The most trusted source supplies a route's structure; lower ones only add
examples to it and stand by as the next thing to try.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from urllib.parse import unquote, urlsplit

from engines.api_testing.builder.infer import object_schema
from engines.api_testing.builder.model import (
    BodyShape,
    NotRunReason,
    OperationShape,
    Override,
    ParamShape,
    Source,
)
from engines.api_testing.builder.openapi_body import JSON
from engines.api_testing.ledger import heuristic_template
from services.api_catalog import normalise

_TRUST = list(Source)  # declared most trusted first
_PLACEHOLDER = re.compile(r"\{([^}]+)\}")


def placeholders(template: str) -> list[str]:
    return _PLACEHOLDER.findall(template)


def _renamed(shape: OperationShape, template: str) -> OperationShape:
    """The same shape under another source's parameter names, so that one set of ids serves all."""
    mapping = dict(zip(placeholders(shape.template), placeholders(template), strict=False))
    params = [
        p.model_copy(update={"name": mapping.get(p.name, p.name)}) if p.location == "path" else p
        for p in shape.params
    ]
    return shape.model_copy(update={"template": template, "params": params})


def _with_examples(first: OperationShape, others: list[OperationShape]) -> OperationShape:
    if not first.body or first.body.examples:
        return first
    examples = next((o.body.examples for o in others if o.body and o.body.examples), [])
    return first.model_copy(update={"body": first.body.model_copy(update={"examples": examples})})


def _from_override(override: Override, described: OperationShape | None) -> OperationShape:
    """The user's example is the structure; the address, query and encoding stay as described."""
    template = described.template if described else override.template
    params = described.params if described else [
        ParamShape(name=n, location="path", required=True, style="simple", explode=False)
        for n in placeholders(template)
    ]  # fmt: skip
    schema = object_schema([override.body or {}])
    if override.method == "PATCH":
        schema["required"] = []
    was = described.body if described else None
    body = BodyShape(content_type=was.content_type if was else JSON, schema_=schema,
                     encoding=was.encoding if was else {})  # fmt: skip
    others = [o.model_copy(update={"schema_": schema, "examples": []})
              for o in (described.other_bodies if described else [])]  # fmt: skip
    blocked = described is not None and described.blocker is NotRunReason.UNSUPPORTED_PARAMETER
    return OperationShape(
        method=override.method, template=template, params=params, body=body, other_bodies=others,
        source=Source.OVERRIDE, blocker=NotRunReason.UNSUPPORTED_PARAMETER if blocked else None,
        blocker_fields=described.blocker_fields if described and blocked else [],
    )  # fmt: skip


def _pattern(template: str) -> re.Pattern[str]:
    parts = re.split(r"(\{[^}]+\})", template.rstrip("/") or "/")
    return re.compile("^" + "".join("([^/]+)" if p.startswith("{") else re.escape(p) for p in parts) + "/?$")


def _held(template: str, path: str) -> dict[str, str] | None:
    """The ids ``path`` holds under ``template``; None when it is another route's address."""
    found = _pattern(template).match(path)
    if not found:
        return None
    pairs = zip(placeholders(template), found.groups(), strict=True)
    return {name: unquote(v) for name, v in pairs if not _PLACEHOLDER.fullmatch(v)}


class Catalog:
    def __init__(
        self,
        base_url: str,
        shapes: Iterable[OperationShape],
        *,
        routes: Iterable[tuple[str, str]] = (),
        overrides: Mapping[tuple[str, str], Override] | None = None,
    ) -> None:
        """``routes``: every known ``(method, template)``; ``overrides``: by ``(method, normalised)``."""
        self.base_url = base_url.rstrip("/")
        self.overrides = dict(overrides or {})
        self._shapes: dict[tuple[str, str], list[OperationShape]] = {}
        for shape in sorted(shapes, key=lambda s: _TRUST.index(s.source)):
            self._shapes.setdefault((shape.method, normalise(shape.template)), []).append(shape)
        for key, override in self.overrides.items():
            if override.body is not None:
                known = self._shapes.get(key, [])
                self._shapes[key] = [_from_override(override, known[0] if known else None), *known]
        self._templates: dict[tuple[str, str], str] = {(m, normalise(t)): t for m, t in routes}
        self._templates |= {key: found[0].template for key, found in self._shapes.items()}
        for key, override in self.overrides.items():
            self._templates.setdefault(key, override.template)  # an exclusion alone still names a route

    def candidates(self, method: str, template: str) -> list[OperationShape]:
        found = self._shapes.get((method, normalise(template)), [])
        if not found:
            return []
        first, others = found[0], [_renamed(o, found[0].template) for o in found[1:]]
        return [_with_examples(first, others), *others]

    def has(self, method: str, template: str) -> bool:
        return (method, normalise(template)) in self._templates

    def override(self, method: str, template: str) -> Override | None:
        return self.overrides.get((method, normalise(template)))

    def locate(self, url: str, method: str = "") -> tuple[str, dict[str, str]]:
        """``(template, the ids the address holds)``. Placeholders still in the address hold none."""
        path = urlsplit(url).path
        path = path.removeprefix(urlsplit(self.base_url).path.rstrip("/")) or "/"
        best = sorted(
            self._templates.items(),
            key=lambda kv: (kv[1].count("{"), -len(kv[1]), kv[0][0] != method, kv[1]),
        )
        for _, template in best:
            if (values := _held(template, path)) is not None:
                return self._templates.get((method, normalise(template)), template), values
        guessed = heuristic_template(path)
        return guessed, _held(guessed, path) or {}

    def collection_named(self, stem: str) -> str | None:
        """The POST route whose last word is ``stem`` or its plural."""
        stem = stem.lower()
        wanted = {stem, f"{stem}s", f"{stem}es", f"{stem.removesuffix('y')}ies"}
        found = sorted(
            (t for (method, _), t in self._templates.items()
             if method == "POST" and t.rstrip("/").rsplit("/", 1)[-1].lower() in wanted),
            key=lambda t: (t.count("{"), len(t), t),
        )  # fmt: skip
        return found[0].rstrip("/") if found else None
