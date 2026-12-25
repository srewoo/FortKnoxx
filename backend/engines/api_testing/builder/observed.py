"""An object read back from the application as the template of a write. Kept in memory only."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from engines.api_testing.builder import names
from engines.api_testing.builder.infer import is_field_name, schema_of
from engines.api_testing.builder.model import BodyShape, OperationShape, ParamShape, Source

_PLACEHOLDER = re.compile(r"\{([^}]+)\}")


def _client_fields(value: Any, depth: int = 0) -> Any:
    """Without what the server sets, and without method overrides."""
    if isinstance(value, dict) and depth < 8:
        return {
            k: _client_fields(v, depth + 1)
            for k, v in value.items()
            if is_field_name(k) and not names.is_server_named(k) and not names.is_method_override(k)
        }
    if isinstance(value, list) and depth < 8:
        return [_client_fields(v, depth + 1) for v in value[:50]]
    return value


def _demanded(name: str, value: Any) -> bool:
    return value is not None and not names.is_privilege(name) and not names.is_owner(name)


def observed_shape(method: str, template: str, obj: Mapping[str, Any]) -> OperationShape:
    params = [
        ParamShape(name=n, location="path", required=True, style="simple", explode=False)
        for n in _PLACEHOLDER.findall(template)
    ]
    body = None
    if method != "DELETE":
        fields = {
            k: v
            for k, v in _client_fields(dict(obj)).items()
            if not names.is_owner(k) and not names.is_privilege(k)
        }
        properties = {k: schema_of([v]) for k, v in fields.items()}
        required = [] if method == "PATCH" else [k for k, v in fields.items() if _demanded(k, v)]
        schema = {"type": "object", "properties": properties, "required": required}
        body = BodyShape(content_type="application/json", schema_=schema)
    return OperationShape(method=method, template=template, params=params, body=body, source=Source.OBSERVED)
