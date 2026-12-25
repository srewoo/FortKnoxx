"""Small in-process targets for the builder tests: a handler function behind ``MockTransport``."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qsl

import httpx

from engines.api_testing.builder.model import BodyShape, OperationShape, ParamShape, Source
from engines.api_testing.identities import Identity, IdentitySession
from engines.api_testing.recipes import AuthMaterial

BASE = "http://app.test"


def shape(
    method: str,
    template: str,
    properties: dict[str, Any] | None = None,
    required: list[str] | None = None,
    content_type: str = "application/json",
    source: Source = Source.SPEC,
    other: tuple[str, ...] = (),
) -> OperationShape:
    body = None
    others = []
    if properties is not None:
        schema = {"type": "object", "properties": properties, "required": required or []}
        body = BodyShape(content_type=content_type, schema_=schema)
        others = [BodyShape(content_type=kind, schema_=schema) for kind in other]
    params = [
        ParamShape(name=n, location="path", required=True, style="simple", explode=False)
        for n in re.findall(r"\{([^}]+)\}", template)
    ]
    return OperationShape(
        method=method, template=template, params=params, body=body, other_bodies=others, source=source
    )


def client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=BASE)


def session(http: httpx.AsyncClient, name: str = "a", role: str = "user") -> IdentitySession:
    material = AuthMaterial(headers={"Authorization": f"Bearer {name}"})
    return IdentitySession(Identity(name=name, role=role, static_material=material), http)


def fields(request: httpx.Request) -> dict[str, Any]:
    """The body as a dict, whether it came as JSON or as a form."""
    if "urlencoded" in request.headers.get("content-type", ""):
        return dict(parse_qsl(request.content.decode()))
    return json.loads(request.content or b"{}")
