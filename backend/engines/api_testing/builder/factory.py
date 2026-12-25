"""How a check gets the requests it sends, and the factory that keeps today's generic ones."""

from __future__ import annotations

import secrets
from collections.abc import Mapping
from typing import Any, Protocol

from engines.api_testing.builder.model import Change, NotRun, PreparedRequest, Source, ValueSource
from engines.api_testing.identities import IdentitySession
from engines.specialized.write_access_probe import _BENIGN

_JSON = "application/json"


class RequestFactory(Protocol):
    async def create(
        self, collection: str, who: IdentitySession, extra: Mapping[str, Any] | None = None
    ) -> PreparedRequest | NotRun: ...

    async def update(
        self,
        method: str,
        item: str,
        who: IdentitySession,
        current: Mapping[str, Any] | None,
        change: Change,
    ) -> PreparedRequest | NotRun: ...

    def change_for(self, method: str, item: str, current: Mapping[str, Any] | None) -> Change | NotRun: ...

    async def delete(self, item: str, who: IdentitySession) -> PreparedRequest | NotRun: ...


def _request(method: str, url: str, body: dict[str, Any], checked: Mapping[str, Any]) -> PreparedRequest:
    sources = dict.fromkeys(body, ValueSource.GENERIC) | dict.fromkeys(checked, ValueSource.CHECK)
    return PreparedRequest(
        method=method,
        url=url,
        content_type=_JSON,
        json_body=body,
        value_sources=sources,
        shape_source=Source.GENERIC,
    )


class GenericFactory:
    """The same body for every route: what the checks sent before there was a builder."""

    async def create(
        self, collection: str, who: IdentitySession, extra: Mapping[str, Any] | None = None
    ) -> PreparedRequest:
        added = dict(extra or {})
        return _request("POST", collection.rstrip("/"), {**_BENIGN, **added}, added)

    def change_for(self, method: str, item: str, current: Mapping[str, Any] | None) -> Change:
        # Every text field carries the marker: which of them the object keeps differs per application.
        marker = f"fkx-{secrets.token_hex(4)}"
        return Change(values={k: marker for k, v in _BENIGN.items() if isinstance(v, str)}, marker=marker)

    async def update(
        self,
        method: str,
        item: str,
        who: IdentitySession,
        current: Mapping[str, Any] | None,
        change: Change,
    ) -> PreparedRequest:
        return _request(method, item, {**_BENIGN, **change.values}, change.values)

    async def delete(self, item: str, who: IdentitySession) -> PreparedRequest:
        return PreparedRequest(method="DELETE", url=item, shape_source=Source.GENERIC)


GENERIC = GenericFactory()
