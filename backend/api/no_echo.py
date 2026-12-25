"""A route class for requests that carry secrets."""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from typing import Any

from fastapi import Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute


class NoEchoRoute(APIRoute):
    """FastAPI's 422 repeats what was sent; here that can be a token or a webhook URL."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def without_input(request: Request) -> Response:
            try:
                return await handler(request)
            except RequestValidationError as exc:
                kept = [{k: e[k] for k in ("type", "loc", "msg") if k in e} for e in exc.errors()]
                raise RequestValidationError(kept) from None

        return without_input
