"""What a login is verified against."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class VerifyContext:
    base_url: str
    routes: list[tuple[str, str]]
    is_production: bool = False
    # A run with a limited scope only asks for paths inside it.
    in_scope: Callable[[str], bool] = lambda _path: True
    graphql_urls: tuple[str, ...] = ()
