"""The Route record shared by every framework extractor."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Route:
    """One HTTP route registration found in application source.

    ``method`` is upper-case, or ``"ANY"`` when the framework registers every
    method. ``template`` uses ``{name}`` parameters. ``guards`` holds the
    middleware / decorators / guards visible at the registration site.
    """

    method: str
    template: str
    file: str
    line: int
    framework: str
    guards: tuple[str, ...] = ()
