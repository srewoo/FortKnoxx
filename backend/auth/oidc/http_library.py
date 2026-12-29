"""The HTTP library Authlib uses here: httpx2 when it is installed, else httpx.

The two share no classes, so an error or a transport of the other one goes unrecognised:
an unreachable provider would then be a 500. httpx2 arrives with other packages (anthropic).
"""

from __future__ import annotations

from typing import Any

http: Any
try:
    import httpx2 as http  # type: ignore[import-not-found,no-redef,unused-ignore]
except ImportError:
    import httpx as http  # type: ignore[no-redef]

__all__ = ["http"]
