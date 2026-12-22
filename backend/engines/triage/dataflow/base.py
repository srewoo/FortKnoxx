"""Contract every per-language dataflow verifier implements."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from .verifier import Verdict


class LanguageVerifier(Protocol):
    """One adapter per language; the registry picks it by file suffix."""

    language: str  # lower-case key; also the per-language kill-switch suffix
    engine_id: str  # tag written to ``finding["dataflow"]["engine"]``
    suffixes: frozenset[str]
    verifiable_families: frozenset[str]

    def verify(
        self,
        source: bytes,
        line: int,
        family: str,
        end_line: int | None = None,
        *,
        project: Any = None,
        path: str | None = None,
    ) -> Verdict:
        """Re-check one finding. Must fail open (``unknown``) rather than raise."""
        ...
