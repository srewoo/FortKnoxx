"""Suffix -> language verifier lookup, plus the rollback switches.

* ``FORTKNOXX_DATAFLOW_VERIFY=0``         disables every language.
* ``FORTKNOXX_DATAFLOW_VERIFY_<LANG>=0``  disables one (e.g. ``..._PYTHON=0``).
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from .base import LanguageVerifier


@lru_cache(maxsize=1)
def _adapters() -> tuple[LanguageVerifier, ...]:
    # Imported lazily: adapters import the verifier modules, which import us.
    from .go_verifier import GoAdapter
    from .java_adapter import JavaAdapter
    from .js_verifier import JsAdapter
    from .python_verifier import PythonAdapter

    return (JavaAdapter(), PythonAdapter(), JsAdapter(), GoAdapter())


def language_enabled(language: str) -> bool:
    if os.environ.get("FORTKNOXX_DATAFLOW_VERIFY", "1") == "0":
        return False
    return os.environ.get(f"FORTKNOXX_DATAFLOW_VERIFY_{language.upper()}", "1") != "0"


def adapter_for(path: str | Path) -> LanguageVerifier | None:
    """The enabled verifier for ``path``'s suffix, or ``None``."""
    suffix = Path(str(path)).suffix.lower()
    for adapter in _adapters():
        if suffix in adapter.suffixes:
            return adapter if language_enabled(adapter.language) else None
    return None


def registered_languages() -> list[str]:
    return [a.language for a in _adapters()]
