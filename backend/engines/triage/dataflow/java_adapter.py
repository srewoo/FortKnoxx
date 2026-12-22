"""Registry adapter around the Java verifier (behaviour unchanged)."""

from __future__ import annotations

from typing import Any

from . import java_model
from .verifier import Verdict, verify_java


class JavaAdapter:
    language = "java"
    engine_id = "fortknoxx-dataflow-java/1"
    suffixes = frozenset({".java"})
    verifiable_families = java_model.VERIFIABLE_FAMILIES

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
        return verify_java(source, line, family, end_line, project=project, path=path)
