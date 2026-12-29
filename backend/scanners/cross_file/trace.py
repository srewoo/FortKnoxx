"""The engine's trace tree as a list of steps from the source to the sink."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter, ValidationError

from api.schemas.cross_file import TraceStep

from .report import Node

MAX_STEPS = 30
MAX_CODE = 200

_NODES = TypeAdapter(list[Node])


def masked(code: str) -> str:
    # Imported late: the scan pipeline imports this package to list the scanner.
    from services.scan_pipeline.llm_review import mask_secrets

    # Masked before it is cut: a secret split by the cut would no longer look like one.
    return mask_secrets(code[: MAX_CODE * 10]).strip()[:MAX_CODE]


def inside(root: Path, path: str) -> str | None:
    """``path`` relative to the checkout, or None if it leads out of it."""
    try:
        base = root.resolve()
        found = (base / path).resolve()
        return found.relative_to(base).as_posix() if found.is_relative_to(base) else None
    except (OSError, ValueError):
        return None


def _walk(nodes: list[Node]) -> Iterator[Node]:
    for node in nodes:
        yield node
        yield from _walk(node.children)


def flatten(raw: Any, root: Path) -> tuple[list[dict[str, Any]], int] | None:
    """``(steps, left_out)``, or None for a shape this version does not know."""
    try:
        steps = []
        for node in _walk(_NODES.validate_python(raw)):
            path = inside(root, node.location.path)
            if path is None:
                continue
            step = TraceStep.model_validate(
                {
                    "kind": node.kind,
                    "file_path": path,
                    "line": node.location.start.line,
                    "code": masked(node.content),
                }
            )
            steps.append(step.model_dump())
    except (ValidationError, RecursionError):
        return None
    if not steps:
        return None
    if len(steps) <= MAX_STEPS:
        return steps, 0
    # Both ends matter most: where the data came in and where it was used.
    head = MAX_STEPS // 2
    return [*steps[:head], *steps[-(MAX_STEPS - head) :]], len(steps) - MAX_STEPS
