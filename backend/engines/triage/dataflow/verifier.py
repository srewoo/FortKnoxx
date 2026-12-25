"""Public entry point: re-check a SAST finding with dataflow.

Returns one of:
  * ``confirmed`` — attacker data provably reaches the sink.
  * ``refuted``   — every sink input is constant/sanitized, or the sink is
                    unreachable (dead branch). Treated as a likely FP.
  * ``unknown``   — something on the path is not modelled. Finding is kept.

Java and Python are registered (see ``registry.py``); other languages return
``unsupported``.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import java_model as m
from .escaping_context import ESCAPING_REASON, escaping_may_not_hold
from .java_flow import JavaFlow
from .values import Taint

logger = logging.getLogger(__name__)

_MAX_FILE_BYTES = 512 * 1024


@dataclass(frozen=True)
class Verdict:
    status: str  # confirmed | refuted | unknown | unsupported
    reason: str


@lru_cache(maxsize=1)
def _parser():
    import tree_sitter_java as tsj
    from tree_sitter import Language, Parser

    return Parser(Language(tsj.language()))


def _entries_reaching(flow: JavaFlow, targets: list[Any], project: Any) -> list[tuple[Any, str | None]]:
    """Walk the reverse call graph (by method name) from the target method(s)
    up to entry points: methods nobody calls, or framework handlers taking a
    request. Cross-file aware when a ProjectIndex is available."""
    entries: list[tuple[Any, str | None]] = []
    seen: set[tuple[str | None, int]] = set()
    frontier = [(t, flow.path) for t in targets]
    for _ in range(8):
        nxt = []
        for meth, path in frontier:
            key = (path, meth.start_byte)
            if key in seen:
                continue
            seen.add(key)
            src = project.context_for(path)[0] if (project is not None and path) else flow.src
            name_node = meth.child_by_field_name("name")
            name = src[name_node.start_byte : name_node.end_byte].decode("utf-8", "replace")
            params_node = meth.child_by_field_name("parameters")
            params = (
                src[params_node.start_byte : params_node.end_byte].decode("utf-8", "replace")
                if params_node
                else ""
            )
            open_world = False
            if project is not None and path:
                callers, open_world = project.callers_of(name, path, project.class_of(path, meth))
            else:
                callers = [(c, flow.path) for c in _local_callers(flow, name)]
            if not callers or open_world or any(t in params for t in m.REQUEST_TYPES):
                entries.append((meth, path))
            nxt.extend(callers)
        if not nxt:
            break
        frontier = nxt
    return entries


def _local_callers(flow: JavaFlow, name: str) -> list[Any]:
    out = []
    for group in flow.methods.values():
        for meth in group:
            stack = [meth.child_by_field_name("body")] if meth.child_by_field_name("body") else []
            while stack:
                n = stack.pop()
                if n.type == "method_invocation" and flow.text(n.child_by_field_name("name")) == name:
                    out.append(meth)
                    break
                stack.extend(n.named_children)
    return out


def verify_java(
    source: bytes,
    line: int,
    family: str,
    end_line: int | None = None,
    *,
    project: Any = None,
    path: str | None = None,
) -> Verdict:
    if family not in m.VERIFIABLE_FAMILIES:
        return Verdict("unsupported", f"family {family} not verified by dataflow")
    if len(source) > _MAX_FILE_BYTES:
        return Verdict("unknown", "file too large for dataflow verification")
    tree = _parser().parse(source) if project is None or path is None else None
    root = tree.root_node if tree is not None else project.context_for(path)[2]
    if project is not None and path is not None:
        source = project.context_for(path)[0]
    flow = JavaFlow(source, root, line - 1, family, (end_line or line) - 1, project=project, path=path)
    all_methods = [meth for group in flow.methods.values() for meth in group]
    target = [meth for meth in all_methods if flow._spans_target(meth)]
    if not target:
        return Verdict("unknown", "finding is not inside a method body")
    try:
        for meth, mpath in _entries_reaching(flow, target, project):
            flow.run_method(meth, path=mpath)
    except RecursionError:
        return Verdict("unknown", "dataflow analysis exceeded recursion limit")

    worst = max(flow.sink_taints, default=None)
    if worst == Taint.TAINTED:
        return Verdict("confirmed", "request data reaches the sink unsanitized")
    if flow.uncertain or worst == Taint.UNKNOWN:
        return Verdict("unknown", "data origin not fully modelled; finding kept")
    if flow.escaped_sink and escaping_may_not_hold(family, root, source):
        return Verdict("unknown", ESCAPING_REASON)
    if worst == Taint.CLEAN:
        return Verdict("refuted", f"every sink input is constant or sanitized for {family}")
    if flow.vacuous:
        return Verdict("unknown", "no sink input to judge on this line; kept")
    if any((path, meth.start_byte) in flow.walked_methods for meth in target):
        return Verdict("refuted", "sink is only reachable through constant-false branches")
    return Verdict("unknown", "enclosing method never reached from an entry point")


def verify_file(
    path: str | Path,
    line: int,
    family: str,
    end_line: int | None = None,
    *,
    project: Any = None,
) -> Verdict:
    from .registry import adapter_for  # lazy: adapters import this module

    p = Path(path)
    adapter = adapter_for(p)
    if adapter is None:
        return Verdict("unsupported", f"no dataflow model for {p.suffix or 'this file type'}")
    try:
        if project is not None and adapter.language == "java" and project.has_file(str(p)):
            return adapter.verify(b"", line, family, end_line, project=project, path=str(p))
        shared = None if adapter.language == "java" else project  # Java: indexed files only
        return adapter.verify(p.read_bytes(), line, family, end_line, project=shared, path=str(p))
    except OSError as exc:
        return Verdict("unknown", f"could not read source: {exc.__class__.__name__}")
    except Exception:  # noqa: BLE001 - verifier must never break a scan
        logger.exception("dataflow verifier crashed on %s:%s", p.name, line)
        return Verdict("unknown", "verifier error; finding kept")
