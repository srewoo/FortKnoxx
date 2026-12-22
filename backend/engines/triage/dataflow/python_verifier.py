"""Python verifier entry point and registry adapter.

Verdicts mirror the Java verifier: ``refuted`` only when every sink input on
the finding's line is provably CLEAN (or the line is a constant-false
branch); anything unmodelled yields ``unknown`` and the finding is kept.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

from . import python_model as pm
from .escaping_context import ESCAPING_REASON, escaping_may_not_hold
from .python_flow import PythonFlow
from .values import Taint
from .verifier import Verdict

_MAX_FILE_BYTES = 512 * 1024


@lru_cache(maxsize=1)
def _parser():
    import tree_sitter_python as tsp
    from tree_sitter import Language, Parser

    return Parser(Language(tsp.language()))


@lru_cache(maxsize=16)
def _parse(source: bytes):
    """Findings cluster per file; the tree is read-only so it is safely shared."""
    return _parser().parse(source).root_node


def _enclosing(root: Any, row: int) -> tuple[Any | None, Any | None, bool]:
    """Innermost function containing ``row``: (function, its decorated wrapper, in_class_body)."""
    best: tuple[Any | None, Any | None] = (None, None)
    in_class = False
    stack = [(root, None)]
    while stack:
        node, wrapper = stack.pop()
        if not node.start_point[0] <= row <= node.end_point[0] and node is not root:
            continue
        if node.type == "function_definition":
            best = (node, wrapper)
            in_class = False
        elif node.type == "class_definition" and best[0] is None:
            in_class = True
        for child in node.named_children:
            stack.append((child, node if node.type == "decorated_definition" else None))
    return best[0], best[1], in_class


def _session(project: Any, path: str | None, source: bytes, root: Any) -> Any:
    """Cross-file context for one finding, only for a real file of the checkout."""
    if project is None or path is None:
        return None
    from .python_eval import Session
    from .python_module import Module

    file = Path(path).resolve()
    return Session(project, Module(file, source, root)) if project.contains(file) else None


def verify_python(
    source: bytes,
    line: int,
    family: str,
    end_line: int | None = None,
    *,
    project: Any = None,
    path: str | None = None,
) -> Verdict:
    if family not in pm.VERIFIABLE_FAMILIES:
        return Verdict("unsupported", f"family {family} not verified by dataflow")
    if len(source) > _MAX_FILE_BYTES:
        return Verdict("unknown", "file too large for dataflow verification")
    root = _parse(source)
    if root.has_error:
        return Verdict("unknown", "syntax not fully parsed; finding kept")
    flow = PythonFlow(source, root, line - 1, family, (end_line or line) - 1)
    fn, wrapper, in_class = _enclosing(root, line - 1)
    try:
        session = _session(project, path, source, root)
        if session is not None:
            flow.attach(session)
        if fn is not None:
            decorators = [
                c for c in (wrapper.named_children if wrapper is not None else []) if c.type == "decorator"
            ]
            flow.run_function(fn, decorators)
        elif in_class:
            return Verdict("unknown", "finding is in a class body; not modelled")
        else:
            flow.run_module()
    except RecursionError:
        return Verdict("unknown", "dataflow analysis exceeded recursion limit")
    return _verdict(flow, family)


def _verdict(flow: PythonFlow, family: str) -> Verdict:
    worst = max(flow.sink_taints, default=None)
    if worst == Taint.TAINTED:
        return Verdict("confirmed", "request data reaches the sink unsanitized")
    if flow.uncertain or worst == Taint.UNKNOWN:
        return Verdict("unknown", "data origin not fully modelled; finding kept")
    if flow.escaped_sink and escaping_may_not_hold(family, flow.root, flow.src):
        return Verdict("unknown", ESCAPING_REASON)
    if worst == Taint.CLEAN:
        return Verdict("refuted", f"every sink input is constant or sanitized for {family}")
    if flow.dead_hit:
        return Verdict("refuted", "sink is only reachable through constant-false branches")
    return Verdict("unknown", "no recognised sink for this finding; kept")


class PythonAdapter:
    language = "python"
    engine_id = "fortknoxx-dataflow-python/1"
    suffixes = frozenset({".py"})
    verifiable_families = pm.VERIFIABLE_FAMILIES

    def build_project(self, repo_path: str, files: list[str]) -> Any:
        from .python_project import PyProject

        return PyProject(repo_path)  # indexed lazily, on the first finding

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
        return verify_python(source, line, family, end_line, project=project, path=path)
