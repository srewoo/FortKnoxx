"""JavaScript/TypeScript verifier entry point and registry adapter.

``refuted`` only when every input of every sink on the finding's line(s) is
provably CLEAN for the family (or the sink is in a constant-false branch);
anything unmodelled yields ``unknown`` and the finding is kept.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import js_model as jm
from .escaping_context import ESCAPING_REASON, escaping_may_not_hold, leans_on_sanitizer
from .js_flow import JsFlow
from .js_params import guarded
from .js_project import MAX_FILE_BYTES, SUFFIXES, JsProject, parse_file
from .js_scope import FUNCTION_TYPES, unwrap, walk
from .values import Taint
from .verifier import Verdict

_CALLS = frozenset({"call_expression", "new_expression"})
_ASSIGNS = frozenset({"assignment_expression", "augmented_assignment_expression"})


def _inside_callback(node: Any, first: int, last: int) -> bool:
    """The finding sits in the body of a function written inside this sink
    (``setTimeout(() => {...})``), so it is about something else."""
    return any(
        n.type in FUNCTION_TYPES and n.start_point[0] < first and last <= n.end_point[0]
        for n in walk(node)
        if n != node
    )


class _Scan:
    def __init__(self, flow: JsFlow, first: int, last: int) -> None:
        self.flow = flow
        self.first, self.last = first, last
        self.taints: list[Taint] = []
        self.uncertain = False
        self.dead = False
        self.guarded = False
        self.escaped = False  # some sink input is only safe because it was escaped

    def overlaps(self, node: Any) -> bool:
        return node.start_point[0] <= self.last and node.end_point[0] >= self.first

    def visit(self, node: Any) -> None:
        kind = node.type
        if kind not in _CALLS and kind not in _ASSIGNS and kind != "jsx_attribute":
            return
        if not self.overlaps(node) or _inside_callback(node, self.first, self.last):
            return
        if kind in _CALLS:
            mode = self.flow.sink_mode(node)
            if mode is None:
                self._other_call(node)
                return
            values = self.flow.call_inputs(node, mode)
        elif kind in _ASSIGNS:
            values = self.flow.assignment_inputs(node)
        else:
            values = self.flow.jsx_inputs(node)
        if values is None:
            return
        if self.flow.dead(node):
            self.dead = True
            return
        self.taints.append(max(v.dangerous_for(self.flow.family) for v in values))
        self.escaped = self.escaped or any(leans_on_sanitizer(v, self.flow.family) for v in values)
        self.guarded = self.guarded or guarded(self.flow.index, node)

    def _other_call(self, node: Any) -> None:
        """An unmodelled call on the line that is handed data we cannot call
        clean: the finding's real sink may be that one, not the one we read."""
        fn = node.child_by_field_name("function")
        if fn is None or not self.first <= node.start_point[0] <= self.last:
            return
        if self._modelled(node, fn):
            return
        for arg in self.flow.arguments(node):
            inner = unwrap(arg)
            if inner.type in FUNCTION_TYPES or (inner.type in _CALLS and self.flow.sink_mode(inner)):
                continue
            if self.flow.eval(arg).dangerous_for(self.flow.family) != Taint.CLEAN:
                self.uncertain = True

    def _modelled(self, node: Any, fn: Any) -> bool:
        """Calls whose result the evaluator already accounts for."""
        name = self.flow.callee_name(fn)
        known = jm.COERCIONS | jm.PASSTHROUGH_CALLS | jm.PURE_CALLS
        if name in known or name.startswith((*jm.COERCION_PREFIXES, *jm.PURE_PREFIXES)):
            return True
        if name in jm.PARTIAL_SANITIZERS or any(name in s for s in jm.SANITIZERS.values()):
            return True
        method = fn.child_by_field_name("property")
        if method is not None and self.flow.text(method) in jm.TRANSFORM_METHODS:
            return True
        args = [self.flow.eval(a) for a in self.flow.arguments(node)]
        return self.flow.helper_result(fn, args) is not None

    def verdict(self) -> Verdict:
        worst = max(self.taints, default=None)
        if worst == Taint.TAINTED and not self.guarded:
            return Verdict("confirmed", "request data reaches the sink unsanitized")
        if self.uncertain or (worst is not None and worst != Taint.CLEAN):
            return Verdict("unknown", "data origin not fully modelled; finding kept")
        index = self.flow.index
        if self.escaped and escaping_may_not_hold(self.flow.family, index.root, index.src):
            return Verdict("unknown", ESCAPING_REASON)
        if worst == Taint.CLEAN:
            return Verdict("refuted", f"every sink input is constant or sanitized for {self.flow.family}")
        if self.dead:
            return Verdict("refuted", "sink is only reachable through constant-false branches")
        return Verdict("unknown", "no recognised sink for this finding; kept")


def verify_js(
    source: bytes,
    line: int,
    family: str,
    end_line: int | None = None,
    *,
    project: JsProject | None = None,
    path: str | None = None,
) -> Verdict:
    if family not in jm.VERIFIABLE_FAMILIES:
        return Verdict("unsupported", f"family {family} not verified by dataflow")
    if len(source) > MAX_FILE_BYTES:
        return Verdict("unknown", "file too large for dataflow verification")
    index = parse_file(source, Path(path).suffix.lower() if path else ".tsx")
    if index is None:
        return Verdict("unknown", "syntax not fully parsed; finding kept")
    flow = JsFlow(index, family, project=project, path=path)
    first = line - 1
    scan = _Scan(flow, first, max(first, (end_line or line) - 1))
    try:
        for node in walk(index.root):
            if scan.overlaps(node):
                scan.visit(node)
        # ``eval``/``with`` elsewhere in the file can rebind any name we relied on.
        if any(not scan.overlaps(n) for n in index.dynamic):
            scan.uncertain = True
    except RecursionError:
        return Verdict("unknown", "dataflow analysis exceeded recursion limit")
    if flow.budget.steps <= 0:
        return Verdict("unknown", "dataflow analysis budget exceeded")
    return scan.verdict()


class JsAdapter:
    language = "js"
    engine_id = "fortknoxx-dataflow-js/1"
    suffixes = frozenset(SUFFIXES)
    verifiable_families = jm.VERIFIABLE_FAMILIES

    def build_project(self, repo_path: str, files: list[str]) -> JsProject:
        """Modules are resolved and parsed lazily, so ``files`` is not needed."""
        return JsProject(Path(repo_path))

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
        return verify_js(source, line, family, end_line, project=project, path=path)
