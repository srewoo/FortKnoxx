"""Go verifier entry point and registry adapter.

Same contract as the Java and Python verifiers: ``refuted`` only when every
sink input on the finding's line is provably CLEAN (or the line sits in a
constant-false branch); anything unmodelled yields ``unknown``.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

from . import go_model as gm
from .go_flow import GoFlow, outermost_function
from .go_guards import guard_reason, writes
from .go_nodes import walk
from .values import Taint
from .verifier import Verdict

_MAX_FILE_BYTES = 512 * 1024
# Field writes (or pipes) that change what an already-built object will do.
_LATE_WRITES = {
    "injection.command": frozenset({"Args", "Path", "Env", "Stdin", "Dir", "SysProcAttr", "ExtraFiles"}),
    "ssrf": frozenset({"URL", "Host", "Opaque", "Scheme", "Path", "RawPath", "Transport"}),
}
_LATE_CALLS = {"injection.command": frozenset({"StdinPipe"})}
# Containment checks we do not try to prove correct.
_PATH_GUARDS = frozenset({"HasPrefix", "Rel"})


@lru_cache(maxsize=1)
def _parser():
    import tree_sitter_go as tsg
    from tree_sitter import Language, Parser

    return Parser(Language(tsg.language()))


@lru_cache(maxsize=64)
def parse_go(source: bytes) -> Any:
    """Findings cluster per file; the tree is read-only so it is safely shared."""
    return _parser().parse(source).root_node


def verify_go(
    source: bytes,
    line: int,
    family: str,
    end_line: int | None = None,
    *,
    resolver: Any = None,
) -> Verdict:
    if family not in gm.VERIFIABLE_FAMILIES:
        return Verdict("unsupported", f"family {family} not verified by dataflow")
    if len(source) > _MAX_FILE_BYTES:
        return Verdict("unknown", "file too large for dataflow verification")
    root = parse_go(source)
    if root.has_error:
        return Verdict("unknown", "syntax not fully parsed; finding kept")
    flow = GoFlow(root, family, line - 1, (end_line or line) - 1, resolver=resolver)
    fn = outermost_function(root, line - 1)
    if fn is None or flow.dot_import:
        return Verdict("unknown", "package-level code or dot import; not modelled")
    try:
        flow.run_function(fn)
    except RecursionError:
        return Verdict("unknown", "dataflow analysis exceeded recursion limit")
    return _verdict(flow, fn, family)


def _missed_calls(flow: GoFlow) -> bool:
    """A call on the flagged lines that the walk never evaluated."""
    for node in walk(flow.root):
        if node.type != "call_expression" or node.id in flow.visited or not flow.in_target(node):
            continue
        if not any(a <= node.start_byte and node.end_byte <= b for a, b in flow.dead_ranges):
            return True
    return False


def _builds_harmless_query(flow: GoFlow, fn: Any, family: str) -> bool:
    """SQL rules mark the line that builds the query: ``q := fmt.Sprintf("... %d", id)`` and nothing else."""
    if family != "injection.sql" or flow.target_row != flow.end_row or len(flow.flagged) != 1:
        return False
    on_line = [
        n for n in walk(fn) if n.type.endswith(("_statement", "_declaration")) and flow.starts_in_target(n)
    ]
    name, taint = flow.flagged[0]
    return len(on_line) == 1 and taint == Taint.CLEAN and writes(fn)[name] == 1


def _changed_later(flow: GoFlow, family: str) -> bool:
    hazard = flow.hazard
    return bool(
        hazard.field_writes & _LATE_WRITES.get(family, frozenset())
        or hazard.calls & _LATE_CALLS.get(family, frozenset())
    )


def _verdict(flow: GoFlow, fn: Any, family: str) -> Verdict:
    if flow.hazard.fatal:
        return Verdict("unknown", f"{flow.hazard.fatal}; finding kept")
    worst = max(flow.sink_taints, default=None)
    guarded = family == "path_traversal" and flow.hazard.calls & _PATH_GUARDS
    if worst == Taint.TAINTED:
        reason = guard_reason(flow, fn, family)
        if reason and not flow.uncertain:
            return Verdict("refuted", reason)
        if guarded:
            return Verdict("unknown", "containment check present but not proven; finding kept")
        return Verdict("confirmed", "request data reaches the sink unsanitized")
    if flow.uncertain or worst == Taint.UNKNOWN or _changed_later(flow, family):
        return Verdict("unknown", "data origin not fully modelled; finding kept")
    if _missed_calls(flow) or fn.end_point[0] < flow.end_row:
        return Verdict("unknown", "part of the flagged code was not analysed; finding kept")
    if worst == Taint.CLEAN:
        return Verdict("refuted", f"every sink input is constant or sanitized for {family}")
    if flow.dead_hit:
        return Verdict("refuted", "sink is only reachable through constant-false branches")
    if _builds_harmless_query(flow, fn, family):
        return Verdict("refuted", "the flagged query is built from constants and numbers only")
    return Verdict("unknown", "no recognised sink for this finding; kept")


class GoAdapter:
    language = "go"
    engine_id = "fortknoxx-dataflow-go/1"
    suffixes = frozenset({".go"})
    verifiable_families = gm.VERIFIABLE_FAMILIES

    def build_project(self, repo_path: Path, files: list[str]) -> Any:
        """Cross-file index for one scan (helpers are parsed lazily)."""
        from .go_project import GoProject  # lazy: go_project imports this module

        return GoProject(repo_path)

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
        resolver = project.resolver(Path(path), family) if project is not None and path else None
        return verify_go(source, line, family, end_line, resolver=resolver)
