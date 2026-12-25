"""Interprocedural Java taint DETECTOR built on the verifier's engine.

Semgrep OSS taint is intraprocedural, so flows that cross a method or file
boundary (``bad() -> new Helper().sink(data)``) are invisible to it. This
pass walks every entry method of a Java project, follows calls into other
methods and files (``ProjectIndex``), and reports a finding only when a
value that is provably TAINTED by a remote source reaches a modelled sink.

Same three-valued engine as the verifier: UNKNOWN never produces a finding,
so this adds recall without trading away the precision the verifier buys.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from scanners.problems import scan_problem

from . import java_model as m
from .java_flow import JavaFlow
from .project import ProjectIndex
from .values import Taint, Val

logger = logging.getLogger(__name__)

_NAMES = {
    "injection.sql": "SQL injection",
    "injection.command": "OS command injection",
    "injection.ldap": "LDAP injection",
    "injection.xpath": "XPath injection",
    "path_traversal": "Path traversal",
    "open_redirect": "Open redirect",
    "xss": "Cross-site scripting",
}


class JavaDetector(JavaFlow):
    def __init__(self, parsed: Any, project: ProjectIndex, sink: dict[tuple, dict]) -> None:
        super().__init__(parsed.src, parsed.root, -1, "", project=project, path=parsed.path)
        self.findings = sink

    def _receiver_text(self, node: Any) -> str:
        obj = node.child_by_field_name("object")
        return self.text(obj) if obj is not None else ""

    def _match(self, kind: str, name: str, receiver: Val, args: list[Val], node: Any):
        if kind == "new":
            if name in m.PATH_CTORS:
                return "path_traversal", "CWE-22", None
            if name in m.COMMAND_CTORS:
                return "injection.command", "CWE-78", None
            return None
        if name in m.SINK_METHODS:
            return m.SINK_METHODS[name]
        recv = self._receiver_text(node)
        low = recv.lower()
        if name == "execute" and any(h in low.split(".")[-1] for h in m.SQL_EXECUTE_RECEIVER_HINTS):
            return "injection.sql", "CWE-89", (0,)
        if name == m.LDAP_SEARCH[0] and len(args) >= 2 and ("ctx" in low or "context" in low or "dir" in low):
            return m.LDAP_SEARCH[1:]
        if name in m.XPATH_METHODS and "xpath" in low:
            return "injection.xpath", "CWE-643", (0,)
        if name in m.WRITER_METHODS and receiver.kind == "writer":
            return "xss", "CWE-79", None
        if name == "sendError" and receiver.kind == "response" and len(args) >= 2:
            return "xss", "CWE-81", (1,)
        if (name == "get" and recv.endswith("Paths")) or (name == "of" and recv.endswith("Path")):
            return "path_traversal", "CWE-22", None
        if name in {"setHeader", "addHeader"} and args and str(args[0].const).lower() == "location":
            return "open_redirect", "CWE-601", (1,)
        return None

    def on_call(self, kind: str, name: str, receiver: Val, args: list[Val], node: Any) -> None:
        spec = self._match(kind, name, receiver, args, node)
        if spec is None:
            return
        family, cwe, positions = spec
        picked = args if positions is None else [args[i] for i in positions if i < len(args)]
        if not any(v.dangerous_for(family) == Taint.TAINTED for v in picked):
            return
        line, end = node.start_point[0] + 1, node.end_point[0] + 1
        key = (self.path, line, family)
        self.findings.setdefault(
            key,
            {
                "file_path": self.path,
                "line_start": line,
                "line_end": end,
                "cwe": cwe,
                "cwe_family": family,
                "severity": "high",
                "confidence": "high",
                "category": f"fortknoxx-dataflow-{family}",
                "title": f"{_NAMES.get(family, family)}: remote input reaches {name}()",
                "description": (
                    f"Interprocedural dataflow: attacker-controlled data reaches {name}() "
                    "unsanitized (possibly via calls across methods/files)."
                ),
                "detected_by": "FortKnoxx Dataflow",
                "dataflow": {"status": "confirmed", "engine": "fortknoxx-dataflow-java/1"},
            },
        )


def _called_names(project: ProjectIndex) -> set[str]:
    names: set[str] = set()
    for f in project.files:
        stack = [f.root]
        while stack:
            n = stack.pop()
            if n.type == "method_invocation":
                nm = n.child_by_field_name("name")
                names.add(f.src[nm.start_byte : nm.end_byte].decode("utf-8", "replace"))
            stack.extend(n.named_children)
    return names


def _is_entry(det: JavaDetector, method: Any, called: set[str]) -> bool:
    name = det.text(method.child_by_field_name("name"))
    params = det.text(method.child_by_field_name("parameters"))
    # Framework entry points run even if also called internally (doGet -> doPost).
    return name not in called or any(t in params for t in m.REQUEST_TYPES)


def _report_unchecked(unchecked: list[str], total: int) -> None:
    """A file that crashed the detector was not checked, so the scan must not look clean."""
    if not unchecked:
        return
    what = (
        "Java dataflow detector failed on every one of"
        if len(unchecked) == total
        else f"Java dataflow detector could not check {len(unchecked)} of"
    )
    scan_problem("%s %d file(s), e.g. %s", what, total, min(unchecked))


def scan_java(root: str | Path, files: list[Path] | None = None) -> list[dict[str, Any]]:
    """Detect interprocedural taint flows in all Java files under ``root``."""
    project = ProjectIndex.build(Path(root), files)
    called = _called_names(project)
    findings: dict[tuple, dict] = {}
    unchecked: list[str] = []
    for parsed in project.files:
        try:
            det = JavaDetector(parsed, project, findings)
            for group in list(det.methods.values()):
                for method in group:
                    if _is_entry(det, method, called):
                        det.run_method(method)
        except RecursionError:
            unchecked.append(parsed.path)
            logger.warning("dataflow detector: recursion limit in %s", parsed.path)
        except Exception:  # noqa: BLE001 - one bad file must not stop the scan
            unchecked.append(parsed.path)
            logger.exception("dataflow detector failed on %s", parsed.path)
    _report_unchecked(unchecked, len(project.files))
    logger.info("dataflow detector: %d files, %d findings", len(project.files), len(findings))
    return list(findings.values())
