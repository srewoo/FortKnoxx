"""Set ``reachability`` on vulnerable Python and npm dependency findings."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from ..advisories import is_dependency, package_of
from .files import Walk
from .javascript_answer import JavaScriptCode, javascript_answer
from .js_scan import scan_javascript
from .manifests import ecosystem, javascript_declared, python_declared
from .model import SYMBOL, UNKNOWN, answer
from .names import installed_modules
from .py_scan import scan_python
from .python_answer import PythonCode, python_answer

logger = logging.getLogger(__name__)
Answerer = Callable[[dict[str, Any], str], dict[str, Any]]


def _python(root: str) -> tuple[Answerer, Walk]:
    walk = Walk()
    code = PythonCode(scan_python(root, walk), walk, python_declared(root), installed_modules(root))
    return (lambda finding, package: python_answer(finding, package, code)), walk


def _javascript(root: str) -> tuple[Answerer, Walk]:
    walk = Walk()
    code = JavaScriptCode(scan_javascript(root, walk), walk, javascript_declared(root))
    return (lambda finding, package: javascript_answer(finding, package, code)), walk


_READERS = {"python": _python, "javascript": _javascript}


def _one_language(language: str, findings: list[dict[str, Any]], root: str) -> dict[str, Any]:
    counts: dict[str, Any] = {"status": "complete", "reachable": 0, "not_found": 0, "unknown": 0}
    try:
        answerer, walk = _READERS[language](root)
    except Exception as exc:  # noqa: BLE001 - without the analysis every finding simply stays "unknown"
        logger.exception("Import analysis failed for %s", language)
        answerer, walk = None, Walk()
        counts.update(status="failed", reason=type(exc).__name__)
    for finding in findings:
        package = package_of(finding)[0]
        try:
            result = (
                answerer(finding, package) if answerer else answer(UNKNOWN, "The import analysis failed.")
            )
        except Exception:  # noqa: BLE001 - one odd finding must not take the others' answers away
            logger.exception("Import analysis failed for %s", package)
            result = answer(UNKNOWN, "The import analysis failed for this package.")
        finding["reachability"] = result
        if result["basis"] == SYMBOL:
            finding["reachable"] = True  # the same claim the Go path makes: the vulnerable function is used
        counts[result["status"]] += 1
    counts.update(files=walk.files, unread=len(walk.unread))
    if counts["status"] == "complete" and (walk.unread or walk.truncated):
        counts.update(
            status="partial", reason="too large" if walk.truncated else "some files could not be read"
        )
    return counts


def apply_import_reachability(findings: list[dict[str, Any]], repo_path: str) -> dict[str, dict[str, Any]]:
    """Answer in place; returns ``{language: counts}`` for the scan record. Nothing is hidden or demoted."""
    by_language: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        language = ecosystem(finding) if is_dependency(finding) and package_of(finding)[0] else None
        if language:
            by_language.setdefault(language, []).append(finding)
    return {
        language: _one_language(language, group, repo_path) for language, group in sorted(by_language.items())
    }
