"""The answer for one vulnerable npm package."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .files import Walk
from .js_scan import JsFile
from .manifests import Declared
from .model import IMPORT, NOT_FOUND, REACHABLE, UNKNOWN, Evidence, answer


@dataclass
class JavaScriptCode:
    files: list[JsFile]
    walk: Walk
    declared: Declared


def _import_of(
    code: JavaScriptCode, names: tuple[str, ...], *, test: bool, types: bool = False
) -> Evidence | None:
    for record in code.files:
        if record.test is not test:
            continue
        seen = record.type_imports if types else record.imports
        lines = [seen[n] for n in names if n in seen]
        if lines:
            return Evidence(record.path, min(lines), record.text(min(lines)))
    return None


def _cannot_rule_out(code: JavaScriptCode, package: str, names: tuple[str, ...]) -> str | None:
    """Why "no import found" would be the wrong thing to say, or None."""
    named = next((r.path for r in code.files if not r.test and any(n in r.strings for n in names)), None)
    if named:
        return f"{package} is named in a string in {named}; build tools and frameworks load packages by name."
    dynamic = next((r for r in code.files if r.dynamic and not r.test), None)
    if dynamic:
        return f"{dynamic.path}:{dynamic.dynamic[0]} loads a module whose name is worked out at run time."
    if code.walk.unread:
        return f"{len(code.walk.unread)} file(s) could not be read, for example {code.walk.unread[0]}."
    if code.walk.truncated:
        return "The repository is larger than the analysis reads."
    if not code.declared.readable or not code.declared.found:
        return "A package.json could not be read, so the project's own dependencies are not known."
    if package not in code.declared.direct:
        return f"{package} is installed because another package needs it; that package's use of it is not analysed."
    if package in code.declared.tools:
        return f"{package} ships a command; its use from scripts and build steps is not analysed."
    return None


def javascript_answer(finding: dict[str, Any], package: str, code: JavaScriptCode) -> dict[str, Any]:
    package = package.lower()
    names = (package, *(alias for alias, real in code.declared.aliases.items() if real == package))
    imported = _import_of(code, names, test=False)
    if finding.get("vulnerable_symbols"):
        why = "The advisory names functions; uses of single functions are not analysed for JavaScript."
        return answer(UNKNOWN, why, evidence=imported, looked_for=names)
    if imported:
        return answer(REACHABLE, f"The code imports {package}. Which of its functions are used was not analysed.",
                      basis=IMPORT, evidence=imported, looked_for=names)  # fmt: skip
    if why := _cannot_rule_out(code, package, names):
        return answer(UNKNOWN, why, looked_for=names)
    types = _import_of(code, names, test=False, types=True)
    if types:
        return answer(NOT_FOUND, f"Only the types of {package} are imported; they are removed when the code is built.",
                      evidence=types, looked_for=names)  # fmt: skip
    in_tests = _import_of(code, names, test=True)
    if in_tests:
        return answer(
            NOT_FOUND, f"{package} is imported only in test code.", evidence=in_tests, looked_for=names
        )
    return answer(NOT_FOUND, f"No import of {package} was found in the scanned code.", looked_for=names)
