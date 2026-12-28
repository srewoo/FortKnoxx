"""The answer for one vulnerable PyPI package."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .files import Walk
from .manifests import Declared
from .model import IMPORT, NOT_FOUND, REACHABLE, SYMBOL, UNKNOWN, Evidence, answer
from .names import GUESS, normalise, python_modules
from .py_scan import PyFile


@dataclass
class PythonCode:
    files: list[PyFile]
    walk: Walk
    declared: Declared
    installed: dict[str, tuple[str, ...]] = field(default_factory=dict)


def _matches(imported: str, module: str) -> bool:
    return imported == module or imported.startswith(module + ".")


def _import_of(code: PythonCode, modules: tuple[str, ...], *, test: bool) -> Evidence | None:
    for record in code.files:
        if record.test is not test:
            continue
        lines = [line for name, line in record.imports.items() if any(_matches(name, m) for m in modules)]
        if lines:
            return Evidence(record.path, min(lines), record.text(min(lines)))
    return None


def _use_of(code: PythonCode, symbols: list[str]) -> Evidence | None:
    for record in code.files:
        if record.test:
            continue
        for symbol in symbols:
            lines = [line for name, line in record.uses.items() if _matches(name, symbol)]
            owner, _, method = symbol.rpartition(".")
            if (
                not lines
                and owner.count(".")
                and method in record.attrs
                and any(_matches(n, owner) for n in record.uses)
            ):
                lines = [record.attrs[method]]  # a method of a class this file uses
            if lines:
                return Evidence(record.path, min(lines), record.text(min(lines)))
    return None


def _half_imported(code: PythonCode, modules: tuple[str, ...]) -> Evidence | None:
    """``from google import cloud`` when we look for ``google.cloud.storage``: the rest is an attribute."""
    for record in code.files:
        for name, line in record.imports.items():
            if any(m.startswith(name + ".") for m in modules):
                return Evidence(record.path, line, record.text(line))
    return None


def _named_in_text(code: PythonCode, modules: tuple[str, ...]) -> str | None:
    return next((r.path for r in code.files if not r.test and any(m in r.strings for m in modules)), None)


def _cannot_rule_out(code: PythonCode, package: str, modules: tuple[str, ...], how: str) -> str | None:
    """Why "no import found" would be the wrong thing to say, or None."""
    key = normalise(package)
    if how == GUESS:
        return f"The module that {package} installs is not known, so its imports could not be looked for."
    if named := _named_in_text(code, modules):
        return f"{modules[0]} is named in a string in {named}; frameworks load modules by name."
    dynamic = next((r for r in code.files if r.dynamic and not r.test), None)
    if dynamic:
        return f"{dynamic.path}:{dynamic.dynamic[0]} imports a module whose name is worked out at run time."
    if code.walk.unread:
        return f"{len(code.walk.unread)} Python file(s) could not be read, for example {code.walk.unread[0]}."
    if code.walk.truncated:
        return "The repository is larger than the analysis reads."
    if not code.declared.readable or not code.declared.found:
        return "The project's dependency files could not be read, so its own dependencies are not known."
    if key in code.declared.pulled_in or key not in code.declared.direct:
        return f"{package} is installed because another package needs it; that package's use of it is not analysed."
    return None


def python_answer(finding: dict[str, Any], package: str, code: PythonCode) -> dict[str, Any]:
    modules, how = python_modules(package, code.installed)
    named = tuple(m for m in finding.get("vulnerable_modules") or [] if isinstance(m, str))
    modules = tuple(dict.fromkeys([*modules, *(m.split(".")[0] for m in named)])) if named else modules
    how = "advisory" if named and how == GUESS else how
    symbols = [s for s in finding.get("vulnerable_symbols") or [] if isinstance(s, str) and "." in s]
    imported = _import_of(code, modules, test=False)
    if symbols:
        used = _use_of(code, symbols)
        if used:
            return answer(REACHABLE, f"The code uses {symbols[0]}, which the advisory names.",
                          basis=SYMBOL, evidence=used, looked_for=tuple(symbols))  # fmt: skip
        if imported:
            return answer(UNKNOWN, f"{package} is imported, but no use of {', '.join(symbols[:3])} was found. "
                          "Calls through other names are not followed.", evidence=imported, looked_for=tuple(symbols))  # fmt: skip
    elif imported:
        return answer(REACHABLE, f"The code imports {package}. Which of its functions are used was not analysed.",
                      basis=IMPORT, evidence=imported, looked_for=modules)  # fmt: skip
    if half := _half_imported(code, modules):
        return answer(UNKNOWN, f"A parent of {modules[0]} is imported; whether {modules[0]} is reached through it "
                      "was not followed.", evidence=half, looked_for=modules)  # fmt: skip
    if why := _cannot_rule_out(code, package, modules, how):
        return answer(UNKNOWN, why, looked_for=modules)
    in_tests = _import_of(code, modules, test=True)
    if in_tests:
        return answer(
            NOT_FOUND, f"{package} is imported only in test code.", evidence=in_tests, looked_for=modules
        )
    return answer(
        NOT_FOUND, f"No import of {', '.join(modules[:3])} was found in the scanned code.", looked_for=modules
    )
