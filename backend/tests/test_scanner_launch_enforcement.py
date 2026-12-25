"""No scanner starts a process except through utils/scanner_proc.py (ADR-019)."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
EXCLUDED: tuple[str, ...] = ()
# Also run tools over a checkout.
ALSO_COVERED = (
    "services/scan_pipeline/core_runners.py",
    "services/autofix.py",
    "services/blame.py",
    "engines/sast_config.py",
    "engines/tiers.py",
    "utils/scanner_health.py",
    "services/scan_pipeline/repo_clone.py",
    "settings/git_integration.py",
)
_ASYNC = {"create_subprocess_exec", "create_subprocess_shell"}
_STARTS = {
    "subprocess": {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"},
    "asyncio": _ASYNC,
    "asyncio.subprocess": _ASYNC,
    "os": {"system", "popen", "posix_spawn", "posix_spawnp", "fork", "forkpty"},
}
_OS_FAMILIES = ("exec", "spawn")
_LOOP_METHODS = ("subprocess_exec", "subprocess_shell")
_FORBIDDEN_MODULES = ("pty", "multiprocessing")


def _starts(module: str, name: str) -> bool:
    return name in _STARTS.get(module, ()) or (module == "os" and name.startswith(_OS_FAMILIES))


def _dotted(node: ast.AST, aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, "")
    if isinstance(node, ast.Attribute) and (base := _dotted(node.value, aliases)):
        return f"{base}.{node.attr}"
    return ""


def _imports(tree: ast.Module) -> tuple[dict[str, str], list[int]]:
    """What each imported name stands for, and the lines whose import alone is a way around."""
    aliases: dict[str, str] = {}
    lines = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                aliases[alias.asname or top] = alias.name if alias.asname else top
                if top in _FORBIDDEN_MODULES:
                    lines.append(node.lineno)
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0] in _FORBIDDEN_MODULES:
                lines.append(node.lineno)
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
                if _starts(node.module, alias.name) or (alias.name == "*" and node.module in _STARTS):
                    lines.append(node.lineno)
    return aliases, lines


def _is_start(node: ast.AST, aliases: dict[str, str]) -> bool:
    if isinstance(node, ast.Attribute):
        return node.attr in _LOOP_METHODS or _starts(_dotted(node.value, aliases), node.attr)
    if isinstance(node, ast.Call) and ast.unparse(node.func) == "getattr" and len(node.args) > 1:
        module, name = _dotted(node.args[0], aliases), node.args[1]
        if isinstance(name, ast.Constant):
            return _starts(module, str(name.value))
        return module in _STARTS  # a name decided at run time could be any of them
    return False


def direct_launches(source: str) -> list[int]:
    """Lines that start a process, or hand over a function that does (``to_thread(subprocess.run, ...)``)."""
    tree = ast.parse(source)
    aliases, lines = _imports(tree)
    lines += [node.lineno for node in ast.walk(tree) if _is_start(node, aliases)]
    return sorted(set(lines))


def _covered() -> list[str]:
    scanners = (str(p.relative_to(BACKEND)) for p in sorted((BACKEND / "scanners").rglob("*.py")))
    return [path for path in scanners if not (EXCLUDED and path.startswith(EXCLUDED))] + list(ALSO_COVERED)


@pytest.mark.parametrize("path", _covered())
def test_processes_start_only_through_the_launcher(path):
    lines = direct_launches((BACKEND / path).read_text())
    assert lines == [], f"{path}: start tools with utils.scanner_proc (lines {lines})"


@pytest.mark.parametrize(
    "bypass",
    [
        "import subprocess\nsubprocess.run(['x'])",
        "import subprocess as sp\nsp.Popen(['x'])",
        "from subprocess import check_output\n",
        "import asyncio, subprocess\nasyncio.to_thread(subprocess.run, ['x'])",
        "import asyncio\nasyncio.create_subprocess_shell('x')",
        "import os\nos.execv('/bin/x', [])",
        "import os\nos.system('x')",
        "from os import spawnl\n",
        "import pty\n",
        "import asyncio\nasyncio.subprocess.create_subprocess_exec('x')",
        "import asyncio.subprocess\nasyncio.subprocess.create_subprocess_shell('x')",
        "from asyncio import subprocess as sp\nsp.create_subprocess_exec('x')",
        "from asyncio.subprocess import create_subprocess_exec\n",
        "from subprocess import *\n",
        "from asyncio import *\n",
        "import subprocess\ngetattr(subprocess, 'run')(['x'])",
        "import subprocess as sp\ngetattr(sp, name)(['x'])",
        "async def f(loop):\n    await loop.subprocess_exec(P, 'x')",
        "async def f(loop):\n    await loop.subprocess_shell(P, 'x')",
    ],
)
def test_the_check_sees_the_ways_around_it(bypass):
    assert direct_launches(bypass)


def test_the_check_allows_what_wrappers_need():
    source = "import subprocess, os\nfrom utils import scanner_proc\nscanner_proc.run(['x'])\n"
    source += "x = subprocess.TimeoutExpired, subprocess.CompletedProcess, subprocess.PIPE, os.path\n"
    source += "import asyncio\nfrom asyncio import subprocess as sp\n"
    source += "y = sp.PIPE, asyncio.subprocess.DEVNULL, getattr(os, 'environ'), getattr(x, 'run')\n"
    assert direct_launches(source) == []


def test_every_launch_says_what_the_tool_needs():
    """``needs_network`` is required, so this only fails for a launch that would raise at run time."""
    missing = []
    for path in _covered():
        for node in ast.walk(ast.parse((BACKEND / path).read_text())):
            if not isinstance(node, ast.Call):
                continue
            target = ast.unparse(node.func)
            handed_over = target == "asyncio.to_thread" and ast.unparse(node.args[0]) == "scanner_proc.run"
            launch = handed_over or target in ("scanner_proc.run", "scanner_proc.create_subprocess_exec")
            if launch and not any(k.arg == "needs_network" for k in node.keywords):
                missing.append(f"{path}:{node.lineno}")
    assert missing == []


def test_only_cloud_auditors_keep_the_accounts_home():
    cloud = {p for p in _covered() if "cloud=True" in (BACKEND / p).read_text()}
    assert cloud == {
        "scanners/kube_bench_scanner.py",
        "scanners/kube_hunter_scanner.py",
        "scanners/prowler_scanner.py",
    }


_MAY_START = {
    "utils/scanner_proc.py",  # the launcher itself
    "utils/scanner_sandbox.py",  # asks bubblewrap whether it works on this machine
    "scanner_contracts/check.py",  # git on fixture files this repository wrote itself
    "services/specialist_containers.py",  # called by nothing in the product; its runner is handed in
}
_NOT_PRODUCT = ("venv/", ".venv/", "tests/", ".tools/", "node_modules/", "scripts/")


def test_nothing_else_in_the_backend_starts_a_process():
    """Git, ZAP's Docker client and every future tool: found here before they ship."""
    found = {}
    for path in sorted(BACKEND.rglob("*.py")):
        name = str(path.relative_to(BACKEND))
        if name.startswith(_NOT_PRODUCT) or name in _MAY_START:
            continue
        if lines := direct_launches(path.read_text()):
            found[name] = lines
    assert found == {}
