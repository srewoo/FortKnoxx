"""Run the harness's engines, but fail closed.

``benchmarks/harness/scanners.py`` returns an empty list when a tool is missing
or breaks, which would read here as "the flaw was missed". These wrappers use
the same binaries, rules and triage and report the failure instead.
"""

from __future__ import annotations

import json
import logging
import subprocess
import tempfile
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from benchmarks.harness import scanners as harness

from engines import sast_config  # noqa: E402, I001 - the harness puts backend on sys.path
from engines.triage.cwe_map import normalise_cwe  # noqa: E402
from engines.triage.dataflow import detector  # noqa: E402
from engines.triage.dataflow.project import iter_java_files  # noqa: E402
from scanners.problems import start_collecting  # noqa: E402
from utils.scanner_env import scanner_env  # noqa: E402

from . import gosec_env
from .score import Run

PIPELINE = {
    "python": ("semgrep", "bandit"),
    "go": ("semgrep", "gosec"),
    "javascript": ("semgrep",),
    "java": ("semgrep",),
}
_SEMGREP_TIMEOUT = 1800
_TRIAGE_LOCK = threading.Lock()


class EngineError(RuntimeError):
    """The engine did not check the code, so nothing can be said about it."""


def find_engine(name: str) -> str | None:
    if name == "semgrep":
        return harness._semgrep_bin()
    extra = harness._BACKEND / ("venv" if name == "bandit" else ".tools") / "bin"
    return harness._find_bin((name,), (extra,))


class _Messages(logging.Handler):
    """What this thread logs: some parts of the product only log what they could not do."""

    def __init__(self, level: int) -> None:
        super().__init__(level)
        self.thread = threading.get_ident()
        self.found: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        if record.thread == self.thread:
            self.found.append(record)


@contextmanager
def _logged(logger: logging.Logger, level: int) -> Iterator[list[logging.LogRecord]]:
    handler = _Messages(level)
    logger.addHandler(handler)
    try:
        yield handler.found
    finally:
        logger.removeHandler(handler)


def _relative(path: str, root: Path) -> str:
    found = Path(path)
    found = (found if found.is_absolute() else root / found).resolve()
    base = root.resolve()
    return found.relative_to(base).as_posix() if found.is_relative_to(base) else path


def _scanned(report: Path, root: Path) -> set[str]:
    paths = json.loads(report.read_text())["paths"]["scanned"]
    return {_relative(str(path), root) for path in paths}


def _semgrep(binary: str, root: Path, flaw_file: str) -> list[dict]:
    problems = start_collecting()
    with tempfile.TemporaryDirectory() as scratch, _logged(sast_config.logger, logging.ERROR) as logged:
        # ``run_semgrep`` does not return which files were scanned, so Semgrep writes a copy.
        copy = Path(scratch).resolve() / "semgrep.json"
        results, errors = sast_config.run_semgrep(
            binary, str(root), timeout=_SEMGREP_TIMEOUT,
            extra_args=("--no-git-ignore", f"--json-output={copy}"),
            oversized_is_a_gap=False,  # only the flawed file matters, and it is checked below
            writable=(str(copy.parent),),
        )  # fmt: skip
        # "gave up on N files" matters only when the flawed file is one of them.
        broken = [p for p in problems if not p.startswith("Semgrep gave up on")]
        broken += [record.getMessage() for record in logged]
        fatal = [e for e in errors if e.get("level", "error") == "error" and not e.get("path")]
        if broken or fatal:
            raise EngineError((broken or [str(fatal[0].get("message"))])[0][:300])
        # Any error on the flawed file, a partial parse included, leaves part of it unchecked.
        for error in errors:
            if error.get("path") and _relative(str(error["path"]), root) == flaw_file:
                raise EngineError(f"could not check {flaw_file}: {error.get('type')}")
        if flaw_file not in _scanned(copy, root):
            raise EngineError(f"did not scan {flaw_file} (ignored, too large or not a supported language)")
    findings = []
    for r in results:
        cwes = ((r.get("extra") or {}).get("metadata") or {}).get("cwe") or [None]
        for cwe in cwes if isinstance(cwes, list) else [cwes]:
            findings.append({
                "file": r.get("path"), "line": (r.get("start") or {}).get("line"),
                "end_line": (r.get("end") or {}).get("line"), "cwe": normalise_cwe(cwe), "rule_id": r.get("check_id"),
            })  # fmt: skip
    return findings


def _json_report(cmd: list[str], cwd: Path, env: dict[str, str] | None) -> dict:
    done = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=1800, check=False)
    if done.returncode not in (0, 1):
        raise EngineError(f"exited {done.returncode}: {done.stderr.strip()[-300:]}")
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        raise EngineError(f"wrote no readable report: {done.stderr.strip()[-300:]}") from exc


def _bandit(binary: str, root: Path, flaw_file: str) -> list[dict]:
    report = _json_report([binary, "-r", "-f", "json", "-q", str(root)], root, scanner_env())
    for error in report["errors"]:
        if _relative(str(error.get("filename")), root) == flaw_file:
            raise EngineError(f"could not check {flaw_file}: {error.get('reason')}")
    analysed = {_relative(str(path), root) for path in report["metrics"] if path != "_totals"}
    if flaw_file.endswith((".py", ".pyw")) and flaw_file not in analysed:
        raise EngineError(f"did not scan {flaw_file}")
    return [
        {"file": r["filename"], "line": r["line_number"], "cwe": normalise_cwe((r.get("issue_cwe") or {}).get("id")),
         "rule_id": r.get("test_id")}
        for r in report["results"]
    ]  # fmt: skip


def _gosec(binary: str, root: Path, flaw_file: str, go_cache: Path) -> list[dict]:
    module = gosec_env.module_root(root, flaw_file)
    env = scanner_env(**gosec_env.overrides(go_cache))
    report = _json_report([binary, "-fmt=json", "./..."], module, env)
    gap = gosec_env.unchecked(report, root, flaw_file) or gosec_env.not_compiled(module, root, flaw_file, env)
    if gap:
        raise EngineError(gap)
    findings = []
    for r in report.get("Issues") or []:
        first, _, last = str(r.get("line") or "0").partition("-")
        findings.append({
            "file": r.get("file"), "line": int(first), "end_line": int(last or first),
            "cwe": normalise_cwe((r.get("cwe") or {}).get("id")), "rule_id": r.get("rule_id"),
        })  # fmt: skip
    return findings


def _cross_file(root: Path, flaw_file: str) -> list[dict]:
    findings, problems, summary = harness.analyse_cross_file(root)
    if problems:
        raise EngineError(problems[0])
    # The engine counts the files it passed over without naming them.
    if summary.files_not_analysed:
        raise EngineError(f"passed over {summary.files_not_analysed} file(s), {flaw_file} may be one")
    return findings


def run_engine(name: str, root: Path, flaw_file: str, *, go_cache: Path | None = None) -> Run:
    binary = None if name == "cross_file" else find_engine(name)
    if not binary and name != "cross_file":
        return Run([], f"{name}: not installed")
    try:
        if name == "cross_file":
            findings = _cross_file(root, flaw_file)
        elif name == "gosec":
            findings = _gosec(binary, root, flaw_file, go_cache or root.parent / "gocache")
        else:
            findings = (_semgrep if name == "semgrep" else _bandit)(binary, root, flaw_file)
    except (EngineError, OSError, RuntimeError, subprocess.TimeoutExpired, KeyError, ValueError) as exc:
        return Run([], f"{name}: {exc}"[:400])
    return Run([{**f, "file": _relative(str(f["file"]), root), "engine": name} for f in findings])


def scan_tree(
    language: str, root: Path, flaw_file: str, go_cache: Path, *, cross_file: bool = False
) -> dict[str, Run]:
    """``semgrep`` is the raw engine; ``fortknoxx`` is the harness's pipeline over the same results."""
    # The cross-file rules cover no Go.
    names = PIPELINE[language] + (("cross_file",) if cross_file and language != "go" else ())
    runs = {name: run_engine(name, root, flaw_file, go_cache=go_cache) for name in names}
    failure = next((r.failure for r in runs.values() if r.failure), None)
    if failure:
        return {"semgrep": runs["semgrep"], "fortknoxx": Run([], failure)}
    try:
        kept = _product_findings(root, flaw_file, runs)
    except EngineError as exc:
        return {"semgrep": runs["semgrep"], "fortknoxx": Run([], str(exc)[:400])}
    except Exception as exc:  # any crash in triage is a failed run, never a miss
        logging.getLogger(__name__).exception("triage failed on %s", root)
        return {
            "semgrep": runs["semgrep"],
            "fortknoxx": Run([], f"triage: {type(exc).__name__}: {exc}"[:400]),
        }
    return {"semgrep": runs["semgrep"], "fortknoxx": Run(kept)}


def _product_findings(root: Path, flaw_file: str, runs: dict[str, Run]) -> list[dict]:
    base = root.resolve()
    # The detector passes over large files and build folders without saying so.
    if flaw_file.endswith(".java") and base / flaw_file not in iter_java_files(base):
        raise EngineError(f"the dataflow detector does not read {flaw_file} (too large or a skipped folder)")
    union = [
        {**f, "file": str(base / f["file"]), "scanner": "fortknoxx"}
        for r in runs.values()
        for f in r.findings
    ]
    # The Java dataflow detector only logs a file it died on.
    with _TRIAGE_LOCK, _logged(detector.logger, logging.WARNING) as lost:
        kept = harness.product_triage(union, base)
    if any(_relative(str(arg), root) == flaw_file for record in lost for arg in record.args or ()):
        raise EngineError(f"the dataflow detector failed on {flaw_file}")
    return [{**f, "file": _relative(str(f["file"]), root)} for f in kept]
