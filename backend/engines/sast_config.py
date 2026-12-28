"""Single source of truth for the SAST rule configuration.

WHY a module of its own: the production scan (``server.run_semgrep_scan``)
and the benchmark harness (``benchmarks/harness``) must run the *same*
rules, otherwise published precision/recall numbers describe a scanner
users never get. Both import from here.
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from engines.semgrep_policy import report_skipped, run_marked
from scanners.problems import scan_problem
from utils import scanner_proc

logger = logging.getLogger(__name__)

# Registry packs. Order is irrelevant to Semgrep; kept grouped for review.
SEMGREP_REGISTRY_PACKS: tuple[str, ...] = (
    "p/security-audit",
    "p/owasp-top-ten",
    "p/sql-injection",
    "p/command-injection",
    "p/xss",
    "p/jwt",
    "p/insecure-transport",
    "p/secrets",
    "p/java",
    "p/javascript",
    "p/typescript",
    "p/nodejs",
    "p/python",
    "p/golang",
    "p/php",
    "p/ruby",
    "p/csharp",
    "p/django",
    "p/flask",
    "p/expressjs",  # NB: "p/express" 404s and used to abort the WHOLE scan
    "p/react",
    "p/kubernetes",
    "p/docker",
    "p/ci",
)

CUSTOM_RULES_DIR: Path = Path(__file__).resolve().parents[1] / "rules" / "fortknoxx"


def uses_registry() -> bool:
    """Semgrep's own rules may be used internally, not in a competing or hosted product
    (docs/licensing.md). ``FORTKNOXX_SEMGREP_REGISTRY=0`` scans without them."""
    return os.environ.get("FORTKNOXX_SEMGREP_REGISTRY", "1") != "0"


def _own_configs() -> list[str]:
    """Rule files or folders of your own, separated like PATH in ``FORTKNOXX_SEMGREP_RULES``."""
    return [p for p in os.environ.get("FORTKNOXX_SEMGREP_RULES", "").split(os.pathsep) if p]


def semgrep_configs() -> list[str]:
    """All ``--config`` values for a full FortKnoxx SAST run."""
    configs = [*(SEMGREP_REGISTRY_PACKS if uses_registry() else ()), *_own_configs()]
    if CUSTOM_RULES_DIR.is_dir():
        configs.append(str(CUSTOM_RULES_DIR))
    return configs


_MISSING_PACK_RE = re.compile(r"Failed to download configuration from \S*/c/(p/[\w.-]+)")


def missing_packs(errors: list[dict[str, Any]]) -> set[str]:
    """Registry packs Semgrep could not download (renamed/removed upstream)."""
    found: set[str] = set()
    for err in errors:
        text = f"{err.get('message', '')} {err.get('long_msg', '')}"
        found.update(_MISSING_PACK_RE.findall(text))
    return found


def _has_invalid_rule(errors: list[dict[str, Any]]) -> bool:
    broken = {"InvalidRuleSchemaError", "RuleParseError", "InvalidPatternError"}
    # Semgrep gives some errors a list as their type, e.g. ["PartialParsing", [...]].
    return any((isinstance(e.get("type"), str) and e["type"] in broken)
               or "Invalid YAML" in str(e.get("message", "")) for e in errors)


def parse_semgrep_output(returncode: int, stdout: str, stderr: str = "") -> tuple[list[dict], list[dict]]:
    """Return ``(results, errors)`` from a Semgrep ``--json`` run.

    WHY not gate on the exit code: Semgrep exits 2 when *some* files fail to
    parse yet still emits valid results for every other file, and exits 7 on
    config errors with zero results. Treating "rc not in {0,1}" as an empty
    success (the old behaviour) hid both cases. Here results are kept whenever
    the JSON carries them and every error is logged at ERROR level.
    """
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        shown = (stderr or stdout)[:400] or "no output"
        scan_problem("Semgrep produced non-JSON output (rc=%s): %s", returncode, shown)
        return [], [{"type": "NonJsonOutput", "message": (stderr or "")[:500]}]
    results = data.get("results", []) or []
    errors = data.get("errors", []) or []
    fatal = [e for e in errors if e.get("level", "error") == "error" and not e.get("path")]
    if returncode not in (0, 1) or fatal:
        # Files it can't parse are routine; no results at all, or a broken configuration, isn't.
        report = scan_problem if fatal or not results else logger.warning
        report(
            "Semgrep rc=%s with %d error(s); %d result(s) kept. First: %s",
            returncode, len(errors), len(results),
            (errors[0].get("message") or errors[0].get("long_msg")) if errors else (stderr or "")[:300],
        )
    _report_unchecked_files(errors)
    return results, errors


def _report_unchecked_files(errors: list[dict]) -> None:
    """A file Semgrep gave up on is a gap; one it parsed only in part is routine."""
    gave_up = {
        str(e["path"])
        for e in errors
        if e.get("path") and re.search(r"timeout|memory|too ?many|fatal|stack", str(e.get("type")), re.I)
    }
    if gave_up:
        scan_problem("Semgrep gave up on %d files, e.g. %s", len(gave_up), min(gave_up))


# After the registry packs timed out: what the local rules get, inside the scanner's own time limit.
LOCAL_RETRY_S = 600


def _invoke(
    semgrep_bin: str, target: str, configs: list[str], timeout: int, extra_args: tuple[str, ...],
    writable: tuple[str, ...] = (),
) -> scanner_proc.ScannerResult:
    env = {"PATH": os.path.dirname(semgrep_bin) + os.pathsep + os.environ.get("PATH", "")}
    env["SEMGREP_SEND_METRICS"] = os.environ.get("SEMGREP_SEND_METRICS", "off")
    local = [cfg for cfg in configs if os.path.exists(cfg)]
    cmd = [semgrep_bin, "--json", "--metrics=off", *extra_args]
    for cfg in configs:
        cmd.extend(["--config", cfg])
    return run_marked(
        cmd, target, timeout=timeout, extra_env=env,
        needs_network=len(local) < len(configs), readable=local, writable=writable,
    )  # fmt: skip


def _has_report(stdout: str) -> bool:
    try:
        json.loads(stdout)
    except json.JSONDecodeError:
        return False
    return True


def _named_in_errors(configs: list[str], errors: list[dict]) -> set[str]:
    """Rule files or folders of this machine that Semgrep says it could not read."""
    text = " ".join(
        str(part)
        for e in errors
        if not e.get("path")
        for part in (e.get("message"), *(span.get("file") for span in e.get("spans") or []))
    )
    return {c for c in configs if re.search(re.escape(c) + rf"(?=$|[\s:{re.escape(os.sep)}])", text)}


def _without(configs: list[str], gone: set[str]) -> list[str] | None:
    scan_problem("Semgrep ran without rules it could not load: %s", ", ".join(sorted(gone)))
    return [c for c in configs if c not in gone] or None


def _usable_configs(proc: Any, configs: list[str], errors: list[dict]) -> list[str] | None:
    """What to retry with after a run without results, or None when retrying cannot help.

    Whatever is left out is reported: a scan that ran fewer rules is not a clean one.
    """
    local = [c for c in configs if os.path.exists(c)]
    from_registry = len(local) < len(configs)
    # A registry that cannot be reached ends Semgrep with no report at all, local rules included.
    if local and from_registry and not _has_report(proc.stdout):
        scan_problem(
            "Semgrep could not run the registry rule packs (exit code %s), most likely because "
            "they could not be downloaded; only the local rules ran",
            proc.returncode,
        )
        return local
    # A renamed pack, or a broken rule file here: leave out just that one.
    if gone := missing_packs(errors) or _named_in_errors(local, errors):
        return _without(configs, gone)
    unusable = proc.returncode not in (0, 1) and any(not e.get("path") for e in errors)
    # A proxy's block page or a mirror's junk is a "rule pack" Semgrep cannot read. It can look
    # like an invalid rule, so our own rules are tried alone before any of them is blamed.
    if unusable and local and from_registry:
        scan_problem(
            "Semgrep could not use the registry rule packs (exit code %s): %s; only the local rules ran",
            proc.returncode,
            str(errors[0].get("message") or errors[0].get("long_msg"))[:200],
        )
        return local
    if _has_invalid_rule(errors) and str(CUSTOM_RULES_DIR) in configs:
        return _without(configs, {str(CUSTOM_RULES_DIR)})  # a broken rule must not kill all of SAST
    return None


def run_semgrep(
    semgrep_bin: str,
    target: str,
    *,
    configs: list[str] | None = None,
    timeout: int = 900,
    extra_args: tuple[str, ...] = (),
    oversized_is_a_gap: bool = True,
    processes: list | None = None,
    writable: tuple[str, ...] = (),
) -> tuple[list[dict], list[dict]]:
    """Run Semgrep with the FortKnoxx rule set; survive rules that cannot be loaded.

    One 404'd pack makes Semgrep abort the entire run (rc 7, zero results), and
    an unreachable registry does too. Losing some rules beats losing all of SAST.
    ``processes`` receives each finished run, for callers that must judge its exit code.
    ``writable`` names the folders ``extra_args`` makes Semgrep write to: the sandbox hides any other.
    """
    configs = list(configs or semgrep_configs())
    results: list[dict] = []
    errors: list[dict] = []
    stdout = ""
    for _attempt in range(3):  # registry unreachable, then a broken local rule
        local = [c for c in configs if os.path.exists(c)]
        try:
            proc = _invoke(semgrep_bin, target, configs, timeout, extra_args, writable)
        except subprocess.TimeoutExpired:
            if not local or len(local) == len(configs):
                raise  # nothing smaller to fall back to
            # An unreachable registry is retried pack after pack until the time is up.
            scan_problem(
                "Semgrep did not finish within %d seconds with the registry rule packs, most likely "
                "because they could not be downloaded; only the local rules ran",
                timeout,
            )
            configs, timeout = local, min(timeout, LOCAL_RETRY_S)
            continue
        if processes is not None:
            processes.append(proc)
        stdout = proc.stdout
        errors = []
        if _has_report(proc.stdout):
            results, errors = parse_semgrep_output(proc.returncode, proc.stdout, proc.stderr)
        retry = None if results else _usable_configs(proc, configs, errors)
        if retry is None:
            if not _has_report(proc.stdout):
                results, errors = parse_semgrep_output(proc.returncode, proc.stdout, proc.stderr)
            break
        configs = retry
    report_skipped(stdout, oversized_is_a_gap)
    return results, errors
