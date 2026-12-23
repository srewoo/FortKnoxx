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
from pathlib import Path
from typing import Any

from scanners.problems import scan_problem
from utils.scanner_env import scanner_env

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
    return any(e.get("type") in {"InvalidRuleSchemaError", "RuleParseError", "InvalidPatternError"}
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
        scan_problem("Semgrep produced non-JSON output (rc=%s): %s", returncode, (stderr or stdout)[:400])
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


def run_semgrep(
    semgrep_bin: str,
    target: str,
    *,
    configs: list[str] | None = None,
    timeout: int = 900,
    extra_args: tuple[str, ...] = (),
) -> tuple[list[dict], list[dict]]:
    """Run Semgrep with the FortKnoxx rule set; survive a removed registry pack.

    One 404'd pack makes Semgrep abort the entire run (rc 7, zero results).
    We drop the missing pack(s), log loudly so the config gets fixed, and
    retry once — losing one pack beats losing all of SAST.
    """
    import subprocess

    configs = list(configs or semgrep_configs())
    env = {**scanner_env(), "PATH": os.path.dirname(semgrep_bin) + os.pathsep + os.environ.get("PATH", "")}
    env.setdefault("SEMGREP_SEND_METRICS", "off")
    results: list[dict] = []
    errors: list[dict] = []
    for _attempt in range(2):
        cmd = [semgrep_bin, "--json", "--quiet", "--metrics=off", *extra_args]
        for cfg in configs:
            cmd.extend(["--config", cfg])
        cmd.append(target)
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
        results, errors = parse_semgrep_output(proc.returncode, proc.stdout, proc.stderr)
        if results:
            break
        gone = missing_packs(errors)
        if not gone and _has_invalid_rule(errors) and str(CUSTOM_RULES_DIR) in configs:
            gone = {str(CUSTOM_RULES_DIR)}  # a broken local rule must not kill all of SAST
        if not gone:
            break
        logger.error("Semgrep config(s) unusable, retrying without: %s", sorted(gone))
        configs = [c for c in configs if c not in gone]
    return results, errors
