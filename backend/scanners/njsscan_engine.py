"""Run njsscan's rules without its slow way of starting Semgrep.

njsscan hands Semgrep every file as a separate argument. With ~5,000 files that
takes far longer than the scan: a repository Semgrep finishes in 30 seconds was
still running after 8 minutes. So Semgrep gets njsscan's rules and the folder,
and njsscan itself only checks the HTML templates, which it does quickly.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Any

from engines.semgrep_policy import report_skipped, run_marked
from scanners.inline_suppression import suppression_fields
from utils import scanner_proc

_ABOUT = """
import json
from libsast import standards
from njsscan import settings as s
print(json.dumps({
    "rules": s.SGREP_RULES_DIR,
    "good": sorted(s.GOOD_CONTROLS_ID),
    "templates": sorted(s.TEMPLATE_FILE_EXTENSIONS),
    "standards": standards.get_standards(),
}))
"""
_SKIP_DIRS = frozenset({".git", "node_modules", "bower_components", "vendor"})
_MAX_TEMPLATE_BYTES = 1_000_000


@lru_cache(maxsize=4)
def about(njsscan: str) -> dict[str, Any]:
    """njsscan's rule folder and settings, asked from the Python it is installed in."""
    script = Path(njsscan).resolve()
    python = script.parent / "python"  # an isolated environment, as our installers create it
    if python.exists():
        cmd = [str(python), "-c", _ABOUT]
    else:
        shebang = script.read_text(encoding="utf-8", errors="replace").splitlines()[0]
        if not shebang.startswith("#!"):
            raise RuntimeError("njsscan is not a Python script; cannot find its rules")
        cmd = [*shebang[2:].split(), "-c", _ABOUT]
    result = scanner_proc.run(cmd, capture_output=True, text=True, timeout=60, needs_network=False)
    if result.returncode != 0:
        raise RuntimeError(f"njsscan's rules could not be read: {result.stderr[-300:]}")
    return json.loads(result.stdout)


def _expand(metadata: dict[str, Any], standards: dict[str, dict[str, str]]) -> dict[str, Any]:
    """``cwe-89`` -> ``CWE-89: Improper Neutralization ...``, as njsscan reports it."""
    return {k: standards.get(k, {}).get(v, v) if isinstance(v, str) else v for k, v in metadata.items()}


def _matched_lines(path: str, start: int, end: int) -> str:
    # Semgrep returns "requires login" instead of the code.
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(line[:300] for line in lines[start - 1 : min(end, start + 11)])


def group_by_rule(results: list[dict[str, Any]], info: dict[str, Any]) -> dict[str, Any]:
    """Semgrep results in the shape of njsscan's ``nodejs`` section."""
    rules: dict[str, Any] = {}
    for result in results:
        rule_id, extra = result["check_id"].rsplit(".", 1)[-1], result["extra"]
        if rule_id in info["good"]:
            continue  # reports that a protection is present
        start, end = result["start"]["line"], result["end"]["line"]
        metadata = _expand(extra.get("metadata") or {}, info["standards"])
        rule = rules.setdefault(
            rule_id,
            {
                "files": [],
                "metadata": {**metadata, "description": extra["message"], "severity": extra["severity"]},
            },
        )
        text = _matched_lines(result["path"], start, end)
        entry = {"file_path": result["path"], "match_lines": [start, end], "match_string": text}
        rule["files"].append({**entry, **suppression_fields(result)})
    return rules


def scan_code(semgrep: str, repo_path: str, info: dict[str, Any], timeout: int) -> dict[str, Any]:
    cmd = [semgrep, "scan", "--metrics=off", "--disable-version-check", "--no-rewrite-rule-ids"]
    cmd += ["--json", "--config", info["rules"]]
    result = run_marked(cmd, repo_path, timeout=timeout, needs_network=False, readable=[info["rules"]])
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"njsscan rules failed (rc {result.returncode}): {result.stderr[-300:]}") from exc
    if result.returncode not in (0, 1):
        raise RuntimeError(
            f"njsscan rules failed (rc {result.returncode}): {str(report.get('errors'))[:300]}"
        )
    report_skipped(result.stdout)
    return group_by_rule(report.get("results") or [], info)


def _copy_templates(repo_path: str, target: str, extensions: set[str]) -> int:
    count = 0
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for name in files:
            source = Path(root) / name
            if source.suffix.lower() not in extensions or source.is_symlink():
                continue
            if source.stat().st_size > _MAX_TEMPLATE_BYTES:
                continue
            copy = Path(target) / source.relative_to(repo_path)
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, copy)
            count += 1
    return count


def scan_templates(njsscan: str, repo_path: str, info: dict[str, Any], timeout: int) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="fkx-njsscan-") as work:
        work = os.path.realpath(work)
        if not _copy_templates(repo_path, work, set(info["templates"])):
            return {}
        result = scanner_proc.run(
            [njsscan, "--json", work], capture_output=True, text=True, timeout=timeout,
            needs_network=False, checkout=work,
        )  # fmt: skip
        if not result.stdout:
            if result.returncode not in (0, 1):
                raise RuntimeError(f"njsscan exited {result.returncode}: {result.stderr[-300:]}")
            return {}
        rules = json.loads(result.stdout).get("templates") or {}
        for rule in rules.values():
            for match in rule.get("files") or []:
                match["file_path"] = os.path.relpath(os.path.realpath(match["file_path"]), work)
        return rules
