"""Production hook for the dataflow verifier.

Runs after scanning, before the (optional, paid) LLM triage. Each SAST
finding in a verifiable family is re-checked with intraprocedural dataflow:

* ``refuted``   -> moved to ``suppressed`` (never deleted) with the reason, so
                   it stays auditable in the scan document and the UI.
* ``confirmed`` -> kept; confidence raised (a concrete source->sink path).
* ``unknown``/``unsupported`` -> kept unchanged (fail open).

Languages are looked up in ``dataflow.registry`` (Java, Python, JS/TS, Go). Default-on;
``FORTKNOXX_DATAFLOW_VERIFY=0`` disables everything for a fast rollback and
``FORTKNOXX_DATAFLOW_VERIFY_<LANG>=0`` (e.g. ``..._PYTHON=0``) one language.
"""

from __future__ import annotations

import logging
import os
from collections import Counter
from pathlib import Path
from typing import Any

from .cwe_map import canonical_cwe_family
from .dataflow import verify_file
from .dataflow.registry import adapter_for

logger = logging.getLogger(__name__)


def enabled() -> bool:
    return os.environ.get("FORTKNOXX_DATAFLOW_VERIFY", "1") != "0"


def _resolve(path: str, repo_path: str | None) -> Path | None:
    p = Path(path)
    if not p.is_absolute() and repo_path:
        p = Path(repo_path) / p
    try:
        p = p.resolve()
        if repo_path and not p.is_relative_to(Path(repo_path).resolve()):
            return None  # never read outside the scanned checkout
    except (OSError, ValueError):
        return None
    return p if p.is_file() else None


def _project_for(findings: list[dict[str, Any]], repo_path: str | None):
    """One cross-file index per scan, only if there is Java to verify."""
    if not repo_path or adapter_for("x.java") is None:
        return None
    if not any(str(f.get("file_path", "")).endswith(".java") for f in findings):
        return None
    try:
        from .dataflow.project import ProjectIndex

        return ProjectIndex.build(Path(repo_path).resolve())
    except Exception:  # noqa: BLE001 - fall back to single-file verification
        logger.exception("could not build Java project index; verifying per file")
        return None


def _language_projects(findings: list[dict[str, Any]], repo_path: str | None) -> dict[str, Any]:
    """Cross-file indexes from adapters that offer ``build_project(repo_path, files)``."""
    if not repo_path:
        return {}
    files: dict[str, list[str]] = {}
    adapters: dict[str, Any] = {}
    for f in findings:
        path = str(f.get("file_path") or "")
        adapter = adapter_for(path) if path else None
        if adapter is not None and hasattr(adapter, "build_project"):
            adapters[adapter.language] = adapter
            files.setdefault(adapter.language, []).append(path)
    projects: dict[str, Any] = {}
    for language, adapter in adapters.items():
        try:
            projects[language] = adapter.build_project(str(Path(repo_path).resolve()), files[language])
        except Exception:  # noqa: BLE001 - fall back to single-file verification
            logger.exception("could not build %s project index; verifying per file", language)
    return projects


def _engine_stands(finding: dict[str, Any], verdict: Any, counts: Counter[str]) -> bool:
    """True where the engine followed the data across files, further than this verifier reads."""
    if not finding.get("cross_file"):
        return False
    if verdict.status == "refuted":
        finding["verifier_note"] = f"The single-file verifier disagrees: {verdict.reason}"
        counts["disputed"] += 1
    return True


def apply_dataflow_verification(
    findings: list[dict[str, Any]], repo_path: str | None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    """Return ``(kept, suppressed, counts)``. Never raises."""
    kept: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    java_project = _project_for(findings, repo_path)
    projects = _language_projects(findings, repo_path)
    for f in findings:
        family = f.get("cwe_family") or canonical_cwe_family(f.get("cwe") or f.get("cwe_id"))
        path = f.get("file_path")
        line = f.get("line_start") or 0
        adapter = adapter_for(str(path)) if path else None
        if adapter is None or family not in adapter.verifiable_families or not line:
            kept.append(f)
            continue
        resolved = _resolve(str(path), repo_path)
        if resolved is None:
            kept.append(f)
            counts["unknown"] += 1
            continue
        project = projects.get(adapter.language, java_project if adapter.language == "java" else None)
        verdict = verify_file(resolved, int(line), family, f.get("line_end") or None, project=project)
        counts[verdict.status] += 1
        if f.get("taint_trace") and _engine_stands(f, verdict, counts):
            kept.append(f)
            continue
        if not f.get("taint_trace"):
            f["dataflow"] = {"status": verdict.status, "reason": verdict.reason, "engine": adapter.engine_id}
        if verdict.status == "refuted":
            f["suppressed_reason"] = f"dataflow: {verdict.reason}"
            suppressed.append(f)
        else:
            if verdict.status == "confirmed" and not f.get("taint_trace"):
                f["confidence"] = "high"
            kept.append(f)
    logger.info("Dataflow verification: %s", dict(counts))
    return kept, suppressed, dict(counts)
