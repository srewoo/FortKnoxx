"""Second opinion from the user's configured LLM on code findings.

It can move a finding to "needs review", never delete one. Secrets are never
sent to it, and values that look like keys are masked in the code it sees.
On by default once a provider is set up. Rollback: ``FORTKNOXX_TRIAGE=0``.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
from pathlib import Path
from typing import Any

from auth.principal import tenant_key
from engines.triage.advisories import SEVERITY_ORDER, is_dependency
from engines.triage.evidence_gate import review_reason
from engines.triage.placeholder_secrets import is_secret_finding
from engines.triage.secret_tier import looks_random

logger = logging.getLogger(__name__)

_CONTEXT_LINES = 15
_LINE_CHARS = 300
_MASK_WINDOW = 20_000  # secrets are masked before lines are cut to what the model sees
# A model's opinion is advice: the text it judges comes from the scanned repository, so it
# never moves what the release gate blocks (allow_ai_suppression is off).
_NEVER_DEMOTED = frozenset({"critical", "high"})
_MIN_CONFIDENCE = 0.7
_PROMPT_VERSION = 2  # verdicts given before repository text was fenced off are not reused
_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-.]{16,}")
_NAME_BEFORE = (
    r"(?:passw(?:or)?d|pwd|passphrase|secret|token|api_?key|credential)\w*[\"'`\]]*\s*(?::=|=>|==|[:=,])\s*"
)
_NAMED_VALUE = re.compile(rf"({_NAME_BEFORE})([\"'`])(?!\2)(.*?)\2", re.I)
_BARE_VALUE = re.compile(
    rf"^(\d+: \s*(?:export |- )?[\w.-]*{_NAME_BEFORE})([^\s\"'`()\[\]{{}}$]+)\s*$", re.I | re.M
)
_URL_PASSWORD = re.compile(r"(://[^\s:/@\"']*:)[^\s@/\"']+(?=@)")


def max_findings() -> int:
    """Upper limit of findings sent per scan: the cost guard. Answers from earlier scans are free."""
    try:
        return max(0, int(os.environ.get("FORTKNOXX_TRIAGE_MAX_FINDINGS", "150")))
    except ValueError:
        return 150


def mask_secrets(text: str) -> str:
    """Hide passwords by the name in front of them, and keys by their look."""
    text = _URL_PASSWORD.sub(r"\1[masked]", text)
    text = _NAMED_VALUE.sub(r"\1\2[masked]\2", text)
    text = _BARE_VALUE.sub(r"\1[masked]", text)
    return _TOKEN.sub(lambda m: "[masked]" if looks_random(m.group()) else m.group(), text)


def code_context(finding: dict[str, Any], repo_path: str) -> str | None:
    """Numbered source lines around the finding, or None if there is no such file."""
    line, root = finding.get("line_start"), Path(repo_path).resolve()
    path = (root / str(finding.get("file_path") or "")).resolve()
    if not isinstance(line, int) or line < 1 or not path.is_relative_to(root) or not path.is_file():
        return None
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    first = max(1, line - _CONTEXT_LINES)
    shown = lines[first - 1 : line + _CONTEXT_LINES]
    masked = mask_secrets("\n".join(f"{n}: {text[:_MASK_WINDOW]}" for n, text in enumerate(shown, first)))
    return "\n".join(
        line[: len(str(n)) + 2 + _LINE_CHARS] for n, line in enumerate(masked.split("\n"), first)
    )


def _is_settled(finding: dict[str, Any]) -> bool:
    """Already decided by a person or by stronger evidence than an opinion."""
    return bool(
        finding.get("triage_status")
        or review_reason(finding)  # goes to "needs review" anyway
        or finding.get("runtime_verified")
        or (finding.get("dataflow") or {}).get("status") == "confirmed"
    )


def _load_code(findings: list[dict[str, Any]], repo_path: str) -> list[dict[str, Any]]:
    """The findings worth asking about, with their code.

    Until ``_unload`` the cache key covers the code too: a verdict must not outlive the code it was about.
    """
    loaded = []
    for finding in findings:
        if is_secret_finding(finding) or is_dependency(finding) or _is_settled(finding):
            continue
        code = code_context(finding, repo_path)
        if code:
            digest = hashlib.sha256(code.encode()).hexdigest()[:16]
            finding["code"], finding["_identity"] = code, finding.get("fingerprint")
            finding["fingerprint"] = tenant_key(f"{finding['_identity']}:{digest}:{_PROMPT_VERSION}")
            loaded.append(finding)
    return loaded


def _unload(findings: list[dict[str, Any]]) -> None:
    for finding in findings:
        del finding["code"]
        finding["fingerprint"] = finding.pop("_identity")


async def _answered(findings: list[dict[str, Any]], db: Any) -> set[str]:
    """Fingerprints with a cached verdict."""
    if db is None:
        return set()
    keys = {tenant_key(f["fingerprint"]): f["fingerprint"] for f in findings if f.get("fingerprint")}
    rows = await db.triage_cache.find({"_id": {"$in": list(keys)}}, {"_id": 1}).to_list(len(keys) or 1)
    return {keys[r["_id"]] for r in rows if r["_id"] in keys}


def _candidates(findings: list[dict[str, Any]], answered: set[str]) -> list[dict[str, Any]]:
    def rank(finding: dict[str, Any]) -> int:
        severity = str(finding.get("severity") or "medium").lower()
        return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 2

    chosen: list[dict[str, Any]] = []
    budget = max_findings()
    for finding in sorted(findings, key=rank, reverse=True):
        is_free = finding.get("fingerprint") in answered
        if budget <= 0 and not is_free:
            continue
        chosen.append(finding)
        budget -= not is_free
    return chosen


def _demote(finding: dict[str, Any]) -> bool:
    severity = str(finding.get("severity") or "").lower()
    for stage, negative in (("adversarial_triage", "disproved"), ("triage", "likely_fp")):
        verdict = finding.get(stage) or {}
        if verdict.get("verdict") != negative or float(verdict.get("confidence") or 0) < _MIN_CONFIDENCE:
            continue
        hint = f"AI review: {verdict.get('reason') or 'probably not exploitable'}"
        finding["ai_review_hint"] = hint
        if severity in _NEVER_DEMOTED:
            return False
        finding["review_hint"] = hint
        finding["review_source"] = "llm"  # the release gate still counts these
        return True
    return False


async def llm_review(
    findings: list[dict[str, Any]], repo_path: str, db: Any, orchestrator: Any
) -> dict[str, int]:
    """Annotate and demote in place; returns counts. Never raises: the scan goes on without it."""
    counts = {"reviewed": 0, "demoted": 0, "llm_calls": 0}
    if (
        "0" in (os.environ.get("FORTKNOXX_TRIAGE"), os.environ.get("FORTKNOXX_TRIAGE_LLM"))
        or orchestrator is None
    ):
        return counts
    loaded: list[dict[str, Any]] = []
    try:
        available = await orchestrator.get_available_providers()
        provider = next((name for name, ok in available.items() if ok), None)
        loaded = _load_code(findings, repo_path) if provider else []
        chosen = _candidates(loaded, await _answered(loaded, db)) if loaded else []
        if not chosen:
            return counts
        from engines.triage import run_triage

        _, meta = await run_triage(
            chosen, repo_path=repo_path, db=db, orchestrator=orchestrator, llm_provider=provider, dedupe=False
        )
        counts = {
            "reviewed": len(chosen),
            "demoted": sum(_demote(f) for f in chosen),
            "llm_calls": meta["llm_calls"],
        }
        logger.info("LLM review: %s", counts)
    except Exception:  # noqa: BLE001 - an optional second opinion must not fail the scan
        logger.exception("LLM review failed; findings are kept as they were")
    finally:
        _unload(loaded)
    return counts
