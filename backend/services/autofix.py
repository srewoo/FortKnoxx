"""
LLM-powered autofix. A diff that applies is only a proposal;
``services.fix_verification`` decides whether it fixes anything.

Produces a *unified diff* (not free-form advice) for a confirmed finding,
caches it forever by ``(fingerprint, file_hash)`` so repeated requests on
the same vulnerable file are free, and refuses to surface fixes that fail
``git apply --check``.

Why git apply check, not "compile":
  • Compiling means installing the target repo's toolchain inside the
    backend container — heavy, slow, polyglot. Not viable for free.
  • A diff that doesn't apply cleanly is *guaranteed* useless. A diff that
    applies but breaks compilation is the user's call to evaluate before
    accepting in their PR — same UX as Copilot/Snyk Fix today.

Provider fallback:
  • Default: whatever orchestrator picks (`anthropic` etc.).
  • ``FORTKNOXX_AUTOFIX_LLM`` overrides it with a provider the orchestrator
    knows (openai, anthropic, gemini, custom). A local model goes through
    the custom endpoint; ``ollama`` is not an accepted provider name.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

from auth.principal import tenant_key
from engines.triage.llm_evidence import check_diff_scope
from services.autofix_prompt import _build_prompt, _inside, _read_excerpt
from services.fix_verification import NOT_CHECKED, unchecked, verify_fix
from services.result_safety import lint_llm_code
from utils import scanner_proc

logger = logging.getLogger(__name__)

_CACHE_COLLECTION = "autofix_cache"

_SYSTEM_PROMPT = (
    "You are a senior software engineer producing the smallest possible "
    "patch that fixes a security vulnerability. Output ONLY a valid "
    "unified diff that can be applied with `git apply`. Do not include "
    "explanations, markdown fences, or commentary outside the diff. "
    "Preserve formatting and indentation. Keep changes minimal — never "
    "refactor unrelated code."
)

_DIFF_HEADER_RE = re.compile(r"^(--- |\+\+\+ |@@ )", re.MULTILINE)
_FENCE_RE = re.compile(r"^```(?:diff|patch)?\s*\n|\n```\s*$", re.MULTILINE)


@dataclass
class AutofixResult:
    """Returned to callers / surfaced in the UI."""

    fingerprint: str
    file_hash: str
    diff: str            # unified diff text
    applies_cleanly: bool
    cached: bool
    provider: str
    model: str | None
    error: str | None = None
    # PoC linter hits on the added lines (task 1.6). Non-empty → never auto-apply.
    safety_warnings: list = field(default_factory=list)
    # Step by step; see services.fix_verification. Never cached: rules change.
    verification: dict = field(default_factory=dict)


# ----------------------------------------------------------------- internals


def _file_hash(file_path: Path | None) -> str:
    if file_path is None or not file_path.is_file():
        return "missing"
    h = hashlib.sha1()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()[:12]


def _strip_fences(text: str) -> str:
    """LLMs love wrapping diffs in ```diff fences; remove them."""
    return _FENCE_RE.sub("", text or "").strip()


def _looks_like_unified_diff(text: str) -> bool:
    return bool(_DIFF_HEADER_RE.search(text or ""))


def _git_apply_check(repo_path: str, diff_text: str) -> tuple[bool, str]:
    """Run `git apply --check` against the repo. Returns (ok, stderr)."""
    if not diff_text.strip():
        return False, "empty diff"
    with tempfile.NamedTemporaryFile("w", suffix=".patch", delete=False) as fh:
        fh.write(diff_text if diff_text.endswith("\n") else diff_text + "\n")
        patch_path = fh.name
    try:
        proc = scanner_proc.run(
            ["git", "-C", repo_path, "apply", "--check", "--whitespace=nowarn", patch_path],
            capture_output=True,
            text=True,
            timeout=15,
            needs_network=False,
            checkout=repo_path,
            readable=[patch_path],
        )
        return proc.returncode == 0, proc.stderr.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
    finally:
        try:
            os.unlink(patch_path)
        except OSError:
            pass


# ----------------------------------------------------------------- public API


async def _verification(result: AutofixResult, finding: dict, repo_path: str) -> dict:
    scanner = str(finding.get("detected_by") or "an unknown scanner")
    if not result.applies_cleanly:
        status = "failed" if result.diff else NOT_CHECKED
        return unchecked(scanner, result.error or "There is no patch to check", applies=status)
    record = await verify_fix(finding, repo_path, result.diff)
    if record["verified"] and result.safety_warnings:
        reason = "The patch adds code that needs a person to read it first"
        record.update(verified=False, status=NOT_CHECKED, reason=reason)
    return record


async def generate_autofix(
    finding: dict,
    *,
    repo_path: str,
    db=None,
    orchestrator=None,
    provider: str | None = None,
    model: str | None = None,
) -> AutofixResult:
    """A unified diff that fixes ``finding``, with the record of what was checked."""
    result = await _propose(
        finding, repo_path=repo_path, db=db, orchestrator=orchestrator, provider=provider, model=model
    )
    result.verification = await _verification(result, finding, repo_path)
    if db is not None:
        await _keep_or_forget(db, result)
    return result


async def _keep_or_forget(db, result: AutofixResult) -> None:
    """A diff judged not to work is never served again, so the model is asked anew."""
    failed = result.verification.get("status") == "failed"
    if result.cached and failed:
        await _forget(db, result.fingerprint)
    elif not result.cached and result.applies_cleanly and not failed:
        await _remember(db, result)


async def _forget(db, fingerprint: str) -> None:
    try:
        await db[_CACHE_COLLECTION].delete_one({"_id": tenant_key(fingerprint)})
    except Exception as exc:  # noqa: BLE001 - the cache is an optimisation
        logger.warning("autofix cache delete failed: %s", exc)


async def _cached(db, fingerprint: str, file_hash: str, provider: str) -> AutofixResult | None:
    try:
        doc = await db[_CACHE_COLLECTION].find_one({"_id": tenant_key(fingerprint)})
    except Exception as exc:
        logger.debug("autofix cache read failed: %s", exc)
        return None
    if not (doc and doc.get("file_hash") == file_hash and doc.get("diff")):
        return None
    return AutofixResult(
        fingerprint=fingerprint,
        file_hash=file_hash,
        diff=doc["diff"],
        applies_cleanly=bool(doc.get("applies_cleanly")),
        cached=True,
        provider=doc.get("provider", provider),
        model=doc.get("model"),
        safety_warnings=lint_llm_code(doc["diff"], diff=True),
    )


async def _remember(db, result: AutofixResult) -> None:
    """The verification is left out: rules change, so it is made again each time."""
    stored = {k: v for k, v in asdict(result).items() if k != "verification"}
    try:
        await db[_CACHE_COLLECTION].update_one(
            {"_id": tenant_key(result.fingerprint)},
            {"$set": stored},
            upsert=True,
        )
    except Exception as exc:
        logger.debug("autofix cache write failed: %s", exc)


async def _ask_model(orchestrator, finding: dict, repo_path: str, provider: str, model: str | None) -> str:
    excerpt = _read_excerpt(
        repo_path,
        finding.get("file_path") or "",
        int(finding.get("line_start") or finding.get("line") or 0),
    )
    return await orchestrator.generate_completion(
        provider=provider,
        model=model,
        messages=[{"role": "user", "content": _build_prompt(finding, excerpt)}],
        system_message=_SYSTEM_PROMPT,
        temperature=0.0,
        max_tokens=1500,
    )


def _check_diff(result: AutofixResult, repo_path: str, rel_path: str) -> None:
    """Fill in ``applies_cleanly``, or why the diff is not usable."""
    if not _looks_like_unified_diff(result.diff):
        result.error = "LLM did not return a unified diff"
        return
    # An LLM fix may only touch the finding's own file.
    if scope_error := check_diff_scope(result.diff, rel_path):
        logger.warning("Autofix diff rejected by scope check: %s", scope_error)
        result.error = f"evidence check: {scope_error}"
        return
    result.applies_cleanly, apply_err = _git_apply_check(repo_path, result.diff)
    if not result.applies_cleanly:
        logger.info("Autofix diff failed git apply --check: %s", apply_err)
        result.error = f"git apply --check: {apply_err}"
    result.safety_warnings = lint_llm_code(result.diff, diff=True)
    if result.safety_warnings:
        rules = sorted({w["rule"] for w in result.safety_warnings})
        logger.warning("Autofix diff flagged by PoC linter: %s", rules)


async def _propose(
    finding: dict,
    *,
    repo_path: str,
    db=None,
    orchestrator=None,
    provider: str | None = None,
    model: str | None = None,
) -> AutofixResult:
    """The diff alone. Cached per (fingerprint, file hash)."""
    rel_path = finding.get("file_path") or ""
    # Provider selection (env override → arg → orchestrator default).
    chosen = (os.environ.get("FORTKNOXX_AUTOFIX_LLM") or provider or "anthropic").lower()
    result = AutofixResult(
        fingerprint=finding.get("fingerprint") or "no-fp",
        file_hash=_file_hash(_inside(repo_path, rel_path)) if rel_path else "no-file",
        diff="",
        applies_cleanly=False,
        cached=False,
        provider=chosen,
        model=model,
    )
    if db is not None and (hit := await _cached(db, result.fingerprint, result.file_hash, chosen)):
        return hit
    if orchestrator is None:
        result.error = "no LLM orchestrator available"
        return result
    try:
        raw = await _ask_model(orchestrator, finding, repo_path, chosen, model)
    except Exception as exc:
        logger.warning("autofix LLM call failed: %s", exc)
        result.error = f"llm error: {exc}"
        return result
    result.diff = _strip_fences(raw)
    _check_diff(result, repo_path, rel_path)
    return result
