"""Scan the head of a pull request and report only what it brings in."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from engines.triage.test_code import named_to_look_like_tests
from services import hidden_findings, scan_queue
from services.git_tokens import git_host
from services.scan_pipeline import checkpoints, clone_repository, persist, salvage
from services.scan_pipeline.repo_clone import CloneError, head_commit
from services.scan_pipeline.runner import analyse, prepare
from services.scan_queue import checkout_name
from services.scan_state import ScanState
from utils.checkout_links import removed_count
from utils.scan_limits import get_scan_limits
from utils.scanner_health import ScanExecutionReport

from .changes import Changes, read_changes
from .coverage import large_files, record_unchecked
from .enqueue import ALSO_SCANNERS, CATEGORIES
from .manual import is_manual
from .mutes import (
    comment_added,
    ignore_new_mutes,
    restore_scan_config,
    scan_every_folder,
)
from .publish import publish_pending, publish_result
from .results import change_rows, choose, counts, in_changed_files, known_findings, store

logger = logging.getLogger(__name__)

__all__ = ["known_findings", "scan_pull_request"]


def _also(changes: Changes) -> tuple[str, ...]:
    has_go = any(name.endswith((".go", "go.mod")) for name in changes.files)
    return (*ALSO_SCANNERS, "enable_gosec") if has_go else ALSO_SCANNERS


async def _analyse(db: Any, scan: dict[str, Any], path: str, changes: Changes, report: Any) -> None:
    repo_id, also, removed = scan["repo_id"], _also(changes), removed_count(path)
    ctx = await prepare(db, repo_id, scan["id"], path, report, "fast", CATEGORIES, also=also)
    ctx.required = tuple(scan["job"].get("required") or ())
    ctx.changes = change_rows(changes)
    ctx.comment_added = comment_added(changes)
    ctx.unproven_paths = named_to_look_like_tests(changes.created, changes.renamed)
    large = large_files(path, changes)
    ctx.semgrep_large_files = tuple(large)  # padding a file must not take it out of the check
    analysis = await analyse(
        db, ctx, keep=lambda found: in_changed_files(found, changes), is_main_branch=False
    )
    refined = analysis.refined
    new = await choose(db, repo_id, refined, changes, path)
    refined.config_problems += [
        {"scanner": ".fortknoxx", "reason": note, "kind": "config"} for note in changes.config_notes
    ]
    record_unchecked(path, changes, large, report)
    await scan_queue.write(db, scan["id"], {"related_count": 0})  # still ours?
    await store(db, refined)
    await hidden_findings.store(db, scan["id"], repo_id, refined)
    completion = persist.build_completion(
        report, refined, persist.count_severities(new), [], [], analysis.results,
        required_scanners=ctx.required, total_files=len(changes.files),
        removed_links=removed,
    )  # fmt: skip
    completion.update(counts(refined, new))
    await persist.finish_scan(db, scan["id"], completion)
    await checkpoints.delete(db, scan["id"])


async def _run(
    db: Any, scan: dict[str, Any], repo: dict[str, Any], token: str | None, checkout: dict[str, str]
) -> None:
    """``checkout`` gets the clone's path: it is removed only once the findings are stored."""
    pull, name = scan["pull_request"], checkout_name(scan)
    head = pull["head_sha"] or pull["head_ref"]
    changes = await read_changes(repo["url"], token, pull["base_ref"], head, name)
    path = await clone_repository(repo["url"], token, head, name, has_wanted_history=False)
    checkout["path"] = path
    report = ScanExecutionReport(scan_id=scan["id"])
    commit = await head_commit(path)
    if is_manual(scan) and commit == changes.merge_base:
        raise CloneError(f"There are no changes compared with '{pull['base_ref']}', so nothing was checked")
    ignored = restore_scan_config(path, changes)
    muted = ignore_new_mutes(path, changes)
    scan_every_folder(path)
    facts = {
        "commit_sha": commit,
        "changed_files": sorted(changes.files)[:5000],
        "pull_request.merge_base": changes.merge_base,
        "pull_request.ignored_config": ignored,
        "pull_request.ignored_mutes": muted,
    }
    await scan_queue.write(db, scan["id"], facts)
    await _analyse(db, scan, path, changes, report)


async def _end(db: Any, scan_id: str, state: ScanState, message: str, checkout: dict[str, str]) -> None:
    """A scan that did not finish: keep what was stored, else just record how it ended."""
    if not await salvage.finish(db, None, scan_id, state, message, repo_path=checkout.get("path")):
        await persist.mark_ended(db, None, scan_id, state.value, message)


async def scan_pull_request(db: Any, scan: dict[str, Any], repo: dict[str, Any], token: str | None) -> None:
    limit = scan["job"].get("timeout_s") or get_scan_limits().total_scan_timeout
    await publish_pending(db, scan, repo, token)
    checkout: dict[str, str] = {}
    try:
        await asyncio.wait_for(_run(db, scan, repo, token, checkout), timeout=limit)
    except TimeoutError:
        message = f"The scan took longer than {limit} seconds"
        await _end(db, scan["id"], ScanState.TIMED_OUT, message, checkout)
    except (scan_queue.ScanTakenAway, asyncio.CancelledError):
        # Does nothing unless a person cancelled the scan: a stopping server runs it again.
        message, state = "The scan was cancelled", ScanState.CANCELLED
        await salvage.finish(db, None, scan["id"], state, message, repo_path=checkout.get("path"))
        raise
    except CloneError as exc:
        await _end(db, scan["id"], ScanState.FAILED, str(exc), checkout)
    except Exception:
        logger.exception("Pull request scan %s of %s failed", scan["id"], git_host(repo["url"]))
        message = "The scan failed because of an internal error"
        await _end(db, scan["id"], ScanState.FAILED, message, checkout)
    finally:
        if path := checkout.get("path"):
            persist.cleanup(path)
    await publish_result(db, scan["id"], repo, token)
