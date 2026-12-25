"""What a ZAP run amounted to: its findings, and whether the result can be trusted."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .auth import request_headers, secrets_of
from .config import AuthConfig, ZapScanConfig
from .messages import plan_messages
from .report import ReportError, findings_from, load_report
from .runtime import ZapExit
from .scope import origin_pattern
from .session_check import check_session

logger = logging.getLogger(__name__)

_RANK = {"completed": 0, "partial": 1, "failed": 2}
# Plan jobs that hand ZAP the login: an error naming one means the login may never have been set.
_LOGIN_JOBS = re.compile(r"\b(?:replacer|context|authentication|users?)\b", re.IGNORECASE)
# Narrower for warnings, which quote addresses: "/users" or "/context" there says nothing about the login.
_LOGIN_WARNINGS = re.compile(r"\b(?:replacer|authentication)\b", re.IGNORECASE)


@dataclass
class ZapOutcome:
    status: str = "completed"  # completed | partial | failed | not_run
    reason: str = ""
    warnings: list[str] = field(default_factory=list)
    auth_state: str = ""  # authenticated | unauthenticated | unverified

    def mark(self, status: str, reason: str) -> None:
        """Keep the worst status and its reason; the other reasons stay visible as warnings."""
        if _RANK[status] > _RANK[self.status]:
            self.reason, reason, self.status = reason, self.reason, status
        if reason:
            self.warnings.append(reason)

    def details(self) -> dict[str, Any]:
        found = {"reason": self.reason, "warnings": self.warnings, "auth_state": self.auth_state}
        return {name: value for name, value in found.items() if value}

    def redact(self, secrets: list[str]) -> None:
        def clean(text: str) -> str:
            for secret in secrets:
                text = text.replace(secret, "<redacted>")
            return text

        self.reason, self.warnings = clean(self.reason), [clean(w) for w in self.warnings]


async def conclude(config: ZapScanConfig, ran: ZapExit, report_path: Path) -> tuple[list[dict], ZapOutcome]:
    outcome = ZapOutcome()
    errors, warnings = _judge_exit(outcome, config, ran)
    findings, reached = _read_report(outcome, config, ran, report_path)
    finished = outcome.status != "failed" and not ran.stopped
    await _judge_login(outcome, config, finished, _login_doubt(ran, errors, warnings, reached))
    outcome.redact(secrets_of(config.auth))
    if outcome.status != "completed":
        logger.warning("ZAP DAST %s: %s", outcome.status, outcome.reason)
    return findings, outcome


def _judge_exit(outcome: ZapOutcome, config: ZapScanConfig, ran: ZapExit) -> tuple[list[str], list[str]]:
    """Mark how the process ended and return the plan errors and warnings ZAP printed."""
    if ran.stop_failed:
        outcome.mark("failed", "the scan was cancelled but the ZAP container could not be stopped")
        return [], []
    if ran.stopped:
        outcome.mark("partial", "ZAP was stopped because the scan was cancelled")
        return [], []
    if ran.timed_out:
        outcome.mark("failed", f"timed out after {config.timeout_seconds}s")
        return [], []
    if ran.returncode not in (0, 1, 2):
        outcome.mark("failed", f"ZAP exited with code {ran.returncode}")
    errors, warnings = plan_messages(ran.output)
    outcome.warnings.extend(warnings)
    if errors:
        outcome.mark("partial", f"ZAP reported errors: {'; '.join(errors)}")
    elif ran.returncode == 1:
        outcome.mark(
            "partial", "ZAP reported errors (exit code 1) but their text was not recognised in its output"
        )
    elif ran.returncode == 2 and not warnings:
        outcome.warnings.append(
            "ZAP reported warnings (exit code 2) but their text was not recognised in its output"
        )
    return errors, warnings


def _read_report(
    outcome: ZapOutcome, config: ZapScanConfig, ran: ZapExit, path: Path
) -> tuple[list[dict], bool]:
    """The findings, and whether the report shows ZAP reached the target."""
    try:
        data = load_report(path)
    except ReportError as exc:
        if not (ran.stopped or ran.timed_out) and ran.returncode in (0, 1, 2):
            outcome.mark("failed", str(exc))
        return [], False
    reached = _lists_target(data["site"], config.target_url)
    if not reached:
        outcome.mark("partial", "ZAP's report lists no site for the target, so nothing shows it reached it")
    findings, notes = findings_from(data, config.max_instances_per_alert)
    outcome.warnings.extend(notes)
    return findings, reached


def _lists_target(sites: list[dict], target_url: str) -> bool:
    """WHY: ZAP also reports third-party hosts it saw; only the target's own origin shows it got there."""
    origin = re.compile(origin_pattern(target_url))
    return any(origin.match(str(site.get("@name", ""))) for site in sites)


def _login_doubt(ran: ZapExit, errors: list[str], warnings: list[str], reached: bool) -> str:
    """Why ZAP may never have sent the login; empty when nothing says so."""
    if not reached:
        return "ZAP's report does not show that it reached the target"
    if any(_LOGIN_JOBS.search(error) for error in errors):
        return "ZAP reported an error while setting up the login"
    if any(_LOGIN_WARNINGS.search(warning) for warning in warnings):
        return "ZAP reported a warning about setting up the login"
    if ran.returncode == 1 and not errors:
        return "ZAP reported errors whose text was not recognised"
    return ""


async def _judge_login(outcome: ZapOutcome, config: ZapScanConfig, finished: bool, doubt: str) -> None:
    auth: AuthConfig | None = config.auth
    if auth is None:
        if outcome.status != "failed":
            outcome.auth_state = "unauthenticated"
        return
    headers, problems = request_headers(auth)
    if not headers and not auth.form:
        outcome.auth_state = "unauthenticated"
        outcome.mark("partial", f"ZAP ran without a login: it cannot be given {', '.join(problems)}")
        return
    if problems:
        outcome.warnings.append(f"ZAP was not given {', '.join(problems)}")
    if auth.form:
        outcome.auth_state = "unverified"
        outcome.mark("partial", _form_reason(finished, doubt))
        return
    # A run that did not finish has nothing to vouch for, so the target is not asked again.
    if not finished:
        outcome.auth_state = "unverified"
        return
    if doubt:
        outcome.auth_state = "unverified"
        outcome.mark("partial", f"Nothing shows that ZAP sent the login: {doubt}")
        return
    outcome.auth_state = await check_session(config, headers)
    if outcome.auth_state == "unauthenticated":
        outcome.mark("partial", "ZAP ran without a working login: the target refused it")
    elif outcome.auth_state == "unverified":
        outcome.mark(
            "partial", "ZAP sent the login, but no address that requires it confirmed that it worked"
        )


def _form_reason(finished: bool, doubt: str) -> str:
    if finished and not doubt:
        return "ZAP signed in with the login form itself, and nothing confirmed that it worked"
    return f"ZAP's login with the form could not be confirmed: {doubt or 'the run did not finish'}"
