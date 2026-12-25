"""The scanner wrappers as fix verification needs them: an unread file is a problem.

A repository scan may carry on past a file one tool cannot read. Here that file is
the whole question, so silence about it must never pass as "nothing found".
"""

from __future__ import annotations

from scanners.bandit_scanner import BanditScanner
from scanners.eslint_scanner import ESLintSecurityScanner
from scanners.problems import scan_problem


class StrictBanditScanner(BanditScanner):
    # Bandit exits 0 for a file it cannot parse and only says so under "errors".
    def _parse_results(self, data: dict) -> list[dict]:
        for error in data.get("errors") or []:
            scan_problem("Bandit could not analyse the file: %s", error.get("reason"))
        return super()._parse_results(data)


class StrictESLintScanner(ESLintSecurityScanner):
    # A fatal message has no rule id, so the wrapper would drop it and report a clean file.
    def _parse_results(self, data: list[dict]) -> list[dict]:
        for message in (m for result in data for m in result.get("messages", [])):
            if message.get("fatal"):
                scan_problem("ESLint could not read the file: %s", message.get("message"))
        return super()._parse_results(data)
