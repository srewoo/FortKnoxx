"""
.fortknoxx/ignore.yml suppression rules.

Format:
  rules:
    - fingerprint: 9f3a1c0e2b8d4f60
      justification: "Reviewed 2026-04-12 — false positive in test fixtures."   # required
      owner: sharaj@mindtickle.com
      expires_at: 2026-07-12        # optional for a fingerprint
    - cwe_family: xss                # broader rule: all four fields are required
      path_glob: "src/legacy/**"    # must not match every file
      justification: "XSS in tests is intentional fuzz input."
      expires_at: 2026-12-31        # at most 365 days ahead

Behaviour:
  • Matched findings are removed from the result list and recorded in
    `triage.suppressed[]` for the report.
  • Expired rules are kept but produce a `triage.expired_rules[]` warning
    so CI can fail loudly rather than silently lose suppression.
  • A broken or too broad rule hides nothing and is named in `invalid`.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import logging
import re
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

IGNORE_FILE = ".fortknoxx/ignore.yml"
_MAX_BYTES = 256 * 1024
_MAX_DAYS = 365
_TEXT_FIELDS = ("fingerprint", "cwe_family", "path_glob", "justification", "reason")


class _AliasUsed(yaml.YAMLError):
    pass


class _Loader(yaml.SafeLoader):
    """Dates stay text: an impossible one must spoil its rule, not the whole file."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        # A few hundred bytes of repeated parts can take hours to read.
        if self.check_event(yaml.events.AliasEvent):
            raise _AliasUsed()
        return super().compose_node(parent, index)


_Loader.yaml_implicit_resolvers = {
    first: [(tag, pattern) for tag, pattern in rules if tag != "tag:yaml.org,2002:timestamp"]
    for first, rules in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def _read(repo_path: str) -> tuple[list[Any], str | None]:
    """The entries under ``rules``, or why the file cannot be used."""
    folder = Path(repo_path) / ".fortknoxx"
    candidate = folder / "ignore.yml"
    if folder.is_symlink() or candidate.is_symlink():
        return [], "is, or is inside, a link; it was ignored"
    if not candidate.is_file():
        return [], None
    try:
        if candidate.stat().st_size > _MAX_BYTES:
            return [], "is too large; it was ignored"
        data = yaml.load(candidate.read_text(encoding="utf-8"), Loader=_Loader)  # noqa: S506 - a SafeLoader
    except _AliasUsed:
        return [], "uses a YAML alias (*name), which is not allowed; it was ignored"
    # Tagged values such as ``!!int ""`` raise whatever Python raises, so nothing narrower will do.
    except Exception as exc:  # noqa: BLE001 - reported on the scan; the repository wrote this file
        return [], f"can't be read ({type(exc).__name__}); it was ignored"
    if data is None:
        return [], None
    rules = data.get("rules") if isinstance(data, dict) else data
    if not isinstance(data, dict) or not (rules is None or isinstance(rules, list)):
        return [], "must hold a list named 'rules'; it was ignored"
    return rules or [], None


def _date(raw: Any) -> dt.date | None:
    try:
        return dt.date.fromisoformat(str(raw))
    except ValueError:
        return None


def _matches_everything(glob: str) -> bool:
    """Nothing but wildcards and slashes: no folder, name or ending narrows it."""
    return not re.sub(r"\[[^\]]*\]|[*?/.]", "", glob)


def _problem(rule: Any, today: dt.date) -> str | None:
    if not isinstance(rule, dict):
        return "is not a set of fields"
    for name in _TEXT_FIELDS:
        if rule.get(name) is not None and not isinstance(rule[name], str):
            return f"{name} must be text (put it in quotes)"
    if not (rule.get("fingerprint") or rule.get("cwe_family")):
        return "names neither a fingerprint nor a cwe_family"
    if not str(rule.get("justification") or rule.get("reason") or "").strip():
        return "needs a reason (justification)"
    expires = rule.get("expires_at")
    if expires is not None and _date(expires) is None:
        return "expires_at is not a date (YYYY-MM-DD)"
    if not rule.get("cwe_family"):
        return None
    if expires is None:
        return "a cwe_family rule needs expires_at"
    if _date(expires) > today + dt.timedelta(days=_MAX_DAYS):
        return f"expires_at is more than {_MAX_DAYS} days ahead"
    if _matches_everything(rule.get("path_glob") or ""):
        return "a cwe_family rule needs a path_glob that does not match every file"
    return None


def load_rules(repo_path: str, today: dt.date) -> tuple[list[dict[str, Any]], list[str]]:
    """The usable rules, and one plain sentence for everything that was rejected."""
    entries, problem = _read(repo_path)
    if problem:
        return [], [f"the file {problem}"]
    rules, rejected = [], []
    for number, rule in enumerate(entries, 1):
        if why := _problem(rule, today):
            rejected.append(f"rule {number} was rejected: {why}")
        else:
            rules.append(rule)
    return rules, rejected


def _is_expired(rule: dict[str, Any], today: dt.date) -> bool:
    raw = rule.get("expires_at")
    return raw is not None and _date(raw) < today


def _matches(finding: dict, rule: dict[str, Any]) -> bool:
    identities = (finding.get("fingerprint"), finding.get("legacy_fingerprint"))
    if (rfp := rule.get("fingerprint")) and rfp in identities:
        return True
    if (fam := rule.get("cwe_family")) and fam == finding.get("cwe_family"):
        return fnmatch.fnmatch(finding.get("file_path", ""), rule["path_glob"])
    return False


def apply_ignore_rules(
    findings: list[dict],
    repo_path: str,
) -> tuple[list[dict], dict[str, Any]]:
    """Filter findings by the repo's ignore.yml.

    Returns ``(kept, meta)`` where ``meta`` contains:
      suppressed:    list of {fingerprint, rule, finding}
      expired_rules: list of expired rules still on disk (for CI warnings)
      invalid:       why rules, or the whole file, were not used
    """
    today = dt.date.today()
    rules, invalid = load_rules(repo_path, today)
    for why in invalid:
        logger.warning("%s: %s", IGNORE_FILE, why)
    active = [r for r in rules if not _is_expired(r, today)]
    expired = [r for r in rules if _is_expired(r, today)]

    kept: list[dict] = []
    suppressed: list[dict] = []
    for f in findings:
        match = next((r for r in active if _matches(f, r)), None)
        if match:
            suppressed.append({"fingerprint": f.get("fingerprint"), "rule": match, "finding": f})
        else:
            kept.append(f)

    if suppressed:
        logger.info("Ignore rules suppressed %d finding(s)", len(suppressed))
    if expired:
        logger.warning("%d expired ignore rule(s) — review %s", len(expired), IGNORE_FILE)

    return kept, {"suppressed": suppressed, "expired_rules": expired, "invalid": invalid}
