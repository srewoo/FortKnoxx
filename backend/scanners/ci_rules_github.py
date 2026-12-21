"""Built-in GitHub Actions security rules (fallback when zizmor is absent).

Each rule is a deterministic static match over one workflow file. Rule IDs
are stable (``FKX-GHA-00N``) so ignore files and triage history survive
rule changes. zizmor covers the same ground more thoroughly; these rules
exist so a host without zizmor still gets the high-value checks.
"""

from __future__ import annotations

import re
from typing import Any

import yaml

from scanners.ci_rules_common import finding, line_of

# github.event fields an outside contributor controls (titles, bodies,
# branch names, commit messages, author names). Numeric IDs are safe.
_TAINTED_LEAF = r"(?:title|body|message|ref|label|name|email|head_branch|page_name|default_branch)"
_INJECTION = re.compile(
    r"\$\{\{\s*(github\.event\.[\w.*\[\]'\"-]*\." + _TAINTED_LEAF + r"|github\.head_ref)\s*\}\}"
)
_PR_HEAD_REF = re.compile(r"github\.event\.pull_request\.head\.(?:ref|sha)|github\.head_ref|refs/pull/")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_ARTIFACT_ACTIONS = ("actions/download-artifact", "dawidd6/action-download-artifact")
_FIRST_PARTY = ("actions/", "github/")


def _triggers(doc: dict[str, Any]) -> set[str]:
    # PyYAML (YAML 1.1) parses a bare ``on:`` key as boolean True.
    raw = doc.get("on", doc.get(True))
    if isinstance(raw, str):
        return {raw}
    if isinstance(raw, list):
        return {str(t) for t in raw}
    if isinstance(raw, dict):
        return {str(t) for t in raw}
    return set()


def _steps(doc: dict[str, Any]):
    for job_id, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            if isinstance(step, dict):
                yield job_id, job, step


def _injection(path: str, text: str, doc: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for job_id, _job, step in _steps(doc):
        script = step.get("run")
        if not isinstance(script, str):
            continue
        for match in _INJECTION.finditer(script):
            expr = match.group(1)
            out.append(finding(
                "FKX-GHA-001", "high", path, line_of(text, match.group(0)),
                f"Workflow expression injection: ${{{{ {expr} }}}} in run:",
                f"Job '{job_id}' interpolates attacker-controlled `{expr}` directly into a shell "
                "script. A crafted title or branch name runs arbitrary commands with the job's token. "
                "Pass it through `env:` and quote the variable instead.",
                "CWE-78",
            ))
    return out


def _pr_target_checkout(path: str, text: str, doc: dict[str, Any]) -> list[dict[str, Any]]:
    if "pull_request_target" not in _triggers(doc):
        return []
    out = []
    for job_id, _job, step in _steps(doc):
        uses = str(step.get("uses") or "")
        ref = str((step.get("with") or {}).get("ref") or "")
        if uses.startswith("actions/checkout") and _PR_HEAD_REF.search(ref):
            out.append(finding(
                "FKX-GHA-002", "critical", path, line_of(text, ref),
                "pull_request_target checks out untrusted PR code",
                f"Job '{job_id}' runs on `pull_request_target` (secrets and a write token available) "
                "and checks out the pull request head. Any build step then executes fork code "
                "with those privileges.",
                "CWE-829",
            ))
    return out


def _workflow_run_artifacts(path: str, text: str, doc: dict[str, Any]) -> list[dict[str, Any]]:
    if "workflow_run" not in _triggers(doc):
        return []
    out = []
    for job_id, _job, step in _steps(doc):
        uses = str(step.get("uses") or "")
        script = str((step.get("with") or {}).get("script") or "")
        if uses.startswith(_ARTIFACT_ACTIONS) or "listWorkflowRunArtifacts" in script:
            out.append(finding(
                "FKX-GHA-003", "high", path, line_of(text, uses or "listWorkflowRunArtifacts"),
                "workflow_run consumes artifacts from an untrusted run",
                f"Job '{job_id}' is triggered by `workflow_run` and downloads artifacts produced "
                "by the triggering run, which a fork PR can control. Treat the artifact as "
                "untrusted data: never execute it or write it into the workspace unchecked.",
                "CWE-829",
            ))
    return out


def _unpinned(path: str, text: str, doc: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for _job_id, _job, step in _steps(doc):
        uses = str(step.get("uses") or "")
        if not uses or uses.startswith(("./", "docker://")) or "@" not in uses:
            continue
        action, _, ref = uses.rpartition("@")
        if _SHA.match(ref):
            continue
        first_party = action.startswith(_FIRST_PARTY)
        out.append(finding(
            "FKX-GHA-004", "low" if first_party else "medium", path, line_of(text, uses),
            f"Action pinned to a mutable ref: {uses}",
            f"`{action}` is pinned to `{ref}`, which its owner can move. Pin to a full commit SHA "
            "(keep the tag in a comment) so a compromised upstream cannot change what runs.",
            "CWE-1357",
        ))
    return out


def _permissions(path: str, text: str, doc: dict[str, Any]) -> list[dict[str, Any]]:
    scopes = [("workflow", doc.get("permissions"))]
    scopes += [(f"job '{j}'", job.get("permissions")) for j, job in (doc.get("jobs") or {}).items()
               if isinstance(job, dict)]
    out = []
    for where, perms in scopes:
        if perms == "write-all":
            out.append(finding(
                "FKX-GHA-005", "medium", path, line_of(text, "write-all"),
                f"Over-broad token permissions ({where}: write-all)",
                f"The {where} grants GITHUB_TOKEN write access to every scope. Declare only the "
                "scopes the job needs, e.g. `permissions: {contents: read}`.",
                "CWE-250",
            ))
    return out


RULES = (_injection, _pr_target_checkout, _workflow_run_artifacts, _unpinned, _permissions)


def scan_github_workflow(path: str, text: str) -> list[dict[str, Any]]:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return []
    if not isinstance(doc, dict):
        return []
    return [f for rule in RULES for f in rule(path, text, doc)]
