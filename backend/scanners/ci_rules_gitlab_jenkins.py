"""Built-in GitLab CI and Jenkins pipeline security rules.

No maintained open-source linter covers these patterns, so FortKnoxx owns
them. Stable IDs: ``FKX-CI-001`` (any CI file), ``FKX-GLC-00N`` (GitLab),
``FKX-JNK-00N`` (Jenkins).
"""

from __future__ import annotations

import re
from typing import Any

import yaml

from scanners.ci_rules_common import SECRET_NAME, finding, line_of

# GitLab runner registration / authentication tokens (legacy and glrt-).
_RUNNER_TOKEN = re.compile(r"\b(?:GR1348941[\w-]{20,}|glrt-[\w-]{20,})")
_MR_PIPELINE = re.compile(r"merge_request_event|\bmerge_requests\b")
_PRINTS_SECRET = re.compile(
    r"\b(?:echo|printf|cat)\b[^\n]*\$\{?(" + SECRET_NAME.pattern.removeprefix("(?i)") + r")", re.IGNORECASE
)
_DUMPS_ENV = re.compile(r"^\s*(?:env|printenv|export\s+-p|set)\s*$")

# Jenkins: a double-quoted Groovy string is interpolated by Groovy BEFORE the
# shell sees it, so secrets leak into the build log and PR data becomes code.
_SH_DOUBLE = re.compile(r'\bsh\s*\(?\s*(?:script\s*:\s*)?("""[\s\S]*?"""|"(?:[^"\\\n]|\\.)*")')
_GROOVY_VAR = re.compile(r"\$\{?\s*((?:env\.|params\.)?\w+)")
_PR_CONTROLLED = re.compile(r"^(?:env\.)?(?:CHANGE_TITLE|CHANGE_BRANCH|CHANGE_AUTHOR\w*|BRANCH_NAME|GIT_BRANCH)$")


def scan_runner_tokens(path: str, text: str) -> list[dict[str, Any]]:
    return [
        finding(
            "FKX-CI-001", "critical", path, line_of(text, m.group(0)),
            "GitLab runner token committed to CI config",
            "A runner registration or authentication token is stored in the repository. Anyone "
            "with read access can register a rogue runner and receive jobs and their secrets. "
            "Revoke it and supply it through a protected CI/CD variable.",
            "CWE-798",
        )
        for m in _RUNNER_TOKEN.finditer(text)
    ]


def _variable_blocks(doc: dict[str, Any]):
    yield "global", doc.get("variables")
    for name, job in doc.items():
        if isinstance(job, dict) and name != "variables":
            yield f"job '{name}'", job.get("variables")


def _literal_secrets(path: str, text: str, doc: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for where, block in _variable_blocks(doc):
        for key, value in (block or {}).items() if isinstance(block, dict) else ():
            if isinstance(value, dict):
                value = value.get("value")
            if not SECRET_NAME.fullmatch(str(key)) or not isinstance(value, str):
                continue
            if len(value) < 8 or value.startswith("$"):
                continue
            out.append(finding(
                "FKX-GLC-002", "high", path, line_of(text, f"{key}:"),
                f"Secret value hard-coded in .gitlab-ci.yml ({key})",
                f"The {where} `variables:` block sets `{key}` to a literal value. It is visible to "
                "every reader of the repository and to every pipeline, including merge-request "
                "pipelines from forks. Move it to a masked, protected CI/CD variable.",
                "CWE-798",
            ))
    return out


def _runs_for_mr(job: dict[str, Any]) -> bool:
    return bool(_MR_PIPELINE.search(yaml.safe_dump({k: job.get(k) for k in ("rules", "only")})))


def _mr_secret_exposure(path: str, text: str, doc: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for name, job in doc.items():
        if not isinstance(job, dict) or not _runs_for_mr(job):
            continue
        script = job.get("script") or []
        for line in script if isinstance(script, list) else [script]:
            line = str(line)
            if _PRINTS_SECRET.search(line) or _DUMPS_ENV.match(line):
                out.append(finding(
                    "FKX-GLC-003", "medium", path, line_of(text, line.strip()),
                    f"Merge-request job '{name}' prints secrets to the job log",
                    f"Job '{name}' runs for merge requests and writes a secret variable (or the whole "
                    "environment) to the log, which the MR author can read. Remove the print, or "
                    "restrict the job to protected branches.",
                    "CWE-532",
                ))
    return out


def scan_gitlab_ci(path: str, text: str) -> list[dict[str, Any]]:
    out = scan_runner_tokens(path, text)
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return out
    if isinstance(doc, dict):
        out += _literal_secrets(path, text, doc) + _mr_secret_exposure(path, text, doc)
    return out


def scan_jenkinsfile(path: str, text: str) -> list[dict[str, Any]]:
    out = scan_runner_tokens(path, text)
    for match in _SH_DOUBLE.finditer(text):
        body, line = match.group(1), line_of(text, match.group(0))
        for var in {m.group(1) for m in _GROOVY_VAR.finditer(body)}:
            if _PR_CONTROLLED.match(var):
                out.append(finding(
                    "FKX-JNK-002", "high", path, line,
                    f"PR-controlled ${{{var}}} interpolated into sh",
                    f"`{var}` comes from the pull request (branch name, title or author) and Groovy "
                    "pastes it into the shell command before it runs. A crafted branch name executes "
                    "commands on the agent. Use a single-quoted string and read it as a shell variable.",
                    "CWE-78",
                ))
            elif SECRET_NAME.fullmatch(var.split(".")[-1]):
                out.append(finding(
                    "FKX-JNK-001", "medium", path, line,
                    f"Credential ${{{var}}} interpolated by Groovy in sh",
                    f"`{var}` is expanded by Groovy inside a double-quoted string, so the secret "
                    "appears in the process list and bypasses Jenkins log masking. Use single quotes "
                    "(`sh 'curl -u $USER:$TOKEN ...'`) so the shell expands it instead.",
                    "CWE-532",
                ))
    return out
