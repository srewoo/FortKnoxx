"""Cheap policy-file readers: Casbin ``policy.csv`` and OPA ``.rego``.

They only answer "which routes does this policy file mention, for which
subjects", so a route can cite the file even when its handler is silent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..routes.files import RepoFiles
from ..routes.model import Route
from .model import Evidence

_WILD = {"*", "**"}
_REGO_PATH = re.compile(r"[\"'](/[\w/\-.{}:*]*)[\"']")
_REGO_ARRAY = re.compile(r"input\.path\s*(?:=|==)\s*\[([^\]]*)\]")
_REGO_STARTS = re.compile(r"startswith\(\s*input\.path\s*,\s*\"([^\"]+)\"")
_REGO_ROLE = re.compile(r"role\w*\s*==\s*\"(\w+)\"|\"(\w+)\"\s+in\s+input\.\S*roles", re.I)
_REGO_OWNER = re.compile(r"input\.\S*(?:user|subject)\S*\.(?:id|name)\s*==\s*\S*(?:owner|user_id|author)", re.I)


@dataclass(frozen=True)
class PolicyRule:
    pattern: str  # normalised path pattern; ``*`` / ``**`` wildcards
    methods: tuple[str, ...]  # empty = any
    roles: tuple[str, ...]
    ownership: bool
    evidence: Evidence


@dataclass
class PolicyFiles:
    rules: list[PolicyRule] = field(default_factory=list)

    def for_route(self, route: Route) -> list[PolicyRule]:
        return [r for r in self.rules if _matches(r, route)]


def _segments(path: str) -> list[str]:
    return [s for s in path.strip().split("/") if s]


def _is_param(seg: str) -> bool:
    return seg in _WILD or seg.startswith((":", "{"))


def _matches(rule: PolicyRule, route: Route) -> bool:
    if rule.methods and route.method != "ANY" and route.method not in rule.methods:
        return False
    pat, tpl = _segments(rule.pattern), _segments(route.template)
    for i, seg in enumerate(pat):
        if seg == "**" or (seg == "*" and i == len(pat) - 1 and len(tpl) >= i):
            return len(tpl) >= i
        if i >= len(tpl) or not (seg == tpl[i] or _is_param(seg) or _is_param(tpl[i])):
            return False
    return len(pat) == len(tpl)


def _casbin(rel: str, text: str) -> list[PolicyRule]:
    out = []
    for n, line in enumerate(text.split("\n"), 1):
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 3 or parts[0] != "p" or not parts[2].startswith("/") and parts[2] not in _WILD:
            continue
        sub, path = parts[1], parts[2]
        methods = tuple(m.upper() for m in re.split(r"[|/]", parts[3]) if m.strip() and m.strip() != "*") if len(parts) > 3 else ()
        roles = () if sub in _WILD or not sub else (sub.lower(),)
        out.append(PolicyRule(path, methods, roles, False, Evidence(rel, n, line.strip()[:160], "policy_file")))
    return out


def _rego_blocks(text: str) -> list[tuple[int, str]]:
    blocks: list[tuple[int, str]] = []
    cur: list[str] = []
    start = 0
    for n, line in enumerate(text.split("\n"), 1):
        if re.match(r"^\s*allow\b", line):
            if cur:
                blocks.append((start, "\n".join(cur)))
            cur, start = [line], n
        elif cur:
            cur.append(line)
    if cur:
        blocks.append((start, "\n".join(cur)))
    return blocks


def _rego(rel: str, text: str) -> list[PolicyRule]:
    out = []
    for start, body in _rego_blocks(text):
        paths = list(_REGO_PATH.findall(body))
        paths += [m.group(1).rstrip("/") + "/**" for m in _REGO_STARTS.finditer(body)]
        for arr in _REGO_ARRAY.findall(body):
            parts = [x.strip() for x in arr.split(",") if x.strip()]
            paths.append("/" + "/".join(p.strip("\"'") if p[0] in "\"'" else "*" for p in parts))
        methods = tuple(m.upper() for m in re.findall(r"input\.method\s*==\s*\"(\w+)\"", body))
        roles = tuple(dict.fromkeys((a or b).lower() for a, b in _REGO_ROLE.findall(body)))
        owner = bool(_REGO_OWNER.search(body))
        head = body.split("\n", 1)[0].strip()[:160]
        for p in dict.fromkeys(paths):
            out.append(PolicyRule(p, methods, roles, owner, Evidence(rel, start, head, "policy_file")))
    return out


def load_policy_files(repo: RepoFiles) -> PolicyFiles:
    pf = PolicyFiles()
    for rel in repo.list((".csv",)):
        text = repo.read(rel)
        if re.search(r"^p\s*,", text, re.M):
            pf.rules.extend(_casbin(rel, text))
    for rel in repo.list((".rego",)):
        pf.rules.extend(_rego(rel, repo.read(rel)))
    return pf
