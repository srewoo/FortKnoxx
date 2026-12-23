"""Read-side access tests FK-BL001…BL004 and FK-BL011 (task 3.2).

The grid is fixed, not model discretion: every ID-bearing GET route ×
{owner, every other user, anonymous}. Each case is a ``ProofTest``:

* baseline — the owner reads its own object (must succeed);
* control  — anonymous reads the same object (must fail the oracle);
* attack   — another user (BL001–003) or anonymous (BL011) reads it.

Oracle (``owner_signal``) — the response is a real success AND one of:
the owner's canary is in it; its owner field names the owner; or it equals
the owner's own view of an object known to be *private*. When privacy is
not established and only the owner field matched, the result is capped at
``likely``. BL004 is raised in addition when credential fields come back.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin

from engines.api_testing.actions import act
from engines.api_testing.canary import CANARY, CanaryRegistry
from engines.api_testing.context import ContextEngine, Resource, _json, _owner_value, _unwrap, collection_of
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success
from engines.api_testing.safe_get import is_safe_to_open

_CREDENTIAL_KEYS = re.compile(r"^(?:password|passwd|pass_hash|password_hash|hash|salt|secret|api_?key|token|"
                              r"access_token|refresh_token|totp_secret|otp_secret)$", re.IGNORECASE)


def credential_fields(text: str) -> list[str]:
    doc = _unwrap(_json(text))
    return sorted(k for k, v in doc.items() if _CREDENTIAL_KEYS.match(k) and v not in (None, "")) \
        if isinstance(doc, dict) else []


@dataclass
class ReadCase:
    test_id: str
    template: str
    url: str
    owner: str
    resource: Resource | None


def owner_signal(resp, owner: str, engine: ContextEngine, registry: CanaryRegistry | None,
                 owner_view: str | None, private: bool | None) -> Verdict:
    if not is_real_success(resp):
        return Verdict(False, "read_back", f"HTTP {getattr(resp, 'status_code', None)}")
    text = resp.text
    if registry and any(registry.owner_of(m.group(0)) == owner for m in CANARY.finditer(text)):
        return Verdict(True, "marker", "owner's canary present")
    doc = _unwrap(_json(text))
    owner_val = _owner_value(doc) if isinstance(doc, dict) else None
    if owner_val and engine.owner_identity(owner_val) == owner:
        return Verdict(True, "read_back", f"owner field = {owner_val}")
    if private and owner_view is not None and text == owner_view:
        return Verdict(True, "read_back", "identical to the owner's view of a private object")
    return Verdict(False, "read_back", "no owner signal")


def read_cases(engine: ContextEngine, routes: list[tuple[str, str]], base_url: str) -> list[ReadCase]:
    """Fill each ID-bearing GET template with owned resource ids or owners' user ids."""
    base, cases = base_url.rstrip("/") + "/", []
    for template in sorted({t for m, t in routes if m in ("GET", "ANY") and "{" in t and is_safe_to_open(t)}):
        names = re.findall(r"\{([^}]+)\}", template)
        kinds = {n: engine.params.get((template, n)) for n in names}
        if len(names) == 1 and kinds[names[0]] == "user_id":
            for owner, values in engine.self_values.items():
                path = template.replace(f"{{{names[0]}}}", sorted(values)[0])
                cases.append(ReadCase("FK-BL002", template, urljoin(base, path.lstrip("/")), owner, None))
            continue
        collection = collection_of(template)
        for res in [r for r in engine.resources.values() if r.collection == collection][:3]:
            path = template[: template.rindex("{")] + res.rid if template.rstrip("/").endswith("}") else None
            if path and path.count("{") == 0:
                cases.append(ReadCase("FK-BL001", template, urljoin(base, path.lstrip("/")), res.owner, res))
            elif path and len(names) == 2 and engine.self_values.get(res.owner):
                filled = re.sub(r"\{[^}]+\}", sorted(engine.self_values[res.owner])[0], path, count=1)
                cases.append(ReadCase("FK-BL003", template, urljoin(base, filled.lstrip("/")), res.owner, res))
    return cases


def build_read_test(case: ReadCase, attacker: str, sessions: dict[str, IdentitySession],
                    engine: ContextEngine, registry: CanaryRegistry | None) -> ProofTest:
    owner_s, attacker_s, anon = sessions[case.owner], sessions[attacker], sessions["anonymous"]
    private = case.resource.private if case.resource else None
    view: dict[str, Any] = {}

    async def baseline() -> Run:
        resp, step = await act("baseline", owner_s, "GET", case.url)
        view["text"] = resp.text if is_real_success(resp) else None
        return Run([step], ok=view["text"] is not None)

    async def control() -> Run:
        resp, step = await act("control", anon, "GET", case.url)
        return Run([step], verdict=owner_signal(resp, case.owner, engine, registry, view.get("text"), private))

    async def attack() -> Run:
        resp, step = await act("attack", attacker_s, "GET", case.url)
        verdict = owner_signal(resp, case.owner, engine, registry, view.get("text"), private)
        view["creds"] = credential_fields(resp.text) if verdict.passed else []
        if verdict.passed and private is not True and verdict.kind != "marker" and not view["creds"]:
            # Naming its owner doesn't make an object private: it may be a post everyone may read.
            test.max_outcome = "likely"
        return Run([step], verdict=verdict)

    is_anon = attacker == "anonymous"
    test_id = "FK-BL011" if is_anon else case.test_id
    test = ProofTest(
        test_id, "Unauthenticated access to user-owned data" if is_anon else
        "Broken Object Level Authorization (read)", "CWE-306" if is_anon else "CWE-639", "high",
        case.template, baseline, control if not is_anon else _random_control(case, anon, engine, registry),
        attack, description=f"'{attacker}' read an object owned by '{case.owner}' via {case.template}.",
        max_outcome="confirmed" if private or registry else "likely")
    test.view = view  # type: ignore[attr-defined]  # credential fields read back by the runner
    return test


def _random_control(case: ReadCase, anon: IdentitySession, engine: ContextEngine, registry):
    """For anonymous attacks the control is a random path (SPA catch-all must not pass)."""
    random_url = case.url.rstrip("/") + "-fkx-nonexistent"

    async def control() -> Run:
        resp, step = await act("control", anon, "GET", random_url)
        return Run([step], verdict=owner_signal(resp, case.owner, engine, registry, None, None))
    return control
