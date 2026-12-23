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
from engines.api_testing.checks.read_targets import nearby
from engines.api_testing.context import ContextEngine, Resource, _json, _owner_value, _unwrap, collection_of
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success
from engines.api_testing.safe_get import is_safe_to_open

_CREDENTIAL_KEYS = re.compile(
    r"^(?:password|passwd|pass_hash|password_hash|hash|salt|secret|api_?key|token|"
    r"access_token|refresh_token|totp_secret|otp_secret)$",
    re.IGNORECASE,
)


def credential_fields(text: str) -> list[str]:
    doc = _unwrap(_json(text))
    return (
        sorted(k for k, v in doc.items() if _CREDENTIAL_KEYS.match(k) and v not in (None, ""))
        if isinstance(doc, dict)
        else []
    )


@dataclass
class ReadCase:
    test_id: str
    template: str
    url: str
    owner: str
    resource: Resource | None


def owner_signal(
    resp,
    owner: str,
    engine: ContextEngine,
    registry: CanaryRegistry | None,
    owner_view: str | None,
    private: bool | None,
) -> Verdict:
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


_TAGS = re.compile(r"(?is)<(script|style)\b.*?</\1>|<[^>]+>")
_SPACE = re.compile(r"\s+")
_PAGE_CAP = 40_000


def _page_text(body: str) -> str:
    """The words a reader sees, without markup: so two renders of the same data compare equal."""
    return _SPACE.sub(" ", _TAGS.sub(" ", body[:_PAGE_CAP])).strip().lower()


def page_ratio(a: str, b: str) -> float:
    import difflib

    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio() if a and b else 0.0


def _reflects(body: str, path: str) -> bool:
    """The page is about ``path``: a server-rendered app repeats the id in a form action or link."""
    return path in body


def cross_user_page(
    resp, owner_view: str, attacker_own: str, owner_path: str, own_path: str, *, same=0.9, margin=0.05
):
    """Passes when ``resp`` is the owner's protected resource, not the reader's own.

    Two signals, either is enough: the page repeats the owner's id and not the reader's
    (works when per-user data looks alike), or its text matches the owner's view and not the reader's.
    """
    if not is_real_success(resp):
        return Verdict(False, "read_back", f"HTTP {getattr(resp, 'status_code', None)}")
    body = resp.text
    if owner_path and _reflects(body, owner_path) and not _reflects(body, own_path):
        return Verdict(True, "read_back", f"page is about {owner_path}, not the reader's {own_path}")
    page = _page_text(body)
    like_owner, like_self = (
        page_ratio(page, _page_text(owner_view)),
        page_ratio(page, _page_text(attacker_own)),
    )
    passed = like_owner >= same and like_owner >= like_self + margin
    return Verdict(passed, "read_back", f"matches owner {like_owner:.2f} vs own {like_self:.2f}")


def read_cases(engine: ContextEngine, routes: list[tuple[str, str]], base_url: str) -> list[ReadCase]:
    """Fill each ID-bearing GET template with owned resource ids or owners' user ids."""
    base, cases = base_url.rstrip("/") + "/", []
    for template in sorted({t for m, t in routes if m in ("GET", "ANY") and "{" in t and is_safe_to_open(t)}):
        names = re.findall(r"\{([^}]+)\}", template)
        kinds = {n: engine.params.get((template, n)) for n in names}
        collection = collection_of(template)
        known = [r for r in engine.resources.values() if r.collection == collection]
        if len(names) == 1 and not known:  # objects listed elsewhere under the same path
            for res, path in nearby(engine, template):
                cases.append(ReadCase("FK-BL001", template, urljoin(base, path.lstrip("/")), res.owner, res))
        # One param, no object we created here: the id may be a user id. The oracle
        # (another user's page comes back, not a page everyone shares) decides.
        if len(names) == 1 and not known and (kinds[names[0]] in ("user_id", None)):
            owners = [name for name, values in engine.self_values.items() if values][:3]
            if len({sorted(engine.self_values[o])[0] for o in owners}) >= 2:
                for owner in owners:
                    path = template.replace(f"{{{names[0]}}}", sorted(engine.self_values[owner])[0])
                    cases.append(ReadCase("FK-BL002", template, urljoin(base, path.lstrip("/")), owner, None))
                continue
        for res in known[:3]:
            path = template[: template.rindex("{")] + res.rid if template.rstrip("/").endswith("}") else None
            if path and path.count("{") == 0:
                cases.append(ReadCase("FK-BL001", template, urljoin(base, path.lstrip("/")), res.owner, res))
            elif path and len(names) == 2 and engine.self_values.get(res.owner):
                filled = re.sub(r"\{[^}]+\}", sorted(engine.self_values[res.owner])[0], path, count=1)
                cases.append(
                    ReadCase("FK-BL003", template, urljoin(base, filled.lstrip("/")), res.owner, res)
                )
    return cases


def _self_id(engine: ContextEngine, name: str) -> str | None:
    values = engine.self_values.get(name)
    return sorted(values)[0] if values else None


def build_read_test(
    case: ReadCase,
    attacker: str,
    sessions: dict[str, IdentitySession],
    engine: ContextEngine,
    registry: CanaryRegistry | None,
) -> ProofTest:
    owner_s, attacker_s, anon = sessions[case.owner], sessions[attacker], sessions["anonymous"]
    owner_id, attacker_id = _self_id(engine, case.owner), _self_id(engine, attacker)
    if (
        case.test_id == "FK-BL002"
        and attacker != "anonymous"
        and owner_id
        and attacker_id
        and attacker_id != owner_id
    ):
        return _build_cross_user_read(case, attacker, sessions, engine, owner_id, attacker_id)
    private = case.resource.private if case.resource else None
    view: dict[str, Any] = {}

    async def baseline() -> Run:
        resp, step = await act("baseline", owner_s, "GET", case.url)
        view["text"] = resp.text if is_real_success(resp) else None
        return Run([step], ok=view["text"] is not None)

    async def control() -> Run:
        resp, step = await act("control", anon, "GET", case.url)
        return Run(
            [step], verdict=owner_signal(resp, case.owner, engine, registry, view.get("text"), private)
        )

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
        test_id,
        "Unauthenticated access to user-owned data"
        if is_anon
        else "Broken Object Level Authorization (read)",
        "CWE-306" if is_anon else "CWE-639",
        "high",
        case.template,
        baseline,
        control if not is_anon else _random_control(case, anon, engine, registry),
        attack,
        description=f"'{attacker}' read an object owned by '{case.owner}' via {case.template}.",
        max_outcome="confirmed" if private or registry else "likely",
    )
    test.view = view  # type: ignore[attr-defined]  # credential fields read back by the runner
    return test


def _build_cross_user_read(
    case: ReadCase,
    attacker: str,
    sessions: dict[str, IdentitySession],
    engine: ContextEngine,
    owner_id: str,
    attacker_id: str,
) -> ProofTest:
    """A route keyed by a user id (``/allocations/{userId}``). Works on HTML and JSON alike:
    compare what the attacker gets to the owner's own view and to the attacker's own view.
    """
    from urllib.parse import urlsplit

    owner_s, attacker_s, anon = sessions[case.owner], sessions[attacker], sessions["anonymous"]
    attacker_url = case.url.replace(owner_id, attacker_id)
    owner_path, own_path = urlsplit(case.url).path, urlsplit(attacker_url).path
    view: dict[str, Any] = {}

    def oracle(resp):
        return cross_user_page(resp, view["owner"] or "", view["own"] or "", owner_path, own_path)

    async def baseline() -> Run:
        owner, o_step = await act("baseline", owner_s, "GET", case.url)
        mine, m_step = await act("baseline", attacker_s, "GET", attacker_url)
        hidden, h_step = await act("baseline", anon, "GET", case.url)
        view["owner"] = owner.text if is_real_success(owner) else None
        view["own"] = mine.text if is_real_success(mine) else None
        # The owner and attacker reads must work and be told apart (by the id in the page or by the text);
        # and anonymous must be refused, or this is public, not a cross-user problem.
        told_apart = view["own"] is not None and (
            (_reflects(view["owner"] or "", owner_path) and _reflects(view["own"], own_path))
            or page_ratio(_page_text(view["owner"] or ""), _page_text(view["own"])) < 0.98
        )
        anon_refused = not oracle(hidden).passed
        return Run([o_step, m_step, h_step], ok=view["owner"] is not None and told_apart and anon_refused)

    async def control() -> Run:  # the attacker reading their OWN object must not look like the owner's
        resp, step = await act("control", attacker_s, "GET", attacker_url)
        return Run([step], verdict=oracle(resp))

    async def attack() -> Run:
        resp, step = await act("attack", attacker_s, "GET", case.url)
        verdict = oracle(resp)
        view["creds"] = credential_fields(resp.text) if verdict.passed else []
        return Run([step], verdict=verdict)

    return ProofTest(
        "FK-BL002",
        "Broken Object Level Authorization (read)",
        "CWE-639",
        "high",
        case.template,
        baseline,
        control,
        attack,
        description=f"'{attacker}' read the data at {case.template} belonging to '{case.owner}'; the page matched the "
        "owner's own view and not the attacker's.",
    )


def _random_control(case: ReadCase, anon: IdentitySession, engine: ContextEngine, registry):
    """For anonymous attacks the control is a random path (SPA catch-all must not pass)."""
    random_url = case.url.rstrip("/") + "-fkx-nonexistent"

    async def control() -> Run:
        resp, step = await act("control", anon, "GET", random_url)
        return Run([step], verdict=owner_signal(resp, case.owner, engine, registry, None, None))

    return control
