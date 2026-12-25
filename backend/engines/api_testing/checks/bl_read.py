"""Read-side access tests FK-BL001…BL004 and FK-BL011 (task 3.2).

The grid is fixed, not model discretion: every ID-bearing GET route ×
{owner, every other user, anonymous}. Each case is a ``ProofTest``:

* baseline — the owner reads its own object twice (must succeed);
* control  — anonymous reads the same object (must fail the oracle);
* attack   — another user (BL001–003) or anonymous (BL011) reads it.

The oracle is ``read_oracle.owner_signal``. A read is ``confirmed`` only when the
object is established as private to its owner (``privacy.py``) or the response
carries the owner's credentials; otherwise it is capped at ``likely`` with the
reason. BL004 is raised in addition when credential fields come back.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin

from engines.api_testing.actions import act
from engines.api_testing.canary import CanaryRegistry
from engines.api_testing.checks.read_oracle import View, make_view, owner_signal
from engines.api_testing.checks.read_targets import nearby
from engines.api_testing.checks.user_keyed_read import cross_user_read
from engines.api_testing.context import ContextEngine, Resource, _json, _unwrap, collection_of
from engines.api_testing.identities import IdentitySession
from engines.api_testing.object_ids import safe_segment
from engines.api_testing.proof import ProofTest, Run, is_real_success
from engines.api_testing.safe_get import is_safe_to_open
from engines.api_testing.shared_content import MAYBE_LISTED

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


_PER_ROUTE = 3


@dataclass
class ReadCase:
    test_id: str
    template: str
    url: str
    owner: str
    resource: Resource | None


def param_id(engine: ContextEngine, identity: str, param: str) -> str | None:
    """What ``identity`` is called in a ``{param}`` of a route; None when the scan does not know."""
    if "mail" in param.lower():
        mails = [v for v in engine.self_values.get(identity, set()) if "@" in v]
        return mails[0] if len(mails) == 1 and safe_segment(mails[0]) else None
    return engine.user_id(identity)


def _user_keyed(
    engine: ContextEngine, template: str, name: str, base: str, unknown: list[dict[str, str]]
) -> list[ReadCase] | None:
    """FK-BL002 cases for a route keyed by the user itself; None when this is not one we can fill."""
    users = engine.sample("test users on a route", [n for n, v in engine.self_values.items() if v], 3)
    ids = {n: v for n in users if (v := param_id(engine, n, name))}
    if len(set(ids.values())) < 2:
        if len(users) >= 2 and engine.params.get((template, name)) == "user_id":
            why = "the test users' own ids are not known, so this route could not be tried as them"
            unknown.append({"test_id": "FK-BL002", "target": template, "reason": why})
        return None
    paths = {owner: template.replace(f"{{{name}}}", value) for owner, value in ids.items()}
    return [ReadCase("FK-BL002", template, urljoin(base, p.lstrip("/")), o, None) for o, p in paths.items()]


def _owned_case(
    engine: ContextEngine, template: str, names: list[str], base: str, res: Resource
) -> ReadCase | None:
    path = template[: template.rindex("{")] + res.rid if template.rstrip("/").endswith("}") else None
    if path and path.count("{") == 0:
        return ReadCase("FK-BL001", template, urljoin(base, path.lstrip("/")), res.owner, res)
    if path and len(names) == 2 and (owner_id := param_id(engine, res.owner, names[0])):
        filled = re.sub(r"\{[^}]+\}", owner_id, path, count=1)
        return ReadCase("FK-BL003", template, urljoin(base, filled.lstrip("/")), res.owner, res)
    return None


def read_cases(
    engine: ContextEngine,
    routes: list[tuple[str, str]],
    base_url: str,
    unknown: list[dict[str, str]] | None = None,
    unbuilt: list[dict[str, str]] | None = None,
) -> list[ReadCase]:
    """Fill each ID-bearing GET template with owned resource ids or owners' user ids."""
    base, cases = base_url.rstrip("/") + "/", []
    skipped = unknown if unknown is not None else []
    for template in sorted({t for m, t in routes if m in ("GET", "ANY") and "{" in t and is_safe_to_open(t)}):
        before = (len(cases), len(skipped))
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
            keyed = _user_keyed(engine, template, names[0], base, skipped)
            if keyed is not None:
                cases += keyed
                _note_untested(template, before, cases, skipped, unbuilt)
                continue
        chosen = engine.sample("objects of a route", known, _PER_ROUTE)
        cases += [c for res in chosen if (c := _owned_case(engine, template, names, base, res))]
        _note_untested(template, before, cases, skipped, unbuilt)
    return cases


def _note_untested(
    template: str,
    before: tuple[int, int],
    cases: list[ReadCase],
    unknown: list[dict[str, str]],
    unbuilt: list[dict[str, str]] | None,
) -> None:
    """A route that got no test case and no other explanation was not tested, which is not "safe"."""
    if unbuilt is not None and before == (len(cases), len(unknown)):
        why = "not run: no object of a test user is known for this route"
        unbuilt.append({"test_id": "FK-BL001", "target": template, "reason": why})


def _cap(engine: ContextEngine, attacker: str, private: bool | None) -> str:
    """Why a read by ``attacker`` cannot be proven a flaw; empty when it can."""
    if attacker in engine.privileged:
        return f"'{attacker}' is an administrator ({engine.privileged[attacker]}), so reading it may be intended."
    if private is False:
        return "the application lists this object to other users or calls it public, so it may be shared by design."
    if private is None:
        return (
            "nothing shows this object is private to its owner: no listing holds it for the owner and not "
            "for the reader."
        )
    return ""


def _reader_object(engine: ContextEngine, case: ReadCase, reader: str) -> str | None:
    """The address of an object of the reader's own on the same route, to tell the two apart."""
    if case.template.count("{") != 1 or not case.template.rstrip("/").endswith("}"):
        return None
    mine = [r for r in engine.owned(reader) if r.collection == collection_of(case.template)]
    if not mine or case.resource is None:
        return None
    head, _, tail = case.url.rpartition(f"/{case.resource.rid}")
    return f"{head}/{mine[0].rid}{tail}" if head else None


async def _owner_view(
    engine: ContextEngine, case: ReadCase, owner: IdentitySession, attacker: IdentitySession
) -> tuple[View | None, list]:
    first, one = await act("baseline", owner, "GET", case.url)
    if not is_real_success(first):
        return None, [one]
    second, two = await act("baseline", owner, "GET", case.url)
    ids = (case.resource.ids or (case.resource.rid,)) if case.resource else ()
    view = make_view(first.text, second.text if is_real_success(second) else first.text, ids)
    steps = [one, two]
    if not attacker.is_anonymous and (url := _reader_object(engine, case, attacker.identity.name)):
        mine, three = await act("baseline", attacker, "GET", url)
        view.own = mine.text if is_real_success(mine) else None
        steps.append(three)
    return view, steps


class _Read:
    """The three phases of one cross-user or anonymous read of an owner's object."""

    def __init__(
        self,
        case: ReadCase,
        attacker: str,
        sessions: dict[str, IdentitySession],
        engine: ContextEngine,
        registry: CanaryRegistry | None,
    ) -> None:
        self.case, self.attacker, self.engine, self.registry = case, attacker, engine, registry
        self.owner, self.reader, self.anon = sessions[case.owner], sessions[attacker], sessions["anonymous"]
        self.private = case.resource.private if case.resource else None
        self.seen: dict[str, Any] = {}
        self.test: ProofTest | None = None

    def oracle(self, resp):
        view = self.seen.get("view")
        return owner_signal(resp, self.case.owner, self.engine, self.registry, view, self.private)

    async def baseline(self) -> Run:
        self.seen["view"], steps = await _owner_view(self.engine, self.case, self.owner, self.reader)
        return Run(steps, ok=self.seen["view"] is not None)

    async def control(self) -> Run:
        """Anonymous on the same object; for an anonymous attack a random path (SPA catch-all must not pass)."""
        url = self.case.url
        if self.attacker == "anonymous":
            url = url.rstrip("/") + "-fkx-nonexistent"
        resp, step = await act("control", self.anon, "GET", url)
        return Run([step], verdict=self.oracle(resp))

    async def attack(self) -> Run:
        resp, step = await act("attack", self.reader, "GET", self.case.url)
        verdict = self.oracle(resp)
        self.seen["creds"] = credential_fields(resp.text) if verdict.passed else []
        if self.seen["creds"] and self.attacker not in self.engine.privileged and self.test is not None:
            self.test.max_outcome, self.test.cap_reason = "confirmed", ""  # credentials are never shared
        return Run([step], verdict=verdict)


def build_read_test(
    case: ReadCase,
    attacker: str,
    sessions: dict[str, IdentitySession],
    engine: ContextEngine,
    registry: CanaryRegistry | None,
) -> ProofTest:
    if case.test_id == "FK-BL002" and attacker != "anonymous":
        owner_id, attacker_id = _keys(engine, case, attacker)
        if owner_id and attacker_id and attacker_id != owner_id:
            return cross_user_read(
                case.template,
                case.url,
                sessions[case.owner],
                sessions[attacker],
                sessions["anonymous"],
                engine=engine,
                owner_id=owner_id,
                attacker_id=attacker_id,
            )
    read = _Read(case, attacker, sessions, engine, registry)
    is_anon = attacker == "anonymous"
    title = (
        "Unauthenticated access to user-owned data" if is_anon else "Broken Object Level Authorization (read)"
    )
    cap = _cap(engine, attacker, read.private)
    maybe = not cap and bool(case.resource and case.resource.maybe_listed)
    cap = MAYBE_LISTED if maybe else cap
    read.test = ProofTest(
        "FK-BL011" if is_anon else case.test_id,
        title,
        "CWE-306" if is_anon else "CWE-639",
        "high",
        case.template,
        read.baseline,
        read.control,
        read.attack,
        description=f"'{attacker}' read an object owned by '{case.owner}' via {case.template}.",
        max_outcome="likely" if cap else "confirmed",
        cap_reason=cap,
        keeps_severity=maybe,
    )
    read.test.view = read.seen  # type: ignore[attr-defined]  # credential fields read back by the runner
    return read.test


def _keys(engine: ContextEngine, case: ReadCase, attacker: str) -> tuple[str | None, str | None]:
    name = re.findall(r"\{([^}]+)\}", case.template)[0]
    return param_id(engine, case.owner, name), param_id(engine, attacker, name)
