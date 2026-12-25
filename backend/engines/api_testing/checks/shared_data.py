"""FK-SDE004: a shared response hands one user another user's private details.

A feed, a comment thread or a search result is read by everyone. When the entry
written by one test user also carries that user's e-mail address and the
identifier of an object only they can list (a vehicle, an order, a document),
every reader receives both, and with the identifier the address of that object.

The scan's own second test user is the evidence, so nothing is guessed:

* their e-mail address, unless the response is an account list (FK-BL014 judges those);
* the id of an object proven private to them (they list it, the reader does not),
  referenced from another object and long enough not to be a coincidence.

Both in the same entry are reported as confirmed. One alone, or the two in
unrelated places, is common by design (a team shows addresses, a feed links to
public items), so it goes to the review list.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin

from engines.api_testing.actions import act
from engines.api_testing.checks.account_list import account_fields
from engines.api_testing.context import ID_KEYS, ContextEngine, _json
from engines.api_testing.exposure_walk import walk_json
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success

_ITEM = re.compile(r"^.*?\[\d+\]")  # the entry of the outermost list a value sits in
MIN_ID_LENGTH = 8  # "7" or "1042" would match unrelated numbers
READER, VICTIM = "primary", "secondary"


def _victim_values(engine: ContextEngine) -> tuple[set[str], set[str]]:
    emails = {v.lower() for v in engine.self_values.get(VICTIM, set()) if "@" in v}
    private_ids = {
        value
        for res in engine.resources.values()
        if res.owner == VICTIM and res.private is True and not res.maybe_listed
        for value in (res.ids or (res.rid,))
        if len(value) >= MIN_ID_LENGTH
    }
    return emails, private_ids


def exposed(text: str, emails: set[str], private_ids: set[str]) -> dict[str, list[str]]:
    """Where the victim's e-mail and private object ids (as references from other objects) are in a JSON body."""
    found: dict[str, list[str]] = {"email": [], "private_id": []}
    doc = _json(text)
    # An account list has the address at the top of an entry: FK-BL014 judges those.
    listed = any(account_fields(text, email) is not None for email in emails)
    for path, key, value in walk_json(doc) if doc is not None else ():
        if value.lower() in emails and not listed:
            found["email"].append(path)
        elif value in private_ids and key not in ID_KEYS:
            found["private_id"].append(path)
    return found


def together(found: dict[str, list[str]]) -> bool:
    """The address and the private id are in the same entry (the same post, the same comment)."""

    def items(paths: list[str]) -> set[str]:
        return {m.group(0) if (m := _ITEM.match(p)) else "$" for p in paths}

    return bool(items(found.get("email", [])) & items(found.get("private_id", [])))


def shared_data_tests(
    engine: ContextEngine, base_url: str, sessions: dict[str, IdentitySession]
) -> list[ProofTest]:
    emails, private_ids = _victim_values(engine)
    if READER not in sessions or not (emails or private_ids):
        return []
    tests = []
    for (template, identity), body in sorted(engine.bodies.items()):
        found = exposed(body, emails, private_ids) if identity == READER else {}
        if found.get("email") or found.get("private_id"):
            tests.append(_test(template, base_url, found, emails, private_ids, sessions))
    return tests


def _test(
    template: str,
    base_url: str,
    found: dict[str, list[str]],
    emails: set[str],
    private_ids: set[str],
    sessions: dict[str, IdentitySession],
) -> ProofTest:
    url = urljoin(base_url.rstrip("/") + "/", template.lstrip("/"))
    kinds = sorted(k for k, paths in found.items() if paths)
    proven = together(found)

    def oracle(response: Any) -> Verdict:
        again = exposed(response.text, emails, private_ids) if is_real_success(response) else {}
        same = all(again.get(k) for k in kinds) and together(again) == proven
        return Verdict(same, "read_back", f"still present: {kinds}")

    async def baseline() -> Run:
        response, step = await act("baseline", sessions[READER], "GET", url)
        return Run([step], ok=is_real_success(response))

    async def control() -> Run:  # a page that does not exist must not look like the leak (catch-all pages)
        response, step = await act("control", sessions[READER], "GET", url.rstrip("/") + "-fkx-nonexistent")
        return Run([step], verdict=oracle(response))

    async def attack() -> Run:
        response, step = await act("attack", sessions[READER], "GET", url)
        return Run([step], verdict=oracle(response))

    what = {
        "email": f"their e-mail address (at {found['email'][0]})" if found["email"] else "",
        "private_id": f"the identifier of an object only they can list (at {found['private_id'][0]})"
        if found["private_id"]
        else "",
    }
    test = ProofTest(
        "FK-SDE004", "Another user's private details in a shared response", "CWE-359", "medium", template,
        baseline, control, attack,
        description=f"{template} sent one test user details of the other, unrelated test user: "
                    f"{' and '.join(what[k] for k in kinds)}. Every reader of this response receives them.",
        max_outcome="confirmed" if proven else "likely",
    )  # fmt: skip
    test.cell = (f"GET {template}", "other_user")
    return test
