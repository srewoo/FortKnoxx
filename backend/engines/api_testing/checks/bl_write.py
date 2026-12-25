"""Write-side access tests FK-BL005…BL008 and FK-MA001 (task 3.2).

Writes only touch objects the test created itself (tracked and deleted)
or, for user-ID routes, the owner's profile with a self-reversing edit:
read the original as the owner, write a marker as the attacker, read back
as the owner, restore the original as the owner.
"""

from __future__ import annotations

import re
import secrets
from typing import Any
from urllib.parse import urljoin

from engines.api_testing.actions import act
from engines.api_testing.context import ContextEngine, _json, _unwrap
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success
from engines.api_testing.proofs_owner import forged_owner_proof
from engines.api_testing.proofs_write import (
    cross_user_delete_proof,
    cross_user_update_proof,
    unusable,
    update_methods,
)

_TEXT_KEYS = ("name", "username", "bio", "about", "address", "city", "comment", "description", "title")


def writable_collections(routes: list[tuple[str, str]]) -> list[str]:
    """Collections with POST and an item route — where tests can create their own objects."""
    posts = {t.rstrip("/") for m, t in routes if m in ("POST", "ANY") and "{" not in t}
    items = {re.sub(r"/\{[^}]+\}$", "", t.rstrip("/")) for m, t in routes
             if m in ("PUT", "PATCH", "DELETE", "ANY") and t.rstrip("/").endswith("}")}
    return sorted(posts & items)


def item_methods(routes: list[tuple[str, str]], collection: str) -> set[str]:
    """The methods of the item routes under ``collection``."""
    items = [(m, t.rstrip("/")) for m, t in routes if t.rstrip("/").endswith("}")]
    return {m for m, t in items if re.sub(r"/\{[^}]+\}$", "", t) == collection}


def write_tests(routes: list[tuple[str, str]], base_url: str, owner: IdentitySession,
                attacker: IdentitySession, owner_id: str | None) -> list[ProofTest]:
    base = base_url.rstrip("/") + "/"
    tests: list[ProofTest] = []
    for coll in writable_collections(routes):
        url = urljoin(base, coll.lstrip("/"))
        template, allowed = f"{coll}/{{id}}", item_methods(routes, coll)
        for method in update_methods(allowed):
            test = cross_user_update_proof(url, owner=owner, attacker=attacker, template=template, method=method)
            test.cell = (f"{method} {template}", "other_user")
            tests.append(test)
        if {"DELETE", "ANY"} & allowed:
            tests.append(cross_user_delete_proof(url, owner=owner, attacker=attacker, template=template))
        if owner_id:
            tests.append(forged_owner_proof(url, owner=owner, attacker=attacker, owner_id=owner_id,
                                            template=coll))
    return tests


def profile_update_tests(engine: ContextEngine, routes: list[tuple[str, str]], base_url: str,
                         sessions: dict[str, IdentitySession], owner: str, attacker: str) -> list[ProofTest]:
    """FK-BL008: PUT/PATCH on a user-ID route as another user, self-reversing."""
    base, tests = base_url.rstrip("/") + "/", []
    owner_id = engine.user_id(owner)
    for method, template in sorted(routes):
        names = re.findall(r"\{([^}]+)\}", template)
        if method not in ("PUT", "PATCH") or len(names) != 1 or engine.params.get((template, names[0])) != "user_id":
            continue
        if not owner_id:
            continue
        url = urljoin(base, template.replace(f"{{{names[0]}}}", owner_id).lstrip("/"))
        tests.append(_self_reversing_update(method, url, template, sessions[owner], sessions[attacker]))
    return tests


def _self_reversing_update(method: str, url: str, template: str, owner: IdentitySession,
                           attacker: IdentitySession) -> ProofTest:
    state: dict[str, Any] = {}

    async def baseline() -> Run:
        resp, step = await act("baseline", owner, "GET", url)
        doc = _unwrap(_json(resp.text)) if is_real_success(resp) else None
        key = next((k for k in _TEXT_KEYS if isinstance(doc, dict) and isinstance(doc.get(k), str)), None)
        state.update(original=doc, key=key)
        return Run([step], ok=key is not None)

    async def _write_and_read(label: str, writer: IdentitySession) -> Run:
        marker = f"fkx-{secrets.token_hex(4)}"
        _, w = await act(label, writer, method, url, {state["key"]: marker})
        read, r = await act("read_back", owner, "GET", url)
        hit = is_real_success(read) and marker in read.text
        why = "" if w.status in (404, 405) else unusable(method, w.status)  # a refusal is an answer
        detail = "marker visible to owner" if hit else "unchanged"
        return Run([w, r], verdict=Verdict(hit, "read_back", detail, undecided=why))

    async def control() -> Run:
        # Same oracle, request that must not change anything: attacker edits with an empty body.
        _, w = await act("control", attacker, method, url, {})
        read, r = await act("read_back", owner, "GET", url)
        changed = not is_real_success(read) or _unwrap(_json(read.text)) != state["original"]
        return Run([w, r], verdict=Verdict(changed, "read_back", "empty edit changed the object" if changed else ""))

    async def attack() -> Run:
        return await _write_and_read("attack", attacker)

    async def cleanup() -> None:
        key, original = state.get("key"), state.get("original")
        if not key or not isinstance(original, dict):
            return
        await act("cleanup", owner, method, url, {key: original[key]})
        read, _ = await act("read_back", owner, "GET", url)
        now = _unwrap(_json(read.text)) if is_real_success(read) else None
        if not isinstance(now, dict) or now.get(key) != original[key]:
            test.left_data = True
            test.description += f" It could NOT be put back: please check '{key}' at {url}."

    test = ProofTest("FK-BL008", "Broken Object Level Authorization (write via user id)", "CWE-639", "high",
                     template, baseline, control, attack, cleanup=cleanup,
                     method=method,
                     description="Another user changed this user's record; the owner read the change back.")
    return test
