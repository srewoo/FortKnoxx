"""FK-BL014: a normal user can list other people's accounts.

The scan's own second test user is the evidence: their e-mail address, next to
fields only an administrator should see, in a list the first user requested.
Team lists show names and roles by design, so anything less than a credential
or several kinds of account data is capped at ``likely``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import urljoin

from engines.api_testing.actions import act
from engines.api_testing.context import ContextEngine, _json, _unwrap
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Run, Verdict, is_real_success

_CREDENTIAL = re.compile(
    r"^(?:password|passwd|pwd|password_?hash|pass_?hash|salt|totp_?secret|otp_?secret|api_?key|(?:access|refresh|reset"
    r"|auth|session)_?token|secret)$",
    re.IGNORECASE,
)
# Each of these alone is normal in a list of colleagues; two kinds together is an account table.
_ACCOUNT_DATA = {
    "role": re.compile(r"^(?:roles?|is_?admin|admin|permissions|is_?superuser|is_?staff)$", re.IGNORECASE),
    "login": re.compile(r"^(?:last_?login\w*|login_?attempts|failed_?logins?)$", re.IGNORECASE),
    "token": re.compile(r"^\w+_?token$", re.IGNORECASE),
}


def _emails(values: set[str]) -> set[str]:
    return {v.lower() for v in values if "@" in v}


def _records(text: str) -> Iterator[dict[str, Any]]:
    doc = _unwrap(_json(text))
    yield from (o for o in doc if isinstance(o, dict)) if isinstance(doc, list) else ()


def account_fields(text: str, email: str) -> list[str] | None:
    """Privileged fields in the list entry of ``email``; None if the list doesn't have that account."""
    for record in _records(text):
        if any(isinstance(v, str) and v.lower() == email for v in record.values()):
            return sorted(
                k for k in record if _CREDENTIAL.match(k) or any(p.match(k) for p in _ACCOUNT_DATA.values())
            )
    return None


def is_account_table(fields: list[str]) -> bool:
    kinds = sum(any(pattern.match(f) for f in fields) for pattern in _ACCOUNT_DATA.values())
    return kinds >= 2 or any(_CREDENTIAL.match(f) for f in fields)


def account_list_tests(
    engine: ContextEngine,
    bodies: dict[tuple[str, str], str],
    base_url: str,
    sessions: dict[str, IdentitySession],
) -> list[ProofTest]:
    """``bodies``: what discovery received, by (route, identity)."""
    victims = _emails(engine.self_values.get("secondary", set()))
    if not victims or "primary" not in sessions:
        return []
    tests = []
    for (template, identity), body in sorted(bodies.items()):
        for email in sorted(victims) if identity == "primary" else ():
            if (fields := account_fields(body, email)) is not None:
                tests.append(_test(template, base_url, email, fields, sessions))
                break
    return tests


def _test(
    template: str, base_url: str, email: str, fields: list[str], sessions: dict[str, IdentitySession]
) -> ProofTest:
    url = urljoin(base_url.rstrip("/") + "/", template.lstrip("/"))

    def oracle(response: Any) -> Verdict:
        found = account_fields(response.text, email) if is_real_success(response) else None
        # The same fields as at discovery, or it isn't the same leak any more.
        return Verdict(
            found is not None and set(fields) <= set(found),
            "read_back",
            "the other test user's account is in the list",
        )

    async def baseline() -> Run:
        response, step = await act("baseline", sessions["primary"], "GET", url)
        return Run([step], ok=is_real_success(response))

    async def control() -> Run:
        response, step = await act("control", sessions["anonymous"], "GET", url)
        return Run([step], verdict=oracle(response))

    async def attack() -> Run:
        response, step = await act("attack", sessions["primary"], "GET", url)
        return Run([step], verdict=oracle(response))

    test = ProofTest(
        "FK-BL014", "Any signed-in user can list other people's accounts", "CWE-862", "high", template,
        baseline, control, attack,
        description=f"A normal user received the account of another user from {template}"
                    + (f", including {', '.join(fields)}." if fields else "."),
        max_outcome="confirmed" if is_account_table(fields) else "likely",
    )  # fmt: skip
    test.cell = (f"GET {template}", "other_user")
    return test
