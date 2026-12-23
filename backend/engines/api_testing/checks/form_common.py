"""Shared parts of the HTML form write checks (``form_edit``, ``form_delete``)."""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol

from engines.api_testing.actions import act
from engines.api_testing.evidence import Step
from engines.api_testing.html_forms import CSRF_NAME, Field, Form, parse_page
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest, Verdict, is_real_success
from engines.api_testing.safe_get import ACCOUNT_FIELD as _ACCOUNT_FIELD
from engines.api_testing.safe_get import HAS_SIDE_EFFECT as _SIDE_EFFECT

_MARKER_LENGTH = 12


def new_marker() -> str:
    return f"fkx-{secrets.token_hex(4)}"


_SECRET = re.compile(r"passw|pwd|otp|secret", re.IGNORECASE)


def harmless(form: Form) -> bool:
    # Account fields (e-mail, role, a blank password) are sent back as they are and never chosen for the edit, so
    # their names say nothing about the form. A filled-in secret is different: it would be submitted again.
    names = [f.name for f in form.fields if not _ACCOUNT_FIELD.search(f.name)]
    resends_secret = any(_SECRET.search(f.name) and f.value for f in form.fields)
    acts = _SIDE_EFFECT.search(" ".join([form.path, form.label, *names]))
    return (
        form.submits <= 1 and not acts and not resends_secret and all(f.kind != "file" for f in form.fields)
    )


def writable(field: Field) -> bool:
    fits = field.max_length is None or field.max_length >= _MARKER_LENGTH
    return (
        field.is_text and fits and not _ACCOUNT_FIELD.search(field.name) and not CSRF_NAME.search(field.name)
    )


def missing(what: str) -> Verdict:
    return Verdict(False, "read_back", what)


@dataclass
class User:
    """One user and the page they see."""

    session: IdentitySession
    url: str

    async def open(self, label: str) -> tuple[str | None, list[Form], Step]:
        resp, step = await act(label, self.session, "GET", self.url)
        if not is_real_success(resp):
            return None, [], step
        return resp.text, parse_page(self.url, resp.text)[0], step

    async def submit(self, label: str, form: Form, payload: list[tuple[str, str]]) -> Step:
        return (await act(label, self.session, "POST", form.action, form=payload))[1]


def find(forms: Iterable[Form], like: Form) -> Form | None:
    return next((f for f in forms if f.shape == like.shape and f.record == like.record), None)


class Reversible(Protocol):
    leftover: bool

    async def cleanup(self) -> None: ...


def finish(test: ProofTest, case: Reversible, method: str = "POST") -> ProofTest:
    async def cleanup() -> None:
        await case.cleanup()
        test.left_data = case.leftover  # type: ignore[attr-defined]  # reported by the runner
        if case.leftover:
            test.description += " The scan could not undo everything it changed; check the test users' data."
        else:
            test.description += " The scan undid its changes."

    test.cleanup = cleanup
    test.method = method  # type: ignore[attr-defined]
    test.cell = (f"{method} {test.target}", "other_user")
    return test
