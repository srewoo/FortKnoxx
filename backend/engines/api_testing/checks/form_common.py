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

_MARKER_LENGTH = 12
# Changing these could lock the test user out.
_ACCOUNT_FIELD = re.compile(r"user.?name|login|e?mail|phone|mobile|passw|pwd|role|otp|token", re.IGNORECASE)
# Submitting these does something outside the record: moves money, writes to people, ends the session.
_SIDE_EFFECT = re.compile(
    r"pay|transfer|invite|send|message|contact|checkout|order|purchase|subscri|log.?in|log.?out"
    r"|sign.?(?:in|up|out)|regist|reset|passw|card|cvv|iban|amount",
    re.IGNORECASE,
)


def new_marker() -> str:
    return f"fkx-{secrets.token_hex(4)}"


def harmless(form: Form) -> bool:
    # A blank password/account field is left blank, so its name alone does not make the form risky;
    # a filled one would resubmit a secret, and action words in the path, label or other fields still count.
    names = [f.name for f in form.fields if f.value or not _ACCOUNT_FIELD.search(f.name)]
    words = " ".join([form.path, form.label, *names])
    return form.submits <= 1 and not _SIDE_EFFECT.search(words) and all(f.kind != "file" for f in form.fields)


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
