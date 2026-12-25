"""FK-BL015 / FK-BL016: changing or deleting another user's record through an HTML form.

The owner's and the attacker's copies of one form are paired by shape. A form is
a target only when the record it names was offered to the owner and not to the
attacker. The attacker submits it with their own session and their own CSRF
token, and only what the *owner* then sees decides:

* edit   — needs a text field that shows its stored value, so the original can be put
  back. The attacker first edits their own record (it must work, and the owner must not
  see it), then the owner's.
* delete — only records the scan created itself, on pages that offer a delete form.

Never built for a production target.
"""

from __future__ import annotations

from engines.api_testing.checks.form_delete import MAX_DELETES, delete_tests
from engines.api_testing.checks.form_edit import MAX_EDITS, edit_tests
from engines.api_testing.context import ContextEngine
from engines.api_testing.form_pages import collect_pages
from engines.api_testing.identities import IdentitySession
from engines.api_testing.proof import ProofTest


async def form_write_tests(
    engine: ContextEngine, routes: list[tuple[str, str]], base_url: str, sessions: dict[str, IdentitySession]
) -> list[ProofTest]:
    """Tests for the forms the two users can see. Reads pages only; nothing is changed until a test runs."""
    if not {"primary", "secondary"} <= set(sessions):
        return []
    owner, attacker = sessions["primary"], sessions["secondary"]
    theirs = await collect_pages(engine, "primary", owner, base_url, routes)
    if not any(p.forms for p in theirs):
        return []
    mine = await collect_pages(engine, "secondary", attacker, base_url, routes)
    edits = edit_tests(owner, attacker, theirs, mine, routes)
    deletes = delete_tests(owner, attacker, theirs, mine, routes)
    return engine.capped("form edit tests", edits, MAX_EDITS) + engine.capped(
        "form delete tests", deletes, MAX_DELETES
    )
