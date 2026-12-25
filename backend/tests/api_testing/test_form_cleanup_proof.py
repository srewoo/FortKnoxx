"""The HTML form check deletes a record only when it is new on the page and its own row holds the marker."""

from __future__ import annotations

from urllib.parse import parse_qsl

import httpx
import pytest

from engines.api_testing.checks.form_delete import delete_tests
from engines.api_testing.form_pages import Page
from engines.api_testing.html_forms import parse_page
from engines.api_testing.identities import IdentitySession, identity_from_auth_config
from engines.api_testing.proof import run_proof

URL = "http://app.test/notes"


class Notes:
    """``mode``: what a create really does. ``shift``: writes into an old record and moves it onto a full
    page. ``flash``: shows an old record and names the sent text in a banner. ``honest``: adds one."""

    def __init__(self, mode: str) -> None:
        self.mode, self.banner, self.deleted = mode, "", []
        self.notes = {str(i): f"real {i}" for i in range(1, 5)}
        self.page = ["1", "2"]

    def html(self) -> str:
        rows = "".join(
            f'<li>{self.notes[i]}<form method="post" action="/notes/{i}/delete"><button>Delete</button></form></li>'
            for i in self.page
        )
        add = '<form method="post" action="/notes"><input name="text"><button>Add</button></form>'
        return f"<p>{self.banner}</p>{add}<ul>{rows}</ul>"

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, html=self.html())
        path = request.url.path
        if path.endswith("/delete"):
            rid = path.split("/")[2]
            self.deleted.append(rid)
            self.page.remove(rid)
            return httpx.Response(302, headers={"Location": URL})
        text = dict(parse_qsl(request.content.decode()))["text"]
        if self.mode == "shift":
            self.notes["4"] = text
            self.page = ["4", "1"]
        elif self.mode == "flash":
            self.banner = f"Saved {text}"
            self.page = ["1", "2", "4"]
        else:
            rid = str(len(self.notes) + 1)
            self.notes[rid] = text
            self.page.append(rid)
        return httpx.Response(302, headers={"Location": URL})


async def _run(app: Notes, route: str = "/notes/{id}/delete"):
    async with httpx.AsyncClient(transport=httpx.MockTransport(app)) as client:
        owner, attacker = (
            IdentitySession(identity_from_auth_config(n, {"bearer_token": n}), client)
            for n in ("primary", "secondary")
        )
        page = Page("/notes", URL, tuple(parse_page(URL, app.html())[0]))
        [test] = delete_tests(owner, attacker, [page], [page], [("POST", route)])
        await run_proof(test)
    return test


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["shift", "flash"])
async def test_should_leave_and_record_an_old_record_that_a_create_brought_onto_the_page(mode):
    app = Notes(mode)
    test = await _run(app)
    assert app.deleted == [] and test.left_data


@pytest.mark.asyncio
async def test_should_still_delete_the_record_it_added():
    app = Notes("honest")
    test = await _run(app)
    assert app.deleted and not {"1", "2", "3", "4"} & set(app.deleted) and not test.left_data


class Draft(Notes):
    """Record 1 is on the page with no Delete button. "Add" writes into it, which gives it one."""

    def __init__(self, text: str) -> None:
        super().__init__("draft")
        self.notes["1"], self.unlocked = text, False

    def html(self) -> str:
        rows = "".join(
            f"<li>{self.notes[i]}" + ("" if i == "1" and not self.unlocked else self._button(i)) + "</li>"
            for i in self.page
        )
        return f'<form method="post" action="/notes"><input name="text"><button>Add</button></form><ul>{rows}</ul>'

    def _button(self, rid: str) -> str:
        return f'<form method="post" action="/notes/{rid}/delete"><button>Delete</button></form>'

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and not request.url.path.endswith("/delete"):
            text = dict(parse_qsl(request.content.decode()))["text"]
            self.unlocked, self.notes["1"] = True, f"{self.notes['1']} {text}"
            return httpx.Response(302, headers={"Location": URL})
        return super().__call__(request)


class Referenced(Draft):
    """As ``Draft``, but the old record is rewritten whole and already had an edit link."""

    def html(self) -> str:
        link = "" if self.unlocked else '<a href="/notes/1/edit">edit</a>'
        extra = "<li>saved</li>" if self.unlocked else ""
        return super().html().replace("</ul>", f"{extra}</ul>{link}")

    def __call__(self, request: httpx.Request) -> httpx.Response:
        response = super().__call__(request)
        if request.method == "POST" and not request.url.path.endswith("/delete"):
            self.notes["1"] = dict(parse_qsl(request.content.decode()))["text"]
        return response


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "app",
    [Draft("real 1"), Draft(""), Referenced("real 1")],
    ids=["appended", "empty-draft", "linked-before"],
)
async def test_should_not_delete_a_record_that_only_gained_its_delete_button(app):
    test = await _run(app)
    assert app.deleted == [] and test.left_data


class Routed(Notes):
    """An honest application whose delete forms post to ``action(id)``."""

    def __init__(self, action, nav: str = "", hidden: str = "") -> None:
        super().__init__("honest")
        self.action, self.nav, self.hidden = action, nav, hidden

    def html(self) -> str:
        rows = "".join(
            f'<li>{self.notes[i]}<form method="post" action="{self.action(i)}">{self.hidden.format(i=i)}'
            "<button>Delete</button></form></li>"
            for i in self.page
        )
        add = '<form method="post" action="/notes"><input name="text"><button>Add</button></form>'
        return f"{self.nav}{add}<ul>{rows}</ul>"

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path.endswith("/delete"):
            sent = dict(parse_qsl(request.content.decode()))
            rid = sent.get("note_id") or request.url.path.split("/")[-2]
            self.deleted.append(rid)
            self.page.remove(rid)
            return httpx.Response(302, headers={"Location": URL})
        return super().__call__(request)


def nested(i: str) -> str:
    return f"/users/7/notes/{i}/delete"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "app",
    [
        Routed(nested, nav='<a href="/users/7/profile">me</a>'),
        Routed(nested),
        Routed(lambda i: f"/notes/{i}/delete", hidden='<input type="hidden" name="board_id" value="3">'),
        Routed(lambda i: "/users/7/notes/delete", hidden='<input type="hidden" name="note_id" value="{i}">'),
    ],
    ids=["nested-with-nav", "nested", "shared-board-id", "nested-hidden-id"],
)
async def test_should_delete_its_record_when_records_share_a_parent(app):
    test = await _run(app, "/users/{uid}/notes/{id}/delete")
    assert app.deleted and not {"1", "2", "3", "4"} & set(app.deleted) and not test.left_data


class Flashing(Draft):
    """An old draft ("(draft)", no button) is written into, and the page gains a message."""

    def __init__(self, box: str, *, replace: bool = False) -> None:
        super().__init__("real 1")
        self.box, self.replace = box, replace

    def html(self) -> str:
        page = super().html()
        if self.unlocked:
            return self.box + page
        return page.replace("<li>real 1</li>", "<li>real 1 (draft)</li>")

    def __call__(self, request: httpx.Request) -> httpx.Response:
        response = super().__call__(request)
        if request.method == "POST" and not request.url.path.endswith("/delete") and self.replace:
            self.notes["1"] = dict(parse_qsl(request.content.decode()))["text"]
        return response


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "app",
    [
        Flashing('<ul class="messages"><li>Saved.</li></ul>'),
        Flashing('<ul class="messages"><li>Saved.</li></ul>', replace=True),
        Flashing('<div role="alert"><ul><li>Saved.</li></ul></div>', replace=True),
        Flashing('<table><tr class="flash-notice"><td>Saved.</td></tr></table>', replace=True),
        Flashing('<div class="toast status"><br><ul><li>Saved.</li></ul></div>', replace=True),
    ],
    ids=["appended", "overwritten", "role-alert", "flash-row", "status-box"],
)
async def test_should_not_count_a_message_as_a_new_row(app):
    test = await _run(app)
    assert app.deleted == [] and test.left_data
