"""A server-rendered app with per-user profiles and notes, changed through HTML forms only."""

from __future__ import annotations

from html import escape
from urllib.parse import parse_qsl

import httpx

USERS = {"token-a": "2", "token-b": "3"}
ROUTES = [
    ("GET", "/profile/{userId}"),
    ("POST", "/profile/{userId}"),
    ("GET", "/notes"),
    ("POST", "/notes"),
    ("GET", "/notes/{id}/edit"),
    ("POST", "/notes/{id}/edit"),
    ("POST", "/notes/{id}/delete"),
]


class FormApp:
    def __init__(
        self,
        *,
        checks_owner: bool = False,
        shared: bool = False,
        ignores_id: bool = False,
        frozen_after: int | None = None,
        delete_links: bool = False,
        open_edit: bool = False,
    ) -> None:
        self.checks_owner, self.shared, self.ignores_id = checks_owner, shared, ignores_id
        self.frozen_after = frozen_after  # refuse every profile edit after this many
        self.delete_links = delete_links  # Rails style: a link that the page's script submits
        self.open_edit = open_edit  # any signed-in user may open (and so, by design, edit) any note
        self.bios = {"2": "likes tea", "3": "likes coffee"}
        self.cities = {"2": "Oslo", "3": "Pune"}
        self.notes = {"17": ("2", "milk & bread"), "18": ("3", "call bank")}
        self.next_id, self.posts, self.edits = 19, [], 0

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def handle(self, request: httpx.Request) -> httpx.Response:
        who = USERS.get(request.headers.get("Authorization", "").removeprefix("Bearer "))
        if who is None:
            return httpx.Response(302, headers={"Location": "/login"})
        parts = request.url.path.strip("/").split("/")
        if request.method == "GET":
            page = self._page(who, parts)
            return httpx.Response(200, html=page) if page else httpx.Response(404, html="<p>Not found</p>")
        data = dict(parse_qsl(request.content.decode(), keep_blank_values=True))
        self.posts.append((who, request.url.path, data))
        if data.get("_csrf") != f"csrf-{who}":  # each user's token only works for that user
            return httpx.Response(403, html="<p>bad token</p>")
        return self._change(who, parts, data)

    def _page(self, who: str, parts: list[str]) -> str | None:
        token = f'<input type="hidden" name="_csrf" value="csrf-{who}">'
        if parts[0] == "profile" and len(parts) == 2:
            if parts[1] != who:
                return None  # reading is protected; only the write forgets to check
            bio = self.bios["2" if self.shared else who]
            return (
                f'<form method="post" action="/profile/{who}">{token}<input name="username" value="u{who}">'
                f'<textarea name="bio">{escape(bio)}</textarea><input name="city" value="{self.cities[who]}">'
                "<button>Save</button></form>"
            )
        if parts == ["notes"] and self.delete_links:
            rows = "".join(
                f'<li>{escape(text)}<a href="/notes/{i}" data-method="delete" rel="nofollow">Delete</a></li>'
                for i, (owner, text) in self.notes.items()
                if self.shared or owner == who
            )
            meta = f'<meta name="csrf-param" content="_csrf"><meta name="csrf-token" content="csrf-{who}">'
            add = f'<form method="post" action="/notes">{token}<input name="text"><button>Add</button></form>'
            return meta + add + rows
        if parts == ["notes"]:
            rows = "".join(
                f'<li>{escape(text)}<a href="/notes/{i}/edit">Edit</a><form method="post" action="/notes/{i}/delete">'
                f"{token}<button>Delete</button></form></li>"
                for i, (owner, text) in self.notes.items()
                if self.shared or owner == who
            )
            return f'<form method="post" action="/notes">{token}<input name="text"><button>Add</button></form>{rows}'
        note = self.notes.get(parts[1]) if parts[0] == "notes" and len(parts) == 3 else None
        if note is None or (note[0] != who and not self.shared and not self.open_edit):
            return None
        return (
            f'<form method="post">{token}<input name="text" value="{escape(note[1])}"><input type="submit" '
            'value="Save"></form>'
        )

    def _change(self, who: str, parts: list[str], data: dict[str, str]) -> httpx.Response:
        done = httpx.Response(302, headers={"Location": "/"})
        if parts[0] == "profile":
            self.edits += 1
            target = who if self.ignores_id else parts[1]
            if self.frozen_after is not None and self.edits > self.frozen_after:
                return httpx.Response(500, html="<p>try later</p>")
            if self.checks_owner and target != who:
                return httpx.Response(403, html="<p>no</p>")
            self.bios["2" if self.shared else target] = data["bio"]
            self.cities[target] = data["city"]
            return done
        if parts == ["notes"]:
            self.notes[str(self.next_id)] = (who, data["text"])
            self.next_id += 1
            return done
        owner, _ = self.notes.get(parts[1], (None, ""))
        if owner is None or (self.checks_owner and owner != who):
            return httpx.Response(403, html="<p>no</p>")
        if (parts[2:] or [data.get("_method")])[0] == "delete":
            del self.notes[parts[1]]
        else:
            self.notes[parts[1]] = (owner, data["text"])
        return done
