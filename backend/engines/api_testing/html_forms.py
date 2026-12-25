"""HTML forms as data: what a browser would submit, and which record a form is about."""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urljoin, urlsplit

CSRF_NAME = re.compile(
    r"csrf|xsrf|authenticity_token|requestverificationtoken|^_token$|nonce|__viewstate|__eventvalidation",
    re.IGNORECASE,
)
_DELETE = re.compile(r"(?:^|[^a-z])(?:delete|remove|destroy)(?:[^a-z]|$)", re.IGNORECASE)
ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-f]{24}|[0-9a-f]{8}-[0-9a-f-]{27})$", re.IGNORECASE)
_TEXT_KINDS = frozenset({"text", "textarea", "search"})
_NOT_SENT = frozenset({"button", "reset", "image"})
_ROWS = frozenset({"li", "tr", "article"})  # what a page puts one record in
_LISTS = frozenset({"ul", "ol", "table"})


@dataclass(frozen=True)
class Field:
    name: str
    value: str
    kind: str  # the input type, or textarea / select
    max_length: int | None = None
    fixed: bool = False  # read-only, or only accepts a pattern

    @property
    def is_text(self) -> bool:
        return self.kind in _TEXT_KINDS and not self.fixed


@dataclass(frozen=True)
class Form:
    method: str
    action: str  # absolute
    fields: tuple[Field, ...]
    label: str = ""  # the words on its buttons
    submits: int = 0  # named submit buttons: with several, which one was meant is unknown
    # The list item or table row holding it, and that row's words: what the page says about its record.
    row: int | None = field(default=None, compare=False)
    row_text: str = field(default="", compare=False)

    @property
    def path(self) -> str:
        return urlsplit(self.action).path

    @property
    def is_delete(self) -> bool:
        return bool(
            self.effective_method == "DELETE" or _DELETE.search(self.path) or _DELETE.search(self.label)
        )

    @property
    def effective_method(self) -> str:
        """The HTTP method the server acts on: a hidden ``_method`` field overrides a POST (Rails, Laravel)."""
        override = self.value("_method")
        return override.strip().upper() if override else self.method

    @property
    def shape(self) -> tuple[str, str, tuple[str, ...]]:
        """The same for two users' copies of one form, whatever record each is about."""
        path = "/".join("{}" if ID_SEGMENT.match(s) else s for s in self.path.split("/"))
        query = "&".join(k for k, _ in parse_qsl(urlsplit(self.action).query, keep_blank_values=True))
        names = tuple(
            f.name for f in self.fields if f.kind not in ("checkbox", "radio")
        )  # sent only when ticked
        return self.method, f"{path}?{query}", names

    @property
    def record(self) -> tuple[str, ...]:
        """The values that say which record this form changes: ids in the address and hidden fields."""
        url = urlsplit(self.action)
        segments = [s for s in url.path.split("/") if ID_SEGMENT.match(s)]
        query = [v for _, v in parse_qsl(url.query)]
        hidden = [
            f.value
            for f in self.fields
            if f.kind == "hidden" and f.value and f.name != "_method" and not CSRF_NAME.search(f.name)
        ]
        return (*segments, *query, *hidden)

    def value(self, name: str) -> str | None:
        return next((f.value for f in self.fields if f.name == name), None)

    def payload(self, tokens: Form | None = None, **changes: str) -> list[tuple[str, str]]:
        """Its fields, with ``changes`` applied and CSRF tokens taken from ``tokens``."""
        out = []
        for f in self.fields:
            value = changes.get(f.name, f.value)
            if tokens is not None and CSRF_NAME.search(f.name):
                value = tokens.value(f.name) or ""
            out.append((f.name, value))
        return out


class PageParser(HTMLParser):
    def __init__(self, page_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.forms: list[Form] = []
        self.links: list[str] = []
        self._meta: dict[str, str] = {}
        self._link: tuple[str, str] | None = None  # a link the page's script submits as a form
        self._link_text: list[str] = []
        self._link_forms: list[tuple[str, str, str, int | None]] = []
        self._open: list[tuple[str, int | None]] = []  # lists and rows around the current position
        self.rows: list[list[str]] = []
        self._form: dict | None = None
        self._area: Field | None = None
        self._select: list[tuple[str, bool]] | None = None
        self._select_name = ""
        self._text: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        self._enter(tag)
        if a.get("value"):
            self._say(a["value"])
        if tag == "meta" and a.get("name") in ("csrf-param", "csrf-token"):
            self._meta[a["name"]] = a.get("content", "")
        elif tag == "a" and a.get("href"):
            self.links.append(urljoin(self.page_url, a["href"].split("#")[0]))
            verb = (a.get("data-method") or a.get("data-turbo-method") or "").lower()
            if verb in ("delete", "put", "patch", "post"):
                self._link, self._link_text = (self.links[-1], verb), []
        elif tag == "form":
            self._close_form()  # a missing </form> must not merge two forms
            self._form = {
                "row": self._row(),
                "method": (a.get("method") or "get").upper(),
                "fields": [],
                "label": [],
                "submits": 0,
                "action": urljoin(self.page_url, a.get("action") or self.page_url),
            }
        elif self._form is not None:
            self._control(tag, a)

    def _enter(self, tag: str) -> None:
        if tag in _ROWS:
            if self._open and self._open[-1][0] == tag:  # its end tag was left out
                self._open.pop()
            self._open.append((tag, len(self.rows)))
            self.rows.append([])
        elif tag in _LISTS:
            self._open.append((tag, None))

    def _leave(self, tag: str) -> None:
        if tag in _ROWS | _LISTS and any(name == tag for name, _ in self._open):
            while self._open.pop()[0] != tag:
                pass

    def _row(self) -> int | None:
        return next((row for _, row in reversed(self._open) if row is not None), None)

    def _say(self, words: str) -> None:
        for _, row in self._open:
            if row is not None:
                self.rows[row].append(words)

    def _control(self, tag: str, a: dict[str, str]) -> None:
        if tag == "option" and self._select is not None:
            self._select.append((a.get("value", ""), "selected" in a))
        if "disabled" in a:
            return
        name, kind = a.get("name", ""), (a.get("type") or "").lower()
        if tag == "input":
            self._input(name, kind or "text", a)
        elif tag == "textarea":
            self._area, self._text = Field(name, "", "textarea", _length(a), "readonly" in a), []
        elif tag == "select":
            self._select, self._select_name = [], name
        elif tag == "button":
            self._text = []
            if name and kind in ("", "submit"):
                self._submit(name, a)

    def _submit(self, name: str, a: dict[str, str]) -> None:
        self._form["submits"] += 1
        self._form["fields"].append(Field(name, a.get("value", ""), "submit"))

    def _input(self, name: str, kind: str, a: dict[str, str]) -> None:
        if kind == "submit":
            self._form["label"].append(a.get("value", ""))
            if name:
                self._submit(name, a)
        elif name and kind not in _NOT_SENT and (kind not in ("checkbox", "radio") or "checked" in a):
            default = "on" if kind in ("checkbox", "radio") else ""
            fixed = "readonly" in a or "pattern" in a
            self._form["fields"].append(Field(name, a.get("value", default), kind, _length(a), fixed))

    def handle_data(self, data: str) -> None:
        self._say(data)
        if self._link is not None:
            self._link_text.append(data)
        if self._text is not None:
            self._text.append(data)

    def link_forms(self) -> list[Form]:
        """What the page's script (rails-ujs, Turbo) sends for ``<a data-method="delete">``: a POST with an override."""
        token = self._meta.get("csrf-token")
        csrf = (
            (Field(self._meta.get("csrf-param") or "authenticity_token", token, "hidden"),) if token else ()
        )
        return [
            Form("POST", action, (Field("_method", verb, "hidden"), *csrf), label, row=row)
            for action, verb, label, row in self._link_forms
        ]

    def handle_endtag(self, tag: str) -> None:
        self._leave(tag)
        if tag == "a" and self._link is not None:
            label = " ".join("".join(self._link_text).split())
            self._link_forms.append((*self._link, label, self._row()))
            self._link = None
        if tag == "form":
            self._close_form()
        elif self._form is None:
            return
        elif tag == "textarea" and self._area is not None:
            area, text = self._area, "".join(self._text or [])
            if area.name:
                value = text.removeprefix("\n")
                self._form["fields"].append(Field(area.name, value, "textarea", area.max_length, area.fixed))
            self._area = self._text = None
        elif tag == "button" and self._text is not None:
            self._form["label"].append("".join(self._text))
            self._text = None
        elif tag == "select" and self._select is not None:
            chosen = next((v for v, on in self._select if on), self._select[0][0] if self._select else "")
            if self._select_name:
                self._form["fields"].append(Field(self._select_name, chosen, "select"))
            self._select = None

    def _close_form(self) -> None:
        if self._form is not None:
            f = self._form
            self.forms.append(
                Form(
                    f["method"],
                    f["action"],
                    tuple(f["fields"]),
                    " ".join(f["label"]),
                    f["submits"],
                    row=f["row"],
                )
            )
        self._form = self._area = self._select = self._text = None


def _length(a: dict[str, str]) -> int | None:
    return int(a["maxlength"]) if a.get("maxlength", "").isdigit() else None


def parse_page(page_url: str, body: str) -> tuple[list[Form], list[str]]:
    """The POST forms on a page that stay on its own origin, and every link."""
    parser = PageParser(page_url)
    parser.feed(body)
    parser.close()
    parser._close_form()
    origin = urlsplit(page_url)[:2]
    forms = [
        f if f.row is None else replace(f, row_text=" ".join(parser.rows[f.row]))
        for f in (*parser.forms, *parser.link_forms())
    ]
    return [f for f in forms if f.method == "POST" and urlsplit(f.action)[:2] == origin], parser.links
