"""The records a page lists, for telling whether it gained one: its list items and table rows, without
the flash and notice messages a create often adds."""

from __future__ import annotations

import re

from engines.api_testing.html_forms import PageParser

_NOTICE = re.compile(r"(?:^|[^a-z])(?:messages?|alerts?|flash(?:es)?|notices?|status)(?:[^a-z]|$)", re.I)
_VOID = frozenset("area base br col embed hr img input link meta param source track wbr".split())


class _Rows(PageParser):
    def __init__(self, page_url: str) -> None:
        super().__init__(page_url)
        self.notices: set[int] = set()  # indexes of rows that are, or sit inside, a message
        self._around: list[tuple[str, bool]] = []  # open elements, and whether each is a message box

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in _VOID:
            a = dict(attrs)
            marked = bool(_NOTICE.search(f"{a.get('class') or ''} {a.get('role') or ''}"))
            self._around.append((tag, marked))
        before = len(self.rows)
        super().handle_starttag(tag, attrs)
        if len(self.rows) > before and any(marked for _, marked in self._around):
            self.notices.add(before)

    def handle_endtag(self, tag: str) -> None:
        if any(name == tag for name, _ in self._around):
            while self._around.pop()[0] != tag:
                pass
        super().handle_endtag(tag)


def record_rows(page_url: str, body: str) -> list[str]:
    """The words of each list item and table row that is not a message."""
    parser = _Rows(page_url)
    parser.feed(body)
    parser.close()
    return [" ".join(" ".join(row).split()) for i, row in enumerate(parser.rows) if i not in parser.notices]
