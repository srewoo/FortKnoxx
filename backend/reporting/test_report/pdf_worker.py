"""Turn one HTML file into one PDF, in a process of its own: ``pdf_worker.py IN OUT MAX_MB MAX_PDF_BYTES``.

The HTML quotes text written by whoever wrote the tested application or the
scanned repository. So the renderer is given no way to fetch: every URL, of any
scheme, ends the render. The template needs none. No stylesheet, attachment or
metadata argument is ever passed to WeasyPrint: those do not go through the
fetcher.

It runs as a script with ``python -I`` and imports nothing from the backend,
which the scanner sandbox does not show it.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

UNAVAILABLE, REFUSED, TOO_LARGE = 3, 4, 5


def _limit_memory(megabytes: int) -> None:
    if megabytes <= 0 or not sys.platform.startswith("linux"):
        return  # macOS does not enforce an address-space limit; the time limit still holds
    import resource

    hard = resource.getrlimit(resource.RLIMIT_AS)[1]
    wanted = megabytes * 1024 * 1024
    if hard != resource.RLIM_INFINITY:
        wanted = min(wanted, hard)
    resource.setrlimit(resource.RLIMIT_AS, (wanted, hard))


def _render(html: str) -> bytes:
    from weasyprint import HTML
    from weasyprint.urls import FatalURLFetchingError, URLFetcher

    class DenyAll(URLFetcher):
        def fetch(self, url: str, headers: object = None) -> None:
            # Fatal, not skipped: a URL here means the escaping failed, and no PDF is better than that one.
            raise FatalURLFetchingError(f"the report asked for a {url.split(':', 1)[0][:20]}: resource")

    try:
        return HTML(string=html, url_fetcher=DenyAll(allowed_protocols=())).write_pdf()
    except FatalURLFetchingError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        raise SystemExit(REFUSED) from exc


def main(argv: list[str]) -> int:
    source, target, max_mb, max_bytes = argv
    try:
        import weasyprint  # noqa: F401 - fails here when Pango or the package is missing
    except (ImportError, OSError) as exc:
        print(f"unavailable: {exc}", file=sys.stderr)
        return UNAVAILABLE
    try:
        _limit_memory(int(max_mb))
        output = _render(Path(source).read_text(encoding="utf-8"))
    except MemoryError:
        # At the limit even printing or a normal exit can run out again and hide the reason.
        os._exit(TOO_LARGE)
    if len(output) > int(max_bytes):
        print(f"the PDF is {len(output)} bytes", file=sys.stderr)
        return TOO_LARGE
    Path(target).write_bytes(output)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
