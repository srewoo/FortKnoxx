"""The report's PDF: the same HTML, given to WeasyPrint in a subprocess with limits.

Started through the scanner launcher (ADR-019), so it gets no server secrets,
no network where bubblewrap is available, and sees only its own two files.

FORTKNOXX_REPORT_PDF_TIMEOUT_S   wall-clock limit of one render, default 120
FORTKNOXX_REPORT_PDF_MAX_MB      memory limit of the renderer (Linux), default 1024
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
import tempfile
from pathlib import Path

from utils.scanner_proc import create_subprocess_exec

logger = logging.getLogger(__name__)

WORKER = Path(__file__).with_name("pdf_worker.py")
MAX_HTML_BYTES = 4 * 1024 * 1024
MAX_PDF_BYTES = 25 * 1024 * 1024
MAX_RUNNING = 2
_FONT_CONFIG = ("/etc/fonts", "/var/cache/fontconfig")
_running = 0


class PdfError(Exception):
    """No PDF was made. ``status`` is the HTTP status, the message is safe to show."""

    status = 503


class PdfUnavailable(PdfError):
    """This server cannot make any PDF."""


class PdfFailed(PdfError):
    """This render did not finish."""


class PdfRefused(PdfFailed):
    """The HTML asked for a resource. Nothing was fetched."""


class PdfTooLarge(PdfError):
    status = 413


class PdfBusy(PdfError):
    status = 429


def _setting(name: str, default: float) -> float:
    value = os.environ.get(name, "").strip()
    return float(value) if value else default


def _failure(code: int, stderr: str) -> PdfError:
    logger.warning("The PDF renderer ended with %s: %s", code, stderr[-1000:])
    if code == 3:
        return PdfUnavailable(
            "PDF renderer unavailable: WeasyPrint or the Pango libraries are not installed on this server. "
            "The HTML and JSON reports are not affected."
        )
    if code == 4:
        return PdfRefused("The PDF was not made: the report asked for an outside resource.")
    if code == 5:
        return PdfTooLarge("The report is too large to make a PDF of. Download the HTML instead.")
    return PdfFailed("The PDF renderer failed. The server log says why; the HTML report is not affected.")


async def _start(source: Path, target: Path) -> tuple[int, str]:
    limit_mb = int(_setting("FORTKNOXX_REPORT_PDF_MAX_MB", 1024))
    timeout = _setting("FORTKNOXX_REPORT_PDF_TIMEOUT_S", 120)
    process = await create_subprocess_exec(
        sys.executable, "-I", str(WORKER), str(source), str(target), str(limit_mb), str(MAX_PDF_BYTES),
        needs_network=False,
        writable=[str(source.parent)],
        readable=[str(WORKER), *(p for p in _FONT_CONFIG if os.path.isdir(p))],
    )  # fmt: skip
    try:
        _, stderr = await asyncio.wait_for(process.communicate(), timeout)
    except TimeoutError as exc:
        raise PdfFailed(
            f"The PDF took longer than {timeout:g} seconds to make and was stopped. Download the HTML instead."
        ) from exc
    return process.returncode or 0, stderr.decode("utf-8", "replace")


async def render(html: str) -> bytes:
    """The PDF of ``html``, or a ``PdfError`` that says why there is none."""
    global _running
    data = html.encode("utf-8")
    if len(data) > MAX_HTML_BYTES:
        raise PdfTooLarge(
            f"The report's HTML is {len(data) // 1024} KB, over the {MAX_HTML_BYTES // 1024} KB a PDF is made "
            'from. Download the HTML, or make a draft with evidence: "minimal".'
        )
    if _running >= MAX_RUNNING:
        raise PdfBusy("Other PDFs are being made. Try again in a minute.")
    _running += 1
    try:
        with tempfile.TemporaryDirectory(prefix="fkx-pdf-") as folder:
            source, target = Path(folder).resolve() / "report.html", Path(folder).resolve() / "report.pdf"
            source.write_bytes(data)
            code, stderr = await _start(source, target)
            if code or not target.is_file():
                raise _failure(code, stderr)
            return target.read_bytes()
    finally:
        _running -= 1
