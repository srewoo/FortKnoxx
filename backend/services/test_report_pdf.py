"""The PDF side of stored reports (ADR-028).

A signed version keeps the bytes made when it was signed, so an upgraded library
cannot change them. Where none could be made, the stored HTML stays the signed
artefact, the reason is recorded, and a PDF is made from that HTML when asked.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable
from typing import Any

from reporting.test_report import pdf

# A Mongo document holds 16 MB, and the report itself is already in it.
MAX_STORED_BYTES = 15 * 1024 * 1024
STORED, RENDERED = "stored-at-signing", "rendered-on-request"


async def signed_fields(html: str, used_bytes: int) -> dict[str, Any]:
    """What a signed record stores about its PDF. ``PdfBusy`` is raised: trying again will work."""
    none = {"pdf": None, "pdf_sha256": None}
    try:
        data = await pdf.render(html)
    except pdf.PdfBusy:
        raise
    except pdf.PdfError as exc:
        return {**none, "pdf_unavailable": str(exc)}
    encoded = base64.b64encode(data).decode()
    if used_bytes + len(encoded) > MAX_STORED_BYTES:
        why = "The PDF is too large to store with the report. It is made from the signed HTML when asked."
        return {**none, "pdf_unavailable": why}
    return {"pdf": encoded, "pdf_sha256": hashlib.sha256(data).hexdigest(), "pdf_unavailable": None}


async def pdf_of(record: dict[str, Any], html_of: Callable[[dict[str, Any]], str]) -> tuple[bytes, str]:
    """``(bytes, where they come from)``."""
    if record.get("pdf"):
        return base64.b64decode(record["pdf"]), STORED
    return await pdf.render(html_of(record)), RENDERED
