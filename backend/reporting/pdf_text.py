"""The only way text reaches the PDF.

reportlab reads Paragraph text as markup, and finding text comes from scanned
code: a ``<br>`` in a description used to crash the report, and a tag could ask
it to load a file. Everything that is not ours goes through :func:`para`.
"""

from __future__ import annotations

import re
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle, StyleSheet1, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, Table, TableStyle

_LIMIT = 1000  # a table cell taller than a page stops reportlab
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

BLUE = colors.HexColor("#2563eb")
SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#f59e0b",
    "low": "#10b981",
}


def plain(value: Any, default: str = "N/A", limit: int = _LIMIT) -> str:
    """One printable line, at most ``limit`` characters; ``default`` if there is nothing."""
    text = "" if value is None else str(value)
    text = " ".join(_CONTROL.sub("", text).split())
    text = text.encode("utf-8", "replace").decode("utf-8")
    if not text:
        return default
    return text if len(text) <= limit else text[: limit - 3] + "..."


def para(style: ParagraphStyle, template: str, **values: Any) -> Paragraph:
    """A paragraph from our ``template``; every value is printed as text, never as markup."""
    return Paragraph(template.format(**{k: escape(plain(v)) for k, v in values.items()}), style)


def table(rows: list[list[Any]], widths: list[float], styles: StyleSheet1, *, header: bool) -> Table:
    cells = [
        [para(styles["CellHead" if header and r == 0 else "Cell"], "{v}", v=v) for v in row]
        for r, row in enumerate(rows)
    ]
    built = Table(cells, colWidths=widths)
    look = [("GRID", (0, 0), (-1, -1), 1, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]
    if header:
        look.append(("BACKGROUND", (0, 0), (-1, 0), BLUE))
    built.setStyle(TableStyle(look))
    return built


def report_styles() -> StyleSheet1:
    styles = getSampleStyleSheet()
    normal, grey = styles["Normal"], colors.HexColor("#4b5563")
    for name, parent, extra in (
        ("CustomTitle", styles["Heading1"], {"fontSize": 24, "alignment": 1, "spaceAfter": 30}),
        ("SectionHeader", styles["Heading2"], {"fontSize": 16, "textColor": BLUE, "spaceBefore": 20}),
        ("Executive", normal, {"fontSize": 11, "leading": 16}),
        ("Critical", normal, {"fontSize": 12, "textColor": colors.HexColor("#dc2626"), "spaceAfter": 10}),
        ("Cell", normal, {"fontSize": 9, "leading": 11}),
        ("CellHead", normal, {"fontSize": 10, "textColor": colors.whitesmoke, "fontName": "Helvetica-Bold"}),
        ("VulnDesc", normal, {"fontSize": 9, "textColor": grey, "leftIndent": 0.1 * inch}),
        ("Remediation", normal, {"fontSize": 9, "textColor": colors.HexColor("#059669"), "leftIndent": 10}),
        ("Footer", normal, {"fontSize": 10, "textColor": colors.gray, "alignment": 1}),
    ):
        styles.add(ParagraphStyle(name=name, parent=parent, **extra))
    return styles
