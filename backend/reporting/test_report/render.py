"""The report as one self-contained HTML file. No script, no link out, nothing fetched.

Every value is text that a tested application, a scanned repository or a tool
may have written, so all of it is escaped, and characters that change how text
is displayed are made visible. The file carries its own content policy because
a downloaded file gets no response headers.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from reporting.test_report.model import ReportDocument

CSP = "default-src 'none'; style-src 'unsafe-inline'"
RESPONSE_CSP = f"{CSP}; frame-ancestors 'none'; sandbox"
_TEMPLATES = Path(__file__).parent / "templates"
# C0 and C1 controls (but not tab or newline) and the characters that reorder or hide text.
_HIDDEN = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def clean(value: Any) -> Any:
    """Make invisible and direction-changing characters visible; runs on every printed value."""
    if isinstance(value, str):
        return _HIDDEN.sub(lambda m: f"\\u{{{ord(m.group(0)):04X}}}", value)
    return "not recorded" if value is None else value


def _environment() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATES)),
        autoescape=True,
        undefined=StrictUndefined,
        finalize=clean,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["pretty"] = lambda value: json.dumps(value, indent=1, sort_keys=True, default=str)
    return env


_ENV = _environment()


def content_sha256(document: ReportDocument) -> str:
    """SHA-256 of the document's canonical JSON; printed in the report's footer."""
    canonical = json.dumps(document.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def render_html(document: ReportDocument) -> str:
    return _ENV.get_template("report.html.j2").render(
        d=document, csp=CSP, sha256=content_sha256(document), css=(_TEMPLATES / "report.css").read_text()
    )
