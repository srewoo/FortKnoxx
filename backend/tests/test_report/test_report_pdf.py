"""The PDF of a test report (ADR-028): nothing is fetched or read, and every limit holds.

These start the real renderer in its own process. Poppler reads what came out.
"""

from __future__ import annotations

import asyncio
import builtins
import http.server
import runpy
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from reporting.test_report import pdf
from reporting.test_report.build import build_document
from reporting.test_report.render import render_html
from tests.test_report.fixtures import finding, live_scan

MARKER = "zz-file-marker-zz"


def missing() -> str | None:
    try:
        import weasyprint  # noqa: F401
    except (ImportError, OSError) as exc:
        return f"WeasyPrint cannot be used here: {exc}"
    return None


needs_renderer = pytest.mark.skipif(missing() is not None, reason=str(missing()))
needs_poppler = pytest.mark.skipif(not shutil.which("pdftotext"), reason="poppler-utils is not installed")


def run(html: str) -> bytes:
    return asyncio.run(pdf.render(html))


def poppler(tmp_path: Path, data: bytes, *command: str) -> str:
    target = tmp_path / "out.pdf"
    target.write_bytes(data)
    extra = ["-"] if command[0] == "pdftotext" else []
    return subprocess.run([*command, str(target), *extra], capture_output=True, text=True, check=True).stdout


@pytest.fixture
def listener():
    """A local web server that records every request made to it."""
    hits: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", hits
    server.shutdown()


@pytest.fixture
def secret(tmp_path) -> Path:
    path = tmp_path / "secret.txt"
    path.write_text(MARKER)
    return path


# Raw markup, as if the template's escaping had failed: the renderer itself must still refuse.
FETCHES = {
    "image file": '<img src="{file}">',
    "image http": '<img src="{http}/a.png">',
    "image data": '<img src="data:image/png;base64,iVBORw0KGgo=">',
    "attachment link": '<link rel="attachment" href="{file}">',
    "attachment anchor": '<a rel="attachment" href="{file}">x</a>',
    "stylesheet": '<link rel="stylesheet" href="{http}/a.css">',
    "css import": '<style>@import url("{file}");</style><p>x</p>',
    "css background": '<p style="background: url({http}/b.png)">x</p>',
    "font face": '<style>@font-face {{ font-family: a; src: url("{file}") }} p {{ font-family: a }}</style><p>x</p>',
    "object": '<object data="{file}"></object>',
    "embed": '<embed src="{http}/e">',
}


@needs_renderer
@pytest.mark.parametrize("name", sorted(FETCHES))
def test_should_refuse_every_fetch(name, secret, listener):
    url, hits = listener
    html = FETCHES[name].format(file=secret.as_uri(), http=url)
    with pytest.raises(pdf.PdfRefused):
        run(f"<!doctype html><body>{html}</body>")
    assert hits == []


@needs_renderer
@needs_poppler
def test_should_not_read_a_file_named_by_a_relative_path_or_an_svg(tmp_path, secret, listener):
    url, hits = listener
    svg = f'<svg width="90" height="90"><image href="{secret.as_uri()}"/><use href="{url}/s.svg#a"/></svg>'
    try:
        data = run(f'<!doctype html><body><img src="secret.txt"><iframe src="{url}/f"></iframe>{svg}</body>')
    except pdf.PdfRefused:
        data = b""
    assert hits == []
    if data:
        assert MARKER not in poppler(tmp_path, data, "pdftotext")
        assert "0 embedded files" in poppler(tmp_path, data, "pdfdetach", "-list")


def hostile_report(secret: Path, url: str) -> str:
    text = (
        f'</style></pre><img src="{secret.as_uri()}"><link rel="attachment" href="{secret.as_uri()}">'
        f'<style>@import url("{url}/x.css")</style><a href="{url}/click">here</a> url({url}/u) \u202e'
    )
    rows = [finding("f1", title=text, description=text, url=text, remediation=text)]
    rows[0]["evidence_bundle"]["chain"][0]["body_excerpt"] = text
    rows[0]["evidence_bundle"]["reproduce"] = text
    document = build_document(live_scan(error_message=text, status="failed"), {"id": "r", "name": text}, rows,
                              report_id="rep_1", version=1, generated_by="user:a", hidden_total=0,
                              objective=text, contact=text[:200])  # fmt: skip
    return render_html(document)


@needs_renderer
@needs_poppler
def test_should_print_hostile_finding_text_as_text_and_fetch_nothing(tmp_path, secret, listener):
    url, hits = listener
    data = run(hostile_report(secret, url))
    text = poppler(tmp_path, data, "pdftotext")
    assert hits == [] and MARKER not in text
    assert "<img src=" in text and "\\u{202E}" in text
    assert "0 embedded files" in poppler(tmp_path, data, "pdfdetach", "-list")
    assert "http" not in poppler(tmp_path, data, "pdfinfo", "-url").split("\n", 1)[1]


@needs_renderer
@needs_poppler
def test_should_number_the_pages_and_mark_each_with_the_content_hash(tmp_path, secret):
    html = hostile_report(secret, "http://127.0.0.1:1")
    data = run(html)
    pages = poppler(tmp_path, data, "pdftotext").split("\f")[:-1]
    digest = html.split("Content SHA-256: ")[1][:64]
    assert len(pages) > 1
    for number, page in enumerate(pages, 1):
        assert f"Page {number} of {len(pages)}" in page and digest[:16] in page


@needs_renderer
def test_should_stop_a_renderer_that_takes_too_long(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_REPORT_PDF_TIMEOUT_S", "0.05")
    with pytest.raises(pdf.PdfFailed, match="longer than"):
        run("<p>x</p>")


def test_should_refuse_a_report_too_large_to_render(monkeypatch):
    monkeypatch.setattr(pdf, "MAX_HTML_BYTES", 100)
    with pytest.raises(pdf.PdfTooLarge, match="HTML"):
        run("x" * 101)


@needs_renderer
def test_should_refuse_an_output_over_the_size_limit(monkeypatch):
    monkeypatch.setattr(pdf, "MAX_PDF_BYTES", 500)
    with pytest.raises(pdf.PdfTooLarge):
        run("<p>x</p>")


def test_should_say_busy_instead_of_queueing_more_renderers(monkeypatch):
    monkeypatch.setattr(pdf, "_running", pdf.MAX_RUNNING)
    with pytest.raises(pdf.PdfBusy):
        run("<p>x</p>")


@pytest.mark.parametrize("error", [OSError("cannot load library 'libpango-1.0-0'"), ImportError("no module")])
def test_should_report_a_missing_library_with_its_own_exit_code(monkeypatch, tmp_path, error):
    real = builtins.__import__

    def refuse(name, *args, **kwargs):
        if name.startswith("weasyprint"):
            raise error
        return real(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", refuse)
    worker = runpy.run_path(str(pdf.WORKER))
    assert worker["main"]([str(tmp_path / "in"), str(tmp_path / "out"), "0", "0"]) == worker["UNAVAILABLE"]


@pytest.mark.parametrize(
    "code,error", [(3, pdf.PdfUnavailable), (1, pdf.PdfFailed), (5, pdf.PdfTooLarge), (0, pdf.PdfFailed)]
)
def test_should_tell_the_failures_apart(monkeypatch, tmp_path, code, error):
    stand_in = tmp_path / "worker.py"
    stand_in.write_text(f"raise SystemExit({code})\n")
    monkeypatch.setattr(pdf, "WORKER", stand_in)
    with pytest.raises(error):
        run("<p>x</p>")


def test_should_start_the_renderer_without_secrets_or_network(monkeypatch, tmp_path):
    seen: dict = {}
    real = pdf.create_subprocess_exec

    async def spy(*cmd, **kwargs):
        seen.update(kwargs, cmd=cmd)
        return await real(*cmd, **kwargs)

    stand_in = tmp_path / "worker.py"
    stand_in.write_text(
        "import os, sys\nopen(sys.argv[2], 'wb').write(('%PDF ' + os.environ.get('JWT_SECRET', 'none')).encode())\n"
    )
    monkeypatch.setattr(pdf, "WORKER", stand_in)
    monkeypatch.setattr(pdf, "create_subprocess_exec", spy)
    monkeypatch.setenv("JWT_SECRET", "do-not-pass-on")
    assert run("<p>x</p>") == b"%PDF none"
    assert seen["needs_network"] is False and "-I" in seen["cmd"]


def test_should_keep_css_strings_intact_in_the_html(secret):
    html = hostile_report(secret, "http://127.0.0.1:1")
    style = html.split("<style>")[1].split("</style>")[0]
    assert '"Page "' in style and "&#34;" not in style


@needs_renderer
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="only Linux enforces the memory limit")
def test_should_say_too_large_when_the_memory_limit_is_reached(monkeypatch):
    monkeypatch.setenv("FORTKNOXX_REPORT_PDF_MAX_MB", "300")
    rows = "".join(f"<table><tr><td>{n}</td><td>{'text ' * 60}</td></tr></table>" for n in range(4000))

    with pytest.raises(pdf.PdfTooLarge):
        run(f"<html><body>{rows}</body></html>")
