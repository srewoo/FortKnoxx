"""The PDF over HTTP (ADR-028): drafts render on request, a signed version keeps its bytes."""

from __future__ import annotations

import hashlib

import pytest

from reporting.test_report import pdf
from tests.api.tenancy_support import tenancy_client, tenancy_db  # noqa: F401 - fixtures
from tests.api.test_test_report_routes import SIGN, URL, feature_on, lead, make  # noqa: F401

BODY = {**SIGN, "reviewed_finding_ids": ["f-high"]}


@pytest.fixture
def renderer(monkeypatch, tmp_path):
    """A stand-in for the renderer process: the real one is covered in tests/test_report."""

    def install(script: str = "import sys\nopen(sys.argv[2], 'wb').write(b'%PDF-1.7 first')\n"):
        path = tmp_path / "worker.py"
        path.write_text(script)
        monkeypatch.setattr(pdf, "WORKER", path)

    install()
    return install


def fetch(client, db, report_id, format="pdf"):
    return client.get(f"{URL}/{report_id}?format={format}", headers=lead(db))


def sign(client, db, report_id):
    return client.post(f"{URL}/{report_id}/sign-off", headers=lead(db), json=BODY)


def test_should_serve_a_draft_as_a_pdf_download(client, db, renderer):
    report = make(client, lead(db)).json()
    got = fetch(client, db, report["id"])
    assert got.status_code == 200 and got.content == b"%PDF-1.7 first"
    assert got.headers["content-type"] == "application/pdf"
    assert got.headers["content-disposition"].endswith('v1.pdf"')
    assert got.headers["x-content-type-options"] == "nosniff" and got.headers["cache-control"] == "no-store"
    assert got.headers["x-report-pdf"] == "rendered-on-request"


def test_should_answer_503_for_the_pdf_only_when_pango_is_missing(client, db, renderer):
    renderer("raise SystemExit(3)\n")
    report = make(client, lead(db)).json()
    got = fetch(client, db, report["id"])
    assert got.status_code == 503 and "PDF renderer unavailable" in got.json()["detail"]
    assert fetch(client, db, report["id"], "html").status_code == 200
    assert fetch(client, db, report["id"], "json").status_code == 200


def test_should_answer_429_while_other_pdfs_are_being_made(client, db, renderer, monkeypatch):
    report = make(client, lead(db)).json()
    monkeypatch.setattr(pdf, "_running", pdf.MAX_RUNNING)
    assert fetch(client, db, report["id"]).status_code == 429


def test_should_keep_the_signed_pdf_bytes_and_their_hash(client, db, renderer):
    report = make(client, lead(db)).json()
    signed = sign(client, db, report["id"]).json()
    assert signed["pdf_sha256"] == hashlib.sha256(b"%PDF-1.7 first").hexdigest()
    assert signed["pdf_unavailable"] is None
    renderer("raise SystemExit(3)\n")  # a later upgrade or a lost library changes nothing
    got = fetch(client, db, signed["id"])
    assert got.status_code == 200 and got.content == b"%PDF-1.7 first"
    assert got.headers["x-report-pdf"] == "stored-at-signing"
    listed = client.get(URL, headers=lead(db)).json()["data"]
    assert all("pdf" not in row for row in listed)


def test_should_sign_without_a_pdf_and_say_why_when_none_can_be_made(client, db, renderer):
    renderer("raise SystemExit(3)\n")
    report = make(client, lead(db)).json()
    signed = sign(client, db, report["id"])
    assert signed.status_code == 200 and signed.json()["pdf_sha256"] is None
    assert "PDF renderer unavailable" in signed.json()["pdf_unavailable"]
    renderer()
    later = fetch(client, db, signed.json()["id"])
    assert later.status_code == 200 and later.headers["x-report-pdf"] == "rendered-on-request"


def test_should_not_sign_at_all_while_the_renderer_is_busy(client, db, renderer, monkeypatch):
    report = make(client, lead(db)).json()
    monkeypatch.setattr(pdf, "_running", pdf.MAX_RUNNING)
    assert sign(client, db, report["id"]).status_code == 429
    assert [(d["id"], d["status"]) for d in db.test_reports.docs] == [(report["id"], "draft")]


def test_should_erase_the_pdf_of_a_withdrawn_report(client, db, renderer):
    report = make(client, lead(db)).json()
    signed = sign(client, db, report["id"]).json()
    client.post(f"{URL}/{signed['id']}/void", headers=lead(db), json={"reason": "it holds a customer name"})
    stored = next(d for d in db.test_reports.docs if d["id"] == signed["id"])
    assert stored["pdf"] is None and stored["pdf_sha256"]
    assert fetch(client, db, signed["id"]).status_code == 410


def test_should_only_sign_a_draft(client, db, renderer):
    report = make(client, lead(db)).json()
    signed = sign(client, db, report["id"]).json()
    assert sign(client, db, signed["id"]).status_code == 409
    assert sign(client, db, report["id"]).status_code == 409


def test_should_not_revive_a_draft_withdrawn_while_its_pdf_was_being_made(client, db, renderer, monkeypatch):
    report = make(client, lead(db)).json()

    async def withdraw_meanwhile(html: str) -> bytes:
        db.test_reports.docs[0]["status"] = "void"
        return b"%PDF"

    monkeypatch.setattr(pdf, "render", withdraw_meanwhile)
    assert sign(client, db, report["id"]).status_code == 409
    assert [d["status"] for d in db.test_reports.docs] == ["void"]
