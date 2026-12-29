"""Stored test reports (ADR-028): drafts are rebuilt on demand, a signed version never changes.

A report belongs to its repository, so a signed one stays readable after its
scan is deleted. ``void`` withdraws a report and erases its content, keeping
only the hashes, so that a report found to hold a secret can be taken back.
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
import zlib
from datetime import UTC, datetime
from typing import Any

from reporting.test_report import pdf
from reporting.test_report.build import build_document, kind_of
from reporting.test_report.limitations import sign_blockers
from reporting.test_report.model import ReportDocument, SignOff
from reporting.test_report.render import content_sha256, render_html
from services.scan_state import is_terminal
from services.scan_verdict import findings_of
from services.test_report_pdf import signed_fields

COLLECTION = "test_reports"
FEATURE = "test_report"
MAX_FINDINGS = 20_000
MAX_BYTES = 15 * 1024 * 1024
_LIST_FIELDS = ("id", "scan_id", "version", "status", "title", "created_at", "signed_at", "reviewer_name",
                "content_sha256", "triage_state", "pdf_sha256")  # fmt: skip


class Refused(Exception):
    """The request cannot be met; ``status`` is the HTTP status that says why."""

    def __init__(self, status: int, detail: Any) -> None:
        super().__init__(str(detail))
        self.status, self.detail = status, detail


def _now() -> str:
    return datetime.now(UTC).isoformat()


def triage_state(rows: list[dict[str, Any]]) -> str:
    """A digest of every decision a person made; when it changes, a draft is out of date."""
    decided = sorted(
        (str(r.get("id")), str(r.get("triage_status")), str(r.get("retest_status"))) for r in rows
    )
    return hashlib.sha256(json.dumps(decided).encode()).hexdigest()


async def _scan(db: Any, repo_id: str, scan_id: str) -> dict[str, Any]:
    scan = await db.scans.find_one({"id": scan_id, "repo_id": repo_id}, {"_id": 0})
    if scan is None:
        raise Refused(404, "Scan not found")
    if scan.get("scan_type") == "pull_request" or scan.get("changed_files"):
        raise Refused(409, "A report cannot be made for a pull-request or changed-files scan.")
    if not is_terminal(scan.get("status")):
        raise Refused(
            409, f"The scan has not ended (status: {scan.get('status')}). A report needs a finished scan."
        )
    return scan


async def _rows(db: Any, scan: dict[str, Any]) -> list[dict[str, Any]]:
    rows = await findings_of(db, scan, {})
    if len(rows) >= MAX_FINDINGS:
        # A report whose counts do not match its list would mislead; better none.
        raise Refused(
            413, f"The scan has {MAX_FINDINGS} findings or more; a report of it would be cut short."
        )
    return rows


async def _next_version(db: Any, scan_id: str) -> int:
    latest = await db[COLLECTION].find({"scan_id": scan_id}, {"_id": 0, "version": 1}).to_list(1000)
    return max((int(r["version"]) for r in latest), default=0) + 1


async def create(db: Any, repo_id: str, scan_id: str, *, person: str, evidence: str = "full",
                 objective: str | None = None, contact: str | None = None) -> dict[str, Any]:  # fmt: skip
    scan = await _scan(db, repo_id, scan_id)
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0, "id": 1, "name": 1}) or {"id": repo_id}
    rows = await _rows(db, scan)
    hidden = scan.get("hidden_total") if isinstance(scan.get("hidden_total"), int) else None
    version = await _next_version(db, scan_id)
    report_id = f"rep_{uuid.uuid4().hex}"
    document = build_document(scan, repo, rows, report_id=report_id, version=version, generated_by=person,
                              hidden_total=hidden, evidence=evidence, objective=objective, contact=contact)  # fmt: skip
    stored = {
        "id": report_id, "repo_id": repo_id, "scan_id": scan_id, "version": version, "status": "draft",
        "kind": kind_of(scan), "title": document.header.title, "document": document.model_dump(mode="json"),
        "content_sha256": content_sha256(document), "triage_state": triage_state(rows),
        "created_by": person, "created_at": _now(), "signed_at": None, "reviewer_name": None,
    }  # fmt: skip
    if len(json.dumps(stored["document"])) > MAX_BYTES:
        raise Refused(413, 'The report is too large to store. Ask for evidence: "minimal".')
    await db[COLLECTION].insert_one(dict(stored))
    return {**_listed(stored), "warnings": document.limitations[:20],
            "sign_blockers": sign_blockers(document, scan)}  # fmt: skip


def _listed(doc: dict[str, Any]) -> dict[str, Any]:
    return {key: doc.get(key) for key in _LIST_FIELDS}


async def listed(db: Any, repo_id: str, scan_id: str | None, *, limit: int, offset: int) -> dict[str, Any]:
    query: dict[str, Any] = {"repo_id": repo_id, **({"scan_id": scan_id} if scan_id else {})}
    docs = await db[COLLECTION].find(query, {"_id": 0, "document": 0, "html_gz": 0, "pdf": 0}).to_list(5000)
    docs.sort(key=lambda d: (str(d.get("created_at")), int(d.get("version") or 0)), reverse=True)
    page = docs[offset : offset + limit]
    states: dict[str, str | None] = {}
    for doc in page:
        if doc["scan_id"] not in states:
            scan = await db.scans.find_one({"id": doc["scan_id"], "repo_id": repo_id}, {"_id": 0})
            states[doc["scan_id"]] = triage_state(await findings_of(db, scan, {})) if scan else None
    rows = [
        {**{k: v for k, v in _listed(doc).items() if k != "triage_state"},
         # Decisions changed since this was built: only a draft can go out of date.
         "stale": doc.get("status") == "draft" and states[doc["scan_id"]] not in (None, doc.get("triage_state")),
         "scan_exists": states[doc["scan_id"]] is not None}
        for doc in page
    ]  # fmt: skip
    return {"data": rows, "meta": {"total": len(docs), "returned": len(rows), "offset": offset}}


async def read(db: Any, repo_id: str, report_id: str) -> dict[str, Any]:
    doc = await db[COLLECTION].find_one({"id": report_id, "repo_id": repo_id}, {"_id": 0})
    if doc is None:
        raise Refused(404, "Report not found")
    if doc.get("status") == "void":
        raise Refused(410, f"This report was withdrawn: {doc.get('void_reason')}")
    return doc


def html_of(doc: dict[str, Any]) -> str:
    """The stored bytes of a signed report; a draft is rendered now."""
    if doc.get("html_gz"):
        return zlib.decompress(base64.b64decode(doc["html_gz"])).decode()
    return render_html(ReportDocument.model_validate(doc["document"]))


async def sign(
    db: Any, repo_id: str, report_id: str, fields: dict[str, Any], *, signer: str
) -> dict[str, Any]:
    draft = await read(db, repo_id, report_id)
    if draft.get("status") != "draft":
        raise Refused(409, f"Only a draft can be signed; this version is {draft.get('status')}.")
    document = ReportDocument.model_validate(draft["document"])
    scan = await db.scans.find_one({"id": draft["scan_id"], "repo_id": repo_id}, {"_id": 0}) or {}
    blockers = sign_blockers(document, scan, signer=signer, reviewed=fields.get("reviewed_finding_ids"),
                             accepted_incomplete=bool(fields.get("accepted_incomplete")))  # fmt: skip
    if scan and triage_state(await findings_of(db, scan, {})) != draft.get("triage_state"):
        blockers.append("Findings were decided or retested since this draft was built. Generate a new draft.")
    if blockers:
        raise Refused(409, blockers)
    version = await _next_version(db, draft["scan_id"])
    new_id = f"rep_{uuid.uuid4().hex}"
    signed_at = _now()
    signed = document.model_copy(update={
        "header": document.header.model_copy(update={"report_id": new_id, "version": version, "status": "signed",
                                                     "supersedes": draft["version"]}),
        "sign_off": SignOff(**fields, signer=signer, signed_at=signed_at),
    })  # fmt: skip
    html = render_html(signed).encode()
    stored = {
        **{k: draft[k] for k in ("repo_id", "scan_id", "kind", "title", "triage_state")},
        "id": new_id, "version": version, "status": "signed", "document": signed.model_dump(mode="json"),
        "content_sha256": content_sha256(signed), "html_gz": base64.b64encode(zlib.compress(html)).decode(),
        "html_sha256": hashlib.sha256(html).hexdigest(), "created_by": draft.get("created_by"),
        "created_at": signed_at, "signed_at": signed_at, "reviewer_name": signed.sign_off.reviewer_name,  # type: ignore[union-attr]
    }  # fmt: skip
    try:
        stored |= await signed_fields(html.decode(), len(json.dumps(stored)))
    except pdf.PdfBusy as exc:
        raise Refused(429, f"Not signed. {exc}") from exc
    await _replace_draft(db, repo_id, draft, stored)
    answered = ("id", "version", "status", "content_sha256", "html_sha256", "pdf_sha256", "pdf_unavailable")
    return {key: stored[key] for key in answered}


async def _replace_draft(db: Any, repo_id: str, draft: dict[str, Any], stored: dict[str, Any]) -> None:
    """Making the PDF takes a while: the draft may have been withdrawn or signed meanwhile."""
    changed = Refused(
        409, "The report changed while it was being signed. Look at the versions and try again."
    )
    if await _next_version(db, draft["scan_id"]) != stored["version"]:
        raise changed
    claimed = await db[COLLECTION].update_one(
        {"id": draft["id"], "repo_id": repo_id, "status": "draft"}, {"$set": {"status": "superseded"}}
    )
    if not claimed.modified_count:
        raise changed
    await db[COLLECTION].insert_one(dict(stored))


async def void(db: Any, repo_id: str, report_id: str, reason: str, *, person: str) -> dict[str, Any]:
    """Withdraw a report and erase what it said. The hashes stay, so a copy can still be recognised."""
    await read(db, repo_id, report_id)
    await db[COLLECTION].update_one(
        {"id": report_id, "repo_id": repo_id},
        {"$set": {"status": "void", "void_reason": reason, "voided_by": person, "voided_at": _now(),
                  "document": None, "html_gz": None, "pdf": None}},
    )  # fmt: skip
    return {"id": report_id, "status": "void"}
