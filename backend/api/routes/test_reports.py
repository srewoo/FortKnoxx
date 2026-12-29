"""Test reports (ADR-028): a record of one automated run, with a draft and a signed state.

Under the repository, not the scan, so a signed report outlives its scan. Every
handler checks that the report belongs to the repository in the address.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict, Field

from api import deps
from api.routes.approvals import _require_approver
from auth.api_auth import require_api_auth
from auth.principal import Principal
from engines.feature_tiers import require_experimental
from reporting.test_report import pdf
from reporting.test_report.render import RESPONSE_CSP
from services import test_report_pdf
from services import test_reports as store
from services.audit_writer import record_audit

router = APIRouter(tags=["test-reports"], dependencies=[Depends(require_experimental(store.FEATURE))])
BASE = "/repositories/{repo_id}/test-reports"
_NOT_PEOPLE = ("disabled", "service", "mcp")


class CreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(min_length=1, max_length=128)
    evidence: Literal["full", "minimal"] = "full"
    objective: str | None = Field(default=None, max_length=2000)
    contact: str | None = Field(default=None, max_length=200)


class SignOffRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reviewer_name: str = Field(min_length=2, max_length=200)
    title: str = Field(min_length=2, max_length=200)
    organisation: str = Field(min_length=2, max_length=200)
    qualifications: str | None = Field(default=None, max_length=1000)
    independence_statement: str | None = Field(default=None, max_length=1000)
    attack_perspective: Literal["external", "internal", "both"]
    reviewed_finding_ids: list[str] = Field(default_factory=list, max_length=5000)
    reviewer_notes: str | None = Field(default=None, max_length=4000)
    accepted_incomplete: bool = False


class VoidRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=10, max_length=1000)


def _person(principal: Principal) -> str:
    return f"user:{principal.user_id}" if principal.user_id else f"token:{principal.token_id}"


def _download(doc: dict[str, Any], body: str | bytes, suffix: str, **headers: str) -> Response:
    name = f"fortknoxx-report-{doc['scan_id'][:8]}-v{doc['version']}.{suffix}"
    kinds = {"html": "text/html; charset=utf-8", "pdf": "application/pdf"}
    return Response(
        body,
        media_type=kinds[suffix],
        headers={"Content-Security-Policy": RESPONSE_CSP, "Content-Disposition": f'attachment; filename="{name}"',
                 "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", **headers},
    )  # fmt: skip


async def _pdf(doc: dict[str, Any]) -> Response:
    try:
        body, source = await test_report_pdf.pdf_of(doc, store.html_of)
    except pdf.PdfError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
    return _download(doc, body, "pdf", **{"X-Report-Pdf": source})


def _http(exc: store.Refused) -> HTTPException:
    return HTTPException(status_code=exc.status, detail=exc.detail)


async def _audit(action: str, report_id: str, **diff: Any) -> None:
    await record_audit(
        action=f"test_report.{action}", target_type="test_report", target_id=report_id, diff=diff
    )


@router.post(BASE, status_code=201)
async def create_report(
    repo_id: str,
    payload: CreateRequest,
    principal: Principal = Depends(require_api_auth),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    try:
        made = await store.create(db, repo_id, payload.scan_id, person=_person(principal),
                                  evidence=payload.evidence, objective=payload.objective,
                                  contact=payload.contact)  # fmt: skip
    except store.Refused as exc:
        raise _http(exc) from exc
    await _audit("created", made["id"], repo_id=repo_id, scan_id=payload.scan_id, version=made["version"])
    return made


@router.get(BASE)
async def list_reports(
    repo_id: str,
    scan_id: str | None = Query(default=None, min_length=1, max_length=128),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    return await store.listed(db, repo_id, scan_id, limit=limit, offset=offset)


@router.get(f"{BASE}/{{report_id}}")
async def read_report(
    repo_id: str,
    report_id: str,
    format: Literal["json", "html", "pdf"] = "json",
    db=Depends(deps.get_db),
) -> Any:
    try:
        doc = await store.read(db, repo_id, report_id)
    except store.Refused as exc:
        raise _http(exc) from exc
    answer = await _pdf(doc) if format == "pdf" else None
    await _audit("downloaded", report_id, repo_id=repo_id, format=format)
    if format == "json":
        return {"id": doc["id"], "version": doc["version"], "status": doc["status"],
                "content_sha256": doc["content_sha256"], "document": doc["document"]}  # fmt: skip
    return answer or _download(doc, store.html_of(doc), "html")


@router.post(f"{BASE}/{{report_id}}/sign-off")
async def sign_report(
    repo_id: str,
    report_id: str,
    payload: SignOffRequest,
    principal: Principal = Depends(require_api_auth),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    if principal.kind in _NOT_PEOPLE:
        raise HTTPException(status_code=403, detail="A report is signed by a person, with a personal token.")
    _require_approver(principal, "report:sign")
    try:
        signed = await store.sign(db, repo_id, report_id, payload.model_dump(), signer=_person(principal))
    except store.Refused as exc:
        raise _http(exc) from exc
    await _audit("signed", signed["id"], repo_id=repo_id, draft=report_id, version=signed["version"])
    return signed


@router.post(f"{BASE}/{{report_id}}/void")
async def void_report(
    repo_id: str,
    report_id: str,
    payload: VoidRequest,
    principal: Principal = Depends(require_api_auth),
    db=Depends(deps.get_db),
) -> dict[str, Any]:
    try:
        out = await store.void(db, repo_id, report_id, payload.reason, person=_person(principal))
    except store.Refused as exc:
        raise _http(exc) from exc
    await _audit("voided", report_id, repo_id=repo_id, reason=payload.reason)
    return out
