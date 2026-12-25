"""Report generation route — JSON / CSV / PDF formats.

Extracted from server.py during Phase 1.5. The PDF rendering happens
inside `reporting.pdf_report.PDFSecurityReport`; this route just
orchestrates DB reads and dispatches by `format`.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response

from api import deps
from engines.triage.evidence_gate import CONFIRMED_QUERY
from api.schemas import ReportRequest
from exporters.html_report import render_html_report
from reporting import evidence_pack as pack
from services.audit_writer import record_audit
from services.owasp import OWASP_CATEGORIES
from services.scan_verdict import findings_of

router = APIRouter(tags=["reports"])
logger = logging.getLogger(__name__)


def _csv_row(vuln: dict[str, Any]) -> dict[str, str]:
    return {
        "file": vuln.get("file_path", ""),
        "line": f"{vuln.get('line_start', '')}-{vuln.get('line_end', '')}",
        "severity": vuln.get("severity", ""),
        "owasp": vuln.get("owasp_category", ""),
        "title": vuln.get("title", ""),
        "description": vuln.get("description", ""),
        "tool": vuln.get("detected_by", ""),
    }


@router.post("/reports/generate")
async def generate_report(
    request: ReportRequest,
    db=Depends(deps.get_db),
) -> Any:
    try:
        scan = await db.scans.find_one({"id": request.scan_id}, {"_id": 0})
        if not scan or scan.get("repo_id") != request.repo_id:
            raise HTTPException(status_code=404, detail="Scan not found")

        repo = await db.repositories.find_one({"id": request.repo_id}, {"_id": 0})
        # The stored Git token is never part of a report.
        repo = {k: v for k, v in (repo or {}).items() if k != "access_token"}
        vulns = await db.vulnerabilities.find({**{"scan_id": request.scan_id}, **CONFIRMED_QUERY}, {"_id": 0}).to_list(10000)

        if request.format == "json":
            return {
                "repository": repo,
                "scan": scan,
                "vulnerabilities": vulns,
                "owasp_mapping": OWASP_CATEGORIES,
            }
        if request.format == "csv":
            csv_data = [_csv_row(vuln) for vuln in vulns]
            return {"format": "csv", "data": csv_data}
        if request.format == "pdf":
            from reporting.pdf_report import PDFSecurityReport

            pdf_generator = PDFSecurityReport()
            pdf_bytes = pdf_generator.generate_report(
                repo_data=repo,
                scan_data=scan,
                vulnerabilities=vulns,
            )
            filename = f"security_report_{request.repo_id}_{request.scan_id}.pdf"
            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={"Content-Disposition": f"attachment; filename={filename}"},
            )

        if request.format == "html":
            html_body = render_html_report(
                scan=scan,
                findings=vulns,
                coverage_ledger=scan.get("coverage_ledger"),
            )
            return Response(content=html_body, media_type="text/html")

        return {"message": "Unsupported format. Use: json, csv, pdf, or html"}

    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 — surfaced as 500 with stack in logs.
        logger.exception("Error generating report for scan %s", request.scan_id)
        raise HTTPException(status_code=500, detail="The report could not be generated") from exc


@router.get("/reports/{scan_id}/html")
async def download_html_report(scan_id: str, db=Depends(deps.get_db)) -> Response:
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    vulns = await db.vulnerabilities.find({**{"scan_id": scan_id}, **CONFIRMED_QUERY}, {"_id": 0}).to_list(10000)
    html_body = render_html_report(
        scan=scan,
        findings=vulns,
        coverage_ledger=scan.get("coverage_ledger"),
    )
    return Response(content=html_body, media_type="text/html")


@router.get("/reports/evidence-pack")
async def evidence_pack(repo_id: str, scan_id: str, db=Depends(deps.get_db)) -> Response:
    """A ZIP for auditors: the scan's status, what ran, and every finding with its decision."""
    repo = await db.repositories.find_one({"id": repo_id}, {"_id": 0})
    scan = await db.scans.find_one({"id": scan_id}, {"_id": 0})
    if not repo or not scan or scan.get("repo_id") != repo_id:
        raise HTTPException(status_code=404, detail="Repository or scan not found")
    try:
        pack.refuse_without_results(scan)
    except pack.NoEvidence as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    content = pack.build_pack(repo, scan, await findings_of(db, scan, {}))
    await record_audit(action="scan.exported", target_type="scan", target_id=scan_id, diff={"to": "evidence_pack"})
    mark = "" if pack.is_complete(scan) else "-INCOMPLETE"
    name = f"fortknoxx-evidence-{repo_id}-{scan_id}{mark}.zip"
    return Response(
        content=content,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )
