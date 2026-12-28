"""Scans of container images (ADR-032). Every function takes a tenant-scoped database.

A scan ends ``completed`` only when Trivy wrote a report. Anything else ends
``failed`` with a fixed code and no counts, so it cannot read as "0 findings".
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from scanners import trivy_image
from scanners.trivy_image import ImageScanFailed
from services import image_ref
from services.image_ref import ImageRef
from services.live_counts import finding_counts
from services.normalisation import normalize_severity
from services.scan_state import TERMINAL_STATES
from utils.scanner_lifecycle import scanner_scope

logger = logging.getLogger(__name__)

FEATURE = "image_scan"
SCAN_TYPE = "image"
MAX_FINDINGS = 5000
MAX_OPEN = 3  # per tenant: each one downloads and unpacks an image
_OPEN = ("queued", "running")
_ENDED = [state.value for state in TERMINAL_STATES]


class Busy(RuntimeError):
    """This image is already being scanned, or too many image scans are running."""


def _now() -> str:
    return datetime.now(UTC).isoformat()


async def start(db: Any, repo_id: str, reference: str, *, actor: str) -> dict[str, Any]:
    """A queued scan document. Raises image_ref.RefRefused or Busy before anything is stored."""
    ref = image_ref.parse(reference)
    same = {"repo_id": repo_id, "scan_type": SCAN_TYPE, "image.reference": ref.text, "status": {"$in": _OPEN}}
    if await db.scans.find_one(same, {"_id": 0, "id": 1}):
        raise Busy("This image is already being scanned for this repository")
    if await db.scans.count_documents({"scan_type": SCAN_TYPE, "status": {"$in": _OPEN}}) >= MAX_OPEN:
        raise Busy(f"{MAX_OPEN} image scans are already running; wait for one to end")
    doc = {
        "id": str(uuid.uuid4()),
        "repo_id": repo_id,
        "status": "queued",
        "scan_type": SCAN_TYPE,
        "started_at": _now(),
        "requested_by": actor,
        "image": {"reference": ref.text, "registry": ref.registry, "repository": ref.repository,
                  "tag": ref.tag, "requested_digest": ref.digest, "digest": None, "image_id": None},
    }  # fmt: skip
    await db.scans.insert_one(dict(doc))  # the scoped handle adds tenant_id
    return doc


def _fingerprint(ref: ImageRef, row: dict[str, Any]) -> str:
    # The same flaw in the same package of the same image name, whatever the tag or digest.
    key = "|".join(str(part) for part in (
        "image", ref.registry, ref.repository, row.get("VulnerabilityID"), row.get("PkgName"), row.get("Origin"),
    ))  # fmt: skip
    return hashlib.sha256(key.encode()).hexdigest()


def findings_of(report: dict[str, Any], ref: ImageRef, *, repo_id: str, scan_id: str) -> list[dict[str, Any]]:
    found: dict[tuple, dict[str, Any]] = {}
    for row in trivy_image.packages(report):
        name, version = str(row.get("PkgName") or ""), str(row.get("InstalledVersion") or "")
        key = (row.get("VulnerabilityID"), name, version, row.get("PkgPath") or row.get("Target"))
        if not row.get("VulnerabilityID") or not name or key in found:
            continue
        cvss = (row.get("CVSS") or {}).get("nvd") if isinstance(row.get("CVSS"), dict) else None
        cwes = row.get("CweIDs") if isinstance(row.get("CweIDs"), list) else []
        found[key] = {
            "id": str(uuid.uuid4()), "repo_id": repo_id, "scan_id": scan_id,
            "file_path": str(row.get("PkgPath") or row.get("Target") or name), "line_start": 0, "line_end": 0,
            "severity": normalize_severity(row.get("Severity"), "unknown"),  # Trivy's UNKNOWN stays unknown
            "category": "vulnerable-dependency", "owasp_category": "A06",
            "title": str(row.get("Title") or f"{row['VulnerabilityID']} in {name}")[:300],
            "description": str(row.get("Description") or "")[:4000],
            "code_snippet": f"{name}@{version}",
            "cwe": cwes[0] if cwes else None,
            "cvss_score": cvss.get("V3Score") if isinstance(cvss, dict) else None,
            "cve_id": row["VulnerabilityID"], "advisory_ids": [row["VulnerabilityID"]],
            "package": name, "installed_version": version, "fixed_version": row.get("FixedVersion") or None,
            "package_origin": row.get("Origin"), "package_type": row.get("PackageType"),
            "detected_by": "Trivy", "detected_by_scanners": ["Trivy"],
            "fingerprint": _fingerprint(ref, row), "created_at": _now(),
        }  # fmt: skip
    return list(found.values())


async def _end(db: Any, scan_id: str, fields: dict[str, Any]) -> None:
    # A scan somebody cancelled meanwhile keeps that ending.
    query = {"id": scan_id, "status": {"$nin": _ENDED}}
    await db.scans.update_one(query, {"$set": {**fields, "completed_at": _now()}})


async def _fail(db: Any, scan_id: str, code: str, sentence: str) -> None:
    reason = {"scanner": "trivy", "status": "failed", "code": code, "reason": sentence}
    await _end(db, scan_id, {"status": "failed", "error_message": sentence, "status_reasons": [reason],
                             "image.failure": code})  # fmt: skip


async def run(db: Any, scan_id: str, repo_id: str, reference: str) -> None:
    """The background job of one image scan. Never raises: the scan document says how it ended."""
    ref = image_ref.parse(reference)
    await db.scans.update_one({"id": scan_id, "status": "queued"}, {"$set": {"status": "running"}})
    try:
        async with scanner_scope(scan_id):
            report = await asyncio.to_thread(trivy_image.scan_reference, ref.text)
    except ImageScanFailed as exc:
        return await _fail(db, scan_id, exc.code, str(exc))
    except Exception:
        logger.exception("Image scan %s stopped", scan_id)
        return await _fail(
            db, scan_id, "tool_error", "The image scan stopped with an error; see the server log"
        )
    facts = trivy_image.image_facts(report)
    if ref.digest and facts["digest"] and facts["digest"] != ref.digest:
        return await _fail(
            db, scan_id, "digest_mismatch", "The registry served another digest than the one asked for"
        )
    findings = findings_of(report, ref, repo_id=repo_id, scan_id=scan_id)
    kept = findings[:MAX_FINDINGS]
    if kept:
        await db.vulnerabilities.insert_many([dict(row) for row in kept])
    warnings = (
        [f"Only {MAX_FINDINGS} of {len(findings)} findings were stored."] if len(findings) > len(kept) else []
    )
    if facts["digest"] is None:
        warnings.append("The registry's digest was not reported; the image id identifies what was scanned.")
    await _end(db, scan_id, {
        "status": "completed", **finding_counts(kept), "warnings": warnings,
        "scan_results": {"trivy": len(kept)},
        **{f"image.{name}": value for name, value in facts.items()},
    })  # fmt: skip


async def listing(db: Any, repo_id: str, *, limit: int, offset: int) -> tuple[list[dict[str, Any]], int]:
    """Newest first, with the stored fields a list needs and nothing else."""
    query = {"repo_id": repo_id, "scan_type": SCAN_TYPE}
    keep = {"_id": 0, "id": 1, "status": 1, "started_at": 1, "completed_at": 1, "image": 1, "error_message": 1,
            "vulnerabilities_count": 1, "critical_count": 1, "high_count": 1, "medium_count": 1, "low_count": 1}  # fmt: skip
    total = await db.scans.count_documents(query)
    rows = await db.scans.find(query, keep).sort("started_at", -1).skip(offset).limit(limit).to_list(limit)
    return rows, total
