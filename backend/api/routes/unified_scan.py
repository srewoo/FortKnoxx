"""Unified (AI engines + CodeQL + Docker + IaC) scan of a repository."""

from __future__ import annotations

import logging
import shutil
import tempfile
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from api import deps

router = APIRouter(tags=["unified-scan"])
logger = logging.getLogger(__name__)

# Never persisted with the scan document: credentials supplied for this run only.
SECRET_FIELDS = frozenset({"auth_token", "openai_api_key", "anthropic_api_key"})


class UnifiedScanRequest(BaseModel):
    enable_business_logic: bool = True
    enable_llm_security: bool = True
    enable_auth_scanner: bool = True
    enable_codeql: bool = True
    enable_docker: bool = False
    enable_iac: bool = False
    enable_runtime_testing: bool = False
    base_url: str | None = None
    auth_token: str | None = None
    openai_api_key: str | None = None
    anthropic_api_key: str | None = None
    docker_images: list[str] = []
    terraform_dirs: list[str] = []
    kubernetes_dirs: list[str] = []
    language: str | None = None


def _to_doc(finding: Any) -> Any:
    if hasattr(finding, "model_dump"):
        return finding.model_dump()
    return getattr(finding, "__dict__", finding)


def _scan_config(config: UnifiedScanRequest, repo_path: str):
    from engines.unified_scanner import UnifiedScanConfig

    keys = {"openai": config.openai_api_key, "anthropic": config.anthropic_api_key}
    return UnifiedScanConfig(
        repo_path=repo_path,
        language=config.language,
        enable_business_logic=config.enable_business_logic,
        enable_llm_security=config.enable_llm_security,
        enable_auth_scanner=config.enable_auth_scanner,
        enable_codeql=config.enable_codeql,
        enable_docker=config.enable_docker,
        enable_iac=config.enable_iac,
        enable_runtime_testing=config.enable_runtime_testing,
        base_url=config.base_url,
        auth_headers={"Authorization": f"Bearer {config.auth_token}"} if config.auth_token else None,
        llm_api_keys=keys if any(keys.values()) else None,
        docker_images=config.docker_images,
        terraform_dirs=config.terraform_dirs,
        kubernetes_dirs=config.kubernetes_dirs,
    )


def _raw_findings(results: Any) -> dict:
    groups = {
        "business_logic": results.business_logic_findings,
        "llm": results.llm_findings,
        "auth": results.auth_findings,
        "codeql": results.codeql_findings,
        "docker": results.docker_findings,
        "iac": results.iac_findings,
    }
    return {name: [_to_doc(f) for f in findings] for name, findings in groups.items()}


async def _run(repo_id: str, config: UnifiedScanRequest, repo: dict, git) -> tuple[Any, dict]:
    from engines.unified_scanner import UnifiedSecurityScanner

    temp_dir = tempfile.mkdtemp(prefix="fortknox_unified_scan_")
    try:
        clone = await git.clone_repository(
            repo_id=repo_id, target_dir=temp_dir, branch=repo.get("branch", "main")
        )
        if not clone["success"]:
            raise HTTPException(status_code=400, detail=clone.get("error"))
        scanner = UnifiedSecurityScanner(_scan_config(config, temp_dir))
        results = await scanner.run_comprehensive_scan()
        return results, scanner.generate_consolidated_report()
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


@router.post("/repositories/{repo_id}/unified-scan")
async def unified_scan_repository(
    repo_id: str,
    config: UnifiedScanRequest,
    db=Depends(deps.get_db),
    git=Depends(deps.get_git_integration),
):
    repo = await db.repositories.find_one({"id": repo_id})
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    await db.repositories.update_one({"id": repo_id}, {"$set": {"scan_status": "running"}})
    try:
        results, report = await _run(repo_id, config, repo, git)
    except HTTPException:
        await db.repositories.update_one({"id": repo_id}, {"$set": {"scan_status": "failed"}})
        raise
    except Exception as exc:
        logger.exception("Unified scan failed for %s", repo_id)
        await db.repositories.update_one({"id": repo_id}, {"$set": {"scan_status": "failed"}})
        raise HTTPException(status_code=500, detail="Unified scan failed") from exc

    scan_id = str(uuid.uuid4())
    await db.unified_scans.insert_one(
        {
            "id": scan_id,
            "repo_id": repo_id,
            "timestamp": datetime.now(UTC),
            "config": config.model_dump(exclude=set(SECRET_FIELDS)),
            "results": report,
            "raw_findings": _raw_findings(results),
        }
    )
    await db.repositories.update_one(
        {"id": repo_id},
        {
            "$set": {
                "last_scan": datetime.now(UTC).isoformat(),
                "scan_status": "completed",
                "vulnerabilities_count": results.total_vulnerabilities,
                "critical_count": results.critical_count,
                "high_count": results.high_count,
                "security_score": max(0, 100 - report["risk_score"]),
            }
        },
    )
    return {
        "success": True,
        "scan_id": scan_id,
        "report": report,
        "message": f"Comprehensive scan completed. Found {results.total_vulnerabilities} vulnerabilities.",
    }


@router.get("/repositories/{repo_id}/latest-scan")
async def get_latest_scan(repo_id: str, db=Depends(deps.get_db)):
    scan = await db.unified_scans.find_one({"repo_id": repo_id}, sort=[("timestamp", -1)])
    if not scan:
        raise HTTPException(status_code=404, detail="No scan results found")
    return scan["results"]
