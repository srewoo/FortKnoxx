"""Pydantic schemas for repositories, scans, and vulnerabilities.

Behaviour preserved verbatim from server.py — including the `extra="ignore"`
config and the field validators that coerce list-shaped scanner output to
scalars. Do not change these without a migration: stored Mongo documents
rely on this exact shape.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Repository(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    url: str
    access_token: str | None = None
    branch: str = "main"
    last_scan: str | None = None
    scan_status: str = "pending"
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    security_score: int | None = None
    vulnerabilities_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    provider: str | None = None
    full_name: str | None = None


class RepositoryCreate(BaseModel):
    name: str
    url: str
    access_token: str
    branch: str = "main"


class Vulnerability(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    repo_id: str
    scan_id: str
    file_path: str
    line_start: int
    line_end: int
    severity: str
    category: str
    owasp_category: str
    title: str
    description: str
    code_snippet: str | None = ""
    cwe: str | None = None
    cvss_score: float | None = None
    # Dependency findings: CVE/GHSA id, needed for EPSS and CISA KEV lookups.
    cve_id: str | None = None
    kev: bool | None = None
    fix_recommendation: str | None = None
    detected_by: str
    # Evidence gate: "needs_review" for heuristic / location-less findings.
    triage_tier: str | None = None
    review_reason: str | None = None
    # Runtime (DAST) evidence: without these a ZAP/Nuclei finding cannot be
    # reproduced from the API — they were silently dropped by extra="ignore".
    url: str | None = None
    method: str | None = None
    param: str | None = None
    evidence: str | None = None
    runtime_verified: bool | None = None
    evidence_level: str | None = None  # engines/triage/evidence_level.py
    evidence_bundle: dict[str, Any] | None = None  # masked requests that prove it
    # Human triage lifecycle (SIE §9.2) — owned by services.finding_triage.
    triage_status: str | None = None
    triage_owner: str | None = None
    triage_reason: str | None = None
    triage_due_date: str | None = None
    risk_acceptance: dict[str, Any] | None = None
    risk_score: float | None = None
    # Stable identity: carries a person's decision over to the next scan.
    fingerprint: str | None = None
    rule_id: str | None = None
    detected_by_scanners: list[str] | None = None
    confidence_score: float | None = None
    # Dependency findings. ``reachable``: does the scanned code call the vulnerable function?
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    advisory_ids: list[str] | None = None
    reachable: bool | None = None
    risk_factors: dict[str, Any] | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("cwe", mode="before")
    @classmethod
    def normalize_cwe(cls, v):
        if isinstance(v, list):
            return v[0] if v else None
        return v

    @field_validator("evidence", mode="before")
    @classmethod
    def normalize_evidence(cls, v):
        # Live checks store details; one of them must not hide the whole list.
        if isinstance(v, dict):
            return ", ".join(f"{key}: {value}" for key, value in v.items())
        return v if v is None else str(v)

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, v):
        if isinstance(v, list):
            return v[0] if v else "medium"
        return v

    @field_validator("file_path", mode="before")
    @classmethod
    def normalize_file_path(cls, v):
        if isinstance(v, list):
            return v[0] if v else ""
        return v


class Scan(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    repo_id: str
    status: str = "queued"
    # Explicit per-scanner verdict for PARTIAL / FAILED scans (SIE §7.7).
    status_reasons: list[dict[str, Any]] = Field(default_factory=list)
    error_message: str | None = None
    scan_type: str | None = None
    commit_sha: str | None = None
    pull_request: dict[str, Any] | None = None
    profile: str | None = None
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    total_files: int = 0
    vulnerabilities_count: int = 0
    # Held back by the evidence gate / refuted by the dataflow verifier.
    review_count: int = 0
    suppressed_count: int = 0
    quality_issues_count: int = 0
    compliance_issues_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    security_score: int = 0
    quality_score: int = 100
    compliance_score: int | None = 100
    scan_results: dict[str, Any] = Field(default_factory=dict)

    @field_validator("status", mode="before")
    @classmethod
    def normalize_status(cls, v):
        # Legacy documents carry "scanning"/"timeout"/...; serve canonical names.
        from services.scan_state import normalize_status

        return normalize_status(v).value


class AIFixRequest(BaseModel):
    vulnerability_id: str
    provider: str = "anthropic"
    # Resolved against llm.model_registry — None means "use the
    # provider's current default".
    model: str | None = None


class ReportRequest(BaseModel):
    repo_id: str
    scan_id: str
    format: str = "json"
