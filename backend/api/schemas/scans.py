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

from api.schemas.cross_file import TraceStep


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
    # Cross-file analysis (ADR-029): the path from the source to this line.
    taint_trace: list[TraceStep] | None = None
    trace_elided: int = 0  # steps left out of the middle of a long path
    cross_file: bool | None = None
    verifier_note: str | None = None  # the verifier disagreed; the finding is kept
    evidence_bundle: dict[str, Any] | None = None  # masked requests that prove it
    # Human triage lifecycle (SIE §9.2) — owned by services.finding_triage.
    triage_status: str | None = None
    triage_owner: str | None = None
    triage_reason: str | None = None
    triage_due_date: str | None = None
    risk_acceptance: dict[str, Any] | None = None
    # Who asked to dismiss it and who decided (services.dismissal_review).
    dismissal: dict[str, Any] | None = None
    risk_score: float | None = None
    # Triage notes. merged_reports: the reports folded into this finding.
    merged_reports: list[dict[str, Any]] | None = None
    noise_hint: str | None = None
    ai_review_hint: str | None = None
    review_source: str | None = None
    # Stable identity: carries a person's decision over to the next scan.
    fingerprint: str | None = None
    rule_id: str | None = None
    # A comment in the code mutes it; in a pull request that added the comment it is shown anyway.
    inline_suppressed: bool | None = None
    inline_suppression: str | None = None
    suppression_note: str | None = None
    detected_by_scanners: list[str] | None = None
    confidence_score: float | None = None
    # Dependency findings. ``reachable``: does the scanned code call the vulnerable function?
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    advisory_ids: list[str] | None = None
    # Image scans: "system" (operating-system package), "application" (language package) or "unknown".
    package_origin: str | None = None
    package_type: str | None = None
    reachable: bool | None = None
    # Python and npm: {status: reachable|not_found|unknown, basis, reason, evidence{file,line,text}} (ADR-033).
    # "not_found" means no import was seen; it never hides or demotes the finding.
    reachability: dict[str, Any] | None = None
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
    # Live scans: things to act on even when the scan completed, and what the access tests did.
    warnings: list[str] = Field(default_factory=list)
    access_suite: dict[str, Any] | None = None
    scan_type: str | None = None
    # Image scans (ADR-032): the reference asked for and the digest the registry served.
    image: dict[str, Any] | None = None
    commit_sha: str | None = None
    pull_request: dict[str, Any] | None = None
    profile: str | None = None
    # CrossFileSummary (api/schemas/cross_file.py): what the cross-file analysis did and did not read.
    cross_file: dict[str, Any] | None = None
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    total_files: int = 0
    vulnerabilities_count: int | None = None  # None until a scan records it
    # Held back by the evidence gate / refuted by the dataflow verifier.
    review_count: int = 0
    suppressed_count: int = 0
    # Everything left out of the findings list, by pipeline stage.
    # None: this scan did not record it (older scans, and scans still running).
    hidden_total: int | None = None
    hidden_counts: dict[str, int] = Field(default_factory=dict)
    quality_issues_count: int = 0
    compliance_issues_count: int = 0
    # None: nobody recorded it. A default here would show a scan that never
    # counted (a live test, an old record) as "0 critical, quality 100".
    critical_count: int | None = None
    high_count: int | None = None
    medium_count: int | None = None
    low_count: int | None = None
    security_score: int | None = None  # also None when the scan did not finish or checked nothing
    quality_score: int | None = None
    compliance_score: int | None = None
    scan_results: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def new_code_scan(cls, *, repo_id: str, profile: str | None) -> Scan:
        """A queued scan of the code: its counts start at zero and are replaced when it ends."""
        return cls(
            repo_id=repo_id, profile=profile, vulnerabilities_count=0,
            critical_count=0, high_count=0, medium_count=0, low_count=0,
            security_score=0, quality_score=100, compliance_score=100,
        )  # fmt: skip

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
