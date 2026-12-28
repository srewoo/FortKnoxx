"""The test report as data (ADR-028). Every rendering (JSON, HTML) is made from this document.

``None`` always means "not recorded": a reader must print it as that, never as
zero, "none" or a pass.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = 1
TEMPLATE_VERSION = "1"
NOT_A_PENTEST = "This is not a penetration test."

Kind = Literal["repository", "live", "agent"]
FindingClass = Literal["proven", "observed", "tool_reported", "needs_review", "static"]
AreaStatus = Literal[
    "finding_proven", "finding_reported", "tested_nothing_found", "tool_ran_no_alert", "inconclusive", "not_tested"
]  # fmt: skip

TITLES: dict[str, str] = {
    "repository": "Static Security Analysis Report",
    "live": "Security Test Report (automated)",
    "agent": "Security Test Report (automated, model-directed)",
}
STATUS_TEXT: dict[str, str] = {
    "finding_proven": "Tested: flaw proven",
    "finding_reported": "Reported, not proven",
    "tested_nothing_found": "Tested, nothing found",
    "tool_ran_no_alert": "A tool covering this ran and reported nothing; what it sent is not recorded",
    "inconclusive": "Attempted, could not decide",
    "not_tested": "Not tested",
}


class Part(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Header(Part):
    report_id: str
    version: int
    supersedes: int | None = None
    scan_id: str
    repo_name: str
    kind: Kind
    title: str
    status: Literal["draft", "signed"]
    classification: str = "Confidential"
    generated_at: str
    generated_by: str
    template_version: str = TEMPLATE_VERSION
    notice: str = NOT_A_PENTEST


class Summary(Part):
    scan_status: str
    scan_status_reason: str | None = None
    incomplete: bool
    by_class: dict[str, int]
    by_severity: dict[str, int]
    areas_by_status: dict[str, int]
    findings_total: int
    findings_with_evidence: int


class Engagement(Part):
    recorded: bool
    requested_by: dict[str, Any] | None = None
    requested_at: str | None = None
    target: dict[str, Any] | None = None
    control_proof: dict[str, Any] | None = None
    approvals: list[dict[str, Any]] | None = None
    identities: list[dict[str, Any]] | None = None
    scope: dict[str, Any] | None = None
    options: dict[str, Any] | None = None
    started_at: str | None = None
    completed_at: str | None = None
    testing_type: str = "application layer only; network layer and segmentation not tested"
    objective: str | None = None
    contact: str | None = None


class Check(Part):
    name: str
    status: str
    detail: str | None = None
    findings: int | None = None


class Method(Part):
    checks: list[Check]
    proof_protocol: str
    model: dict[str, Any] | None = None
    accuracy: str


class Area(Part):
    id: str
    title: str
    status: AreaStatus
    status_text: str
    extent: str | None = None
    reason_code: str | None = None
    reason: str | None = None
    finding_refs: list[str] = Field(default_factory=list)


class Exchange(Part):
    label: str | None = None
    identity: str | None = None
    method: str | None = None
    url: str | None = None
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_body: str | None = None
    status: int | None = None
    response_headers: dict[str, str] = Field(default_factory=dict)
    body_excerpt: str | None = None
    body_sha256: str | None = None


class ReportFinding(Part):
    ref: str
    finding_id: str
    finding_class: FindingClass
    proof_method: str
    title: str
    severity: str
    severity_basis: str
    check_id: str | None = None
    scanner: str | None = None
    cwe: str | None = None
    owasp: str | None = None
    location: str
    description: str
    reproduction_steps: list[str]
    reproduce_command: str | None = None
    evidence: list[Exchange]
    diff: str | None = None
    remediation: str | None = None
    remediation_source: str = "none"
    retest: str = "not_retested"
    triage: dict[str, Any] | None = None


class Dismissed(Part):
    title: str
    severity: str
    location: str
    status: str
    reason: str | None = None
    by: str | None = None


class Residue(Part):
    what: str
    where: str | None = None
    state: Literal["left", "unknown"]


class SignOff(Part):
    reviewer_name: str
    title: str
    organisation: str
    qualifications: str | None = None
    independence_statement: str | None = None
    attack_perspective: Literal["external", "internal", "both"]
    reviewed_finding_ids: list[str]
    reviewer_notes: str | None = None
    accepted_incomplete: bool
    signer: str
    identity_verification: str = "self-asserted"
    signed_at: str


class ReportDocument(Part):
    schema_version: int = SCHEMA_VERSION
    header: Header
    summary: Summary
    engagement: Engagement
    method: Method
    coverage: list[Area]
    findings: list[ReportFinding]
    findings_without_evidence: int = 0
    dismissed: list[Dismissed]
    dismissed_total: int = 0
    residue: list[Residue] | None = None
    limitations: list[str]
    disclaimer: str
    sign_off: SignOff | None = None
