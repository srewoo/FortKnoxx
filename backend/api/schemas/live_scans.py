"""Request bodies for live (DAST / API / recon) scans and verification."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

InjectionClass = Literal["sqli", "cmd", "ssrf", "xxe", "ssti", "path_traversal", "open_redirect", "xss"]


class GuardedDastScanRequest(BaseModel):
    # ``allow_private`` is accepted from older clients and has no effect: only the repository's flag counts.
    target_url: str | None = None
    # "passive" and "safe" only watch; "active" lets ZAP attack. Nothing else is accepted.
    profile: Literal["passive", "safe", "active"] = "safe"
    allow_private: bool = False
    max_crawl_pages: int = Field(default=100, ge=1, le=1000)
    auth_config: dict[str, Any] | None = None
    secondary_auth_config: dict[str, Any] | None = None
    # Log in the repository's saved test users instead of sending login details along.
    use_saved_identities: bool = False
    probe_paths: list[str] | None = None
    enable_zap: bool = False
    enable_nuclei: bool = False
    enable_schemathesis: bool = False
    enable_dom_xss: bool = False
    enable_nosql: bool = False
    enable_jwt_tampering: bool = False
    enable_write_access: bool = False
    enable_access_suite: bool = False
    # ADR-025, experimental: visit the application in a browser and record what its pages ask for.
    enable_browser_crawl: bool = False
    # ADR-025, experimental: run injected script in the pages the crawl found. Needs the crawl.
    enable_client_xss: bool = False
    # ADR-026, experimental: proofs of injection flaws. They need profile "active"; None means every class.
    enable_injection_proofs: bool = False
    injection_classes: list[InjectionClass] | None = Field(default=None, max_length=8)
    admin_auth_config: dict[str, Any] | None = None
    nuclei_templates: list[str] | None = None
    # Required when the registered target is a production environment.
    authorization_id: str | None = None
    # PR scans: the access suite only re-tests routes defined in these files.
    changed_files: list[str] = Field(default_factory=list, max_length=2000)
    commit_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{7,40}$")


class VerifyFindingRequest(BaseModel):
    finding_ids: list[str]
    verification_mode: str = "non_destructive"
    environment: str = "staging"
    authorization_id: str | None = None


class ApiScanRequest(BaseModel):
    openapi_url: str | None = None
    target_url: str | None = None
    allow_private: bool = False
    auth_config: dict[str, Any] | None = None
    # A second user: Schemathesis runs once per configured identity.
    secondary_auth_config: dict[str, Any] | None = None
    enable_schemathesis: bool = True
    # Required when the registered target is a production environment.
    authorization_id: str | None = None


class ReconScanRequest(BaseModel):
    target_url: str | None = None
    templates: list[str] | None = None
    allow_private: bool = False
    # Required when the registered target is a production environment.
    authorization_id: str | None = None
