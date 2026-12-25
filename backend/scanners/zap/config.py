"""Typed configuration for ZAP DAST scans.

These dataclasses are the single source of truth that the Settings UI
binds to, the API accepts as JSON, and the Automation Framework YAML
generator consumes. Keep them flat and JSON-serialisable — no
behaviour, no I/O.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

# "baseline" only watches; the other three send attacks.
SCAN_TYPES = ("baseline", "full", "api", "combined")
_PROFILE_SCAN_TYPES = {"passive": "baseline", "safe": "baseline", "active": "full"}
_MAX_INSTANCES_ENV = "FORTKNOXX_ZAP_MAX_INSTANCES"
DEFAULT_MAX_INSTANCES = 5


def scan_type_for_profile(profile: str) -> str:
    """The ZAP mode of a live-scan profile. An unknown one is an error: it must never become an attack."""
    try:
        return _PROFILE_SCAN_TYPES[profile]
    except (KeyError, TypeError):
        raise ValueError(f"unknown live-scan profile {profile!r}: use passive, safe or active") from None


def _max_instances() -> int:
    """Attacked places reported per alert; 0 means all of them."""
    raw = os.environ.get(_MAX_INSTANCES_ENV, "").strip()
    if not raw:
        return DEFAULT_MAX_INSTANCES
    if not raw.isdigit():
        raise ValueError(f"{_MAX_INSTANCES_ENV} must be 0 or a positive number, got {raw!r}")
    return int(raw)


@dataclass
class SpiderConfig:
    """Crawl controls. Exposed in Settings UI."""

    # Traditional spider (link/form discovery).
    max_depth: int = 5
    max_children: int = 0           # 0 = unlimited per parent
    max_duration_minutes: int = 5
    request_wait_ms: int = 200
    threads: int = 2
    user_agent: str = ""

    # Scope controls — regexes evaluated against the full URL.
    scope_includes: list[str] = field(default_factory=list)
    scope_excludes: list[str] = field(default_factory=list)

    # Submit no POST forms and click nothing: for targets that may only be read.
    read_only: bool = False

    # AJAX spider (Selenium-driven; used to crawl SPAs).
    enable_ajax_spider: bool = False
    ajax_browser: str = "firefox-headless"
    ajax_max_duration_minutes: int = 5
    ajax_max_crawl_depth: int = 10


@dataclass
class FormAuthConfig:
    """Form-based login (the most common web auth flow)."""

    login_url: str
    login_request_body: str         # e.g. "username={%username%}&password={%password%}"
    username: str
    password: str
    logged_in_indicator_regex: str | None = None
    logged_out_indicator_regex: str | None = None


@dataclass
class JwtAuthConfig:
    """Static-token auth — JWT bearer header injected on every request."""

    token: str
    header: str = "Authorization"
    scheme: str = "Bearer"


@dataclass
class OAuthClientCredentialsConfig:
    """OAuth 2.0 client_credentials grant (machine-to-machine).

    ZAP cannot run this grant here, so a run given one is reported as
    unauthenticated. Kept so the request is recognised rather than ignored.
    """

    token_endpoint: str
    client_id: str
    client_secret: str
    scope: str = ""


@dataclass
class AuthConfig:
    """The test user ZAP scans as."""

    form: FormAuthConfig | None = None
    jwt: JwtAuthConfig | None = None
    oauth_client_credentials: OAuthClientCredentialsConfig | None = None
    # Further request headers of the same user (API key, custom or non-Bearer Authorization).
    headers: dict[str, str] = field(default_factory=dict)
    # What was given but ZAP cannot be handed, in words for the result.
    unrepresented: list[str] = field(default_factory=list)

    @property
    def is_set(self) -> bool:
        return any((self.form, self.jwt, self.oauth_client_credentials, self.headers))


@dataclass
class OpenApiConfig:
    """Spec source for API scans.

    auto_discover: if True and neither ``spec_path`` nor ``spec_url`` is
    set, the runner probes ``/openapi.json``, ``/swagger.json``,
    ``/v3/api-docs``, ``/api-docs``, and ``/swagger.yaml`` on the
    target before scanning.
    """

    spec_path: str | None = None
    spec_url: str | None = None
    auto_discover: bool = True


@dataclass
class ZapScanConfig:
    """Top-level ZAP DAST scan request."""

    target_url: str
    scan_type: str = "baseline"      # baseline | full | api | combined

    spider: SpiderConfig = field(default_factory=SpiderConfig)
    auth: AuthConfig | None = None
    openapi: OpenApiConfig = field(default_factory=OpenApiConfig)

    # Persisted ZAP session directory. When set, baseline + active scans
    # share the same crawl + auth state — halves runtime for combined
    # scans because the spider doesn't re-discover URLs.
    session_dir: str | None = None

    timeout_seconds: int = 600

    max_instances_per_alert: int = field(default_factory=_max_instances)

    # Extra URLs to request before the active scan. SPAs keep their API
    # in JS bundles where ZAP's spiders can't see it; the orchestrator
    # passes endpoints harvested from those bundles so they get attacked.
    seed_urls: list[str] = field(default_factory=list)
    # Whole requests (url, method, headers, data) to send once so the attack rules know their parameters.
    seed_requests: list[dict] = field(default_factory=list)

    # Enable the browser-driven DOM XSS active rule (40026). Forces the
    # AJAX spider on, since the rule needs rendered DOM state.
    enable_dom_xss: bool = False
    # Raise active-scan coverage to include ZAP's beta active rules.
    enable_beta_rules: bool = False
