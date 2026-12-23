"""Live DAST / Recon / API scan orchestrator with endpoint auto-discovery."""

from __future__ import annotations

import asyncio
import html
import logging
import re
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlencode, urljoin, urlparse

import httpx

from engines.api_testing.ledger import tagged
from engines.api_testing.probe_confirm import confirm_probe_findings
from engines.api_testing.request_seeds import request_seeds
from engines.api_testing.safe_get import is_safe_to_open
from engines.api_testing.scan_access import run_graphql_suite
from engines.api_testing.scan_support import (  # noqa: F401 — schemathesis_identities re-exported
    is_production,
    new_request_ledger,
    protected_candidates,
    record_route_coverage,
    run_status,
    scan_http_client,
    schemathesis_identities,
)
from engines.feature_tiers import experimental_enabled
from engines.payloads.contextual_selector import detect_tech_stack
from engines.specialized.graphql_ws_scanner import GraphQLScanner
from engines.specialized.multi_role_probe import MultiRoleProber
from engines.triage.evidence_gate import apply_evidence_gate
from engines.triage.evidence_gate import enabled as evidence_gate_enabled
from engines.triage.validation_gate import apply_validation_gate
from scanners.zap.openapi_discovery import is_openapi_document
from services.api_specs import spec_file
from services.attack_chain import correlate_attack_chains
from services.coverage_ledger import build_coverage_ledger
from services.recon_guard import validate_nuclei_templates
from services.target_guard import validate_target_url
from services.webhooks import dispatch_webhook_event

logger = logging.getLogger(__name__)

_GRAPHQL_CANDIDATES = ("/graphql", "/api/graphql", "/v1/graphql")
_OPENAPI_CANDIDATES = ("/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs", "/api-docs/swagger.json")
_HREF_RE = re.compile(r'(?:href|action)=["\']([^"\'#]+)["\']', re.IGNORECASE)
_NUMERIC_SEG_RE = re.compile(r"/\d+(?=/|$)")


_FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_METHOD_RE = re.compile(r"method\s*=\s*[\"']?\s*(\w+)", re.IGNORECASE)
_CSRF_FIELD_RE = re.compile(r"csrf|xsrf|authenticity_token|__requestverificationtoken|_token", re.IGNORECASE)


_INPUT_NAME_RE = re.compile(r"<(?:input|select|textarea)\b[^>]*\bname\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)


def _get_form_endpoints(page_url: str, html_text: str) -> list[str]:
    """Synthesize ``action?field=1&...`` URLs for each GET form on the page.

    GET search/filter forms are a prime NoSQL/SQLi sink, but the crawler
    never submits them, so their parameterised URL is otherwise never tested.
    """
    urls: list[str] = []
    for attrs, body in _FORM_RE.findall(html_text):
        method = _METHOD_RE.search(attrs)
        if method and method.group(1).lower() != "get":
            continue  # POST forms are covered elsewhere
        action = re.search(r"action\s*=\s*[\"']([^\"'#]+)[\"']", attrs, re.IGNORECASE)
        target = urljoin(page_url, action.group(1)) if action else page_url
        names = [n for n in dict.fromkeys(_INPUT_NAME_RE.findall(body)) if n]
        if names:
            urls.append(f"{target}?{urlencode({n: '1' for n in names})}")
    return urls


def _post_form_without_csrf_token(html_text: str) -> bool:
    """True when a state-changing (POST) form carries no anti-CSRF field.

    GET forms (search/filter) change no state, so they need no token;
    the old page-wide substring check flagged them and missed real POST
    forms whenever the word "csrf" appeared anywhere else on the page.
    """
    for attrs, body in _FORM_RE.findall(html_text):
        method = _METHOD_RE.search(attrs)
        if method and method.group(1).lower() == "post" and not _CSRF_FIELD_RE.search(body):
            return True
    return False


def _normalize_url_pattern(url: str) -> str:
    """Collapse numeric path IDs and query values so paginated/ID routes crawl once."""
    parsed = urlparse(url)
    norm_path = _NUMERIC_SEG_RE.sub("/*", parsed.path or "/")
    if parsed.query:
        keys = sorted(parse_qs(parsed.query, keep_blank_values=True).keys())
        norm_query = "&".join(f"{k}=*" for k in keys)
        return f"{parsed.scheme}://{parsed.netloc.lower()}{norm_path}?{norm_query}"
    return f"{parsed.scheme}://{parsed.netloc.lower()}{norm_path}"


async def crawl_same_origin(
    base_url: str,
    *,
    max_pages: int = 100,
    concurrency: int = 10,
    headers: dict[str, str] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> list[dict[str, Any]]:
    """Bounded concurrent same-origin BFS crawl with URL-pattern deduplication."""
    origin_netloc = urlparse(base_url).netloc.lower()
    frontier: list[str] = [base_url]
    seen_patterns: set[str] = {_normalize_url_pattern(base_url)}
    pages: list[dict[str, Any]] = []
    sem = asyncio.Semaphore(max(1, concurrency))

    owns = http_client is None
    client = http_client or httpx.AsyncClient(timeout=10.0, follow_redirects=False)
    try:
        while frontier and len(pages) < max_pages:
            remaining = max_pages - len(pages)
            batch = frontier[:remaining]
            frontier = frontier[remaining:]

            async def _fetch(url: str) -> tuple[str, httpx.Response | None]:
                async with sem:
                    try:
                        return url, await client.get(url, headers=headers)
                    except Exception as exc:  # noqa: BLE001
                        logger.debug("Crawl failed for %s: %s", url, exc)
                        return url, None

            responses = await asyncio.gather(*(_fetch(u) for u in batch))
            for current, resp in responses:
                if resp is None:
                    continue
                body_lower = resp.text.lower()
                pages.append(
                    {
                        "url": current,
                        "status_code": resp.status_code,
                        "headers": {k.lower(): v for k, v in resp.headers.items()},
                        "has_form": "<form" in body_lower,
                        "has_password_input": 'type="password"' in body_lower or "type='password'" in body_lower,
                        "missing_csrf_hint": _post_form_without_csrf_token(resp.text),
                        # GET forms become query-param endpoints the NoSQL probe can fuzz.
                        "get_form_urls": _get_form_endpoints(current, resp.text),
                    }
                )
                if "text/html" in resp.headers.get("content-type", "").lower():
                    for raw_link in _HREF_RE.findall(resp.text):
                        cleaned_link = html.unescape(raw_link).strip()
                        if cleaned_link.startswith(("mailto:", "javascript:", "data:")):
                            continue
                        nxt = urljoin(current, cleaned_link).split("#")[0]
                        parsed = urlparse(nxt)
                        if (
                            parsed.scheme in {"http", "https"}
                            and parsed.netloc.lower() == origin_netloc and is_safe_to_open(f"{parsed.path}?{parsed.query}")
                            and not any(nxt.lower().endswith(ext) for ext in (".css", ".js", ".png", ".jpg", ".gif", ".ico", ".svg"))
                        ):
                            pat = _normalize_url_pattern(nxt)
                            if pat not in seen_patterns:
                                seen_patterns.add(pat)
                                frontier.append(nxt)
    finally:
        if owns:
            await client.aclose()
    return pages


async def discover_endpoints(
    base_url: str,
    *,
    allow_private: bool = False,
    headers: dict[str, str] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Probe common GraphQL/OpenAPI paths and fingerprint target tech stack."""
    verified = validate_target_url(base_url, allow_private=allow_private)
    graphql_urls: list[str] = []
    openapi_urls: list[str] = []
    tech_stack: set[str] = {"web", "api"}
    root_headers: dict[str, str] = {}

    owns = http_client is None
    client = http_client or httpx.AsyncClient(timeout=10.0, follow_redirects=True)
    try:
        try:
            root_resp = await client.get(verified, headers=headers)
            root_headers = {k.lower(): v for k, v in root_resp.headers.items()}
            tech_stack = detect_tech_stack(headers=root_headers, body=root_resp.text[:3000])
        except Exception as exc:  # noqa: BLE001
            logger.debug("Root probe failed for %s: %s", verified, exc)

        for path in _GRAPHQL_CANDIDATES:
            candidate = urljoin(verified.rstrip("/") + "/", path.lstrip("/"))
            try:
                r = await client.post(candidate, json={"query": "{ __typename }"}, headers=headers)
                if r.status_code == 200 and _is_graphql_response(r):
                    graphql_urls.append(candidate)
            except Exception as exc:  # noqa: BLE001
                logger.debug("GraphQL probe failed for %s: %s", candidate, exc)

        for path in _OPENAPI_CANDIDATES:
            candidate = urljoin(verified.rstrip("/") + "/", path.lstrip("/"))
            try:
                r = await client.get(candidate, headers=headers)
                if r.status_code == 200 and is_openapi_document(r.text):
                    openapi_urls.append(candidate)
            except Exception as exc:  # noqa: BLE001
                logger.debug("OpenAPI probe failed for %s: %s", candidate, exc)
    finally:
        if owns:
            await client.aclose()

    return {
        "base_url": verified,
        "graphql_urls": graphql_urls,
        "openapi_urls": openapi_urls,
        "tech_stack": sorted(tech_stack),
        "root_headers": root_headers,
    }


def _is_graphql_response(resp: httpx.Response) -> bool:
    """A GraphQL reply is a JSON object with ``data`` or ``errors``.

    Substring checks matched SPA catch-all pages (any HTML mentioning
    "data"), inventing GraphQL endpoints that then produced false IDORs.
    """
    try:
        body = resp.json()
    except ValueError:
        return False
    return isinstance(body, dict) and ("data" in body or "errors" in body)


def _check_security_headers(url: str, headers: dict[str, str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not headers:
        return findings
    required = {
        "content-security-policy": ("Missing Content-Security-Policy Header", "A05", "CWE-693"),
        "strict-transport-security": ("Missing Strict-Transport-Security Header", "A02", "CWE-319"),
        "x-frame-options": ("Missing X-Frame-Options Header", "A05", "CWE-1021"),
    }
    for hdr, (title, owasp, cwe) in required.items():
        if hdr not in headers:
            findings.append(
                {
                    "title": title,
                    "severity": "low",
                    "category": "security-headers",
                    "owasp_category": owasp,
                    "cwe": cwe,
                    "description": f"{url} is missing the {hdr} response header.",
                    "file_path": url,
                    "line_start": 1,
                    "line_end": 1,
                    "detected_by": "HeaderProbe",
                }
            )
    if headers.get("access-control-allow-origin") == "*" and headers.get("access-control-allow-credentials") == "true":
        findings.append(
            {
                "title": "Overly Permissive CORS with Credentials",
                "severity": "high",
                "category": "cors-misconfiguration",
                "owasp_category": "A01",
                "cwe": "CWE-942",
                "description": f"{url} returns Access-Control-Allow-Origin: * with Allow-Credentials: true.",
                "file_path": url,
                "line_start": 1,
                "line_end": 1,
                "detected_by": "HeaderProbe",
            }
        )
    return findings


def _build_auth_headers(auth_config: dict[str, Any] | None) -> dict[str, str]:
    if not auth_config:
        return {}
    headers: dict[str, str] = {}
    if auth_config.get("bearer_token"):
        headers["Authorization"] = f"Bearer {auth_config['bearer_token']}"
    if auth_config.get("cookie"):
        headers["Cookie"] = str(auth_config["cookie"])
    if isinstance(auth_config.get("headers"), dict):
        headers.update({str(k): str(v) for k, v in auth_config["headers"].items()})
    return headers


async def _check_cors_reflection(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    http_client: httpx.AsyncClient | None = None,
) -> list[dict[str, Any]]:
    """Probe for arbitrary Origin reflection with credentials + SameSite=None."""
    evil_origin = "https://evil-cors-check.example"
    req_headers = {**(headers or {}), "Origin": evil_origin}
    owns = http_client is None
    client = http_client or httpx.AsyncClient(timeout=10.0, follow_redirects=False)
    try:
        resp = await client.get(url, headers=req_headers)
    except Exception as exc:  # noqa: BLE001
        logger.debug("CORS reflection probe failed for %s: %s", url, exc)
        return []
    finally:
        if owns:
            await client.aclose()

    rh = {k.lower(): v for k, v in resp.headers.items()}
    acao = rh.get("access-control-allow-origin", "")
    acac = rh.get("access-control-allow-credentials", "").lower()
    if acao == evil_origin and acac == "true":
        samesite_note = " with SameSite=None cookie" if "samesite=none" in rh.get("set-cookie", "").lower() else ""
        return [
            {
                "title": f"Credentialed CORS Arbitrary Origin Reflection{samesite_note}",
                "severity": "high",
                "category": "cors-reflection",
                "owasp_category": "A01",
                "cwe": "CWE-942",
                "description": f"{url} reflects arbitrary Origin {evil_origin} with Access-Control-Allow-Credentials: true.",
                "file_path": url,
                "line_start": 1,
                "line_end": 1,
                "detected_by": "HeaderProbe",
            }
        ]
    return []


async def _harvest_templates(
    target_url: str, headers: dict[str, str], http_client: httpx.AsyncClient | None
) -> list[str]:
    from engines.specialized.endpoint_harvest import harvest_api_templates

    owns = http_client is None
    client = http_client or httpx.AsyncClient(timeout=15.0, follow_redirects=True)
    try:
        return await harvest_api_templates(target_url, client=client, headers=headers or None)
    finally:
        if owns:
            await client.aclose()


def _seed_urls(target_url: str, templates: list[str]) -> list[str]:
    """Concrete URLs (``{id}`` -> 1) for ZAP to request and then attack."""
    base = target_url.rstrip("/")
    return [f"{base}{t.replace('{id}', '1')}" for t in templates]


async def run_dast_scan(
    db: Any,
    *,
    scan_id: str,
    repo_id: str,
    target_url: str,
    scan_type: str = "dast",
    profile: str = "safe",
    templates: list[str] | None = None,
    openapi_url: str | None = None,
    auth_config: dict[str, Any] | None = None,
    secondary_auth_config: dict[str, Any] | None = None,
    probe_paths: list[str] | None = None,
    max_crawl_pages: int = 100,
    enable_zap: bool = False,
    enable_schemathesis: bool = False,
    enable_nuclei: bool = False,
    enable_dom_xss: bool = False,
    enable_nosql: bool = False,
    enable_jwt_tampering: bool = False,
    enable_write_access: bool = False,
    enable_access_suite: bool = False,
    repo_path: str | None = None,
    admin_auth_config: dict[str, Any] | None = None,
    zap_scanner: Any = None,
    schemathesis_scanner: Any = None,
    allow_private: bool = False,
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Execute endpoint discovery + authenticated probes + optional ZAP/Schemathesis."""
    await db.scans.update_one({"id": scan_id}, {"$set": {"status": "running"}})
    scanner_runs: list[dict[str, Any]] = []
    raw_findings: list[dict[str, Any]] = []
    auth_headers = _build_auth_headers(auth_config)
    # Task 2.6: every in-process probe request goes through one guarded client
    # (allowlist, DNS pinning, rate limit, X-FortKnoxx-Scan marker). External
    # tools (ZAP, Schemathesis, Nuclei) run as separate processes and are not covered.
    owns_client = http_client is None
    request_ledger = await new_request_ledger(db, repo_id)  # task 2.3
    if owns_client:
        http_client = scan_http_client(scan_id, target_url, allow_private=allow_private, ledger=request_ledger)

    try:
        nuclei_templates = (
            validate_nuclei_templates(templates)
            if scan_type == "recon_nuclei" or enable_nuclei
            else None
        )

        discovery = await discover_endpoints(
            target_url,
            allow_private=allow_private,
            headers=auth_headers or None,
            http_client=http_client,
        )
        crawled_pages = await crawl_same_origin(
            target_url,
            max_pages=max_crawl_pages,
            headers=auth_headers or None,
            http_client=http_client,
        )
        scanner_runs.append(
            {
                "name": "EndpointDiscovery",
                "status": "completed",
                "duration_ms": 0,
                "findings_count": 0,
            }
        )

        hdr_findings = _check_security_headers(target_url, discovery["root_headers"])
        for page in crawled_pages:
            if page.get("missing_csrf_hint"):
                hdr_findings.append(
                    {
                        "title": "HTML Form Missing Visible CSRF Token",
                        "severity": "medium",
                        "category": "csrf-missing-token",
                        "owasp_category": "A01",
                        "cwe": "CWE-352",
                        "wstg_id": "WSTG-SESS-05",
                        "description": f"Form on {page['url']} has no visible CSRF token field.",
                        "file_path": page["url"],
                        "line_start": 1,
                        "line_end": 1,
                        "detected_by": "PageCrawler",
                    }
                )
            if page.get("has_password_input") and page["url"].startswith("http://"):
                hdr_findings.append(
                    {
                        "title": "Password Form Served Over Cleartext HTTP",
                        "severity": "high",
                        "category": "insecure-transport",
                        "owasp_category": "A02",
                        "cwe": "CWE-319",
                        "wstg_id": "WSTG-CRYP-01",
                        "description": f"Login/password form on {page['url']} is served over HTTP.",
                        "file_path": page["url"],
                        "line_start": 1,
                        "line_end": 1,
                        "detected_by": "PageCrawler",
                    }
                )
        cors_findings = await _check_cors_reflection(
            target_url,
            headers=auth_headers or None,
            http_client=http_client,
        )
        hdr_findings.extend(cors_findings)
        raw_findings.extend(hdr_findings)
        scanner_runs.append(
            {
                "name": "HeaderProbe",
                "status": "completed",
                "duration_ms": 0,
                "findings_count": len(hdr_findings),
            }
        )

        all_probe_paths = list(probe_paths or [])
        if discovery["graphql_urls"] and not all_probe_paths:
            all_probe_paths.append("/graphql")
        harvested = await _harvest_templates(target_url, auth_headers, http_client)
        request_ledger.add_templates(harvested)
        if (all_probe_paths or harvested) and (auth_config or secondary_auth_config):
            prober = MultiRoleProber(allow_private=allow_private)
            mr_findings = await tagged("authz_read", prober.probe(
                target_url,
                paths=all_probe_paths,
                templates=harvested,
                primary_auth=auth_config,
                secondary_auth=secondary_auth_config,
                http_client=http_client,
            ))
            # Task 2.2: candidates are re-decided by the proof protocol.
            mr_findings = await tagged("authz_read", confirm_probe_findings(mr_findings, http_client, auth_config, secondary_auth_config))
            raw_findings.extend(mr_findings)
            scanner_runs.append(
                {
                    "name": "MultiRoleProber",
                    "status": "completed",
                    "duration_ms": 0,
                    "findings_count": len(mr_findings),
                }
            )

        # Concrete GET URLs (harvested {id} -> 1) for param-injection probes.
        get_urls = [t.replace("{id}", "1") for t in harvested]
        # Parameterised GET forms discovered during the crawl (search/filter sinks).
        form_urls: list[str] = []
        for page in crawled_pages:
            form_urls.extend(page.get("get_form_urls") or [])
        form_urls = list(dict.fromkeys(form_urls))

        if enable_nosql:
            from engines.specialized.nosql_probe import NoSqlProbe

            login_paths = ["/rest/user/login", "/login", "/api/login"]
            nosql_findings = await tagged("injection_nosql", NoSqlProbe(allow_private=allow_private).probe(
                target_url,
                get_endpoints=form_urls + get_urls + list(probe_paths or []),
                login_paths=login_paths,
                headers=auth_headers or None,
                http_client=http_client,
            ))
            raw_findings.extend(nosql_findings)
            scanner_runs.append({"name": "NoSqlProbe", "status": "completed",
                                 "duration_ms": 0, "findings_count": len(nosql_findings)})

        if enable_jwt_tampering and auth_config:
            from engines.specialized.jwt_probe import JwtProbe

            jwt_findings = await tagged("auth_bypass", JwtProbe(allow_private=allow_private).probe(
                target_url,
                protected_paths=await protected_candidates(db, repo_id, get_urls + list(probe_paths or [])),
                primary_auth=auth_config,
                http_client=http_client,
            ))
            from engines.api_testing.checks.auth_bypass import relabel_jwt_findings
            relabel_jwt_findings(jwt_findings)  # task 3.5: stable FK-AB ids
            raw_findings.extend(jwt_findings)
            scanner_runs.append({"name": "JwtProbe", "status": "completed",
                                 "duration_ms": 0, "findings_count": len(jwt_findings)})

        if enable_write_access and auth_config and secondary_auth_config:
            from engines.specialized.write_access_probe import WriteAccessProbe, collections_from_templates

            collections = collections_from_templates(harvested)
            wa_findings = await tagged("authz_write", WriteAccessProbe(allow_private=allow_private).probe(
                target_url,
                collections=collections,
                primary_auth=auth_config,
                secondary_auth=secondary_auth_config,
                http_client=http_client,
            ))
            wa_findings = await tagged("authz_write", confirm_probe_findings(
                wa_findings, http_client, auth_config, secondary_auth_config))
            raw_findings.extend(wa_findings)
            scanner_runs.append({"name": "WriteAccessProbe", "status": "completed",
                                 "duration_ms": 0, "findings_count": len(wa_findings)})

        if enable_access_suite and auth_config and secondary_auth_config:
            from engines.api_testing.scan_access import run_access_suite

            environment = str((await db.repositories.find_one({"id": repo_id}, {"_id": 0}) or {})
                              .get("target_environment") or "").lower()
            access = await run_access_suite(
                db, repo_id=repo_id, repo_path=repo_path, scan_id=scan_id, base_url=target_url,
                http_client=http_client, primary_auth=auth_config, secondary_auth=secondary_auth_config,
                admin_auth=admin_auth_config, is_production=environment == "production")
            raw_findings.extend(access["findings"])
            scanner_runs.append({"name": "AccessSuite", "status": "completed", "duration_ms": 0,
                                 "findings_count": len(access["findings"])})

        if discovery["graphql_urls"]:
            gql = GraphQLScanner(allow_private=allow_private)
            gql_total: list[dict[str, Any]] = []
            for gql_url in discovery["graphql_urls"]:
                gql_total.extend(await tagged("graphql", gql.scan(gql_url, headers=auth_headers or None, http_client=http_client)))
            if auth_config and experimental_enabled("graphql_checks"):  # ADR-014: opt-in
                gql_total.extend(await run_graphql_suite(db, repo_id, discovery["graphql_urls"], http_client, auth_config, secondary_auth_config))
            raw_findings.extend(gql_total)
            scanner_runs.append(
                {
                    "name": "GraphQLScanner",
                    "status": "completed",
                    "duration_ms": 0,
                    "findings_count": len(gql_total),
                }
            )

        if enable_zap or zap_scanner is not None:
            from scanners.zap_dast_scanner import ZAPDastScanner

            zap = zap_scanner or ZAPDastScanner()
            spec = openapi_url or (discovery["openapi_urls"][0] if discovery["openapi_urls"] else None)
            zap_mode, is_prod = "baseline" if profile in {"passive", "safe"} else "full", await is_production(db, repo_id)
            # The repository's own description when the application serves none: ZAP requests every operation in it.
            spec = spec or (spec_file(repo_path) if zap_mode == "full" and not is_prod else None)
            zap_findings = await zap.scan_target(
                target_url,
                scan_type=zap_mode,
                api_spec_path=spec,
                auth_config=auth_config,
                seed_urls=_seed_urls(target_url, harvested),
                seed_requests=request_seeds(target_url, repo_path, writes=zap_mode == "full" and not is_prod),
                enable_dom_xss=enable_dom_xss,
                enable_beta_rules=enable_dom_xss or enable_nosql,
            )
            raw_findings.extend(zap_findings)
            scanner_runs.append({"name": "ZAP", **run_status(zap), "duration_ms": 0, "findings_count": len(zap_findings)})

        spec_target = openapi_url or (discovery["openapi_urls"][0] if discovery["openapi_urls"] else None)
        if (enable_schemathesis or schemathesis_scanner is not None) and spec_target:
            from scanners.schemathesis_scanner import SchemathesisScanner

            st = schemathesis_scanner or SchemathesisScanner()
            st_run = await st.scan_identities(
                repo_path=".",
                identities=schemathesis_identities(auth_config, secondary_auth_config),
                base_url=target_url,
                spec_path=spec_target,
            )
            raw_findings.extend(st_run["findings"])
            scanner_runs.append(
                {
                    "name": "Schemathesis",
                    "status": "completed",
                    "duration_ms": 0,
                    "findings_count": len(st_run["findings"]),
                    "executability": st_run["executability"],
                }
            )

        if nuclei_templates is not None:
            from scanners import nuclei_scanner

            nuclei_findings = await nuclei_scanner.scan_url(target_url, nuclei_templates)
            raw_findings.extend(nuclei_findings)
            scanner_runs.append(
                {"name": "Nuclei", "status": "completed", "duration_ms": 0, "findings_count": len(nuclei_findings)}
            )

        gated = apply_validation_gate(raw_findings)
        if evidence_gate_enabled():
            apply_evidence_gate(gated)  # tags info-only alerts as needs_review in place
        stamped: list[dict[str, Any]] = [
            {
                **f,
                "id": f.get("id") or str(uuid.uuid4()),
                "repo_id": repo_id,
                "scan_id": scan_id,
                "created_at": datetime.now(UTC),
            }
            for f in gated
        ]
        if stamped:
            await db.vulnerabilities.insert_many(stamped)

        ledger = build_coverage_ledger(
            scan_id=scan_id,
            repo_id=repo_id,
            tier=profile,
            scanner_runs=scanner_runs,
            findings=stamped,
        )
        ledger["route_coverage"] = await record_route_coverage(db, repo_id, scan_id, request_ledger, harvested, ledger)
        attack_chains = correlate_attack_chains(stamped, discovered_endpoints=discovery)
        final_status = "completed" if ledger["scan_completeness"] == "COMPLETE" else "partial"
        await db.scans.update_one(
            {"id": scan_id},
            {
                "$set": {
                    "status": final_status,
                    "vulnerabilities_count": sum(1 for f in stamped if f.get("triage_tier") != "needs_review"),
                    "review_count": sum(1 for f in stamped if f.get("triage_tier") == "needs_review"),
                    "coverage_ledger": ledger,
                    "attack_chains": attack_chains,
                    "discovered_endpoints": {
                        "graphql_urls": discovery["graphql_urls"],
                        "openapi_urls": discovery["openapi_urls"],
                        "tech_stack": discovery["tech_stack"],
                        "crawled_pages_count": len(crawled_pages),
                        "crawled_urls": [p["url"] for p in crawled_pages],
                    },
                    "completed_at": datetime.now(UTC).isoformat(),
                }
            },
        )
        _ev = {"scan_id": scan_id, "repo_id": repo_id, "status": final_status, "findings": len(stamped)}
        await dispatch_webhook_event(db, "scan.completed", _ev)
        return {
            "scan_id": scan_id,
            "status": final_status,
            "findings_count": len(stamped),
            "coverage_ledger": ledger,
            "attack_chains": attack_chains,
        }
    except Exception as exc:  # noqa: BLE001
        logger.exception("DAST orchestrator failed for scan %s", scan_id)
        await db.scans.update_one(
            {"id": scan_id},
            {"$set": {"status": "failed", "error": str(exc), "completed_at": datetime.now(UTC).isoformat()}},
        )
        return {"scan_id": scan_id, "status": "failed", "error": str(exc)}
    finally:
        if owns_client:
            await http_client.aclose()
