"""ZAP Automation Framework YAML generator.

Why AF YAML and not the legacy ``zap-baseline.py`` / ``zap-full-scan.py``
shell wrappers:

  • One file, version-controllable per project (commit alongside code).
  • Native support for contexts (auth + scope) — the wrappers can't
    express form login or JWT injection without juggling extra args.
  • Native AJAX spider job — required for SPA crawl, missing from the
    baseline wrapper entirely.
  • Native OpenAPI job — pulls the spec by URL with one line.
  • Sessions persist between jobs in one run, so passive→spider→active
    don't re-discover the same URLs.

The plan emitted here is a single ``automation`` block with these jobs
in order:

  passiveScan-config → context-setup → openapi (optional) → spider →
  spiderAjax (optional) → activeScan → passiveScan-wait → report

Tests under ``tests/test_zap_automation.py`` lock in the YAML shape so
ZAP version bumps don't silently break it.
"""

from __future__ import annotations

import logging
from typing import Any

from .config import (
    AuthConfig,
    OpenApiConfig,
    SpiderConfig,
    ZapScanConfig,
)

logger = logging.getLogger(__name__)


# --------------------------------------------------------------------------- helpers


# Requesting these ends the injected session and silently turns the rest
# of an authenticated scan into an anonymous one.
_SESSION_KILLERS = [".*/(logout|signout|sign-out|log-out)([/?#].*)?$"]


def _context_dict(target_url: str, auth: AuthConfig | None, spider: SpiderConfig) -> dict[str, Any]:
    """Build the AF ``contexts[0]`` block — scope + auth + users."""
    ctx: dict[str, Any] = {
        "name": "fortknoxx",
        "urls": [target_url],
        "includePaths": list(spider.scope_includes) or [f"{target_url}.*"],
        "excludePaths": list(spider.scope_excludes) + _SESSION_KILLERS,
    }

    if not auth or not auth.is_set:
        return ctx

    if auth.form:
        ctx["authentication"] = {
            "method": "form",
            "parameters": {
                "loginPageUrl": auth.form.login_url,
                "loginRequestUrl": auth.form.login_url,
                "loginRequestBody": auth.form.login_request_body,
            },
            "verification": _verification_block(
                auth.form.logged_in_indicator_regex,
                auth.form.logged_out_indicator_regex,
            ),
        }
        ctx["users"] = [{
            "name": "primary",
            "credentials": {
                "username": auth.form.username,
                "password": auth.form.password,
            },
        }]
        return ctx

    # JWT / static bearer tokens are injected by a ``replacer`` job (see
    # ``_replacer_job``), not by context authentication: ZAP's stable image
    # ships no Nashorn engine, so the old header script never ran.
    if auth.oauth_client_credentials:
        cc = auth.oauth_client_credentials
        ctx["authentication"] = {
            "method": "script",
            "parameters": {
                "scriptName": "fortknoxx-oauth-cc.js",
                "scriptEngine": "Oracle Nashorn",
            },
            "verification": _verification_block(None, None),
        }
        ctx["users"] = [{
            "name": "primary",
            "credentials": {
                "tokenEndpoint": cc.token_endpoint,
                "clientId": cc.client_id,
                "clientSecret": cc.client_secret,
                "scope": cc.scope,
            },
        }]
        return ctx

    return ctx


def _verification_block(logged_in_regex: str | None, logged_out_regex: str | None) -> dict:
    block = {"method": "poll", "pollFrequency": 60, "pollUnits": "requests"}
    if logged_in_regex:
        block["loggedInRegex"] = logged_in_regex
    if logged_out_regex:
        block["loggedOutRegex"] = logged_out_regex
    return block


def _zap_user(auth: AuthConfig | None) -> str | None:
    """ZAP user name for jobs, only when the context actually defines one.

    Referencing an undefined user makes every AF job fail, which is what
    unauthenticated and JWT scans used to do.
    """
    if auth and (auth.form or auth.oauth_client_credentials):
        return "primary"
    return None


def _with_user(params: dict[str, Any], user: str | None) -> dict[str, Any]:
    if user:
        params["user"] = user
    return params


def _replacer_job(auth: AuthConfig | None) -> dict[str, Any] | None:
    if not auth or not auth.jwt:
        return None
    return {
        "type": "replacer",
        "parameters": {"deleteAllRules": True},
        "rules": [{
            "description": "fortknoxx-auth-header",
            "matchType": "req_header",
            "matchString": auth.jwt.header,
            "matchRegex": False,
            "replacementString": f"{auth.jwt.scheme} {auth.jwt.token}".strip(),
        }],
    }


def _spider_job(spider: SpiderConfig, user: str | None = None) -> dict[str, Any]:
    return {
        "type": "spider",
        "parameters": _with_user({
            "context": "fortknoxx",
            "url": "",  # use context's urls
            "maxDuration": spider.max_duration_minutes,
            "maxDepth": spider.max_depth,
            "maxChildren": spider.max_children,
            "threadCount": spider.threads,
            "userAgent": spider.user_agent,
            "requestWaitTime": spider.request_wait_ms,
        }, user),
    }


def _ajax_spider_job(spider: SpiderConfig, user: str | None = None) -> dict[str, Any]:
    return {
        "type": "spiderAjax",
        "parameters": _with_user({
            "context": "fortknoxx",
            "browserId": spider.ajax_browser,
            "maxDuration": spider.ajax_max_duration_minutes,
            "maxCrawlDepth": spider.ajax_max_crawl_depth,
            "numberOfBrowsers": 1,
            "runOnlyIfModern": False,
        }, user),
    }


def _openapi_job(
    openapi: OpenApiConfig, resolved_spec_url: str | None, user: str | None = None
) -> dict[str, Any] | None:
    if openapi.spec_path:
        return {
            "type": "openapi",
            "parameters": _with_user({
                "apiFile": "/zap/wrk/openapi-spec",   # mounted into the container
                "context": "fortknoxx",
            }, user),
        }
    spec_url = openapi.spec_url or resolved_spec_url
    if spec_url:
        return {
            "type": "openapi",
            "parameters": _with_user({"apiUrl": spec_url, "context": "fortknoxx"}, user),
        }
    return None


# ZAP active-rule ids we explicitly turn on for high-signal classes.
_DOM_XSS_RULE = 40026
_INJECTION_BETA_RULES = (
    40026,  # Cross Site Scripting (DOM Based)
    90019,  # Server Side Code Injection
    90020,  # Remote OS Command Injection
    90035, 90036,  # Server Side Template Injection (+ blind)
    90034,  # Server Side Request Forgery
    40003,  # CRLF Injection
    40042,  # Spring4Shell
)


def _active_scan_job(
    user: str | None = None,
    max_minutes: int = 60,
    *,
    enable_dom_xss: bool = False,
    enable_beta_rules: bool = False,
) -> dict[str, Any]:
    params = _with_user({
        "context": "fortknoxx",
        "policy": "Default Policy",
        "maxRuleDurationInMins": max(1, min(5, max_minutes // 4)),
        "maxScanDurationInMins": max_minutes,
    }, user)
    job: dict[str, Any] = {"type": "activeScan", "parameters": params}
    rules: list[dict[str, Any]] = []
    if enable_beta_rules:
        # Raise the whole policy's coverage, then force the key rules on.
        params["defaultThreshold"] = "Medium"
        for rid in _INJECTION_BETA_RULES:
            rules.append({"id": rid, "strength": "High", "threshold": "Low"})
    if enable_dom_xss and not any(r["id"] == _DOM_XSS_RULE for r in rules):
        rules.append({"id": _DOM_XSS_RULE, "strength": "High", "threshold": "Low"})
    if rules:
        job["policyDefinition"] = {"rules": rules}
    return job


def active_scan_budget_minutes(config: ZapScanConfig, spa: bool) -> int:
    """Fit the active scan inside the caller's hard timeout.

    The runner kills ZAP at ``timeout_seconds``; a killed ZAP writes no
    report, so every job must finish (with ~5 min slack for start-up,
    passive wait and reporting) before that.
    """
    crawl = config.spider.max_duration_minutes
    if spa or config.spider.enable_ajax_spider:
        crawl += config.spider.ajax_max_duration_minutes
    return max(2, config.timeout_seconds // 60 - crawl - 5)


def _requestor_job(urls: list[str], user: str | None, more: list[dict] | None = None) -> dict[str, Any]:
    job: dict[str, Any] = {
        "type": "requestor",
        "requests": [{"url": u, "method": "GET"} for u in urls[:300]] + list(more or [])[:300],
    }
    if user:
        job["parameters"] = {"user": user}
    return job


def _passive_scan_config_job() -> dict[str, Any]:
    return {
        "type": "passiveScan-config",
        "parameters": {"maxAlertsPerRule": 10, "scanOnlyInScope": True},
    }


def _passive_scan_wait_job() -> dict[str, Any]:
    return {"type": "passiveScan-wait", "parameters": {"maxDuration": 5}}


def _report_job(report_dir: str, name: str = "zap-report.json") -> dict[str, Any]:
    return {
        "type": "report",
        "parameters": {
            "template": "traditional-json-plus",
            "reportDir": report_dir,
            "reportFile": name,
        },
    }


# --------------------------------------------------------------------------- public


def build_automation_plan(
    config: ZapScanConfig,
    *,
    report_dir: str = "/zap/wrk",
    resolved_openapi_url: str | None = None,
    spa_detected: bool = False,
) -> dict[str, Any]:
    """Build the in-memory AF plan dict.

    The caller serialises it to YAML — kept as a pure function so tests
    can assert on the structure without parsing YAML.
    """
    user = _zap_user(config.auth)
    jobs: list[dict] = [_passive_scan_config_job()]
    if (replacer := _replacer_job(config.auth)):
        jobs.append(replacer)

    # OpenAPI runs *before* the spider so spec-derived URLs seed the
    # context, then the spider fans out from there.
    if (job := _openapi_job(config.openapi, resolved_openapi_url, user)):
        jobs.append(job)

    if config.scan_type in ("baseline", "full", "combined"):
        jobs.append(_spider_job(config.spider, user))
        # The DOM XSS rule needs rendered DOM state, so the AJAX spider must run.
        if config.spider.enable_ajax_spider or spa_detected or config.enable_dom_xss:
            jobs.append(_ajax_spider_job(config.spider, user))

    if config.seed_urls or config.seed_requests:
        jobs.append(_requestor_job(config.seed_urls, user, config.seed_requests))

    # Baseline = passive only; full/combined/api also actively probe.
    if config.scan_type in ("full", "combined", "api"):
        jobs.append(_active_scan_job(
            user,
            active_scan_budget_minutes(config, spa_detected or config.enable_dom_xss),
            enable_dom_xss=config.enable_dom_xss,
            enable_beta_rules=config.enable_beta_rules,
        ))

    jobs.append(_passive_scan_wait_job())
    jobs.append(_report_job(report_dir))

    plan = {
        "env": {
            "contexts": [_context_dict(config.target_url, config.auth, config.spider)],
            "parameters": {
                "failOnError": False,
                "failOnWarning": False,
                "progressToStdout": True,
            },
        },
        "jobs": jobs,
    }

    if config.session_dir:
        # Persist + reuse session across runs. Halves runtime for
        # combined scans because the spider job picks up where it
        # left off.
        plan["env"]["parameters"]["session"] = "/zap/wrk/session/fortknoxx.session"

    return plan


def render_yaml(plan: dict[str, Any]) -> str:
    """Serialise the plan to YAML.

    Inlined to avoid a hard PyYAML dep in the scanner module — falls
    back to a hand-rolled emitter if PyYAML is missing. The dict shape
    we produce is small and predictable enough that the fallback is
    trustworthy.
    """
    try:
        import yaml
    except ImportError:
        return _hand_render(plan)
    return yaml.safe_dump(plan, sort_keys=False, default_flow_style=False)


def _hand_render(value: Any, indent: int = 0) -> str:
    pad = "  " * indent
    if isinstance(value, dict):
        out = []
        for k, v in value.items():
            if isinstance(v, (dict, list)):
                out.append(f"{pad}{k}:\n{_hand_render(v, indent + 1)}")
            else:
                out.append(f"{pad}{k}: {_scalar(v)}")
        return "\n".join(out)
    if isinstance(value, list):
        if not value:
            return f"{pad}[]"
        out = []
        for item in value:
            if isinstance(item, (dict, list)):
                rendered = _hand_render(item, indent + 1)
                # First key under "- " inline; rest indented.
                first_line, _, rest = rendered.partition("\n")
                out.append(f"{pad}- {first_line.lstrip()}")
                if rest:
                    out.append(rest)
            else:
                out.append(f"{pad}- {_scalar(item)}")
        return "\n".join(out)
    return f"{pad}{_scalar(value)}"


def _scalar(value: Any) -> str:
    if value is None:
        return '""'
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    s = str(value)
    if any(ch in s for ch in ":#\n") or s.strip() != s:
        return '"' + s.replace('"', '\\"') + '"'
    return s
