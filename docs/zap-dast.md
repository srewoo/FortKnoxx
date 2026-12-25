# ZAP DAST — Authenticated, SPA-aware, Triage-friendly

The ZAP DAST scanner now runs ZAP via the **Automation Framework** (one
YAML plan, multiple jobs) instead of the legacy shell wrappers. This
unlocks the seven gaps called out earlier:

| # | Gap | Closed by |
| --- | --- | --- |
| 1 | Authenticated scans | `AuthConfig`: form login, or static headers added to requests for the target only |
| 2 | Spider depth + scope controls | `SpiderConfig` fields are exposed on `ScannerSettings` and rendered into the AF spider job |
| 3 | AJAX spider for SPAs | Auto-detected (`<div id="root\|app\|__next">` + bundle URL); manual override via `enable_ajax_spider` |
| 4 | OpenAPI auto-discovery | `discover_openapi_spec_url()` probes `/openapi.json /swagger.json /v3/api-docs /api-docs /openapi.yaml /swagger.yaml /swagger/v1/swagger.json` |
| 5 | Session reuse | `session_dir` mounts a host directory; AF `env.parameters.session` persists state across jobs and runs |
| 6 | AF YAML | One plan, version-controllable, native context+auth+openapi+spider+activeScan job graph |
| 7 | Triage dedup with Nuclei + Schemathesis | Fingerprint normaliser now strips scheme/host, drops query strings, and collapses `\d+`, UUID, and `{id}` path segments |

## Module layout

```
backend/scanners/zap/
├── __init__.py             # public surface (config dataclasses + discovery)
├── config.py               # SpiderConfig / AuthConfig / OpenApiConfig / ZapScanConfig
├── automation.py           # build_automation_plan() + render_yaml() (PyYAML or hand-rolled)
├── openapi_discovery.py    # async parallel probe of common spec paths
├── scope.py / auth.py      # escaped scope patterns; how the login is given to ZAP
└── runtime.py / outcome.py # start and stop the container; what the run amounted to
backend/scanners/zap_dast_scanner.py   # orchestrator (Docker run + report parse)
```

## API

```python
from scanners.zap_dast_scanner import ZAPDastScanner
from scanners.zap import ZapScanConfig, SpiderConfig, AuthConfig, JwtAuthConfig, OpenApiConfig

cfg = ZapScanConfig(
    target_url="https://staging.app.example.com",
    scan_type="combined",
    spider=SpiderConfig(
        max_depth=8,
        scope_includes=["https://staging.app.example.com/api/.*"],
        scope_excludes=[".*/logout", ".*/admin/.*"],
    ),
    auth=AuthConfig(jwt=JwtAuthConfig(token=os.environ["TEST_JWT"])),
    openapi=OpenApiConfig(auto_discover=True),
    session_dir="/var/lib/fortknoxx/zap-sessions/staging",
    timeout_seconds=900,
)
findings = await ZAPDastScanner().scan_with_config(cfg)
```

The legacy `scan_target(target_url, scan_type, api_spec_path, auth_config)`
signature still works — auth dicts coerce to `AuthConfig` automatically.

## SPA detection heuristic

Cheap GET on the target root + content sniff for:

* `id="root"`, `id="app"`, or `id="__next"`
* `.js` references under `/static/`, `/_next/`, or `/assets/`

When both match, the AJAX spider job is appended to the AF plan
automatically. `SpiderConfig.enable_ajax_spider=True` forces it.

## How the test user is given to ZAP

* Bearer token, cookie, API key and custom headers become replacer rules,
  limited to the target's origin, so the login is never sent to another host.
* A form login is ZAP context authentication.
* OAuth client-credentials cannot be run by ZAP here; the result says so.

## What the result says

Each run reports `status` (`completed`, `partial`, `failed`, `not_run`),
`reason`, `warnings` and `auth_state`:

* `authenticated`: after the run, an address that refuses an anonymous GET
  answered 2xx with the user's headers.
* `unauthenticated`: no login was given, ZAP could not be given it, or the
  target refused it.
* `unverified`: nothing proved it either way (form logins always), or ZAP may
  never have sent the login: its report does not list the target's own scheme,
  host and port, a plan error names the login setup, a plan warning names the
  replacer or authentication, or it reported errors whose text was not
  recognised.

A run with a login that is not `authenticated` is `partial`. So is a run whose
plan had errors (ZAP exit code 1). Cancelling a scan stops the container.

`reason`, `warnings` and `auth_state` are stored on the scan's coverage ledger
(`GET /api/scans/detail/{scan_id}/coverage`) and shown on the scan page under
"How the checks ran".

A bad ZAP setting, a target whose host name cannot be encoded, or a queued job
with a profile that no longer exists fails the ZAP stage only; the other stages
keep their findings.

## Scope and limits

Include and exclude patterns are the escaped target origin and path, written as
they go on the wire (punycode host, percent-encoded path). Attacked
places reported per alert are capped at 5; set `FORTKNOXX_ZAP_MAX_INSTANCES`
(0 for no cap). A cut is listed in `warnings`, and the first finding lists the
attacked places with their parameter (the first 20 by name, then a count). Live-scan `profile` is `passive` or `safe` (watch only) or `active`
(attack); anything else is refused.

## Triage dedup

The triage fingerprint now treats URLs the same as file paths:

* `http://app/api/users/123`, `/api/users/9999`, and `/api/users/{id}`
  all collapse to `api/users/{id}`.
* Query strings and fragments are stripped before hashing.
* `_normalise_code` also folds `{id}`-style placeholders so
  Schemathesis-emitted snippets dedupe cleanly with ZAP/Nuclei evidence.

## Tests

```bash
cd backend && venv/bin/python -m pytest tests/test_zap.py -q
```

19 tests cover: AF YAML structure (baseline vs full vs api), AJAX
spider activation, OpenAPI job placement before active scan, scope +
spider tunable pass-through, the auth methods, YAML emitter,
triage dedup across ZAP / Nuclei / Schemathesis, OpenAPI auto-discovery
hit and miss paths.
