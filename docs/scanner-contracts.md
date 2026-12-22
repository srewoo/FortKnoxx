# Scanner contracts and the runtime canary

FortKnoxx wraps 40+ third-party scanners. A wrapper that crashes, is given
flags the installed tool no longer accepts, or mis-parses the output used to
return `[]`, and a scan with a broken scanner looked exactly like a clean one.
Three layers now catch that.

## 1. Every scanner is tracked (`services/scan_pipeline/`)

Scanners are declared once in `catalog_static.py` / `catalog_runtime.py` and
all run through `tracking.run_scanner_with_tracking`. Each run is recorded as
`success`, `skipped` (disabled, or missing context such as a base URL, with the
reason), `failed` (crash or timeout) or unavailable (not installed). A failed
scanner makes the scan **PARTIAL**, never clean. Before 2026-12-22 about 30 of
the scanners bypassed tracking entirely.

## 2. Contract tests (`backend/tests/contract`, nightly)

`backend/scanner_contracts/cases.py` gives each scanner a small
known-vulnerable repository and a loose expectation: at least one finding in a
named file whose title or rule mentions one of a few words. The test runs the
production path (catalogue spec, tracked runner, aggregator) with the real
binary.

```bash
cd backend
FORTKNOXX_CONTRACT=1 venv/bin/python -m pytest tests/contract -q
# FORTKNOXX_CONTRACT_STRICT=1          missing tool = failure (nightly)
# FORTKNOXX_CONTRACT_ALLOW_MISSING=a,b tools exempt from strict mode
# FORTKNOXX_CONTRACT_OFFLINE=1         skip cases needing a vuln DB / registry
# FORTKNOXX_CONTRACT_OUT=<dir>         write normalised findings as JSON
```

`.github/workflows/contract-nightly.yml` runs them twice, strict both times: on
a runner with every tool installed, and inside the shipped backend image. Both
get their binaries from `backend/docker/install-scanner-binaries.sh` (pinned
versions, SHA-256 verified).

Checked 2026-12-22 inside the image, hardened as in compose: 25 scanners pass.
Not in the image: kics, kubescape, pyre, horusec. snyk needs a token.

Expectations are loose on purpose: a tool upgrade that renames a rule must
not break the build, but a wrapper that finds nothing always does. Exact
outputs are uploaded as artifacts for diffing between runs.

Scanners without a case are listed with a reason in `NO_CONTRACT_YET` and
mirrored in `engines/feature_tiers.PENDING_CONTRACT`; `tests/test_scanner_canary.py`
keeps the two in sync and fails if a default-on scanner has neither.

## 3. Runtime canary (`services/scan_pipeline/canary.py`)

After each scan, every **core** scanner that reported success is run once on
its contract fixture (cached per process for 6 hours). If it finds nothing
there, its run in this scan is re-recorded as failed (`canary: …`) and the
scan ends PARTIAL. Kill switch: `FORTKNOXX_SCANNER_CANARY=0`.

## What the first run found (2026-12-22, local toolchain)

Wrappers that always returned zero findings while reporting success:

| Scanner | Cause |
| --- | --- |
| Checkov | aggregator read severity from `check_result.result`, which is the string `"FAILED"`; every finding raised and was dropped |
| flake8 | `--format=json` without the flake8-json plugin prints the literal word `json` per violation |
| pylint | `--ignore-patterns` got globs (`*_test.py`), an invalid regex; pylint exited with a usage error |
| ShellCheck | `"fix": null` in the JSON; `.get()` on `None` raised and was logged at debug |
| ESLint 9 | flat-config default rejects `--ext` / `--ignore-path`; usage error |
| njsscan | its bundled Semgrep call crashed; the error was in `errors`, results empty |
| Horusec | output path must end in `.json`; `-O /dev/stdout` was a usage error |
| Grype | warnings printed to stdout before the JSON on some repos; parse failed |

gosec now raises instead of returning `[]` when it crashes (locally: a gosec
binary built against an older Go toolchain).

Run locally after the fixes: 26 contract cases pass with the real tools;
kics, kubescape and snyk (no token) skip; gosec fails on this machine's
toolchain mismatch, which is the contract test working as intended.
