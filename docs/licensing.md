# Licences of the tools FortKnoxx runs

This is an engineering overview, not legal advice. It matters most if you host
FortKnoxx for others, sell it, or ship its image. Have a lawyer confirm the
entries marked **check**.

| Tool | Licence | What to know |
| --- | --- | --- |
| Semgrep engine | LGPL-2.1 | Run as a separate program |
| Opengrep engine | LGPL-2.1 | **check** Run unmodified as a separate program, off by default. Shipping the image means shipping the licence text and offering the source |
| Semgrep registry rules (`p/...`) | Semgrep Rules License | **check** For internal use; not for competing or hosted products. `FORTKNOXX_SEMGREP_REGISTRY=0` scans without them |
| FortKnoxx rules (`backend/rules/fortknoxx`) | This repository | Always used |
| CodeQL CLI | GitHub CodeQL Terms | **check** Private code and CI use need a paid GitHub licence. Off by default |
| TruffleHog | AGPL-3.0 | **check** Run unmodified as a separate program; matters when you distribute the image. Can be switched off |
| Snyk CLI | Apache-2.0 program, commercial service | Needs an account and its terms |
| ZAP, Trivy, Grype, Syft, OSV-Scanner, Checkov, Gosec, Bandit, Prowler | Apache-2.0 | |
| Gitleaks, Nuclei, Schemathesis | MIT | |
| Hadolint, ShellCheck | GPL-3.0 | Run as separate programs |

**This repository has no LICENSE file.** Until its owner adds one, nobody else
has permission to use or distribute it.

## Without the registry rules

`FORTKNOXX_SEMGREP_REGISTRY=0` leaves the rules in `backend/rules/fortknoxx`
plus any in `FORTKNOXX_SEMGREP_RULES`. That finds less, above all in Java
(2026-12-23):

| Recall | With registry rules | Without |
| --- | ---: | ---: |
| SecurityEval (Python) | 0.51 | 0.46 |
| Go suite | 1.00 | 0.95 |
| OWASP Benchmark (Java) | 0.94 | 0.52 |

To repeat this:

```sh
FORTKNOXX_SEMGREP_REGISTRY=0 backend/venv/bin/python -m benchmarks.harness.runner \
  --datasets security_eval --scanners fortknoxx --no-latest
```
