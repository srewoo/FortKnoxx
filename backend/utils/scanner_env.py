"""The environment external tools are started with.

Scanners parse code nobody has reviewed, and some read configuration from it:
npm, for example, replaces ``${NAME}`` in a project's ``.npmrc`` and sends the
result to the server named there. They must not be started with the server's
own secrets, so only what tools need to run is passed on.
"""

from __future__ import annotations

import os
import re

_NAMES = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LANGUAGE", "TZ", "TERM", "TMPDIR", "TMP", "TEMP",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "VIRTUAL_ENV", "PYTHONPATH", "PYTHONDONTWRITEBYTECODE", "NODE_PATH",
    "JAVA_HOME", "JAVA_TOOL_OPTIONS", "GOROOT", "GOPATH", "GOCACHE", "GOMODCACHE", "GOPROXY", "GOSUMDB", "GOFLAGS",
    "GOTOOLCHAIN", "GOPRIVATE", "GONOPROXY", "GONOSUMDB", "GEM_HOME", "GEM_PATH", "CARGO_HOME", "RUSTUP_HOME", "DOCKER_HOST", "DOCKER_CONTEXT",
    "GIT_CONFIG_GLOBAL",
})  # fmt: skip
_PREFIXES = ("LC_", "XDG_", "NPM_CONFIG_", "SEMGREP_", "TRIVY_", "GRYPE_", "SYFT_", "NUCLEI_")
_CLOUD_PREFIXES = ("AWS_", "AZURE_", "ARM_", "GOOGLE_", "GCP_", "CLOUDSDK_", "KUBE", "PROWLER_")
_SECRET = re.compile(r"TOKEN|SECRET|PASSW|CREDENTIAL|AUTH|(?:^|_)KEY", re.IGNORECASE)


def scanner_env(**extra: str) -> dict[str, str]:
    """For tools that read scanned code. ``extra`` is added as it is: only what this one tool needs."""
    allowed = {
        name: value
        for name, value in os.environ.items()
        if (name.upper() in _NAMES or name.upper().startswith(_PREFIXES)) and not _SECRET.search(name)
    }
    return {**allowed, **extra}


def cloud_env(**extra: str) -> dict[str, str]:
    """For tools that inspect a cloud account or cluster and never read scanned code."""
    credentials = {n: v for n, v in os.environ.items() if n.upper().startswith(_CLOUD_PREFIXES)}
    return {**scanner_env(), **credentials, **extra}
