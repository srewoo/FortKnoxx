#!/usr/bin/env bash
# ============================================================================
# FortKnoxx scanner installer (local development)
#
# Installs the backend's Python dependencies and the scanners that the scan
# pipeline actually runs (backend/services/scan_pipeline/catalog_*.py), then
# proves they work by running the scanner contract tests against them.
#
#   ./install_all_scanners.sh            core + supported scanners (default)
#   ./install_all_scanners.sh --minimal  backend deps + core scanners only
#   ./install_all_scanners.sh --full     also the experimental scanners
#   --skip-verify                        don't run the contract tests at the end
#
# Layout:
#   backend/venv              the app's own environment (constraints.txt applied)
#   backend/.tools/<tool>     isolated environments for Python tools whose
#                             dependencies conflict with the app (Semgrep pins
#                             OpenTelemetry/PyJWT; njsscan bundles Semgrep)
#   backend/.tools/bin        their entry points; start_servers.sh puts this
#                             first on PATH
#
# Linux binaries: backend/docker/install-scanner-binaries.sh (pinned versions,
# SHA-256 verified, shared with the backend image and CI). Homebrew installs
# its current version (brew can't pin).
# ============================================================================
set -euo pipefail

SEMGREP_VERSION="1.160.0"
NJSSCAN_VERSION="1.0.2"
GOVULNCHECK_VERSION="1.11.0"
GOSEC_VERSION="2.31.0"  # macOS builds it with the local Go; Linux uses the pinned release
ESLINT_MAJOR="9"
ESLINT_SECURITY_MAJOR="3"

MODE="default"
VERIFY=true
for arg in "$@"; do
    case "$arg" in
        --minimal) MODE="minimal" ;;
        --full) MODE="full" ;;
        --core) MODE="minimal" ;;  # old name
        --skip-verify) VERIFY=false ;;
        -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
        *) echo "Unknown option: $arg (see --help)"; exit 1 ;;
    esac
done

ROOT="$(cd "$(dirname "$0")" && pwd)"
BACKEND="$ROOT/backend"
TOOLS="$BACKEND/.tools"
TOOLS_BIN="$TOOLS/bin"
FAILED=()

case "$OSTYPE" in
    darwin*) OS="mac" ;;
    linux-gnu*) OS="linux" ;;
    *) echo "Unsupported OS: $OSTYPE"; exit 1 ;;
esac

have() { command -v "$1" >/dev/null 2>&1; }
step() { printf '\n==> %s\n' "$*"; }
warn() { printf '  ! %s\n' "$*"; FAILED+=("$1"); }
ok() { printf '  ✓ %s\n' "$*"; }

# ---------------------------------------------------------------- Python 3.10+
pick_python() {
    for candidate in python3.12 python3.11 python3.10 python3; do
        if have "$candidate" && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
            echo "$candidate"; return 0
        fi
    done
    return 1
}
PYTHON_BIN="$(pick_python)" || { echo "Python 3.10+ is required (macOS: brew install python@3.11)"; exit 1; }

step "Backend environment ($($PYTHON_BIN --version))"
if [ ! -x "$BACKEND/venv/bin/python" ] || ! "$BACKEND/venv/bin/python" -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    rm -rf "$BACKEND/venv"
    "$PYTHON_BIN" -m venv "$BACKEND/venv"
fi
VENV_PIP="$BACKEND/venv/bin/pip"
"$VENV_PIP" install --quiet --upgrade pip wheel "setuptools<82"
"$VENV_PIP" install --quiet "numpy<2"  # scipy/sklearn wheels are built against NumPy 1.x
# Earlier versions of this script pip-installed tools straight into the app's
# venv without constraints. They break it: prowler pulls Yelp detect-secrets,
# which overwrites bc-detect-secrets and makes Checkov crash on every run;
# schemathesis registers a pytest plugin that needs a newer pytest. Those tools
# now live in backend/.tools/<tool>; remove any stray copies.
LEGACY_IN_VENV=(prowler garak schemathesis kube-hunter njsscan pyre-check detect-secrets semgrep mobsf http-tools mitmproxy litellm)
STRAY=()
for pkg in "${LEGACY_IN_VENV[@]}"; do
    "$VENV_PIP" show "$pkg" >/dev/null 2>&1 && STRAY+=("$pkg")
done
if [ "${#STRAY[@]}" -gt 0 ]; then
    echo "  Removing tools that don't belong in backend/venv: ${STRAY[*]}"
    "$VENV_PIP" uninstall -y -q "${STRAY[@]}"
fi
# Strict resolver, constraints always applied, errors shown. The old fallback to
# the legacy resolver silently dropped constraints.txt.
"$VENV_PIP" install --quiet -r "$BACKEND/requirements.txt" -c "$BACKEND/constraints.txt"
# Restore files a removed package may have overwritten (detect_secrets namespace).
BCDS_VERSION="$("$VENV_PIP" show bc-detect-secrets 2>/dev/null | awk '/^Version:/{print $2}')"
if [ -n "$BCDS_VERSION" ]; then
    "$VENV_PIP" install --quiet --force-reinstall --no-deps "bc-detect-secrets==$BCDS_VERSION"
fi
ok "backend/venv (includes bandit, checkov, pylint, flake8, radon, sqlfluff, pydeps, pip-audit)"

# ------------------------------------------------- isolated Python tool venvs
tool_venv() {  # tool_venv <name> <pip spec> <entry point>...
    local name="$1" spec="$2"; shift 2
    if [ ! -x "$TOOLS/$name/bin/python" ]; then
        "$PYTHON_BIN" -m venv "$TOOLS/$name"
    fi
    if "$TOOLS/$name/bin/pip" install --quiet --upgrade "$spec"; then
        mkdir -p "$TOOLS_BIN"
        for entry in "$@"; do ln -sf "$TOOLS/$name/bin/$entry" "$TOOLS_BIN/$entry"; done
        ok "$spec (backend/.tools/$name)"
    else
        warn "$name" "pip install $spec failed"
    fi
}

step "Isolated Python tools"
tool_venv semgrep "semgrep==$SEMGREP_VERSION" semgrep pysemgrep
if [ "$MODE" != "minimal" ]; then
    tool_venv njsscan "njsscan==$NJSSCAN_VERSION" njsscan
    tool_venv pyre "pyre-check" pyre
fi
if [ "$MODE" = "full" ]; then
    tool_venv schemathesis "schemathesis" schemathesis st
    tool_venv garak "garak" garak
    tool_venv prowler "prowler" prowler
fi

# ------------------------------------------------------------- binary tools
BINARIES_CORE=(gitleaks trivy)
BINARIES_SUPPORTED=(trufflehog grype syft hadolint osv-scanner)
case "$MODE" in
    minimal) BINARIES=("${BINARIES_CORE[@]}") ;;
    *) BINARIES=("${BINARIES_CORE[@]}" "${BINARIES_SUPPORTED[@]}") ;;
esac

step "Binary scanners"
if [ "$OS" = "mac" ]; then
    have brew || { echo "Homebrew is required on macOS: https://brew.sh"; exit 1; }
    BREW_PKGS=("${BINARIES[@]}")
    [ "$MODE" != "minimal" ] && BREW_PKGS+=(shellcheck kics nuclei spotbugs)
    MISSING=(); for p in "${BREW_PKGS[@]}"; do have "$p" || MISSING+=("$p"); done
    if [ "${#MISSING[@]}" -gt 0 ]; then
        brew install "${MISSING[@]}" || warn "brew" "brew install ${MISSING[*]} failed"
    fi
    ok "Homebrew: ${BREW_PKGS[*]}"
else
    [ "$MODE" != "minimal" ] && BINARIES+=(shellcheck gosec)
    # Pinned versions and SHA-256 digests live in one script, shared with the image and CI.
    if "$BACKEND/docker/install-scanner-binaries.sh" "$TOOLS_BIN" "${BINARIES[@]}"; then
        ok "${BINARIES[*]} (pinned, checksum verified)"
    else
        warn "binaries" "download or checksum verification failed"
    fi
    [ "$MODE" != "minimal" ] && echo "  · kics: use the checkmarx/kics image or a release from github.com/Checkmarx/kics"
fi

if [ "$MODE" = "full" ]; then
    # Cross-file analysis (experimental, ADR-029): pinned for Linux and Apple silicon, about 170 MB.
    "$BACKEND/docker/install-scanner-binaries.sh" "$TOOLS_BIN" opengrep \
        && ok "opengrep (pinned, checksum verified)" || warn opengrep "not installed; cross-file analysis will fail"
fi

if [ "$MODE" != "minimal" ]; then
    step "Go and Node scanners"
    if [ "$OS" = "linux" ]; then
        :  # installed above
    elif have go; then
        # Built with your Go toolchain: a prebuilt gosec older than the installed
        # Go fails with "package ... without types".
        GOBIN="$TOOLS_BIN" go install "github.com/securego/gosec/v2/cmd/gosec@v${GOSEC_VERSION}" \
            && ok "gosec v${GOSEC_VERSION}" || warn gosec "go install failed"
    else
        warn gosec "Go not found (https://go.dev/dl/); gosec will be unavailable"
    fi
    if have go; then
        GOBIN="$TOOLS_BIN" go install "golang.org/x/vuln/cmd/govulncheck@v${GOVULNCHECK_VERSION}" \
            && ok "govulncheck v${GOVULNCHECK_VERSION}" || warn govulncheck "go install failed"
    else
        warn govulncheck "Go not found; unused vulnerable Go packages will not be filtered out"
    fi
    if have npm; then
        NPM_PKGS=("eslint@${ESLINT_MAJOR}" "eslint-plugin-security@${ESLINT_SECURITY_MAJOR}" snyk)
        [ "$MODE" = "full" ] && NPM_PKGS+=(promptfoo license-checker)
        npm install -g --silent "${NPM_PKGS[@]}" && ok "npm: ${NPM_PKGS[*]}" || warn npm "npm install -g failed"
    else
        warn npm "Node.js not found (https://nodejs.org); eslint, npm audit and snyk will be unavailable"
    fi
    if have gem; then
        have brakeman || gem install --silent brakeman || warn brakeman "gem install failed"
    fi
    if have nuclei; then nuclei -update-templates -silent || warn nuclei "template update failed"; fi
fi

if [ "$MODE" = "full" ] && [ "$OS" = "mac" ]; then
    step "Experimental: Kubernetes and cloud posture"
    brew install kube-bench kubescape || warn kube "brew install kube-bench kubescape failed"
fi

# ---------------------------------------------------------------- MongoDB
step "MongoDB"
if have mongod || (have lsof && lsof -i:27017 >/dev/null 2>&1); then
    ok "MongoDB available"
elif [ "$OS" = "mac" ]; then
    brew tap mongodb/brew && brew install mongodb-community@7.0 && ok "MongoDB 7.0" || warn mongodb "brew install failed"
else
    echo "  · Install MongoDB 7: https://www.mongodb.com/docs/manual/installation/"
fi

# ---------------------------------------------------------------- verify
if [ "$VERIFY" = true ]; then
    step "Verifying scanners against known-vulnerable fixtures (tests/contract)"
    (
        cd "$BACKEND"
        export PATH="$TOOLS_BIN:$BACKEND/venv/bin:$PATH" FORTKNOXX_CONTRACT=1
        export MONGO_URL="${MONGO_URL:-mongodb://localhost:27017}" DB_NAME="${DB_NAME:-fortknoxx}"
        { venv/bin/python -m pytest tests/contract -q -p no:cacheprovider -rs -W ignore 2>&1 || true; } \
            | grep -E "^(SKIPPED|FAILED|ERROR)|passed|failed|error" \
            || echo "  ! contract tests did not run (see: pytest tests/contract)"
    )
    echo "  (skips = tool not installed; failures = installed but not working, see output above)"
fi

step "Done"
if [ "${#FAILED[@]}" -gt 0 ]; then
    echo "  Problems: ${FAILED[*]}"
fi
echo "  Start the app:   ./start_servers.sh   (puts backend/.tools/bin first on PATH)"
