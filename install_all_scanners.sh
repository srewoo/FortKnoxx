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
# Versions below match .github/workflows/contract-nightly.yml. Homebrew
# installs its current version (brew can't pin); Linux downloads the pinned
# GitHub release (no curl|sh install scripts).
# ============================================================================
set -euo pipefail

SEMGREP_VERSION="1.160.0"
NJSSCAN_VERSION="1.0.2"
GITLEAKS_VERSION="8.21.2"
HADOLINT_VERSION="2.12.0"
TRIVY_VERSION="0.58.1"
GRYPE_VERSION="0.86.1"
SYFT_VERSION="1.18.1"
TRUFFLEHOG_VERSION="3.88.0"
OSV_SCANNER_VERSION="1.9.2"
GOSEC_VERSION="2.31.0"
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
# name -> Linux release URL (tar.gz holds a file of the same name, unless raw)
linux_url() {
    case "$1" in
        gitleaks) echo "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" ;;
        trivy) echo "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" ;;
        grype) echo "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz" ;;
        syft) echo "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz" ;;
        trufflehog) echo "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" ;;
        hadolint) echo "raw:https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-Linux-x86_64" ;;
        osv-scanner) echo "raw:https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64" ;;
    esac
}

install_linux_binary() {
    local name="$1" url; url="$(linux_url "$name")"
    mkdir -p "$TOOLS_BIN"
    if [[ "$url" == raw:* ]]; then
        curl -fsSL --retry 3 -o "$TOOLS_BIN/$name" "${url#raw:}" && chmod +x "$TOOLS_BIN/$name"
    else
        curl -fsSL --retry 3 "$url" | tar -xz -C "$TOOLS_BIN" "$name"
    fi
}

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
    for b in "${BINARIES[@]}"; do
        if have "$b"; then ok "$b (already on PATH)"; continue; fi
        install_linux_binary "$b" && ok "$b (pinned release)" || warn "$b" "download failed"
    done
    if [ "$MODE" != "minimal" ] && ! have shellcheck; then
        if have apt-get; then sudo apt-get install -y -qq shellcheck || warn shellcheck "apt-get failed"
        else warn shellcheck "install shellcheck with your package manager"; fi
    fi
    [ "$MODE" != "minimal" ] && echo "  · kics: use the checkmarx/kics image or a release from github.com/Checkmarx/kics"
fi

if [ "$MODE" != "minimal" ]; then
    step "Go and Node scanners"
    if have go; then
        # Built with your Go toolchain: a prebuilt gosec older than the installed
        # Go fails with "package ... without types".
        GOBIN="$TOOLS_BIN" go install "github.com/securego/gosec/v2/cmd/gosec@v${GOSEC_VERSION}" \
            && ok "gosec v${GOSEC_VERSION}" || warn gosec "go install failed"
    else
        warn gosec "Go not found (https://go.dev/dl/); gosec will be unavailable"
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
    echo "  · Install MongoDB 7: https://www.mongodb.com/docs/manual/installation/ (or: docker compose up mongo)"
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
