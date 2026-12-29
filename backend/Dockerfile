# FortKnoxx backend image.
# Two-stage: builder installs deps into a venv, runtime copies the venv only.
# Keeps the final image lean and avoids shipping build toolchains.

FROM python:3.11-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements-base.txt requirements.txt constraints.txt ./
RUN pip install --upgrade pip wheel "setuptools<82" \
    && pip install "numpy<2" \
    && pip install -r requirements.txt -c constraints.txt

# Semgrep in an ISOLATED venv: its pinned OpenTelemetry/mcp/PyJWT versions
# conflict with the app's, and it only ever runs as a subprocess.
ARG SEMGREP_VERSION=1.160.0
RUN python -m venv /opt/semgrep \
    && /opt/semgrep/bin/pip install "semgrep==${SEMGREP_VERSION}"
# njsscan bundles its own Semgrep: isolated for the same reason.
ARG NJSSCAN_VERSION=1.0.2
RUN python -m venv /opt/njsscan \
    && /opt/njsscan/bin/pip install "njsscan==${NJSSCAN_VERSION}"

# Scanner binaries: pinned versions, SHA-256 verified before unpacking.
COPY docker/install-scanner-binaries.sh /tmp/
RUN /tmp/install-scanner-binaries.sh /opt/scanners


# Node for ESLint and npm audit; Go because gosec type-checks with the toolchain.
FROM node:22-slim AS node
# The parser and typescript let ESLint read TypeScript; without them such files are reported unchecked.
RUN npm install -g eslint@9 eslint-plugin-security@3 @typescript-eslint/parser@8 typescript@5 \
    && npm cache clean --force

FROM golang:1.26-bookworm AS golang
# Tells which vulnerable Go functions the scanned code really calls.
RUN go install golang.org/x/vuln/cmd/govulncheck@v1.11.0


FROM python:3.11-slim AS runtime

ENV PATH="/opt/venv/bin:/opt/scanners:/usr/local/go/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Runtime tools: git for repo cloning, bubblewrap to sandbox scanners where the
# host allows user namespaces (ADR-019). No docker CLI: container scanners
# (ZAP) run through apps/scanner-broker, which alone holds the socket.
# Pango, HarfBuzz and a font are what WeasyPrint needs for the report's PDF
# (ADR-028). Ghostscript is deliberately not installed.
RUN apt-get update && apt-get install -y --no-install-recommends \
        git curl ca-certificates bubblewrap \
        libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 fortknoxx

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /opt/semgrep /opt/semgrep
COPY --from=builder /opt/njsscan /opt/njsscan
COPY --from=builder /opt/scanners /opt/scanners
COPY --from=golang /usr/local/go /usr/local/go
COPY --from=golang /go/bin/govulncheck /opt/scanners/govulncheck
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s /opt/njsscan/bin/njsscan /opt/scanners/njsscan \
    && ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s ../lib/node_modules/eslint/bin/eslint.js /usr/local/bin/eslint
# The root filesystem is read-only in compose: vulnerability databases go to
# the state volume (kept between restarts), build caches to /tmp.
ENV TRIVY_CACHE_DIR=/var/lib/fortknoxx/cache/trivy \
    GRYPE_DB_CACHE_DIR=/var/lib/fortknoxx/cache/grype \
    GOCACHE=/tmp/go-build GOPATH=/tmp/go GOFLAGS=-mod=mod GOTOOLCHAIN=local \
    NPM_CONFIG_CACHE=/tmp/npm NPM_CONFIG_UPDATE_NOTIFIER=false
ENV FORTKNOXX_SEMGREP_BIN=/opt/semgrep/bin/semgrep \
    SEMGREP_SEND_METRICS=off

WORKDIR /app
COPY . .

# Code stays root-owned: readable, not writable, by the app user (COPY keeps
# host modes, and some checkouts have 0700 dirs). Writable state lives in
# FORTKNOXX_STATE_DIR, the scan-work volume and /tmp (see docker-compose.yml).
RUN chmod -R a+rX,go-w /app \
    && mkdir -p /var/lib/fortknoxx /scan_work \
    && chown fortknoxx:fortknoxx /var/lib/fortknoxx /scan_work \
    && chmod 0750 /var/lib/fortknoxx /scan_work
ENV FORTKNOXX_STATE_DIR=/var/lib/fortknoxx \
    FORTKNOXX_SCAN_WORK_DIR=/scan_work
USER fortknoxx

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -fsS http://localhost:8000/api/health || exit 1

CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8000"]
