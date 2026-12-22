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


FROM python:3.11-slim AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Runtime tools: git for repo cloning. No docker CLI: container scanners
# (ZAP) run through apps/scanner-broker, which alone holds the socket.
RUN apt-get update && apt-get install -y --no-install-recommends \
        git curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 fortknoxx

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /opt/semgrep /opt/semgrep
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
