# The image's publisher calls it "for testing"; the isolation that makes it safe enough
# is the broker's (read-only, no capabilities, seccomp, Chromium's own sandbox). ADR-025.
FROM mcr.microsoft.com/playwright/python:v1.66.1-noble@sha256:1d5f6a9023d01cfbde83df74ac04bd7993bdde2ca3533ae78d1d06db8a2bc9f2

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp PYTHONPATH=/opt/runner
COPY requirements.lock /opt/runner/requirements.lock
# The base image has the browsers but not the Python package.
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/runner/requirements.lock
COPY src/fkx_browser /opt/runner/fkx_browser
USER 1000:1000
WORKDIR /tmp
ENTRYPOINT ["python", "-m", "fkx_browser"]
