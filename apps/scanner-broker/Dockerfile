FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Docker CLI only (Debian trixie's docker.io is the daemon without the CLI);
# the daemon stays on the host behind the mounted socket.
RUN apt-get update && apt-get install -y --no-install-recommends docker-cli \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10002 broker
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY seccomp/chromium.json ./seccomp/chromium.json
RUN pip install --no-cache-dir .
USER broker

# Not published to the host: reachable only on the internal broker network.
EXPOSE 8090
HEALTHCHECK CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8090/healthz', timeout=3)"
CMD ["fortknoxx-broker"]
