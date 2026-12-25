FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --system --uid 10001 oob
USER oob

# Single replica only: storage is in-memory (see README).
# 10053 is the DNS listener (off by default): unprivileged, mapped to 53 outside.
EXPOSE 8080 10053/udp 10053/tcp
HEALTHCHECK CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"
CMD ["fortknoxx-oob"]
