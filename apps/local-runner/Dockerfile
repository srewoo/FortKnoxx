FROM python:3.11-slim

RUN useradd --create-home --uid 10001 runner
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir .

USER 10001
ENTRYPOINT ["python", "-c", "import fortknoxx_runner.agent; print('fortknoxx-local-runner ready')"]
