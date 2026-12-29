.PHONY: up down logs build rebuild ps shell-backend shell-frontend benchmark benchmark-fetch benchmark-go benchmark-floors benchmark-test clean broker-token browser-image browser-test

up:
	docker compose up -d --remove-orphans

down:
	docker compose down

logs:
	docker compose logs -f --tail=200

build:
	docker compose build

rebuild:
	docker compose build --no-cache

ps:
	docker compose ps

shell-backend:
	docker compose exec backend /bin/bash

shell-frontend:
	docker compose exec frontend /bin/sh

# SAST benchmark harness (benchmarks/README.md). Fails if any engine could not run.
# Override with: make benchmark DATASETS=owasp_benchmark SCANNERS=semgrep
DATASETS  ?= owasp_benchmark,juliet_java,security_eval
SCANNERS  ?= fortknoxx,semgrep,bandit
# The harness runs from the repository root (that is where its package is) and
# needs the backend's dependencies, so the backend venv is preferred.
BENCH_PYTHON ?= $(if $(wildcard backend/venv/bin/python),backend/venv/bin/python,python3)
BENCH_ARGS ?=

benchmark-fetch:
	./benchmarks/datasets/fetch.sh

benchmark: benchmark-fetch
	$(BENCH_PYTHON) -m benchmarks.harness.runner \
	    --datasets="$(DATASETS)" --scanners="$(SCANNERS)" $(BENCH_ARGS)

# The quick suite: needs no download.
benchmark-go:
	$(BENCH_PYTHON) -m benchmarks.harness.runner --datasets=go_suite \
	    --scanners=fortknoxx,semgrep,gosec --no-latest $(BENCH_ARGS)

# Compare result files with benchmarks/floors.yaml: make benchmark-floors RESULTS="path/*.json"
benchmark-floors:
	$(BENCH_PYTHON) -m benchmarks.harness.floors $(RESULTS)

benchmark-test:
	$(BENCH_PYTHON) -m pytest -q -p no:cacheprovider benchmarks/harness backend/tests/accuracy

clean:
	docker compose down -v

# Builds the browser-login runner (ADR-025) and prints the ID the broker pins it by.
browser-image:
	docker build -t fkx-browser-runner:dev apps/browser-runner
	@echo "BROKER_BROWSER_IMAGE=$$(docker image inspect --format '{{.Id}}' fkx-browser-runner:dev)"

# The runner's tests in its own image: Chromium keeps its sandbox only under the broker's seccomp profile.
browser-test:
	docker run --rm --init --shm-size=1g --user 1000:1000 \
		--security-opt seccomp=apps/scanner-broker/seccomp/chromium.json \
		-v "$(CURDIR)/apps/browser-runner:/w:ro" --entrypoint sh fkx-browser-runner:dev -c \
		'pip -q install --target /tmp/t pytest && cd /tmp && PYTHONPATH=/w/src:/tmp/t python -m pytest -q -p no:cacheprovider /w/tests'

# Prints a fresh scanner-broker token and its sha256 for .env. The backend
# keeps the token; the broker only ever sees the hash.
broker-token:
	@python3 -c "import secrets,hashlib;t=secrets.token_urlsafe(32);print('FORTKNOXX_SCANNER_BROKER_TOKEN='+t);print('FORTKNOXX_SCANNER_BROKER_TOKEN_HASH='+hashlib.sha256(t.encode()).hexdigest())"
