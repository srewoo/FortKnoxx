#!/usr/bin/env bash
# Scan running benchmark app(s) from a container on the private network:
#   ./run.sh <out-dir> <app> [--zap]
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT="$1"; APP="$2"; mkdir -p "$OUT"; shift
docker inspect fkx-bench-mongo >/dev/null 2>&1 || benchmarks/dast/targets.sh up mongo
IMAGE="${FKX_BENCH_IMAGE:-fortknoxx-backend:dev}"
docker run --rm --init --name "fkx-scan-$APP-$$" --network fkx-bench --health-cmd none \
    -v "$PWD/backend:/app:ro" -v "$PWD/benchmarks:/bench/benchmarks:ro" \
    -e PYTHONPATH=/app:/bench -e PYTHONDONTWRITEBYTECODE=1 -e HOME=/tmp \
    -e FORTKNOXX_STATE_DIR=/tmp -e MONGO_URL=mongodb://fkx-bench-mongo:27017 -e DB_NAME=bench \
    -e FORTKNOXX_DAST_RATE_PER_S="${FORTKNOXX_DAST_RATE_PER_S:-200}" \
    ${FKX_BENCH_DOCKER_ARGS:-} --entrypoint python "$IMAGE" -m benchmarks.dast.run_live "$@" \
    > "$OUT/$APP.json" 2> "$OUT/$APP.log"
