#!/usr/bin/env bash
# Scan running benchmark app(s) from a container on the private network:
#   ./run.sh <out-dir> <app> [--zap [--active]] [--browser] [--injection]
# --zap adds ZAP through the scanner broker (started on demand); --active lets it attack, not only watch.
# --browser adds the browser crawl and the script proof (ADR-025); run `make browser-image` first.
# --injection adds the injection proofs (ADR-026); classes that need a callback report that they did not run.
# --agent runs the agent-driven scan instead (ADR-018); export ANTHROPIC_API_KEY or OPENAI_API_KEY first.
#   It spends real money (cap: --max-cost, default 2 USD). See run_live.py --help for its other options.
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT="$1"; APP="$2"; mkdir -p "$OUT"; shift
docker inspect fkx-bench-mongo >/dev/null 2>&1 || benchmarks/dast/targets.sh up mongo
IMAGE="${FKX_BENCH_IMAGE:-fortknoxx-backend:dev}"
ZAP=()
FEATURES="${FORTKNOXX_EXPERIMENTAL:-}"
case " $* " in *" --browser "*) FEATURES="${FEATURES:+$FEATURES,}browser_crawl,client_xss" ;; esac
case " $* " in *" --injection "*) FEATURES="${FEATURES:+$FEATURES,}injection_proofs" ;; esac
case " $* " in *" --zap "*|*" --browser "*)
    docker inspect fkx-bench-broker >/dev/null 2>&1 || benchmarks/dast/targets.sh up broker
    ZAP=(--network fkx-bench-ctl -v fkx-bench-work:/scan_work -e FORTKNOXX_SCAN_WORK_DIR=/scan_work
         -e FORTKNOXX_SCANNER_BROKER_URL=http://fkx-bench-broker:8090
         -e "FORTKNOXX_SCANNER_BROKER_TOKEN=$(docker inspect -f '{{index .Config.Labels "fkx.token"}}' fkx-bench-broker)"
         -e "FORTKNOXX_ZAP_TIMEOUT_SECONDS=${FORTKNOXX_ZAP_TIMEOUT_SECONDS:-1500}") ;;
esac
KEYS=()  # only for --agent, and only the keys that are set: passed by name, never written to a file or the log
case " $* " in *" --agent "*)
    for key in ANTHROPIC_API_KEY OPENAI_API_KEY; do [ -n "${!key:-}" ] && KEYS+=(-e "$key"); done ;;
esac
# shellcheck disable=SC2086  # FKX_BENCH_DOCKER_ARGS holds several arguments
docker run --rm --init --name "fkx-scan-$APP-$$" --network fkx-bench --health-cmd none \
    -v "$PWD/backend:/app:ro" -v "$PWD/benchmarks:/bench/benchmarks:ro" \
    -e PYTHONPATH=/app:/bench -e PYTHONDONTWRITEBYTECODE=1 -e HOME=/tmp \
    -e FORTKNOXX_STATE_DIR=/tmp -e MONGO_URL=mongodb://fkx-bench-mongo:27017 -e DB_NAME=bench \
    -e FORTKNOXX_EXPERIMENTAL="$FEATURES" \
    -e FORTKNOXX_DAST_RATE_PER_S="${FORTKNOXX_DAST_RATE_PER_S:-200}" \
    ${ZAP[@]+"${ZAP[@]}"} ${KEYS[@]+"${KEYS[@]}"} ${FKX_BENCH_DOCKER_ARGS:-} --entrypoint python "$IMAGE" -m benchmarks.dast.run_live "$@" \
    > "$OUT/$APP.json" 2> "$OUT/$APP.log"
