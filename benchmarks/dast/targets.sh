#!/usr/bin/env bash
# Start / stop the deliberately vulnerable benchmark apps.
#
# They run on the private Docker network "fkx-bench" with NO published ports:
# nothing on this machine or its network can reach them except containers
# attached to that network (the scanner container, see run.sh).
#
#   ./targets.sh up juice_shop|nodegoat|vampi|crapi
#   ./targets.sh down <app> | down all
set -euo pipefail
cd "$(dirname "$0")"
NET=fkx-bench
CRAPI_DIR=../datasets/crapi/deploy/docker

net() { docker network create "$NET" >/dev/null 2>&1 || docker network inspect "$NET" >/dev/null; }
crapi() { docker compose -p fkx-crapi -f "$CRAPI_DIR/docker-compose.yml" -f crapi.override.yml "$@"; }

up() {
    net
    case "$1" in
        mongo) docker run -d --rm --name fkx-bench-mongo --network "$NET" mongo:7 >/dev/null ;;
        broker)  # runs ZAP and the browser for `run.sh --zap|--browser`; the only container here that gets the Docker socket
            docker image inspect fortknoxx-broker:dev >/dev/null 2>&1 \
                || docker build -q -t fortknoxx-broker:dev ../../apps/scanner-broker
            docker run --rm -v fkx-bench-work:/w alpine:3.20 chown 1000:1000 /w
            token="$(openssl rand -hex 24)"  # throwaway: kept only as a label on this container
            sock_gid="$(docker run --rm -v /var/run/docker.sock:/s alpine:3.20 stat -c %g /s)"
            # On its own network: the apps under test are exploitable by design and must not reach it.
            docker network create fkx-bench-ctl >/dev/null 2>&1 || docker network inspect fkx-bench-ctl >/dev/null
            docker run -d --rm --name fkx-bench-broker --network fkx-bench-ctl --label "fkx.token=$token" \
                --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --tmpfs /tmp \
                --group-add 1000 --group-add "$sock_gid" \
                -e BROKER_TOKEN_HASHES="$(printf %s "$token" | shasum -a 256 | cut -d' ' -f1)" \
                -e BROKER_SCAN_WORK_ROOT=/scan_work -e BROKER_SCAN_WORK_VOLUME=fkx-bench-work \
                -e BROKER_ZAP_NETWORK="$NET" -e BROKER_BROWSER_NETWORK="$NET" \
                -e BROKER_BROWSER_IMAGE="$(docker image inspect -f '{{.Id}}' fkx-browser-runner:dev 2>/dev/null || true)" \
                -v /var/run/docker.sock:/var/run/docker.sock -v fkx-bench-work:/scan_work:ro \
                fortknoxx-broker:dev >/dev/null ;;
        juice_shop) docker run -d --rm --name fkx-juice --network "$NET" bkimminich/juice-shop:v19.1.1 >/dev/null ;;
        vampi) docker run -d --rm --name fkx-vampi --network "$NET" -e vulnerable=1 -e tokentimetolive=36000 erev0s/vampi:latest >/dev/null ;;
        nodegoat)
            docker image inspect fkx-nodegoat >/dev/null 2>&1 || docker build -q -t fkx-nodegoat ../datasets/nodegoat
            docker run -d --rm --name fkx-nodegoat-db --network "$NET" mongo:4.4 >/dev/null
            docker run -d --rm --name fkx-nodegoat --network "$NET" \
                -e MONGODB_URI=mongodb://fkx-nodegoat-db:27017/nodegoat fkx-nodegoat \
                sh -c "until nc -z -w 2 fkx-nodegoat-db 27017; do sleep 1; done; node artifacts/db-reset.js; npm start" >/dev/null ;;
        crapi) crapi up -d crapi-web mailhog ;;
        *) echo "unknown app: $1" >&2; exit 1 ;;
    esac
}

down() {
    case "$1" in
        mongo) docker rm -f fkx-bench-mongo ;;
        broker) docker rm -f fkx-bench-broker; docker volume rm fkx-bench-work; docker network rm fkx-bench-ctl ;;
        juice_shop) docker rm -f fkx-juice ;;
        vampi) docker rm -f fkx-vampi ;;
        nodegoat) docker rm -f fkx-nodegoat fkx-nodegoat-db ;;
        crapi) crapi down -v ;;
        all) for a in juice_shop vampi nodegoat crapi broker mongo; do down "$a" || true; done; docker network rm "$NET" ;;
    esac >/dev/null 2>&1 || true
}

case "${1:-}" in
    up) up "$2" ;;
    down) down "$2" ;;
    *) sed -n '2,11p' "$0"; exit 1 ;;
esac
