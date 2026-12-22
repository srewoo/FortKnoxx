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
        juice_shop) docker rm -f fkx-juice ;;
        vampi) docker rm -f fkx-vampi ;;
        nodegoat) docker rm -f fkx-nodegoat fkx-nodegoat-db ;;
        crapi) crapi down -v ;;
        all) for a in juice_shop vampi nodegoat crapi mongo; do down "$a" || true; done; docker network rm "$NET" ;;
    esac >/dev/null 2>&1 || true
}

case "${1:-}" in
    up) up "$2" ;;
    down) down "$2" ;;
    *) sed -n '2,11p' "$0"; exit 1 ;;
esac
