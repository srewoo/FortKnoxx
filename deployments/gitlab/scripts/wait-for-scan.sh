#!/usr/bin/env sh
set -eu

SCAN_ID="${1:?scan_id required}"
TIMEOUT_S="${2:-1800}"
ELAPSED=0
SLEEP_S=5

while [ "$ELAPSED" -lt "$TIMEOUT_S" ]; do
  STATUS=$(curl -sS --fail-with-body \
    -H "Authorization: Bearer $FORTKNOXX_TOKEN" \
    "$FORTKNOXX_URL/api/scans/detail/$SCAN_ID" | jq -r '.status')

  case "$STATUS" in
    completed|partial)
      echo "Scan $SCAN_ID finished with status: $STATUS"
      exit 0
      ;;
    failed|cancelled|timed_out)
      echo "Scan $SCAN_ID terminated with status: $STATUS" >&2
      exit 1
      ;;
  esac

  sleep "$SLEEP_S"
  ELAPSED=$((ELAPSED + SLEEP_S))
done

echo "Timed out waiting for scan $SCAN_ID after ${TIMEOUT_S}s" >&2
exit 1
