#!/usr/bin/env sh
set -eu

LEDGER_FILE="${1:?coverage-ledger.json required}"
FINDINGS_FILE="${2:?findings.json required}"
FAIL_ON="${3:-high}"

COMPLETENESS=$(jq -r '.scan_completeness // "PARTIAL"' "$LEDGER_FILE")
if [ "$COMPLETENESS" != "COMPLETE" ]; then
  echo "FAIL: Scan completeness is $COMPLETENESS (incomplete scans cannot pass gate)" >&2
  exit 1
fi

case "$FAIL_ON" in
  critical)
    BREACHES=$(jq '[.[] | select((.severity | ascii_downcase) == "critical")] | length' "$FINDINGS_FILE")
    ;;
  high)
    BREACHES=$(jq '[.[] | select((.severity | ascii_downcase) == "critical" or (.severity | ascii_downcase) == "high")] | length' "$FINDINGS_FILE")
    ;;
  medium)
    BREACHES=$(jq '[.[] | select((.severity | ascii_downcase) != "low")] | length' "$FINDINGS_FILE")
    ;;
  *)
    echo "Unknown FAIL_ON threshold: $FAIL_ON" >&2
    exit 2
    ;;
esac

if [ "$BREACHES" -gt 0 ]; then
  echo "FAIL: $BREACHES finding(s) breach '$FAIL_ON' threshold" >&2
  exit 1
fi

echo "PASS: Scan complete and 0 findings breach '$FAIL_ON' threshold"
