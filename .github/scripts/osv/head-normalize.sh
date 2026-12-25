set -uo pipefail

if [[ ! -f "$PROCESSOR" || -L "$PROCESSOR" ]]; then
  echo "::error::The trusted OSV report processor is missing or invalid."
  exit 1
fi

if [[ ! -s "$RAW_REPORT" ]]; then
  echo "::error::The current OSV scan completed without producing a report."
  exit 1
fi

if ! (cd "$SCAN_DIR" && node "$PROCESSOR" \
  "$RAW_REPORT" "$FINDINGS_OUTPUT") > "$PROCESSOR_LOG" 2>&1; then
  rm -f -- "$FINDINGS_OUTPUT"
  echo "::error::The current OSV report failed validation or processing."
  exit 1
fi

if ! jq -e 'type == "array"' "$FINDINGS_OUTPUT" >/dev/null 2>&1; then
  rm -f -- "$FINDINGS_OUTPUT"
  echo "::error::The trusted OSV processor did not produce a findings array."
  exit 1
fi
