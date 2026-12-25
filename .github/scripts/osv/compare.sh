set -uo pipefail

if [[ ! -f "$COMPARATOR" || -L "$COMPARATOR" ]]; then
  echo "::error::The trusted OSV comparison utility is missing or invalid."
  exit 1
fi

if ! node "$COMPARATOR" "$HEAD_FINDINGS" "$BASE_FINDINGS" \
  "$NEW_FINDINGS" "$EXISTING_FINDINGS" \
  > "$RUNNER_TEMP/osv-raw/compare.log" 2>&1; then
  rm -f -- "$NEW_FINDINGS" "$EXISTING_FINDINGS"
  echo "::error::The normalized OSV findings could not be compared."
  exit 1
fi

if ! jq -e 'type == "array"' "$NEW_FINDINGS" >/dev/null 2>&1 \
   || ! jq -e 'type == "array"' "$EXISTING_FINDINGS" >/dev/null 2>&1; then
  rm -f -- "$NEW_FINDINGS" "$EXISTING_FINDINGS"
  echo "::error::The OSV comparison did not produce valid findings arrays."
  exit 1
fi

head_count=$(jq 'length' "$HEAD_FINDINGS")
new_count=$(jq 'length' "$NEW_FINDINGS")
existing_count=$(jq 'length' "$EXISTING_FINDINGS")

if [[ "$head_count" -ne $((new_count + existing_count)) ]]; then
  rm -f -- "$NEW_FINDINGS" "$EXISTING_FINDINGS"
  echo "::error::The OSV comparison did not partition all current findings."
  exit 1
fi

{
  echo "head_findings_count=$head_count"
  echo "new_findings_count=$new_count"
  echo "existing_findings_count=$existing_count"
} >> "$GITHUB_OUTPUT"
