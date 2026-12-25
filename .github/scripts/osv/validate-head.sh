set -uo pipefail

if [[ ! "$SCANNER_EXIT_CODE" =~ ^(0|1|128)$ ]]; then
  echo "::error::OSV-Scanner returned an unexpected current-commit exit code."
  exit 1
fi

if ! count=$(jq -er \
  'if type == "array" then length else error("not an array") end' \
  "$FINDINGS_OUTPUT" 2>/dev/null) \
   || [[ ! "$count" =~ ^[0-9]+$ ]]; then
  echo "::error::Could not count normalized current OSV findings."
  exit 1
fi

if [[ "$SCANNER_EXIT_CODE" -eq 0 && "$count" -gt 0 ]] \
   || [[ "$SCANNER_EXIT_CODE" -eq 1 && "$count" -eq 0 ]] \
   || [[ "$SCANNER_EXIT_CODE" -eq 128 && "$count" -ne 0 ]]; then
  echo "::error::The current OSV exit code does not match the normalized findings count."
  exit 1
fi

echo "findings_count=$count" >> "$GITHUB_OUTPUT"
