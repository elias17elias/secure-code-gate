set -uo pipefail

echo "started=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$GITHUB_OUTPUT"
echo "exit_code=null" >> "$GITHUB_OUTPUT"

if [[ ! -x "$OSV_BINARY" || ! -d "$SCAN_DIR" || -L "$SCAN_DIR" ]]; then
  echo "finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$GITHUB_OUTPUT"
  echo "::error::OSV-Scanner or the comparison base source directory is unavailable."
  exit 1
fi

if (cd "$SCAN_DIR" && "$OSV_BINARY" scan source \
  --config "$RUNNER_TEMP/osv-scanner.toml" \
  -r --format json --verbosity error \
  --output-file "$RAW_REPORT" .) > "$SCAN_LOG" 2>&1; then
  scanner_exit_code=0
else
  scanner_exit_code=$?
fi

echo "finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$GITHUB_OUTPUT"
echo "exit_code=$scanner_exit_code" >> "$GITHUB_OUTPUT"

case "$scanner_exit_code" in
  0|1|128) ;;
  *)
    echo "::error::OSV-Scanner failed on the comparison base with exit code ${scanner_exit_code}; diagnostics were withheld."
    exit 1
    ;;
esac

if [[ "$scanner_exit_code" -eq 128 ]]; then
  printf '{"results":[]}\n' > "$RAW_REPORT" || exit 1
fi
