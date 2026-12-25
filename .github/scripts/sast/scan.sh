set -uo pipefail

scan_started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "started=$scan_started" >> "$GITHUB_OUTPUT"
echo "exit_code=null" >> "$GITHUB_OUTPUT"

if ! "$SEMGREP_BINARY" scan --validate \
  --config "$RULES_DIR/" --strict --metrics=off \
  > "$SCAN_LOG" 2>&1; then
  echo "::error::Trusted Semgrep rule validation failed; diagnostics were withheld."
  exit 1
fi

raw_dir=$(dirname "$RAW_REPORT")
if ! mkdir -p "$raw_dir" || ! rm -f -- "$RAW_REPORT"; then
  echo "::error::Could not create the temporary Semgrep report directory."
  exit 1
fi

# Only provider-owned dependency and generated-output exclusions are used.
if ! ignore_file=$(mktemp "$CONSUMER_DIR/.gate-semgrepignore.XXXXXX"); then
  echo "::error::Could not create the trusted Semgrep ignore policy."
  exit 1
fi
ignore_filename=${ignore_file##*/}
if ! printf '%s\n' \
  'node_modules/' 'vendor/' '.venv/' \
  'build/' 'dist/' 'coverage/' 'target/' > "$ignore_file"; then
  rm -f -- "$ignore_file"
  echo "::error::Could not write the trusted Semgrep ignore policy."
  exit 1
fi

if (cd "$CONSUMER_DIR" && "$SEMGREP_BINARY" scan \
  --config "$RULES_DIR/" \
  --x-semgrepignore-filename "$ignore_filename" \
  --no-git-ignore \
  --disable-nosem \
  --no-rewrite-rule-ids \
  --strict \
  --json \
  --output "$RAW_REPORT" \
  --metrics=off \
  .) > "$SCAN_LOG" 2>&1; then
  scanner_exit_code=0
else
  scanner_exit_code=$?
fi
scanner_finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "finished=$scanner_finished" >> "$GITHUB_OUTPUT"
echo "exit_code=$scanner_exit_code" >> "$GITHUB_OUTPUT"

if ! rm -f -- "$ignore_file"; then
  echo "::error::Could not remove the temporary Semgrep ignore policy."
  exit 1
fi
report_problems() {
  [[ -s "$RAW_REPORT" ]] || return 0
  jq -r '.errors[]?
    | (if (.type|type)=="array" then .type[0] else (.type // "Unknown") end) as $t
    | (.path // .type[1][0].path? // "unknown file") as $p
    | "\($t)\t\($p)"' "$RAW_REPORT" 2>/dev/null | sort -u | head -n 20 |
  while IFS=$'\t' read -r t p; do
    t=$(printf '%s' "$t" | tr -cd 'A-Za-z0-9_ .-' | cut -c1-60)
    p=$(printf '%s' "$p" | tr -cd 'A-Za-z0-9_ ./@-' | cut -c1-200)
    echo "::error::Semgrep could not fully analyze '${p}' (${t}); rules were not applied to unparsed code."
  done
}
if [[ "$scanner_exit_code" -ne 0 ]]; then
  report_problems
  echo "::error::Semgrep failed with exit code ${scanner_exit_code}; diagnostics were withheld."
  exit 1
fi
if [[ ! -s "$RAW_REPORT" ]]; then
  echo "::error::Semgrep completed without producing a JSON report."
  exit 1
fi
