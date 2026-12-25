set -uo pipefail

out_dir="$RUNNER_TEMP/secrets-scan"     # uploaded
raw_dir="$RUNNER_TEMP/gitleaks-raw"     # never uploaded, always deleted
if ! mkdir -p "$out_dir" "$raw_dir"; then
  echo "::error::Could not create the scan working directories."
  exit 1
fi
trap 'rm -rf "$raw_dir"' EXIT
raw="$raw_dir/report.json"
log="$raw_dir/gitleaks.log"

code=null   # stays null until Gitleaks has actually run
scan_started=$(date -u +%Y-%m-%dT%H:%M:%SZ)

write_status() {  # $1 = status, $2 = findings count
  jq -n \
    --arg status "$1" --argjson findings "$2" \
    --arg version "$GITLEAKS_VERSION" --arg range "$SCAN_RANGE" \
    --arg event "$EVENT_NAME" --arg commit "$GITHUB_SHA" \
    --argjson exit_code "$code" \
    --arg install_started "$INSTALL_STARTED" \
    --arg install_finished "$INSTALL_FINISHED" \
    --arg scan_started "$scan_started" \
    --arg scan_finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '{scanner:"gitleaks", version:$version, status:$status, findings:$findings,
      exit_code:$exit_code, output_path:"findings.json",
      install_started:$install_started, install_finished:$install_finished,
      scan_started:$scan_started, scan_finished:$scan_finished,
      scan_range:$range, event:$event, commit:$commit}' \
    > "$out_dir/status.json.tmp" \
    || { rm -f "$out_dir/status.json.tmp"; return 1; }

  mv -f "$out_dir/status.json.tmp" "$out_dir/status.json" \
    || { rm -f "$out_dir/status.json.tmp"; return 1; }

  # Outputs are set only after the status record exists on disk.
  echo "scan_status=$1" >> "$GITHUB_OUTPUT" || return 1
  echo "findings_count=$2" >> "$GITHUB_OUTPUT" || return 1
}

fail() {
  rm -f "$out_dir/findings.json"
  write_status error 0 || echo "::error::Could not write the status record."
  echo "::error::$1"
  exit 1
}

# Capture the exit code without letting a non-zero status abort the step.
# A command used as an `if` condition never triggers `set -e`, and in the
# else branch $? is that command's own exit status.
if gitleaks git \
  --config "$RUNNER_TEMP/gitleaks.toml" \
  --gitleaks-ignore-path "$RUNNER_TEMP/gitleaksignore" \
  --ignore-gitleaks-allow \
  --redact=100 \
  --exit-code 2 \
  --log-level error \
  --no-banner \
  --report-format json \
  --report-path "$raw" \
  --log-opts="$LOG_OPTS" \
  > "$log" 2>&1; then
  code=0
else
  code=$?
fi

# 0 = clean, 2 = findings (set by --exit-code 2), anything else
# (1, 126, 127, 137, ...) = scanner error.
case "$code" in
  0|2) ;;
  *)
    fail "Gitleaks failed with exit code ${code}; $(wc -c < "$log") diagnostic bytes were withheld."
    ;;
esac

if [[ ! -s "$raw" ]]; then
  [[ "$code" -eq 2 ]] && fail "Gitleaks reported findings but wrote no report."
  echo '[]' > "$raw"
fi

# The provider checkout contains the same processor used by the CLI.
# Suppress all adapter output so raw report data cannot reach workflow logs.
if ! node .gate-provider/cli/src/gitleaks/process-report-file.js \
  "$raw" "$out_dir/findings.json" > /dev/null 2>&1; then
  fail "The Gitleaks report failed validation or processing."
fi

if ! count=$(jq 'length' "$out_dir/findings.json" 2>/dev/null) \
   || [[ ! "$count" =~ ^[0-9]+$ ]]; then
  fail "Could not count the sanitized findings."
fi

# Exit code and report must agree, otherwise something is wrong.
if [[ "$code" -eq 2 && "$count" -eq 0 ]] || [[ "$code" -eq 0 && "$count" -gt 0 ]]; then
  fail "Gitleaks exit code ${code} does not match ${count} reported findings."
fi

if [[ "$code" -eq 2 ]]; then status="findings"; else status="clean"; fi
if ! write_status "$status" "$count"; then
  rm -f "$out_dir/findings.json" "$out_dir/status.json"
  echo "::error::Could not write the status record."
  exit 1
fi
echo "Gitleaks finished: status=${status}, findings=${count}. Details are in the sanitized artifact only."
