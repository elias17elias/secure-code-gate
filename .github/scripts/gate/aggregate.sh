set -euo pipefail

input="$RUNNER_TEMP/gate-artifacts"
output="$RUNNER_TEMP/gate-output"

mkdir -p "$output"

die() {
  echo "::error::$1"
  exit 1
}

# All scanner artifacts are required.
for result in \
  "$SECRETS_DOWNLOAD" \
  "$SAST_DOWNLOAD" \
  "$OSV_DOWNLOAD" \
  "$HADOLINT_DOWNLOAD"; do
  [[ "$result" == "success" ]] \
    || die "A required scanner artifact could not be downloaded."
done

# Every scanner status file is required.
required_status_files=(
  "$input/secrets/status.json"
  "$input/sast/status.json"
  "$input/osv/status.json"
  "$input/hadolint/status.json"
)

for file in "${required_status_files[@]}"; do
  [[ -f "$file" && ! -L "$file" ]] \
    || die "A required scanner status file is missing."
done

# Load findings only from scanners that completed successfully.
# Failed or incomplete scanners contribute an empty array.
load_findings() {
  local status_file="$1"
  local findings_file="$2"
  local output_file="$3"
  local status

  status=$(jq -er '.status | strings | select(length > 0)' "$status_file") \
    || die "Could not read a valid scanner status."

  case "$status" in
    clean|findings)
      [[ -f "$findings_file" && ! -L "$findings_file" ]] \
        || die "A successful scanner is missing its findings file."

      jq -e 'type == "array"' "$findings_file" > /dev/null \
        || die "A scanner findings file is not a JSON array."

      cp "$findings_file" "$output_file"
      ;;

    *)
      echo "Scanner status: $status. Using an empty findings array."
      echo '[]' > "$output_file"
      ;;
  esac
}

load_findings \
  "$input/secrets/status.json" \
  "$input/secrets/findings.json" \
  "$RUNNER_TEMP/gitleaks-findings.json"

load_findings \
  "$input/sast/status.json" \
  "$input/sast/new-findings.json" \
  "$RUNNER_TEMP/semgrep-findings.json"

load_findings \
  "$input/osv/status.json" \
  "$input/osv/new-findings.json" \
  "$RUNNER_TEMP/osv-findings.json"

load_findings \
  "$input/hadolint/status.json" \
  "$input/hadolint/new-findings.json" \
  "$RUNNER_TEMP/hadolint-findings.json"

# Concatenate normalized findings arrays.
if ! jq -s '
  add |
  sort_by(
    (
      {
        critical: 0,
        high: 1,
        medium: 2,
        low: 3,
        info: 4,
        unknown: 5
      }[.severity] // 5
    ),
    (.file // ""),
    (.line // 0)
  )
' \
  "$RUNNER_TEMP/gitleaks-findings.json" \
  "$RUNNER_TEMP/semgrep-findings.json" \
  "$RUNNER_TEMP/osv-findings.json" \
  "$RUNNER_TEMP/hadolint-findings.json" \
  > "$output/findings.json.tmp"; then
  die "Could not aggregate scanner findings."
fi

mv "$output/findings.json.tmp" "$output/all-findings.json"
[[ ! -L "$GITHUB_WORKSPACE/.gate-trusted/.security-gate" ]] \
  || die "Invalid exceptions folder."
exceptions_file="$GITHUB_WORKSPACE/.gate-trusted/.security-gate/exceptions.json"
[[ ! -e "$exceptions_file" || ( -f "$exceptions_file" && ! -L "$exceptions_file" ) ]] \
  || die "The exceptions file must be a regular file."

if [[ -e "$exceptions_file" ]]; then
  echo "Using exceptions file from the trusted base checkout."
else
  echo "No exceptions file found in the trusted base checkout."
fi

node "$GITHUB_WORKSPACE/.gate-provider/cli/src/exceptions/apply-exceptions.js" \
  "$exceptions_file" "$output/all-findings.json" \
  "$output/findings.json" "$output/suppressed.json" \
  || die "Applying exceptions failed."

# Calculate summary from the unified findings array.
if ! jq '
  {
    total_findings: length,
    by_severity: {
      critical: ([.[] | select(.severity == "critical")] | length),
      high: ([.[] | select(.severity == "high")] | length),
      medium: ([.[] | select(.severity == "medium")] | length),
      low: ([.[] | select(.severity == "low")] | length),
      unknown: ([.[] | select(.severity == "unknown")] | length),
      info: ([.[] | select(.severity == "info")] | length)
    },
    by_scanner: {
      gitleaks: ([.[] | select(.tool == "gitleaks")] | length),
      semgrep: ([.[] | select(.tool == "semgrep")] | length),
      "osv-scanner": ([.[] | select(.tool == "osv-scanner")] | length),
      hadolint: ([.[] | select(.tool == "hadolint")] | length)
    }
  }
' "$output/findings.json" > "$output/summary.json"; then
  die "Could not calculate the unified findings summary."
fi

generated_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# Preserve the complete original scanner status objects.
if ! jq -n \
  --arg schema_version "1.0" \
  --arg repository "$REPOSITORY" \
  --arg event "$EVENT_NAME" \
  --arg commit "$COMMIT_SHA" \
  --arg generated_at "$generated_at" \
  --slurpfile gitleaks "$input/secrets/status.json" \
  --slurpfile semgrep "$input/sast/status.json" \
  --slurpfile osv "$input/osv/status.json" \
  --slurpfile hadolint "$input/hadolint/status.json" \
  --slurpfile summary "$output/summary.json" \
  --slurpfile suppressed "$output/suppressed.json" \
  '
  def stamps: [.install_started, .install_finished, .scan_started, .scan_finished,
              .base_scan_started, .base_scan_finished]
              | map(select(type == "string" and length > 0) | fromdateiso8601);

  ([$gitleaks[0], $semgrep[0], $osv[0], $hadolint[0]] | map(stamps) | add) as $t
  | {
      schema_version: $schema_version,
      metadata: {
        repository: $repository,
        event: $event,
        commit: $commit,
        base_commit: ($osv[0].base_commit // null),
        generated_at: $generated_at
      },
      scanners: {
        gitleaks: $gitleaks[0],
        semgrep: $semgrep[0],
        "osv-scanner": $osv[0],
        hadolint: $hadolint[0]
      },
      summary: $summary[0],
      suppressed: $suppressed[0],
      timing: (
        if ($t | length) == 0 then null
        else {
          started_at: ($t | min | todateiso8601),
          finished_at: ($t | max | todateiso8601),
          duration_seconds: (($t | max) - ($t | min))
        } end
      )
    }' > "$output/aggregation.json.tmp"; then
  die "Could not generate the intermediate aggregation report."
fi

mv "$output/aggregation.json.tmp" "$output/aggregation.json"

echo "Aggregation completed successfully."
echo "Total findings: $(jq '.total_findings' "$output/summary.json")"
