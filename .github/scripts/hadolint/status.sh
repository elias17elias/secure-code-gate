set -uo pipefail

out_dir="$RUNNER_TEMP/hadolint-scan"
compare_dir="$RUNNER_TEMP/hadolint-compare"
mkdir -p "$out_dir" || exit 1

count_of() { jq -e 'if type == "array" then length else error("x") end' "$1" 2>/dev/null || echo null; }
number_or_null() { [[ "$1" =~ ^[0-9]+$ ]] && echo "$1" || echo null; }

status=error
error_type=setup_error
comparison_status=not_run
current_scan_status=error
base_scan_status=not_run
applicable=false
current=null
base=null
new=null
existing=null

[[ "$COMPARISON_REQUIRED" == "true" ]] && applicable=true
if [[ "$HEAD_SCAN_OUTCOME" == "success" ]]; then
  current_scan_status=success
  current=$(count_of "$compare_dir/head-findings.json")
fi
if [[ "$COMPARISON_REQUIRED" != "true" ]]; then
  base_scan_status=not_applicable
  comparison_status=not_applicable
elif [[ "$BASE_SCAN_OUTCOME" == "success" ]]; then
  base_scan_status=success
  base=$(count_of "$compare_dir/base-findings.json")
elif [[ "$BASE_SCAN_OUTCOME" == "failure" ]]; then
  base_scan_status=error
fi

setup_ok=true
for outcome in "$CONSUMER_OUTCOME" "$RESOLVE_BASE_OUTCOME" \
  "$PROVIDER_IDENTITY_OUTCOME" "$PROVIDER_OUTCOME" "$CHECKOUT_VALIDATION_OUTCOME" \
  "$PREPARE_OUTCOME" "$INSTALL_OUTCOME"; do
  [[ "$outcome" == "success" ]] || setup_ok=false
done
[[ "$applicable" == "true" && "$VERIFY_BASE_OUTCOME" != "success" ]] && setup_ok=false

if [[ "$setup_ok" == "true" ]]; then
  if [[ "$current_scan_status" != "success" ]]; then
    error_type=head_scan_error
  elif [[ "$applicable" == "true" && "$base_scan_status" != "success" ]]; then
    error_type=base_scan_error
  elif [[ "$applicable" == "true" && "$COMPARE_OUTCOME" != "success" ]]; then
    comparison_status=error
    error_type=comparison_error
  elif [[ "$applicable" != "true" && "$NO_BASELINE_OUTCOME" != "success" ]]; then
    error_type=no_baseline_findings_error
  else
    new=$(count_of "$out_dir/new-findings.json")
    existing=$(count_of "$out_dir/existing-findings.json")
    if [[ "$new" != "null" && "$existing" != "null" && "$current" != "null" ]]; then
      [[ "$applicable" == "true" ]] && comparison_status=success
      error_type=""
      if [[ "$new" -gt 0 ]]; then
        status=findings
      elif [[ "$FOUND_DOCKERFILES" != "true" ]]; then
        status=not_applicable
      else
        status=clean
      fi
    else
      error_type=report_processing_error
    fi
  fi
fi

if [[ "$status" == "error" ]]; then
  new=null
  existing=null
  rm -f -- "$out_dir/new-findings.json" "$out_dir/existing-findings.json"
fi
if [[ "$base_scan_status" == "success" \
  && "$BASE_FOUND_DOCKERFILES" != "true" ]]; then
  base_scan_status=not_applicable
fi
if [[ "$status" != "error" && "$FOUND_DOCKERFILES" != "true" ]]; then
  current_scan_status=not_applicable
  comparison_status=not_applicable
fi
if ! jq -n \
  --arg scanner "hadolint" \
  --arg version "$HADOLINT_VERSION" \
  --arg status "$status" \
  --arg error_type "$error_type" \
  --arg comparison_status "$comparison_status" \
  --arg current_scan_status "$current_scan_status" \
  --arg base_scan_status "$base_scan_status" \
  --argjson comparison_applicable "$applicable" \
  --argjson findings "$current" \
  --argjson base_findings "$base" \
  --argjson new_findings "$new" \
  --argjson existing_findings "$existing" \
  --argjson exit_code "$(number_or_null "$HEAD_CODE")" \
  --argjson base_exit_code "$(number_or_null "$BASE_CODE")" \
  --arg install_started "$INSTALL_STARTED" \
  --arg install_finished "$INSTALL_FINISHED" \
  --arg scan_started "$HEAD_STARTED" \
  --arg scan_finished "$HEAD_FINISHED" \
  --arg base_scan_started "$BASE_STARTED" \
  --arg base_scan_finished "$BASE_FINISHED" \
  --arg event "$EVENT_NAME" \
  --arg commit "$COMMIT_SHA" \
  --arg base_commit "$BASE_SHA" \
  'def opt: if . == "" then null else . end;
   {scanner:$scanner, version:$version, status:$status, error_type:($error_type|opt),
    comparison_status:$comparison_status, comparison_applicable:$comparison_applicable,
    current_scan_status:$current_scan_status, base_scan_status:$base_scan_status,
    findings:$findings, current_findings:$findings, base_findings:$base_findings,
    new_findings:$new_findings, existing_findings:$existing_findings,
    exit_code:$exit_code, base_exit_code:$base_exit_code,
    output_path:"new-findings.json",
    install_started:($install_started|opt), install_finished:($install_finished|opt),
    scan_started:($scan_started|opt), scan_finished:($scan_finished|opt),
    base_scan_started:($base_scan_started|opt), base_scan_finished:($base_scan_finished|opt),
    event:$event, commit:$commit, base_commit:($base_commit|opt)}' \
  > "$out_dir/status.json.tmp" \
   || ! mv -f -- "$out_dir/status.json.tmp" "$out_dir/status.json"; then
  rm -f -- "$out_dir/status.json.tmp"
  echo "::error::Could not save the Hadolint status record."
  exit 1
fi

policy_count="$new"
[[ "$policy_count" == "null" ]] && policy_count=0
{
  echo "scan_status=$status"
  echo "findings_count=$policy_count"
  echo "comparison_status=$comparison_status"
  echo "current_scan_status=$current_scan_status"
  echo "base_scan_status=$base_scan_status"
} >> "$GITHUB_OUTPUT"

if [[ "$status" == "error" ]]; then
  echo "::error::Hadolint scan did not complete successfully (${error_type})."
  exit 1
fi
echo "Hadolint finished: status=${status}, new=${new}, existing=${existing}."
