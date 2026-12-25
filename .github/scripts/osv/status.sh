set -uo pipefail

out_dir="$RUNNER_TEMP/osv-scan"
mkdir -p "$out_dir" || exit 1

head_code=null
if [[ "$HEAD_SCANNER_EXIT_CODE" =~ ^[0-9]+$ ]]; then
  head_code="$HEAD_SCANNER_EXIT_CODE"
fi

base_code=null
if [[ "$BASE_SCANNER_EXIT_CODE" =~ ^[0-9]+$ ]]; then
  base_code="$BASE_SCANNER_EXIT_CODE"
fi

head_findings=0
head_findings_json=null
findings_json=null
if [[ "$HEAD_FINDINGS_COUNT" =~ ^[0-9]+$ ]]; then
  head_findings="$HEAD_FINDINGS_COUNT"
  head_findings_json="$HEAD_FINDINGS_COUNT"
  findings_json="$HEAD_FINDINGS_COUNT"
fi

base_findings_json=null
if [[ "$BASE_FINDINGS_COUNT" =~ ^[0-9]+$ ]]; then
  base_findings_json="$BASE_FINDINGS_COUNT"
fi

new_findings=0
if [[ "$NEW_FINDINGS_COUNT" =~ ^[0-9]+$ ]]; then
  new_findings="$NEW_FINDINGS_COUNT"
fi

existing_findings=0
if [[ "$EXISTING_FINDINGS_COUNT" =~ ^[0-9]+$ ]]; then
  existing_findings="$EXISTING_FINDINGS_COUNT"
fi

new_findings_json=null
existing_findings_json=null
policy_findings_count=""

head_scan_status=error
if [[ "$HEAD_SCAN_OUTCOME" == "success" ]] \
   && [[ "$HEAD_NORMALIZE_OUTCOME" == "success" ]] \
   && [[ "$VALIDATE_HEAD_OUTCOME" == "success" ]]; then
  if [[ "$HEAD_SCANNER_EXIT_CODE" == "128" ]]; then
    head_scan_status=not_applicable
  else
    head_scan_status=success
  fi
fi

if [[ "$COMPARISON_REQUIRED" == "true" ]]; then
  if [[ "$BASE_CHECKOUT_OUTCOME" == "success" ]] \
     && [[ "$BASE_VERIFY_OUTCOME" == "success" ]] \
     && [[ "$BASE_SCAN_OUTCOME" == "success" ]] \
     && [[ "$BASE_NORMALIZE_OUTCOME" == "success" ]] \
     && [[ "$VALIDATE_BASE_OUTCOME" == "success" ]]; then
    if [[ "$BASE_SCANNER_EXIT_CODE" == "128" ]]; then
      base_scan_status=not_applicable
    else
      base_scan_status=success
    fi
  elif [[ "$BASE_CHECKOUT_OUTCOME" == "failure" ]] \
     || [[ "$BASE_VERIFY_OUTCOME" == "failure" ]] \
     || [[ "$BASE_SCAN_OUTCOME" == "failure" ]] \
     || [[ "$BASE_NORMALIZE_OUTCOME" == "failure" ]] \
     || [[ "$VALIDATE_BASE_OUTCOME" == "failure" ]]; then
    base_scan_status=error
  else
    base_scan_status=not_run
  fi
else
  base_scan_status=not_applicable
fi

status=workflow_error
error_type=workflow_error
comparison_status=not_run
comparison_applicable=false
scan_status=error
dependency_source_disappeared=false

if [[ "$COMPARISON_REQUIRED" == "true" ]]; then
  comparison_applicable=true
else
  comparison_status=not_applicable
fi

if [[ "$CONSUMER_OUTCOME" != "success" ]]; then
  status=workflow_error
  error_type=consumer_checkout_error
elif [[ "$RESOLVE_BASE_OUTCOME" != "success" ]]; then
  status=base_sha_validation_error
  error_type=base_sha_validation_error
elif [[ "$COMPARISON_REQUIRED" == "true" \
   && "$BASE_CHECKOUT_OUTCOME" != "success" ]]; then
  status=base_checkout_error
  error_type=base_checkout_error
elif [[ "$COMPARISON_REQUIRED" == "true" \
   && "$BASE_VERIFY_OUTCOME" != "success" ]]; then
  status=base_checkout_error
  error_type=base_checkout_verification_error
elif [[ "$PROVIDER_IDENTITY_OUTCOME" != "success" \
   || "$PROVIDER_OUTCOME" != "success" ]]; then
  status=provider_setup_error
  error_type=provider_checkout_error
elif [[ "$PROVIDER_VERIFY_OUTCOME" != "success" ]]; then
  status=provider_setup_error
  error_type=trusted_tool_verification_error
elif [[ "$INSTALL_OUTCOME" != "success" ]]; then
  status=scanner_error
  error_type=scanner_install_error
elif [[ "$PREPARE_OUTCOME" != "success" ]]; then
  status=workflow_error
  error_type=scan_preparation_error
elif [[ "$HEAD_SCAN_OUTCOME" != "success" ]]; then
  status=scanner_error
  error_type=head_scan_error
elif [[ "$HEAD_NORMALIZE_OUTCOME" != "success" \
   || "$VALIDATE_HEAD_OUTCOME" != "success" ]]; then
  status=report_processing_error
  error_type=head_report_processing_error
elif [[ "$COMPARISON_REQUIRED" == "true" \
   && "$BASE_SCAN_OUTCOME" != "success" ]]; then
  status=base_scan_error
  error_type=base_scan_error
elif [[ "$COMPARISON_REQUIRED" == "true" \
   && ( "$BASE_NORMALIZE_OUTCOME" != "success" \
     || "$VALIDATE_BASE_OUTCOME" != "success" ) ]]; then
  status=base_report_processing_error
  error_type=base_report_processing_error
elif [[ "$COMPARISON_REQUIRED" == "true" ]]; then
  if [[ "$COMPARE_OUTCOME" == "success" ]] \
     && [[ "$HEAD_FINDINGS_COUNT" =~ ^[0-9]+$ ]] \
     && [[ "$NEW_FINDINGS_COUNT" =~ ^[0-9]+$ ]] \
     && [[ "$EXISTING_FINDINGS_COUNT" =~ ^[0-9]+$ ]] \
     && [[ "$HEAD_FINDINGS_COUNT" -eq $((NEW_FINDINGS_COUNT + EXISTING_FINDINGS_COUNT)) ]]; then

    comparison_status=success
    scan_status=success
    new_findings_json="$new_findings"
    existing_findings_json="$existing_findings"
    policy_findings_count="$new_findings"

    if [[ "$new_findings" -gt 0 ]]; then
      status=findings
      error_type=""
    else
      status=clean
      error_type=""
    fi
  else
    comparison_status=error
    status=comparison_error
    error_type=comparison_error
  fi
elif [[ "$NO_BASELINE_OUTCOME" == "success" ]] \
   && [[ "$HEAD_FINDINGS_COUNT" =~ ^[0-9]+$ ]] \
   && [[ "$NEW_FINDINGS_COUNT" =~ ^[0-9]+$ ]] \
   && [[ "$EXISTING_FINDINGS_COUNT" =~ ^[0-9]+$ ]] \
   && [[ "$HEAD_FINDINGS_COUNT" -eq "$NEW_FINDINGS_COUNT" ]] \
   && [[ "$EXISTING_FINDINGS_COUNT" -eq 0 ]]; then

  scan_status=success
  new_findings_json="$new_findings"
  existing_findings_json=0
  existing_findings=0
  policy_findings_count="$new_findings"

  if [[ "$new_findings" -gt 0 ]]; then
    status=findings
    error_type=""
  else
    status=clean
    error_type=""
  fi
else
  status=report_processing_error
  error_type=no_baseline_findings_error
fi

# If the dependency source existed in the base but disappeared from
# the current commit, do not interpret the missing scan as a clean scan.
if [[ "$COMPARISON_REQUIRED" == "true" ]] \
   && [[ "$HEAD_SCANNER_EXIT_CODE" == "128" ]] \
   && [[ "$BASE_SCANNER_EXIT_CODE" == "0" || "$BASE_SCANNER_EXIT_CODE" == "1" ]] \
   && [[ "$HEAD_SCAN_OUTCOME" == "success" ]] \
   && [[ "$HEAD_NORMALIZE_OUTCOME" == "success" ]] \
   && [[ "$VALIDATE_HEAD_OUTCOME" == "success" ]] \
   && [[ "$BASE_SCAN_OUTCOME" == "success" ]] \
   && [[ "$BASE_NORMALIZE_OUTCOME" == "success" ]] \
   && [[ "$VALIDATE_BASE_OUTCOME" == "success" ]] \
   && [[ "$COMPARE_OUTCOME" == "success" ]] \
   && [[ "$status" == "clean" || "$status" == "findings" ]]; then
  status=incomplete
  scan_status=error
  error_type=dependency_source_disappeared
  dependency_source_disappeared=true
fi

# No dependency sources exist in the current commit and,
# when comparison is required, none exist in the base either.
if [[ "$HEAD_SCANNER_EXIT_CODE" == "128" ]] \
   && [[ "$HEAD_SCAN_OUTCOME" == "success" ]] \
   && [[ "$HEAD_NORMALIZE_OUTCOME" == "success" ]] \
   && [[ "$VALIDATE_HEAD_OUTCOME" == "success" ]] \
   && [[ "$HEAD_FINDINGS_COUNT" == "0" ]]; then

  if [[ "$COMPARISON_REQUIRED" != "true" ]]; then
    if [[ "$NO_BASELINE_OUTCOME" == "success" ]] \
       && [[ "$NEW_FINDINGS_COUNT" == "0" ]] \
       && [[ "$EXISTING_FINDINGS_COUNT" == "0" ]]; then
      status=not_applicable
      scan_status=not_applicable
      comparison_status=not_applicable
      comparison_applicable=false
      error_type=""
      policy_findings_count=0
      new_findings=0
      existing_findings=0
      new_findings_json=0
      existing_findings_json=0
    fi

  elif [[ "$BASE_SCANNER_EXIT_CODE" == "128" ]] \
     && [[ "$BASE_SCAN_OUTCOME" == "success" ]] \
     && [[ "$BASE_NORMALIZE_OUTCOME" == "success" ]] \
     && [[ "$VALIDATE_BASE_OUTCOME" == "success" ]] \
     && [[ "$BASE_FINDINGS_COUNT" == "0" ]] \
     && [[ "$COMPARE_OUTCOME" == "success" ]] \
     && [[ "$NEW_FINDINGS_COUNT" == "0" ]] \
     && [[ "$EXISTING_FINDINGS_COUNT" == "0" ]]; then

    status=not_applicable
    scan_status=not_applicable
    comparison_status=not_applicable
    comparison_applicable=false
    error_type=""
    policy_findings_count=0
    new_findings=0
    existing_findings=0
    new_findings_json=0
    existing_findings_json=0
  fi
fi

if [[ "$status" != "clean" \
   && "$status" != "findings" \
   && "$status" != "not_applicable" ]]; then
  printf '[]\n' > "$out_dir/new-findings.json" || exit 1
  printf '[]\n' > "$out_dir/existing-findings.json" || exit 1
fi

if ! jq -n \
  --arg scanner "osv-scanner" \
  --arg version "$OSV_SCANNER_VERSION" \
  --arg status "$status" \
  --arg scan_status "$scan_status" \
  --arg comparison_status "$comparison_status" \
  --arg current_scan_status "$head_scan_status" \
  --arg base_scan_status "$base_scan_status" \
  --arg error_type "$error_type" \
  --argjson comparison_applicable "$comparison_applicable" \
  --argjson findings "$findings_json" \
  --argjson current_findings "$head_findings_json" \
  --argjson base_findings "$base_findings_json" \
  --argjson new_findings "$new_findings_json" \
  --argjson existing_findings "$existing_findings_json" \
  --argjson exit_code "$head_code" \
  --argjson base_exit_code "$base_code" \
  --arg output_path "new-findings.json" \
  --arg install_started "$INSTALL_STARTED" \
  --arg install_finished "$INSTALL_FINISHED" \
  --arg head_scan_started "$HEAD_SCAN_STARTED" \
  --arg head_scan_finished "$HEAD_SCAN_FINISHED" \
  --arg base_scan_started "$BASE_SCAN_STARTED" \
  --arg base_scan_finished "$BASE_SCAN_FINISHED" \
  --arg event "$EVENT_NAME" \
  --arg event_action "$EVENT_ACTION" \
  --arg repository "$CONSUMER_REPOSITORY" \
  --arg commit "$CONSUMER_COMMIT_SHA" \
  --arg base_commit "$COMPARISON_BASE_SHA" \
  '{
    scanner:$scanner,
    version:$version,
    status:$status,
    scan_status:$scan_status,
    comparison_status:$comparison_status,
    current_scan_status:$current_scan_status,
    base_scan_status:$base_scan_status,
    comparison_applicable:$comparison_applicable,
    error_type:(if $error_type == "" then null else $error_type end),
    findings:$findings,
    new_findings:$new_findings,
    existing_findings:$existing_findings,
    current_findings:$current_findings,
    base_findings:$base_findings,
    exit_code:$exit_code,
    base_exit_code:$base_exit_code,
    output_path:$output_path,
    install_started:(if $install_started == "" then null else $install_started end),
    install_finished:(if $install_finished == "" then null else $install_finished end),
    scan_started:(if $head_scan_started == "" then null else $head_scan_started end),
    scan_finished:(if $head_scan_finished == "" then null else $head_scan_finished end),
    base_scan_started:(if $base_scan_started == "" then null else $base_scan_started end),
    base_scan_finished:(if $base_scan_finished == "" then null else $base_scan_finished end),
    event:$event,
    event_action:(if $event_action == "" then null else $event_action end),
    repository:$repository,
    commit:$commit,
    base_commit:(if $base_commit == "" then null else $base_commit end)
  }' > "$out_dir/status.json.tmp"; then
  rm -f -- "$out_dir/status.json.tmp"
  echo "::error::Could not generate the OSV status record."
  exit 1
fi

if ! mv -f -- "$out_dir/status.json.tmp" "$out_dir/status.json"; then
  rm -f -- "$out_dir/status.json.tmp"
  echo "::error::Could not save the OSV status record."
  exit 1
fi

{
  echo "scan_status=$status"
  echo "findings_count=$policy_findings_count"
  echo "comparison_status=$comparison_status"
  echo "current_scan_status=$head_scan_status"
  echo "base_scan_status=$base_scan_status"
} >> "$GITHUB_OUTPUT"

if [[ "$status" != "clean" \
  && "$status" != "findings" \
  && "$status" != "not_applicable" \
  && "$dependency_source_disappeared" != "true" ]]; then
  echo "::error::OSV scan did not complete successfully (${error_type})."
  exit 1
fi

echo "OSV-Scanner finished: status=${status}, new findings=${new_findings}, existing findings=${existing_findings}."
