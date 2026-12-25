set -euo pipefail

security_dir="$GITHUB_WORKSPACE/.gate-trusted/.security-gate"
policy_yml="$security_dir/policy.yml"
policy_json="$RUNNER_TEMP/gate-policy.json"
osv_violations="$RUNNER_TEMP/gate-osv-violations.json"
rm -f -- "$policy_json" "$osv_violations"

if [[ -L "$security_dir" || -L "$policy_yml" ]] \
   || [[ -e "$policy_yml" && ! -f "$policy_yml" ]]; then
  echo "::error::The policy file must be a regular file."
  exit 1
fi
if [[ -f "$policy_yml" ]]; then
  echo "Using policy.yml from the trusted base checkout."
  if ! yq -o=json '.' "$policy_yml" > "$policy_json" 2>/dev/null; then
    echo "::error::The policy file could not be parsed."
    exit 1
  fi
else
  echo "No policy.yml in the trusted base checkout; using the defaults."
fi

jq -n --slurpfile input "$AGGREGATION_FILE" '
  $input[0] as $report
  | ($report.scanners["osv-scanner"] // {}) as $osv

  | (
      if $osv.comparison_applicable == true then
        (
          ($osv.status == "clean" or $osv.status == "findings")
          and $osv.scan_status == "success"
          and $osv.comparison_status == "success"
          and $osv.current_scan_status == "success"
          and (
            $osv.exit_code == 0
            or $osv.exit_code == 1
          )
          and (
            (
              $osv.base_scan_status == "success"
              and (
                $osv.base_exit_code == 0
                or $osv.base_exit_code == 1
              )
            )
            or
            (
              $osv.base_scan_status == "not_applicable"
              and $osv.base_exit_code == 128
            )
          )
        )
      else
        if $osv.status == "not_applicable" then
          (
            $osv.scan_status == "not_applicable"
            and $osv.comparison_status == "not_applicable"
            and $osv.current_scan_status == "not_applicable"
            and $osv.base_scan_status == "not_applicable"
            and $osv.exit_code == 128
            and (
              $osv.base_exit_code == null
              or $osv.base_exit_code == 128
            )
          )
        else
          (
            ($osv.status == "clean" or $osv.status == "findings")
            and $osv.scan_status == "success"
            and $osv.comparison_status == "not_applicable"
            and $osv.current_scan_status == "success"
            and $osv.base_scan_status == "not_applicable"
            and (
              $osv.exit_code == 0
              or $osv.exit_code == 1
            )
            and $osv.base_exit_code == null
          )
        end
      end
    ) as $osv_valid
  | [
      select($osv_valid == false)
          | {
              code: "osv_status_invalid",
              scanner: "osv-scanner",
              status: ($osv.status // "missing"),
              scan_status: ($osv.scan_status // "missing"),
              comparison_status: ($osv.comparison_status // "missing"),
              exit_code: ($osv.exit_code // null),
              base_exit_code: ($osv.base_exit_code // null),
              message: (
                if $osv.comparison_applicable == true
                   and $osv.exit_code == 128
                   and (
                     $osv.base_exit_code == 0
                     or $osv.base_exit_code == 1
                   )
                then
                  "OSV dependency source disappeared from the comparison target."
                else
                  "OSV scan or comparison did not complete successfully."
                end
              )
            }
    ]
' > "$osv_violations"

node "$GITHUB_WORKSPACE/.gate-provider/cli/src/policy/evaluate-file.js" \
  "$policy_json" "$AGGREGATION_FILE" "$FINDINGS_FILE" \
  "$osv_violations" "$POLICY_FILE"

echo "Policy evaluation:"
jq . "$POLICY_FILE"
