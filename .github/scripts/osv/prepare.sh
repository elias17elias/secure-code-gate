set -euo pipefail

consumer_dir="$GITHUB_WORKSPACE/.gate-consumer"
raw_dir="$RUNNER_TEMP/osv-raw"
compare_dir="$RUNNER_TEMP/osv-compare"
out_dir="$RUNNER_TEMP/osv-scan"

if [[ ! -d "$consumer_dir" || -L "$consumer_dir" ]]; then
  echo "::error::The consumer checkout is missing or invalid."
  exit 1
fi

mkdir -p "$raw_dir" "$compare_dir" "$out_dir"
rm -f -- "$raw_dir/"* "$compare_dir/"* "$out_dir/"*

printf '[]\n' > "$compare_dir/head-findings.json"
printf '[]\n' > "$compare_dir/base-findings.json"
printf '[]\n' > "$out_dir/new-findings.json"
printf '[]\n' > "$out_dir/existing-findings.json"

consumer_real=$(realpath -e "$consumer_dir")

for directory in "$raw_dir" "$compare_dir" "$out_dir"; do
  directory_real=$(realpath -e "$directory")
  if [[ "$directory_real" == "$consumer_real" ]] \
     || [[ "$directory_real" == "$consumer_real/"* ]]; then
    echo "::error::OSV reports and artifacts must be outside the consumer source."
    exit 1
  fi
done

if [[ "$COMPARISON_REQUIRED" == "true" ]]; then
  base_dir="$GITHUB_WORKSPACE/.gate-base"

  if [[ ! -d "$base_dir" || -L "$base_dir" ]]; then
    echo "::error::The exact comparison base checkout is missing or invalid."
    exit 1
  fi

  base_real=$(realpath -e "$base_dir")
  if [[ "$base_real" == "$consumer_real" \
     || "$base_real" == "$consumer_real/"* ]]; then
    echo "::error::The base checkout must remain separate from the current source checkout."
    exit 1
  fi
fi
