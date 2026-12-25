set -euo pipefail

provider="$GITHUB_WORKSPACE/.gate-provider"
rules_dir="$provider/rules"
die() {
  echo "::error::$1"
  exit 1
}

if [[ ! "$PROVIDER_REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] \
   || [[ ! "$PROVIDER_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  die "Invalid provider workflow identity."
fi

if [[ ! -d "$provider" || -L "$provider" ]]; then
  die "The provider checkout is missing or invalid."
fi

remote_url=$(git -C "$provider" remote get-url origin 2>/dev/null) \
  || die "Could not verify the provider repository identity."
expected_remote="https://github.com/${PROVIDER_REPO}"
if [[ "$remote_url" != "$expected_remote" ]] \
   && [[ "$remote_url" != "${expected_remote}.git" ]]; then
  die "The provider checkout does not match the reusable workflow repository."
fi

head=$(git -C "$provider" rev-parse HEAD 2>/dev/null) \
  || die "Could not verify the provider checkout commit."
if [[ "$head" != "$PROVIDER_SHA" ]]; then
  die "The provider checkout is not at the expected workflow commit."
fi

if [[ ! -d "$rules_dir" || -L "$rules_dir" ]]; then
  die "The provider Semgrep rules directory is missing or invalid."
fi
if find "$rules_dir" -type l -print -quit | grep -q .; then
  die "The provider Semgrep rules directory contains a symbolic link."
fi

if ! tree_entries=$(git -C "$provider" ls-tree -r "$PROVIDER_SHA" -- rules/ 2>/dev/null); then
  die "Could not read the Semgrep rules from the provider commit."
fi

committed_rule_count=0
while IFS= read -r entry; do
  [[ -n "$entry" ]] || continue
  metadata="${entry%%$'\t'*}"
  rule_path="${entry#*$'\t'}"
  if [[ "$rule_path" != *.yml && "$rule_path" != *.yaml ]]; then
    continue
  fi

  read -r mode object_type object_id <<< "$metadata"
  if [[ "$mode" != "100644" && "$mode" != "100755" ]] \
     || [[ "$object_type" != "blob" ]]; then
    die "A provider Semgrep rule is not a regular file in the expected commit."
  fi
  if [[ ! -f "$provider/$rule_path" || -L "$provider/$rule_path" ]]; then
    die "A committed Semgrep rule is missing or is not a regular file."
  fi
  if [[ ! -s "$provider/$rule_path" ]]; then
    die "A committed Semgrep rule is empty."
  fi
  if ! git -C "$provider" diff --quiet "$PROVIDER_SHA" -- "$rule_path"; then
    die "A checked-out Semgrep rule differs from the expected provider commit."
  fi
  committed_rule_count=$((committed_rule_count + 1))
done <<< "$tree_entries"

if [[ "$committed_rule_count" -eq 0 ]]; then
  die "The provider commit contains no YAML Semgrep rules."
fi

actual_rule_count=$(find "$rules_dir" -type f \
  \( -name '*.yml' -o -name '*.yaml' \) -print | wc -l)
if [[ "$actual_rule_count" -ne "$committed_rule_count" ]]; then
  die "The checked-out Semgrep rule files do not match the provider commit."
fi

if ! actual_rule_ids=$(find "$rules_dir" -type f \
  \( -name '*.yml' -o -name '*.yaml' \) \
  -exec grep -hE '^[[:space:]]*-[[:space:]]+id:[[:space:]]*' {} + \
  | sed -E \
    's/^[[:space:]]*-[[:space:]]+id:[[:space:]]*//; s/[[:space:]]*$//' \
  | sort); then
  die "Could not read the provider Semgrep rule IDs."
fi
expected_rule_ids=$(printf '%s\n' \
  javascript.express.ssrf \
  javascript.jwt.hardcoded-secret \
  javascript.password.weak-hashing \
  javascript.security.command-injection \
  javascript.security.insecure-cookie-flags \
  javascript.security.insecure-cors \
  javascript.security.insecure-random-token \
  javascript.security.sql-injection \
  config.github-actions.unpinned-actions \
  config.github-actions.unsafe-expression-interpolation \
  config.docker-compose.docker-socket-exposure \
  | sort)
if [[ "$actual_rule_ids" != "$expected_rule_ids" ]]; then
  die "The provider rule set does not contain exactly the eleven expected Semgrep rule IDs."
fi
