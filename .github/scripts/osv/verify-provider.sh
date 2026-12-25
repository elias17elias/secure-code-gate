set -euo pipefail

provider="$GITHUB_WORKSPACE/.gate-provider"
processor="cli/src/osv/process-report-file.js"
comparator="cli/src/osv/compare-findings.js"

die() {
  echo "::error::$1"
  exit 1
}

[[ -d "$provider" && ! -L "$provider" ]] \
  || die "The trusted provider checkout is missing or invalid."

remote_url=$(git -C "$provider" remote get-url origin 2>/dev/null) \
  || die "Could not verify the provider repository identity."

expected_remote="https://github.com/${PROVIDER_REPO}"
if [[ "$remote_url" != "$expected_remote" ]] \
   && [[ "$remote_url" != "${expected_remote}.git" ]]; then
  die "The provider checkout does not match the reusable workflow repository."
fi

head=$(git -C "$provider" rev-parse HEAD 2>/dev/null) \
  || die "Could not verify the provider checkout commit."

[[ "$head" == "$PROVIDER_SHA" ]] \
  || die "The provider checkout is not at the expected workflow commit."

for tool in "$processor" "$comparator"; do
  entry=$(git -C "$provider" ls-tree "$PROVIDER_SHA" -- "$tool" 2>/dev/null) \
    || die "Could not verify a trusted OSV tool."

  metadata="${entry%%$'\t'*}"
  read -r mode object_type _ <<< "$metadata"

  if [[ "$mode" != "100644" && "$mode" != "100755" ]] \
     || [[ "$object_type" != "blob" ]]; then
    die "A trusted OSV tool is missing or is not a regular file."
  fi

  if [[ ! -f "$provider/$tool" || -L "$provider/$tool" ]] \
     || ! git -C "$provider" diff --quiet "$PROVIDER_SHA" -- "$tool"; then
    die "A checked-out OSV tool differs from the trusted provider commit."
  fi
done
