set -euo pipefail

die() {
  echo "::error::$1"
  exit 1
}

consumer="$GITHUB_WORKSPACE/.gate-consumer"
provider="$GITHUB_WORKSPACE/.gate-provider"

if [[ ! -d "$consumer" || -L "$consumer" ]] \
   || [[ ! "$CONSUMER_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  die "The consumer checkout is missing or invalid."
fi

consumer_head=$(git -C "$consumer" rev-parse HEAD 2>/dev/null) \
  || die "Could not verify the consumer checkout commit."

if [[ "$consumer_head" != "$CONSUMER_SHA" ]]; then
  die "The consumer checkout does not match the requested commit."
fi

consumer_remote=$(git -C "$consumer" remote get-url origin 2>/dev/null) \
  || die "Could not verify the consumer checkout repository."

expected_consumer_remote="https://github.com/${CONSUMER_REPOSITORY}"

if [[ "$consumer_remote" != "$expected_consumer_remote" ]] \
   && [[ "$consumer_remote" != "${expected_consumer_remote}.git" ]]; then
  die "The consumer checkout does not match the requested repository."
fi

if [[ ! -d "$provider" || -L "$provider" ]] \
   || [[ ! "$PROVIDER_REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] \
   || [[ ! "$PROVIDER_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  die "The trusted provider checkout is missing or invalid."
fi

provider_remote=$(git -C "$provider" remote get-url origin 2>/dev/null) \
  || die "Could not verify the provider repository identity."

expected_provider_remote="https://github.com/${PROVIDER_REPO}"

if [[ "$provider_remote" != "$expected_provider_remote" ]] \
   && [[ "$provider_remote" != "${expected_provider_remote}.git" ]]; then
  die "The provider checkout does not match the reusable workflow repository."
fi

provider_head=$(git -C "$provider" rev-parse HEAD 2>/dev/null) \
  || die "Could not verify the provider checkout commit."

if [[ "$provider_head" != "$PROVIDER_SHA" ]]; then
  die "The provider checkout is not at the expected workflow commit."
fi

for scanner in \
  cli/src/hadolint/scan.js \
  cli/src/hadolint/process-report.js \
  cli/src/hadolint/compare-findings.js \
  cli/src/compare/source-findings.js; do

  entry=$(git -C "$provider" ls-tree "$PROVIDER_SHA" -- "$scanner" 2>/dev/null) \
    || die "Could not verify trusted Hadolint source: $scanner."

  metadata="${entry%%$'\t'*}"
  read -r mode object_type _ <<< "$metadata"

  if [[ "$mode" != "100644" && "$mode" != "100755" ]] \
     || [[ "$object_type" != "blob" ]] \
     || [[ ! -f "$provider/$scanner" || -L "$provider/$scanner" ]] \
     || ! git -C "$provider" diff --quiet "$PROVIDER_SHA" -- "$scanner"; then
    die "Trusted Hadolint source is missing or invalid: $scanner."
  fi
done
