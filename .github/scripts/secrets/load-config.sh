set -euo pipefail

provider=".gate-provider"

die() {
  echo "::error::$1"
  exit 1
}

if [[ ! "$PROVIDER_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  die "Invalid provider commit."
fi

# The checkout must be exactly the commit that contains this workflow.
if ! head=$(git -C "$provider" rev-parse HEAD 2>/dev/null) \
   || [[ "$head" != "$PROVIDER_SHA" ]]; then
  die "The provider checkout is not at the expected workflow commit."
fi

# Both files are required. Read them from the commit's tree, not from
# the working directory, and accept regular files only (no symlinks).
for name in .gitleaks.toml .gitleaksignore; do
  if ! entry=$(git -C "$provider" ls-tree "$PROVIDER_SHA" -- "$name" 2>/dev/null); then
    die "Could not read ${name} from the provider repository."
  fi
  mode="${entry%% *}"
  if [[ "$mode" != "100644" && "$mode" != "100755" ]]; then
    die "Required file ${name} is missing or is not a regular file in the provider repository at ${PROVIDER_SHA}."
  fi
done

if ! git -C "$provider" show "${PROVIDER_SHA}:.gitleaks.toml" > "$RUNNER_TEMP/gitleaks.toml"; then
  die "Could not retrieve .gitleaks.toml from the provider repository."
fi
if ! git -C "$provider" show "${PROVIDER_SHA}:.gitleaksignore" > "$RUNNER_TEMP/gitleaksignore"; then
  die "Could not retrieve .gitleaksignore from the provider repository."
fi

# An empty rules file would silently scan nothing. The ignore file may be empty.
if [[ ! -s "$RUNNER_TEMP/gitleaks.toml" ]]; then
  die "The provider .gitleaks.toml is empty."
fi

# Defense in depth: remove any scanner config the consumer repository
# carries so it can never be auto-discovered. Git-history scanning reads
# commits, not the working tree, so this does not change what is scanned.
rm -f -- .gitleaks.toml .gitleaksignore
