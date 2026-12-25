set -euo pipefail

if [[ ! -d "$BASE_DIR" || -L "$BASE_DIR" ]] \
   || [[ ! "$BASE_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  echo "::error::The exact comparison base checkout is missing or invalid."
  exit 1
fi

base_head=$(git -C "$BASE_DIR" rev-parse HEAD 2>/dev/null) \
  || { echo "::error::Could not verify the comparison base commit."; exit 1; }

if [[ "$base_head" != "$BASE_SHA" ]]; then
  echo "::error::The base checkout does not match the requested commit."
  exit 1
fi

base_remote=$(git -C "$BASE_DIR" remote get-url origin 2>/dev/null) \
  || { echo "::error::Could not verify the base checkout repository."; exit 1; }

expected_remote="https://github.com/${CONSUMER_REPOSITORY}"
if [[ "$base_remote" != "$expected_remote" ]] \
   && [[ "$base_remote" != "${expected_remote}.git" ]]; then
  echo "::error::The base checkout does not match the consumer repository."
  exit 1
fi
