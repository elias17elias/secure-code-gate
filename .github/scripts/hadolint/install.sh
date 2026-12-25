set -uo pipefail

install_started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "started=$install_started" >> "$GITHUB_OUTPUT"

install_dir="$RUNNER_TEMP/hadolint-bin"
install_log="$RUNNER_TEMP/hadolint-install.log"
binary="$install_dir/hadolint-linux-x86_64"

install_succeeded=1

if ! rm -rf -- "$install_dir" \
   || ! mkdir -p "$install_dir" \
   || ! : > "$install_log"; then
  install_succeeded=0
fi

if [[ "$install_succeeded" -eq 1 ]] \
   && ! curl --fail --silent --show-error --location --retry 3 \
     "https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-linux-x86_64" \
     --output "$binary" > "$install_log" 2>&1; then
  install_succeeded=0
fi

if [[ "$install_succeeded" -eq 1 ]]; then
  printf '%s  %s\n' "$HADOLINT_SHA256" "$binary" | sha256sum --check --status \
  >> "$install_log" 2>&1 || install_succeeded=0
fi

if [[ "$install_succeeded" -eq 1 ]] \
   && ! mv -- "$binary" "$install_dir/hadolint"; then
  install_succeeded=0
fi

binary="$install_dir/hadolint"
installed_version=""

if [[ "$install_succeeded" -eq 1 ]] && ! chmod 0755 "$binary"; then
  install_succeeded=0
fi

if [[ "$install_succeeded" -eq 1 ]]; then
  if ! installed_version=$("$binary" --version 2>/dev/null) \
     || ! grep -Eq '(^|[^0-9.])2[.]15[.]1([^0-9.]|$)' \
       <<< "$installed_version"; then
    install_succeeded=0
  fi
fi

install_finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "finished=$install_finished" >> "$GITHUB_OUTPUT"

if [[ "$install_succeeded" -ne 1 ]]; then
  echo "::error::Hadolint installation, checksum verification, or version verification failed; diagnostics were withheld."
  exit 1
fi

echo "$install_dir" >> "$GITHUB_PATH"
echo "version=$HADOLINT_VERSION" >> "$GITHUB_OUTPUT"
