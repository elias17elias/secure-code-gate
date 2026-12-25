set -uo pipefail

install_started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "started=$install_started" >> "$GITHUB_OUTPUT"

install_dir="$RUNNER_TEMP/osv-scanner"
install_log="$RUNNER_TEMP/osv-install.log"
binary="$install_dir/osv-scanner"

install_succeeded=1

if ! rm -rf -- "$install_dir" || ! mkdir -p "$install_dir"; then
  install_succeeded=0
fi

if [[ "$install_succeeded" -eq 1 ]] \
   && ! curl --fail --silent --show-error --location --retry 3 \
     "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_amd64" \
     --output "$binary" > "$install_log" 2>&1; then
  install_succeeded=0
fi

if [[ "$install_succeeded" -eq 1 ]]; then
  printf '%s  %s\n' "$OSV_SCANNER_SHA256" "$binary" | sha256sum --check --status \
    >> "$install_log" 2>&1 || install_succeeded=0
fi

if [[ "$install_succeeded" -eq 1 ]] && ! chmod 0755 "$binary"; then
  install_succeeded=0
fi

if [[ "$install_succeeded" -eq 1 ]]; then
  if ! installed_version=$("$binary" --version 2>/dev/null) \
     || ! grep -Fxq \
       "osv-scanner version: ${OSV_SCANNER_VERSION}" \
       <<< "$installed_version"; then
    install_succeeded=0
  fi
fi

install_finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "finished=$install_finished" >> "$GITHUB_OUTPUT"

if [[ "$install_succeeded" -ne 1 ]]; then
  echo "::error::OSV-Scanner installation, checksum verification, or version verification failed."
  exit 1
fi

echo "$install_dir" >> "$GITHUB_PATH"
echo "version=$OSV_SCANNER_VERSION" >> "$GITHUB_OUTPUT"
