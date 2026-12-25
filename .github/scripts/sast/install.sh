set -uo pipefail

install_log="$RUNNER_TEMP/semgrep-install.log"
pipx_home="$RUNNER_TEMP/pipx-home"
pipx_bin="$RUNNER_TEMP/pipx-bin"
install_started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "started=$install_started" >> "$GITHUB_OUTPUT"
install_succeeded=1

if ! rm -rf -- "$pipx_home" "$pipx_bin" \
  || ! rm -f -- "$install_log"; then
  install_succeeded=0
fi

if ! command -v pipx >/dev/null 2>&1; then
  if [[ "$install_succeeded" -eq 1 ]] \
     && { ! sudo apt-get update -qq > "$install_log" 2>&1 \
     || ! sudo apt-get install --no-install-recommends -y -qq pipx \
       >> "$install_log" 2>&1; }; then
    install_succeeded=0
  fi
fi

if [[ "$install_succeeded" -eq 1 ]]; then
  if ! mkdir -p "$pipx_home" "$pipx_bin"; then
    install_succeeded=0
  else
    export PIPX_HOME="$pipx_home"
    export PIPX_BIN_DIR="$pipx_bin"
    if ! pipx install --force --python "$(command -v python3)" \
      "semgrep==${SEMGREP_VERSION}" > "$install_log" 2>&1; then
      install_succeeded=0
    fi
  fi
fi

if [[ "$install_succeeded" -eq 1 ]]; then
  echo "$pipx_bin" >> "$GITHUB_PATH"
  installed_version=$("$pipx_bin/semgrep" --version 2>/dev/null) \
    || install_succeeded=0
  if [[ "$install_succeeded" -eq 1 \
     && "$installed_version" != "$SEMGREP_VERSION" ]]; then
    install_succeeded=0
  fi
fi

install_finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "finished=$install_finished" >> "$GITHUB_OUTPUT"
if [[ "$install_succeeded" -ne 1 ]]; then
  echo "::error::Semgrep installation or version verification failed; diagnostics were withheld."
  exit 1
fi
echo "version=$installed_version" >> "$GITHUB_OUTPUT"
