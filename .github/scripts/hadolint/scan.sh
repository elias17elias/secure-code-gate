set -uo pipefail

scan_started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "started=$scan_started" >> "$GITHUB_OUTPUT"
echo "exit_code=null" >> "$GITHUB_OUTPUT"

if ! mkdir -p "$(dirname "$SCAN_LOG")"; then
  echo "finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$GITHUB_OUTPUT"
  echo "::error::Could not create the temporary Hadolint scan directory."
  exit 1
fi

if node --input-type=module -e '
  import { appendFile, writeFile } from "node:fs/promises";
  import { pathToFileURL } from "node:url";

  try {
    const { runHadolintScan } = await import(
      pathToFileURL(process.env.HADOLINT_SCANNER).href
    );

    const { foundDockerfiles, findings } = await runHadolintScan(process.env.CONSUMER_DIR);

    if (!Array.isArray(findings)) {
      throw new Error("Scanner result is not an array.");
    }
    
    if (typeof foundDockerfiles !== "boolean") {
      throw new Error("Scanner result does not include foundDockerfiles boolean.");
    }

    await writeFile(
      process.env.FINDINGS_OUTPUT,
      `${JSON.stringify(findings, null, 2)}\n`,
      "utf8",
    );

    await appendFile(
      process.env.GITHUB_OUTPUT,
      `found_dockerfiles=${foundDockerfiles}\n`,
    );
  } catch {
    process.exitCode = 1;
  }
' > "$SCAN_LOG" 2>&1; then
  echo "exit_code=0" >> "$GITHUB_OUTPUT"
  echo "finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$GITHUB_OUTPUT"
else
  echo "finished=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$GITHUB_OUTPUT"
  echo "::error::Hadolint scan failed; diagnostics were withheld."
  exit 1
fi
