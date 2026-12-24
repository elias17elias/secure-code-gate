import { readFile, writeFile } from "node:fs/promises";

import { evaluatePolicy, loadPolicy, PolicyConfigError } from "./policy.js";

const readJson = async (path) => JSON.parse(await readFile(path, "utf8"));

// Arguments: policy.json aggregation.json findings.json osv-violations.json output.json
try {
  const [policyPath, aggregationPath, findingsPath, osvPath, outputPath] = process.argv.slice(2);
  if (!outputPath || !policyPath.endsWith(".json")) {
    throw new PolicyConfigError("Expected five paths, with a .json policy first.");
  }
  const { scanners } = await readJson(aggregationPath);
  // OSV is validated by the workflow and arrives as extra violations.
  const statuses = Object.fromEntries(
    ["gitleaks", "semgrep", "hadolint"].map((name) => [name, scanners[name]?.status ?? "missing"]),
  );
  const result = evaluatePolicy({
    findings: await readJson(findingsPath),
    statuses,
    thresholds: await loadPolicy(policyPath),
    extraViolations: await readJson(osvPath),
  });
  await writeFile(outputPath, `${JSON.stringify(result, null, 2)}\n`);
} catch (error) {
  const message = error instanceof PolicyConfigError ? error.message : "Policy evaluation failed.";
  console.log(`::error::${message}`);
  process.exitCode = 1;
}
