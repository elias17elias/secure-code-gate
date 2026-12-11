import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const workflow = await readFile(
  new URL("../../../.github/workflows/gate.yml", import.meta.url),
  "utf8",
);

function extractRunBlock(stepName) {
  const lines = workflow.split("\n");
  const stepMarker = `      - name: ${stepName}`;
  const stepStart = lines.indexOf(stepMarker);
  assert.notEqual(stepStart, -1, `Missing workflow step: ${stepName}`);
  const nextStep = lines.findIndex(
    (line, index) => index > stepStart && line.startsWith("      - name: "),
  );
  const stepEnd = nextStep === -1 ? lines.length : nextStep;
  const runLine = lines.findIndex(
    (line, index) => index >= stepStart && index < stepEnd && line === "        run: |",
  );
  assert.notEqual(runLine, -1, `Missing run block in workflow step: ${stepName}`);
  const scriptLines = lines.slice(runLine + 1, stepEnd);
  while (scriptLines.at(-1) === "") {
    scriptLines.pop();
  }
  return scriptLines.map((line) => line.slice(10)).join("\n");
}

const statusScript = extractRunBlock("Generate OSV status.json");
const compareScript = extractRunBlock("Compare PR findings against base findings");

const statusDefaults = {
  OSV_SCANNER_VERSION: "2.7.1",
  INSTALL_STARTED: "",
  INSTALL_FINISHED: "",
  PR_SCAN_STARTED: "",
  PR_SCAN_FINISHED: "",
  PR_SCANNER_EXIT_CODE: "1",
  PR_FINDINGS_COUNT: "3",
  COMPARED_PR_FINDINGS_COUNT: "3",
  BASE_SCAN_STARTED: "",
  BASE_SCAN_FINISHED: "",
  BASE_SCANNER_EXIT_CODE: "1",
  BASE_FINDINGS_COUNT: "2",
  NEW_FINDINGS_COUNT: "1",
  EXISTING_FINDINGS_COUNT: "2",
  CONSUMER_OUTCOME: "success",
  VALIDATE_BASE_OUTCOME: "success",
  BASE_CHECKOUT_OUTCOME: "success",
  BASE_VERIFY_OUTCOME: "success",
  PROVIDER_IDENTITY_OUTCOME: "success",
  PROVIDER_OUTCOME: "success",
  PROVIDER_VERIFY_OUTCOME: "success",
  INSTALL_OUTCOME: "success",
  PREPARE_OUTCOME: "success",
  PR_SCAN_OUTCOME: "success",
  PR_NORMALIZE_OUTCOME: "success",
  VALIDATE_PR_OUTCOME: "success",
  BASE_SCAN_OUTCOME: "success",
  BASE_NORMALIZE_OUTCOME: "success",
  VALIDATE_BASE_REPORT_OUTCOME: "success",
  COMPARE_OUTCOME: "success",
  NON_PR_OUTCOME: "skipped",
  EVENT_NAME: "pull_request",
  EVENT_ACTION: "opened",
  CONSUMER_REPOSITORY: "owner/repo",
  CONSUMER_COMMIT_SHA: "a".repeat(40),
  PR_BASE_SHA: "b".repeat(40),
};

async function withStatus(overrides, callback) {
  const directory = await mkdtemp(join(tmpdir(), "osv-workflow-status-"));
  const artifactDirectory = join(directory, "osv-scan");
  const outputPath = join(directory, "github-output");
  await mkdir(artifactDirectory);
  await writeFile(join(artifactDirectory, "new-findings.json"), "[]\n");
  await writeFile(join(artifactDirectory, "existing-findings.json"), "[]\n");

  try {
    const result = spawnSync("bash", ["-c", statusScript], {
      encoding: "utf8",
      env: {
        ...process.env,
        ...statusDefaults,
        ...overrides,
        RUNNER_TEMP: directory,
        GITHUB_OUTPUT: outputPath,
      },
    });
    const status = JSON.parse(
      await readFile(join(artifactDirectory, "status.json"), "utf8"),
    );
    const outputLines = await readFile(outputPath, "utf8");
    const outputs = Object.fromEntries(
      outputLines
        .trimEnd()
        .split("\n")
        .map((line) => {
          const separator = line.indexOf("=");
          return [line.slice(0, separator), line.slice(separator + 1)];
        }),
    );
    await callback({ result, status, outputs, artifactDirectory });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

test("provider checkout failure is not classified as a base checkout failure", async () => {
  await withStatus(
    {
      PROVIDER_OUTCOME: "failure",
      PROVIDER_VERIFY_OUTCOME: "skipped",
      BASE_CHECKOUT_OUTCOME: "skipped",
      BASE_VERIFY_OUTCOME: "skipped",
      BASE_SCAN_OUTCOME: "skipped",
      BASE_NORMALIZE_OUTCOME: "skipped",
      VALIDATE_BASE_REPORT_OUTCOME: "skipped",
    },
    ({ result, status }) => {
      assert.equal(result.status, 1);
      assert.equal(status.status, "provider_setup_error");
      assert.equal(status.error_type, "provider_checkout_error");
      assert.equal(status.base_scan_status, "not_run");
    },
  );
});

test("trusted-tool verification failure is reported as a provider setup failure", async () => {
  await withStatus(
    {
      PROVIDER_VERIFY_OUTCOME: "failure",
      BASE_SCAN_OUTCOME: "skipped",
      BASE_NORMALIZE_OUTCOME: "skipped",
      VALIDATE_BASE_REPORT_OUTCOME: "skipped",
    },
    ({ result, status }) => {
      assert.equal(result.status, 1);
      assert.equal(status.status, "provider_setup_error");
      assert.equal(status.error_type, "trusted_tool_verification_error");
      assert.equal(status.base_scan_status, "not_run");
    },
  );
});

test("actual base checkout failure is reported as a base checkout failure", async () => {
  await withStatus(
    {
      BASE_CHECKOUT_OUTCOME: "failure",
      BASE_VERIFY_OUTCOME: "skipped",
      PROVIDER_VERIFY_OUTCOME: "skipped",
      BASE_SCAN_OUTCOME: "skipped",
      BASE_NORMALIZE_OUTCOME: "skipped",
      VALIDATE_BASE_REPORT_OUTCOME: "skipped",
    },
    ({ result, status }) => {
      assert.equal(result.status, 1);
      assert.equal(status.status, "base_checkout_error");
      assert.equal(status.error_type, "base_checkout_error");
      assert.equal(status.base_scan_status, "error");
    },
  );
});

test("base checkout verification failure is reported accurately", async () => {
  await withStatus(
    {
      BASE_VERIFY_OUTCOME: "failure",
      PROVIDER_VERIFY_OUTCOME: "skipped",
      BASE_SCAN_OUTCOME: "skipped",
      BASE_NORMALIZE_OUTCOME: "skipped",
      VALIDATE_BASE_REPORT_OUTCOME: "skipped",
    },
    ({ result, status }) => {
      assert.equal(result.status, 1);
      assert.equal(status.status, "base_checkout_error");
      assert.equal(status.error_type, "base_checkout_verification_error");
      assert.equal(status.base_scan_status, "error");
    },
  );
});

test("base SHA validation failure is not classified as a checkout failure", async () => {
  await withStatus(
    {
      VALIDATE_BASE_OUTCOME: "failure",
      PROVIDER_IDENTITY_OUTCOME: "skipped",
      PROVIDER_OUTCOME: "skipped",
      PROVIDER_VERIFY_OUTCOME: "skipped",
      BASE_CHECKOUT_OUTCOME: "skipped",
      BASE_VERIFY_OUTCOME: "skipped",
      BASE_SCAN_OUTCOME: "skipped",
      BASE_NORMALIZE_OUTCOME: "skipped",
      VALIDATE_BASE_REPORT_OUTCOME: "skipped",
    },
    ({ result, status }) => {
      assert.equal(result.status, 1);
      assert.equal(status.status, "base_sha_validation_error");
      assert.equal(status.error_type, "base_sha_validation_error");
      assert.equal(status.base_scan_status, "not_run");
    },
  );
});

test("PR scan and report-normalization failures identify their stage", async () => {
  const cases = [
    {
      PR_SCAN_OUTCOME: "failure",
      PR_NORMALIZE_OUTCOME: "skipped",
      VALIDATE_PR_OUTCOME: "skipped",
      COMPARE_OUTCOME: "skipped",
      expectedStatus: "scanner_error",
      expectedError: "pr_scan_error",
    },
    {
      PR_NORMALIZE_OUTCOME: "failure",
      VALIDATE_PR_OUTCOME: "skipped",
      COMPARE_OUTCOME: "skipped",
      expectedStatus: "report_processing_error",
      expectedError: "pr_report_processing_error",
    },
  ];
  for (const { expectedStatus, expectedError, ...overrides } of cases) {
    await withStatus(overrides, ({ result, status }) => {
      assert.equal(result.status, 1);
      assert.equal(status.status, expectedStatus);
      assert.equal(status.error_type, expectedError);
    });
  }
});

test("failed PR scans do not fabricate findings counts", async () => {
  await withStatus(
    {
      PR_SCAN_OUTCOME: "failure",
      PR_NORMALIZE_OUTCOME: "skipped",
      VALIDATE_PR_OUTCOME: "skipped",
      PR_FINDINGS_COUNT: "",
      COMPARED_PR_FINDINGS_COUNT: "",
      NEW_FINDINGS_COUNT: "",
      EXISTING_FINDINGS_COUNT: "",
      COMPARE_OUTCOME: "skipped",
    },
    ({ result, status, outputs }) => {
      assert.equal(result.status, 1);
      assert.equal(status.findings, null);
      assert.equal(status.pr_findings, null);
      assert.equal(status.new_findings, null);
      assert.equal(status.existing_findings, null);
      assert.equal(outputs.findings_count, "");
    },
  );
});

test("base scan and report-normalization failures identify their stage", async () => {
  const cases = [
    {
      BASE_SCAN_OUTCOME: "failure",
      BASE_NORMALIZE_OUTCOME: "skipped",
      VALIDATE_BASE_REPORT_OUTCOME: "skipped",
      COMPARE_OUTCOME: "skipped",
      expectedStatus: "base_scan_error",
      expectedError: "base_scan_error",
    },
    {
      BASE_NORMALIZE_OUTCOME: "failure",
      VALIDATE_BASE_REPORT_OUTCOME: "skipped",
      COMPARE_OUTCOME: "skipped",
      expectedStatus: "base_report_processing_error",
      expectedError: "base_report_processing_error",
    },
  ];
  for (const { expectedStatus, expectedError, ...overrides } of cases) {
    await withStatus(overrides, ({ result, status }) => {
      assert.equal(result.status, 1);
      assert.equal(status.status, expectedStatus);
      assert.equal(status.error_type, expectedError);
    });
  }
});

test("failed comparisons do not report a successful findings partition", async () => {
  await withStatus(
    { COMPARE_OUTCOME: "failure" },
    ({ result, status, outputs }) => {
      assert.equal(result.status, 1);
      assert.equal(status.status, "comparison_error");
      assert.equal(status.comparison_status, "error");
      assert.equal(status.findings, 3);
      assert.equal(status.pr_findings, 3);
      assert.equal(status.new_findings, null);
      assert.equal(status.existing_findings, null);
      assert.equal(outputs.scan_status, "comparison_error");
      assert.equal(outputs.findings_count, "");
    },
  );
});

test("status counts separate new and existing findings while reporting the PR total", async () => {
  await withStatus({}, ({ result, status, outputs }) => {
    assert.equal(result.status, 0);
    assert.equal(status.status, "findings");
    assert.equal(status.findings, 3);
    assert.equal(status.pr_findings, 3);
    assert.equal(status.new_findings, 1);
    assert.equal(status.existing_findings, 2);
    assert.equal(outputs.scan_status, "findings");
    assert.equal(outputs.findings_count, "1");
  });
});

test("non-PR events count all findings as new and report no existing findings", async () => {
  for (const eventName of ["push", "workflow_dispatch"]) {
    await withStatus(
      {
        EVENT_NAME: eventName,
        PR_FINDINGS_COUNT: "3",
        NEW_FINDINGS_COUNT: "3",
        EXISTING_FINDINGS_COUNT: "0",
        BASE_FINDINGS_COUNT: "",
        VALIDATE_BASE_OUTCOME: "skipped",
        BASE_CHECKOUT_OUTCOME: "skipped",
        BASE_VERIFY_OUTCOME: "skipped",
        BASE_SCAN_OUTCOME: "skipped",
        BASE_NORMALIZE_OUTCOME: "skipped",
        VALIDATE_BASE_REPORT_OUTCOME: "skipped",
        COMPARE_OUTCOME: "skipped",
        NON_PR_OUTCOME: "success",
      },
      ({ result, status, outputs }) => {
        assert.equal(result.status, 0);
        assert.equal(status.status, "findings");
        assert.equal(status.comparison_status, "not_applicable");
        assert.equal(status.findings, 3);
        assert.equal(status.pr_findings, 3);
        assert.equal(status.new_findings, 3);
        assert.equal(status.existing_findings, 0);
        assert.equal(outputs.findings_count, "3");
      },
    );
  }
});

test("validates the comparison partition and rejects incomplete output", async () => {
  const directory = await mkdtemp(join(tmpdir(), "osv-comparison-partition-"));
  const rawDirectory = join(directory, "osv-raw");
  const comparatorPath = join(directory, "incomplete-comparator.mjs");
  const prPath = join(directory, "pr-findings.json");
  const basePath = join(directory, "base-findings.json");
  const newPath = join(directory, "new-findings.json");
  const existingPath = join(directory, "existing-findings.json");
  const outputPath = join(directory, "github-output");

  try {
    await mkdir(rawDirectory);
    await writeFile(prPath, '[{"ruleId":"A"},{"ruleId":"B"}]\n');
    await writeFile(basePath, "[]\n");
    await writeFile(
      comparatorPath,
      [
        'import { writeFileSync } from "node:fs";',
        'writeFileSync(process.argv[4], \'[{"ruleId":"A"}]\\n\');',
        'writeFileSync(process.argv[5], "[]\\n");',
        "",
      ].join("\n"),
    );
    const result = spawnSync("bash", ["-c", compareScript], {
      encoding: "utf8",
      env: {
        ...process.env,
        COMPARATOR: comparatorPath,
        PR_FINDINGS: prPath,
        BASE_FINDINGS: basePath,
        NEW_FINDINGS: newPath,
        EXISTING_FINDINGS: existingPath,
        RUNNER_TEMP: directory,
        GITHUB_OUTPUT: outputPath,
      },
    });

    assert.equal(result.status, 1);
    assert.match(result.stdout, /did not partition all PR findings/);
    await assert.rejects(readFile(outputPath, "utf8"), { code: "ENOENT" });
    await assert.rejects(readFile(newPath, "utf8"), { code: "ENOENT" });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("empty findings remain a valid successful comparison", async () => {
  await withStatus(
    {
      PR_SCANNER_EXIT_CODE: "0",
      PR_FINDINGS_COUNT: "0",
      COMPARED_PR_FINDINGS_COUNT: "0",
      BASE_SCANNER_EXIT_CODE: "0",
      BASE_FINDINGS_COUNT: "0",
      NEW_FINDINGS_COUNT: "0",
      EXISTING_FINDINGS_COUNT: "0",
    },
    ({ result, status, outputs }) => {
      assert.equal(result.status, 0);
      assert.equal(status.status, "clean");
      assert.equal(status.comparison_status, "success");
      assert.equal(status.findings, 0);
      assert.equal(status.pr_findings, 0);
      assert.equal(status.new_findings, 0);
      assert.equal(status.existing_findings, 0);
      assert.equal(outputs.scan_status, "clean");
      assert.equal(outputs.findings_count, "0");
    },
  );
});
