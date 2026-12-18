import assert from "node:assert/strict";
import test from "node:test";

import { createProgram } from "../../src/cli.js";
import { GitleaksReportValidationError } from "../../src/gitleaks/process-report.js";
import { GitleaksScanError, runGitleaksScan } from "../../src/gitleaks/scan.js";

const findingReport = JSON.stringify([
  {
    RuleID: "generic-api-key",
    Description: "Generic API Key",
    File: "src/config.js",
    StartLine: 12,
    EndLine: 12,
    Commit: "0123456789abcdef0123456789abcdef01234567",
    Date: "2026-12-03T10:00:00Z",
    Fingerprint: "example-fingerprint",
    Tags: [],
    Secret: null,
  },
]);

function createHarness({
  reportContent = "[]",
  scannerExitCode,
  readError,
  sourceIsDirectory = true,
  sourceStatError,
  cleanupError,
} = {}) {
  const calls = {
    execFile: [],
    mkdtemp: [],
    readFile: [],
    rm: [],
  };
  const dependencies = {
    cwd: () => "/workspace/project",
    execFile: async (...args) => {
      calls.execFile.push(args);
      if (scannerExitCode !== undefined && scannerExitCode !== 0) {
        throw Object.assign(new Error("scanner output contains a secret"), {
          code: scannerExitCode,
        });
      }
    },
    mkdtemp: async (prefix) => {
      calls.mkdtemp.push(prefix);
      return "/system-temp/secure-code-gate-gitleaks-test";
    },
    readFile: async (...args) => {
      calls.readFile.push(args);
      if (readError) {
        throw readError;
      }
      return reportContent;
    },
    realpath: async (path) => path,
    rm: async (...args) => {
      calls.rm.push(args);
      if (cleanupError) {
        throw cleanupError;
      }
    },
    stat: async () => {
      if (sourceStatError) {
        throw sourceStatError;
      }
      return { isDirectory: () => sourceIsDirectory };
    },
    tmpdir: () => "/system-temp",
  };

  return { calls, dependencies };
}

test("scan --help describes the scan command and source option", async () => {
  let output = "";
  const program = createProgram({
    stdout: { write: (text) => (output += text) },
    stderr: { write: () => { } },
  });

  await assert.rejects(
    program.parseAsync(["scan", "--help"], { from: "user" }),
    (error) => error.code === "commander.helpDisplayed",
  );
  assert.match(output, /Usage: secure-code-gate scan/);
  assert.match(output, /--source <path>/);
  assert.match(
    output,
    /security issues with Gitleaks, Semgrep, OSV-Scanner, and\s+Hadolint/,
  );
});

test("uses directory scanning with the current working directory by default", async () => {
  const { calls, dependencies } = createHarness();

  await runGitleaksScan(undefined, dependencies);

  assert.deepEqual(calls.execFile[0][1], [
    "dir",
    "/workspace/project",
    "--exit-code",
    "2",
    "--redact=100",
    "--report-format",
    "json",
    "--report-path",
    "/system-temp/secure-code-gate-gitleaks-test/report.json",
    "--no-banner",
  ]);
  assert.equal(calls.execFile[0][1].includes("git"), false);
});

test("resolves an explicit source path before scanning", async () => {
  const { calls, dependencies } = createHarness();

  await runGitleaksScan("./my-project", dependencies);

  assert.equal(calls.execFile[0][1][0], "dir");
  assert.equal(calls.execFile[0][1][1], "/workspace/project/my-project");
});

test("rejects an invalid source path before executing Gitleaks", async () => {
  const { calls, dependencies } = createHarness({
    sourceStatError: Object.assign(new Error("private path"), { code: "ENOENT" }),
  });

  await assert.rejects(
    runGitleaksScan("./missing", dependencies),
    (error) =>
      error instanceof GitleaksScanError &&
      error.message.includes("Source path does not exist"),
  );
  assert.equal(calls.execFile.length, 0);
});

test("rejects a source that is not a directory", async () => {
  const { calls, dependencies } = createHarness({ sourceIsDirectory: false });

  await assert.rejects(
    runGitleaksScan("./file.txt", dependencies),
    /Source path must be a directory/,
  );
  assert.equal(calls.execFile.length, 0);
});

test("reports when Gitleaks is unavailable without exposing process output", async () => {
  const { dependencies } = createHarness({ scannerExitCode: "ENOENT" });

  await assert.rejects(runGitleaksScan(undefined, dependencies), (error) => {
    assert.ok(error instanceof GitleaksScanError);
    assert.match(error.message, /Gitleaks is unavailable/);
    assert.equal(error.message.includes("scanner output contains a secret"), false);
    return true;
  });
});

test("accepts exit code 0 and processes an empty report", async () => {
  const { calls, dependencies } = createHarness({ reportContent: "[]" });

  assert.deepEqual(await runGitleaksScan(undefined, dependencies), []);
  assert.equal(calls.execFile[0][0], "gitleaks");
  assert.deepEqual(calls.execFile[0][1], [
    "dir",
    "/workspace/project",
    "--exit-code",
    "2",
    "--redact=100",
    "--report-format",
    "json",
    "--report-path",
    "/system-temp/secure-code-gate-gitleaks-test/report.json",
    "--no-banner",
  ]);
  assert.equal(calls.execFile[0][2].shell, false);
});

test("accepts exit code 2 and processes findings", async () => {
  const { dependencies } = createHarness({
    reportContent: findingReport,
    scannerExitCode: 2,
  });

  const findings = await runGitleaksScan(undefined, dependencies);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].tool, "gitleaks");
  assert.equal(findings[0].ruleId, "generic-api-key");
});

test("rejects unexpected scanner exit codes", async () => {
  const { dependencies } = createHarness({ scannerExitCode: 3 });

  await assert.rejects(
    runGitleaksScan(undefined, dependencies),
    /Gitleaks scan failed with exit code 3/,
  );
});

for (const scannerExitCode of [0, 2]) {
  test(`treats a missing report as an error after exit code ${scannerExitCode}`, async () => {
    const { dependencies } = createHarness({
      scannerExitCode,
      readError: Object.assign(new Error("missing"), { code: "ENOENT" }),
    });

    await assert.rejects(
      runGitleaksScan(undefined, dependencies),
      /Gitleaks did not create a report/,
    );
  });
}

test("rejects an empty report file", async () => {
  const { dependencies } = createHarness({ reportContent: " \n\t" });

  await assert.rejects(runGitleaksScan(undefined, dependencies), /report is empty/);
});

test("rejects malformed JSON without exposing its contents", async () => {
  const { dependencies } = createHarness({
    reportContent: '{"Secret":"private-value"',
  });

  await assert.rejects(runGitleaksScan(undefined, dependencies), (error) => {
    assert.ok(error instanceof GitleaksScanError);
    assert.match(error.message, /contains invalid JSON/);
    assert.equal(error.message.includes("private-value"), false);
    return true;
  });
});

test("uses the shared processor to reject structurally invalid JSON", async () => {
  const { dependencies } = createHarness({ reportContent: '{"unexpected":"value"}' });

  await assert.rejects(
    runGitleaksScan(undefined, dependencies),
    GitleaksReportValidationError,
  );
});

test("cleans up the temporary directory after success", async () => {
  const { calls, dependencies } = createHarness({ reportContent: "[]" });

  await runGitleaksScan(undefined, dependencies);

  assert.deepEqual(calls.rm, [
    ["/system-temp/secure-code-gate-gitleaks-test", { recursive: true, force: true }],
  ]);
});

test("cleans up the temporary directory after a scan failure", async () => {
  const { calls, dependencies } = createHarness({ scannerExitCode: 3 });

  await assert.rejects(runGitleaksScan(undefined, dependencies), GitleaksScanError);
  assert.deepEqual(calls.rm, [
    ["/system-temp/secure-code-gate-gitleaks-test", { recursive: true, force: true }],
  ]);
});

test("preserves the scan error when cleanup also fails", async () => {
  const { calls, dependencies } = createHarness({
    scannerExitCode: 3,
    cleanupError: new Error("cleanup failure"),
  });

  await assert.rejects(runGitleaksScan(undefined, dependencies), (error) => {
    assert.ok(error instanceof GitleaksScanError);
    assert.match(error.message, /Gitleaks scan failed with exit code 3/);
    assert.equal(error.message.includes("cleanup failure"), false);
    return true;
  });
  assert.equal(calls.rm.length, 1);
});

test("reports cleanup failure when scanning succeeds", async () => {
  const { calls, dependencies } = createHarness({
    reportContent: "[]",
    cleanupError: new Error("cleanup failure"),
  });

  await assert.rejects(runGitleaksScan(undefined, dependencies), (error) => {
    assert.ok(error instanceof GitleaksScanError);
    assert.match(error.message, /Could not clean up temporary scan files/);
    assert.equal(error.message.includes("cleanup failure"), false);
    return true;
  });
  assert.equal(calls.rm.length, 1);
});

test("the CLI prints normalized JSON and sets the findings exit code", async () => {
  const { dependencies } = createHarness({
    reportContent: findingReport,
    scannerExitCode: 2,
  });
  let output = "";
  let exitCode;
  const program = createProgram({
    scanDependencies: dependencies,
    semgrepScan: async () => [],
    osvScan: async () => [],
    hadolintScan: async () => ({
      foundDockerfiles: true,
      findings: [],
    }),
    stdout: { write: (text) => (output += text) },
    stderr: { write: () => { } },
    setExitCode: (code) => {
      exitCode = code;
    },
  });

  await program.parseAsync(["scan"], { from: "user" });

  assert.equal(exitCode, 2);
  assert.equal(JSON.parse(output)[0].ruleId, "generic-api-key");
});
