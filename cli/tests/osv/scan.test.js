import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { OSVReportValidationError } from "../../src/osv/process-report.js";
import { OSVScanError, runOSVScan } from "../../src/osv/scan.js";

const findingReport = JSON.stringify(
  JSON.parse(
    readFileSync(new URL("./fixtures/osv-report.json", import.meta.url), "utf8"),
  ),
);

function createHarness({
  reportContent = '{"results":[]}',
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
        throw Object.assign(new Error("scanner output may be sensitive"), {
          code: scannerExitCode,
        });
      }
    },
    mkdtemp: async (prefix) => {
      calls.mkdtemp.push(prefix);
      return "/system-temp/secure-code-gate-osv-test";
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

test("runs recursive JSON scanning with shell execution disabled", async () => {
  const { calls, dependencies } = createHarness();

  assert.deepEqual(await runOSVScan(undefined, dependencies), []);
  assert.equal(calls.execFile[0][0], "osv-scanner");
  assert.deepEqual(calls.execFile[0][1], [
    "scan",
    "source",
    "-r",
    "--format",
    "json",
    "--verbosity",
    "error",
    "--output-file",
    "/system-temp/secure-code-gate-osv-test/report.json",
    "/workspace/project",
  ]);
  assert.equal(calls.execFile[0][2].shell, false);
  assert.equal(calls.execFile[0][2].encoding, "utf8");
  assert.deepEqual(calls.mkdtemp, ["/system-temp/secure-code-gate-osv-"]);
});

test("resolves an explicit source path before scanning", async () => {
  const { calls, dependencies } = createHarness();

  await runOSVScan("./my-project", dependencies);

  assert.equal(calls.execFile[0][1].at(-1), "/workspace/project/my-project");
});

test("rejects invalid source paths before executing OSV-Scanner", async () => {
  for (const [source, options, expectedMessage] of [
    [
      "./missing",
      { sourceStatError: Object.assign(new Error("missing"), { code: "ENOENT" }) },
      /Source path does not exist/,
    ],
    ["./file.txt", { sourceIsDirectory: false }, /Source path must be a directory/],
  ]) {
    const { calls, dependencies } = createHarness(options);
    await assert.rejects(runOSVScan(source, dependencies), expectedMessage);
    assert.equal(calls.execFile.length, 0);
  }
});

test("reports a missing OSV-Scanner executable without exposing process output", async () => {
  const { dependencies } = createHarness({ scannerExitCode: "ENOENT" });

  await assert.rejects(runOSVScan(undefined, dependencies), (error) => {
    assert.ok(error instanceof OSVScanError);
    assert.match(error.message, /OSV-Scanner is unavailable/);
    assert.equal(error.message.includes("scanner output may be sensitive"), false);
    return true;
  });
});

test("accepts exit code 0 with no findings and exit code 1 with findings", async () => {
  const clean = createHarness({ reportContent: '{"results":[]}' });
  assert.deepEqual(await runOSVScan(undefined, clean.dependencies), []);

  const vulnerable = createHarness({
    reportContent: findingReport,
    scannerExitCode: 1,
  });
  const findings = await runOSVScan(undefined, vulnerable.dependencies);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].tool, "osv-scanner");
  assert.equal(findings[0].file, "go.mod");
  assert.equal(findings[0].line, null);
});

test("fails closed when the exit code disagrees with report findings", async () => {
  for (const [reportContent, scannerExitCode] of [
    [findingReport, 0],
    ['{"results":[]}', 1],
  ]) {
    const { dependencies } = createHarness({ reportContent, scannerExitCode });
    await assert.rejects(
      runOSVScan(undefined, dependencies),
      /exit code does not match the report findings/,
    );
  }
});

test("rejects unexpected scanner exit codes", async () => {
  const { dependencies } = createHarness({ scannerExitCode: 2 });

  await assert.rejects(
    runOSVScan(undefined, dependencies),
    /OSV-Scanner scan failed with exit code 2/,
  );
});

test("rejects missing, empty, and invalid JSON reports", async () => {
  const missing = createHarness({
    readError: Object.assign(new Error("missing report"), { code: "ENOENT" }),
  });
  await assert.rejects(runOSVScan(undefined, missing.dependencies), /did not create a report/);

  for (const reportContent of [" \n\t", '{"results":']) {
    const { dependencies } = createHarness({ reportContent });
    await assert.rejects(runOSVScan(undefined, dependencies), OSVScanError);
  }
});

test("uses the shared processor to reject invalid report structures", async () => {
  const { dependencies } = createHarness({
    reportContent: '{"results":[null]}',
  });

  await assert.rejects(runOSVScan(undefined, dependencies), OSVReportValidationError);
});

test("cleans up temporary files after success, scanner failure, and report failure", async () => {
  for (const options of [
    {},
    { scannerExitCode: 2 },
    { reportContent: "not json" },
  ]) {
    const { calls, dependencies } = createHarness(options);
    if (options.scannerExitCode === undefined && options.reportContent === undefined) {
      await runOSVScan(undefined, dependencies);
    } else {
      await assert.rejects(runOSVScan(undefined, dependencies), OSVScanError);
    }
    assert.deepEqual(calls.rm, [
      [
        "/system-temp/secure-code-gate-osv-test",
        { recursive: true, force: true },
      ],
    ]);
  }
});

test("reports cleanup failure after a successful scan", async () => {
  const { dependencies } = createHarness({
    cleanupError: new Error("cleanup details"),
  });

  await assert.rejects(
    runOSVScan(undefined, dependencies),
    /Could not clean up temporary scan files/,
  );
});

test("preserves a scanner failure when cleanup also fails", async () => {
  const { dependencies } = createHarness({
    scannerExitCode: 2,
    cleanupError: new Error("cleanup details"),
  });

  await assert.rejects(runOSVScan(undefined, dependencies), (error) => {
    assert.ok(error instanceof OSVScanError);
    assert.match(error.message, /scan failed with exit code 2/);
    assert.equal(error.message.includes("cleanup details"), false);
    return true;
  });
});
