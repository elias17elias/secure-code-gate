import assert from "node:assert/strict";
import test from "node:test";

import {
  runSemgrepScan,
  SemgrepScanError,
} from "../../src/semgrep/scan.js";

const findingReport = JSON.stringify({
  errors: [],
  results: [
    {
      check_id: "javascript.express.ssrf",
      path: "src/app.js",
      start: { line: 9, col: 1 },
      end: { line: 9, col: 20 },
      extra: {
        message: "Tainted URL reaches fetch.",
        severity: "ERROR",
        fingerprint: "example-fingerprint",
        metadata: { cwe: ["CWE-918"], confidence: "HIGH" },
      },
    },
  ],
});

function createHarness({
  reportContent = '{"errors":[],"results":[]}',
  scannerExitCode,
  readError,
  sourceIsDirectory = true,
  rulesIsDirectory = true,
  sourceStatError,
  rulesStatError,
  cleanupError,
} = {}) {
  const calls = {
    execFile: [],
    mkdtemp: [],
    readFile: [],
    rm: [],
    stat: [],
  };
  const dependencies = {
    cwd: () => "/workspace/project",
    rulesDirectory: "/repo/rules",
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
      return "/system-temp/secure-code-gate-semgrep-test";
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
    stat: async (path) => {
      calls.stat.push(path);
      if (path === "/repo/rules") {
        if (rulesStatError) {
          throw rulesStatError;
        }
        return { isDirectory: () => rulesIsDirectory };
      }
      if (sourceStatError) {
        throw sourceStatError;
      }
      return { isDirectory: () => sourceIsDirectory };
    },
    tmpdir: () => "/system-temp",
  };

  return { calls, dependencies };
}

test("runs Semgrep with the custom rules and shell disabled", async () => {
  const { calls, dependencies } = createHarness();

  assert.deepEqual(await runSemgrepScan(undefined, dependencies), []);
  assert.equal(calls.execFile[0][0], "semgrep");
  assert.deepEqual(calls.execFile[0][1], [
    "scan",
    "--config",
    "/repo/rules",
    "--no-rewrite-rule-ids",
    "--strict",
    "--disable-nosem",
    "--json",
    "--output",
    "/system-temp/secure-code-gate-semgrep-test/report.json",
    "--metrics=off",
    "/workspace/project",
  ]);
  assert.equal(calls.execFile[0][2].shell, false);
  assert.equal(calls.execFile[0][2].encoding, "utf8");
});

test("normalizes findings from a successful Semgrep execution", async () => {
  const { dependencies } = createHarness({ reportContent: findingReport });

  const [finding] = await runSemgrepScan("/workspace/project", dependencies);

  assert.equal(finding.tool, "semgrep");
  assert.equal(finding.ruleId, "javascript.express.ssrf");
  assert.equal(finding.severity, "high");
  assert.equal(finding.metadata.cwe[0], "CWE-918");
});

test("reports a missing Semgrep executable without exposing process output", async () => {
  const { dependencies } = createHarness({ scannerExitCode: "ENOENT" });

  await assert.rejects(runSemgrepScan(undefined, dependencies), (error) => {
    assert.ok(error instanceof SemgrepScanError);
    assert.match(error.message, /Semgrep is unavailable/);
    assert.equal(error.message.includes("scanner output may be sensitive"), false);
    return true;
  });
});

test("rejects unexpected nonzero exit codes", async () => {
  const { dependencies } = createHarness({ scannerExitCode: 2 });

  await assert.rejects(
    runSemgrepScan(undefined, dependencies),
    /Semgrep scan failed with exit code 2/,
  );
});

test("rejects a missing report after successful execution", async () => {
  const { dependencies } = createHarness({
    readError: Object.assign(new Error("missing report"), { code: "ENOENT" }),
  });

  await assert.rejects(runSemgrepScan(undefined, dependencies), /did not create a report/);
});

test("rejects empty and malformed JSON reports", async () => {
  for (const reportContent of [" \n\t", '{"results":']) {
    const { dependencies } = createHarness({ reportContent });
    await assert.rejects(runSemgrepScan(undefined, dependencies), SemgrepScanError);
  }
});

test("rejects invalid report structures returned by Semgrep", async () => {
  const { dependencies } = createHarness({
    reportContent: '{"errors":[],"results":[null]}',
  });

  await assert.rejects(
    runSemgrepScan(undefined, dependencies),
    /Invalid Semgrep report at results\[0\]/,
  );
});

test("rejects an invalid source path before executing Semgrep", async () => {
  const { calls, dependencies } = createHarness({
    sourceStatError: Object.assign(new Error("missing"), { code: "ENOENT" }),
  });

  await assert.rejects(runSemgrepScan("./missing", dependencies), /Source path/);
  assert.equal(calls.execFile.length, 0);
});

test("rejects a source that is not a directory", async () => {
  const { calls, dependencies } = createHarness({ sourceIsDirectory: false });

  await assert.rejects(runSemgrepScan("./file.js", dependencies), /Source path must be a directory/);
  assert.equal(calls.execFile.length, 0);
});

test("rejects missing and invalid rules directories before execution", async () => {
  for (const options of [
    { rulesStatError: Object.assign(new Error("missing"), { code: "ENOENT" }) },
    { rulesIsDirectory: false },
  ]) {
    const { calls, dependencies } = createHarness(options);
    await assert.rejects(runSemgrepScan(undefined, dependencies), /Semgrep rules path/);
    assert.equal(calls.execFile.length, 0);
  }
});

test("cleans up temporary files after success and scanner failure", async () => {
  for (const options of [{}, { scannerExitCode: 2 }]) {
    const { calls, dependencies } = createHarness(options);
    await runSemgrepScan(undefined, dependencies).then(
      () => assert.equal(options.scannerExitCode, undefined),
      (error) => assert.match(error.message, /exit code 2/),
    );
    assert.deepEqual(calls.rm, [
      [
        "/system-temp/secure-code-gate-semgrep-test",
        { recursive: true, force: true },
      ],
    ]);
  }
});

test("does not hide cleanup failures after a successful scan", async () => {
  const { dependencies } = createHarness({
    cleanupError: new Error("cleanup details"),
  });

  await assert.rejects(
    runSemgrepScan(undefined, dependencies),
    /Could not clean up temporary scan files/,
  );
});

test("names the files Semgrep could not analyze", async () => {
  const { dependencies } = createHarness({
    scannerExitCode: 3,
    reportContent: JSON.stringify({ errors: [{ path: "/workspace/project/src/bad.js" }] }),
  });

  await assert.rejects(
    runSemgrepScan("/workspace/project", dependencies),
    /exit code 3\. Could not fully analyze: src\/bad\.js$/,
  );
});
