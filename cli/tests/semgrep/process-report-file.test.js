import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  processSemgrepReportFile,
  SemgrepReportFileProcessingError,
} from "../../src/semgrep/process-report-file.js";

async function withTempDirectory(callback) {
  const directory = await mkdtemp(join(tmpdir(), "semgrep-report-adapter-"));
  try {
    await callback(directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

async function writeRawReport(directory, content) {
  const reportPath = join(directory, "raw-report.json");
  const outputPath = join(directory, "findings.json");
  await writeFile(reportPath, content, "utf8");
  return { reportPath, outputPath };
}

const report = {
  errors: [],
  results: [
    {
      check_id: "javascript.express.ssrf",
      path: "src/app.js",
      start: { line: 12 },
      end: { line: 13 },
      extra: {
        message: "Tainted URL reaches fetch.",
        severity: "ERROR",
        metadata: { cwe: ["CWE-918"] },
        lines: "DO_NOT_WRITE_SOURCE",
      },
    },
  ],
};

test("processes and writes a valid native report", async () => {
  await withTempDirectory(async (directory) => {
    const paths = await writeRawReport(directory, JSON.stringify(report));

    const findings = await processSemgrepReportFile(paths.reportPath, paths.outputPath);
    const output = JSON.parse(await readFile(paths.outputPath, "utf8"));

    assert.deepEqual(output, findings);
    assert.equal(output[0].tool, "semgrep");
    assert.equal(output[0].metadata.cwe[0], "CWE-918");
    assert.equal(JSON.stringify(output).includes("DO_NOT_WRITE_SOURCE"), false);
  });
});

test("processes an empty report and supports not writing an output file", async () => {
  await withTempDirectory(async (directory) => {
    const paths = await writeRawReport(
      directory,
      JSON.stringify({ errors: [], results: [] }),
    );

    assert.deepEqual(await processSemgrepReportFile(paths.reportPath), []);
  });
});

test("rejects a missing raw report", async () => {
  await withTempDirectory(async (directory) => {
    await assert.rejects(
      processSemgrepReportFile(join(directory, "missing.json")),
      SemgrepReportFileProcessingError,
    );
  });
});

test("rejects invalid JSON and malformed native reports", async () => {
  await withTempDirectory(async (directory) => {
    for (const content of [
      '{"secret":"DO_NOT_ECHO"',
      JSON.stringify({ errors: [], results: [null] }),
    ]) {
      const paths = await writeRawReport(directory, content);
      await assert.rejects(
        processSemgrepReportFile(paths.reportPath),
        (error) => {
          assert.ok(error instanceof SemgrepReportFileProcessingError);
          assert.equal(error.message.includes("DO_NOT_ECHO"), false);
          return true;
        },
      );
    }
  });
});

test("reports output write failures", async () => {
  await withTempDirectory(async (directory) => {
    const paths = await writeRawReport(directory, JSON.stringify(report));
    await assert.rejects(
      processSemgrepReportFile(paths.reportPath, join(directory, "missing", "out.json")),
      /Could not write normalized Semgrep findings/,
    );
  });
});
