import assert from "node:assert/strict";
import { execFile as nodeExecFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import test from "node:test";

import {
  GitleaksReportFileProcessingError,
  processGitleaksReportFile,
} from "../../src/gitleaks/process-report-file.js";

const execFile = promisify(nodeExecFile);
const adapterPath = fileURLToPath(
  new URL("../../src/gitleaks/process-report-file.js", import.meta.url),
);

const validFinding = () => ({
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
});

async function withTempDirectory(callback) {
  const directory = await mkdtemp(join(tmpdir(), "gitleaks-report-adapter-"));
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

test("processes a valid Git-history report using the shared Finding schema", async () => {
  await withTempDirectory(async (directory) => {
    const paths = await writeRawReport(directory, JSON.stringify([validFinding()]));

    const findings = await processGitleaksReportFile(paths.reportPath, paths.outputPath);
    const output = JSON.parse(await readFile(paths.outputPath, "utf8"));

    assert.deepEqual(output, findings);
    assert.equal(output[0].tool, "gitleaks");
    assert.equal(output[0].metadata.commit, validFinding().Commit);
  });
});

test("writes an empty normalized array for an empty report", async () => {
  await withTempDirectory(async (directory) => {
    const paths = await writeRawReport(directory, "[]");

    await processGitleaksReportFile(paths.reportPath, paths.outputPath);

    assert.deepEqual(JSON.parse(await readFile(paths.outputPath, "utf8")), []);
  });
});

test("processes multiple findings", async () => {
  await withTempDirectory(async (directory) => {
    const second = {
      ...validFinding(),
      RuleID: "second-rule",
      Description: "Second finding",
      StartLine: 20,
      EndLine: 21,
    };
    const paths = await writeRawReport(
      directory,
      JSON.stringify([validFinding(), second]),
    );

    const findings = await processGitleaksReportFile(paths.reportPath, paths.outputPath);

    assert.equal(findings.length, 2);
    assert.equal(findings[1].ruleId, "second-rule");
    assert.equal(JSON.parse(await readFile(paths.outputPath, "utf8")).length, 2);
  });
});

test("rejects invalid JSON without including raw contents in the error", async () => {
  await withTempDirectory(async (directory) => {
    const rawContent = '{"Secret":"RAW_REPORT_MARKER"';
    const paths = await writeRawReport(directory, rawContent);

    await assert.rejects(
      processGitleaksReportFile(paths.reportPath, paths.outputPath),
      (error) => {
        assert.ok(error instanceof GitleaksReportFileProcessingError);
        assert.equal(error.message.includes(rawContent), false);
        assert.equal(error.message.includes("RAW_REPORT_MARKER"), false);
        return true;
      },
    );
  });
});

test("rejects structurally invalid reports without exposing scanner fields", async () => {
  await withTempDirectory(async (directory) => {
    const rawContent = JSON.stringify([{ Secret: "RAW_SECRET_MARKER" }]);
    const paths = await writeRawReport(directory, rawContent);

    await assert.rejects(
      processGitleaksReportFile(paths.reportPath, paths.outputPath),
      (error) => {
        assert.ok(error instanceof GitleaksReportFileProcessingError);
        assert.equal(error.message.includes(rawContent), false);
        assert.equal(error.message.includes("RAW_SECRET_MARKER"), false);
        return true;
      },
    );
  });
});

test("accepts an empty Commit under the shared processor contract", async () => {
  await withTempDirectory(async (directory) => {
    const finding = { ...validFinding(), Commit: "", Date: "" };
    const paths = await writeRawReport(directory, JSON.stringify([finding]));

    const findings = await processGitleaksReportFile(paths.reportPath, paths.outputPath);

    assert.equal(findings[0].metadata.commit, "");
    assert.equal(findings[0].metadata.date, "");
  });
});

test("never writes raw secret fields or values to normalized output", async () => {
  await withTempDirectory(async (directory) => {
    const finding = {
      ...validFinding(),
      Secret: "REDACTED",
      Match: "RAW_SECRET_MARKER",
      Line: "RAW_LINE_MARKER",
    };
    const paths = await writeRawReport(directory, JSON.stringify([finding]));

    await processGitleaksReportFile(paths.reportPath, paths.outputPath);

    const output = await readFile(paths.outputPath, "utf8");
    assert.equal(output.includes("RAW_SECRET_MARKER"), false);
    assert.equal(output.includes("RAW_LINE_MARKER"), false);
    assert.equal(output.includes('"Secret"'), false);
    assert.equal(output.includes('"Match"'), false);
    assert.equal(output.includes('"Line"'), false);
  });
});

test("returns a failing process status when report processing fails", async () => {
  await withTempDirectory(async (directory) => {
    const paths = await writeRawReport(
      directory,
      '{"Secret":"RAW_SECRET_MARKER"}',
    );

    const error = await execFile(
      process.execPath,
      [adapterPath, paths.reportPath, paths.outputPath],
    ).then(
      () => null,
      (executionError) => executionError,
    );

    assert.ok(error);
    assert.equal(error.code, 1);
    assert.equal(error.stderr.includes("RAW_SECRET_MARKER"), false);
    assert.equal(error.stderr.includes("Secret"), false);
  });
});
