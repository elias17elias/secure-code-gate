import assert from "node:assert/strict";
import { execFile as nodeExecFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import test from "node:test";

import {
  OSVReportFileProcessingError,
  processOSVReportFile,
} from "../../src/osv/process-report-file.js";
import { OSVReportValidationError } from "../../src/osv/process-report.js";

const execFile = promisify(nodeExecFile);
const adapterPath = fileURLToPath(
  new URL("../../src/osv/process-report-file.js", import.meta.url),
);
const fixture = JSON.parse(
  await readFile(new URL("./fixtures/osv-report.json", import.meta.url), "utf8"),
);

async function withTempDirectory(callback) {
  const directory = await mkdtemp(join(tmpdir(), "osv-report-adapter-"));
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

function localReport() {
  const report = structuredClone(fixture);
  report.results[0].source.path = "go.mod";
  return report;
}

test("processes a valid OSV report with the shared normalizer and writes findings", async () => {
  await withTempDirectory(async (directory) => {
    const paths = await writeRawReport(
      directory,
      JSON.stringify(localReport()),
    );

    const findings = await processOSVReportFile(paths.reportPath, paths.outputPath);
    const output = JSON.parse(await readFile(paths.outputPath, "utf8"));

    assert.deepEqual(output, findings);
    assert.equal(output[0].tool, "osv-scanner");
    assert.equal(output[0].line, null);
    assert.equal(output[0].file, "go.mod");
  });
});

test("rejects invalid JSON and structurally invalid reports", async () => {
  await withTempDirectory(async (directory) => {
    const invalidJsonPaths = await writeRawReport(directory, "{");
    await assert.rejects(
      processOSVReportFile(invalidJsonPaths.reportPath, invalidJsonPaths.outputPath),
      (error) => {
        assert.ok(error instanceof OSVReportFileProcessingError);
        assert.ok(error.cause instanceof SyntaxError);
        return true;
      },
    );

    const invalidReportPaths = await writeRawReport(
      directory,
      JSON.stringify({ results: [null] }),
    );
    await assert.rejects(
      processOSVReportFile(invalidReportPaths.reportPath, invalidReportPaths.outputPath),
      (error) => {
        assert.ok(error instanceof OSVReportFileProcessingError);
        assert.ok(error.cause instanceof OSVReportValidationError);
        return true;
      },
    );
  });
});

test("rejects a missing raw report and output write failures", async () => {
  await withTempDirectory(async (directory) => {
    await assert.rejects(
      processOSVReportFile(join(directory, "missing.json"), join(directory, "out.json")),
      (error) => {
        assert.ok(error instanceof OSVReportFileProcessingError);
        assert.equal(error.cause.code, "ENOENT");
        return true;
      },
    );

    const paths = await writeRawReport(
      directory,
      JSON.stringify(localReport()),
    );
    await assert.rejects(
      processOSVReportFile(paths.reportPath, join(directory, "missing", "out.json")),
      (error) => {
        assert.ok(error instanceof OSVReportFileProcessingError);
        assert.match(error.message, /Could not write normalized OSV findings/);
        assert.equal(error.cause.code, "ENOENT");
        return true;
      },
    );
  });
});

test("rejects missing or non-string raw and output paths", async () => {
  await withTempDirectory(async (directory) => {
    const paths = await writeRawReport(directory, JSON.stringify(localReport()));
    for (const invalidPath of ["", null, undefined, 1]) {
      await assert.rejects(
        processOSVReportFile(invalidPath, paths.outputPath),
        OSVReportFileProcessingError,
      );
      await assert.rejects(
        processOSVReportFile(paths.reportPath, invalidPath),
        OSVReportFileProcessingError,
      );
    }
  });
});

test("standalone entry point requires exactly two arguments", async () => {
  for (const args of [[], ["raw.json"], ["raw.json", "normalized.json", "extra"]]) {
    const executionError = await execFile(process.execPath, [adapterPath, ...args]).then(
      () => null,
      (error) => error,
    );

    assert.ok(executionError);
    assert.equal(executionError.code, 1);
    assert.match(
      executionError.stderr,
      /Expected raw report and normalized output paths/,
    );
  }
});
