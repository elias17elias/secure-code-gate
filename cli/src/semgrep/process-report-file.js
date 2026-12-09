import { writeFile as nodeWriteFile, readFile as nodeReadFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { processSemgrepReport } from "./process-report.js";

export class SemgrepReportFileProcessingError extends Error {
  constructor(message) {
    super(message);
    this.name = "SemgrepReportFileProcessingError";
  }
}

export async function processSemgrepReportFile(reportPath, outputPath) {
  let reportContent;
  try {
    reportContent = await nodeReadFile(reportPath, "utf8");
  } catch {
    throw new SemgrepReportFileProcessingError("Could not read the Semgrep report.");
  }

  let report;
  try {
    report = JSON.parse(reportContent);
  } catch {
    throw new SemgrepReportFileProcessingError("The Semgrep report is not valid JSON.");
  }

  let findings;
  try {
    findings = processSemgrepReport(report);
  } catch {
    throw new SemgrepReportFileProcessingError(
      "The Semgrep report failed validation or processing.",
    );
  }

  if (outputPath !== undefined) {
    if (typeof outputPath !== "string" || outputPath.length === 0) {
      throw new SemgrepReportFileProcessingError(
        "A non-empty normalized output path is required when writing findings.",
      );
    }

    try {
      await nodeWriteFile(
        outputPath,
        `${JSON.stringify(findings, null, 2)}\n`,
        "utf8",
      );
    } catch {
      throw new SemgrepReportFileProcessingError(
        "Could not write normalized Semgrep findings.",
      );
    }
  }

  return findings;
}

async function main(args) {
  if (
    (args.length !== 1 && args.length !== 2) ||
    args.some((argument) => argument.length === 0)
  ) {
    process.stderr.write(
      "Expected a raw report path and an optional normalized output path.\n",
    );
    process.exitCode = 1;
    return;
  }

  try {
    await processSemgrepReportFile(args[0], args[1]);
  } catch (error) {
    const message =
      error instanceof SemgrepReportFileProcessingError
        ? error.message
        : "Semgrep report processing failed.";
    process.stderr.write(`${message}\n`);
    process.exitCode = 1;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main(process.argv.slice(2));
}
