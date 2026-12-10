import { writeFile as nodeWriteFile, readFile as nodeReadFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { processOSVReport } from "./process-report.js";

export class OSVReportFileProcessingError extends Error {
  constructor(message, cause) {
    super(message, { cause });
    this.name = "OSVReportFileProcessingError";
  }
}

export async function processOSVReportFile(reportPath, outputPath) {
  if (typeof reportPath !== "string" || reportPath.length === 0) {
    throw new OSVReportFileProcessingError(
      "A non-empty raw report path is required.",
    );
  }
  if (typeof outputPath !== "string" || outputPath.length === 0) {
    throw new OSVReportFileProcessingError(
      "A non-empty normalized output path is required.",
    );
  }

  let reportContent;
  try {
    reportContent = await nodeReadFile(reportPath, "utf8");
  } catch (error) {
    throw new OSVReportFileProcessingError(
      "Could not read the OSV report.",
      error,
    );
  }

  let report;
  try {
    report = JSON.parse(reportContent);
  } catch (error) {
    throw new OSVReportFileProcessingError(
      "The OSV report is not valid JSON.",
      error,
    );
  }

  let findings;
  try {
    findings = processOSVReport(report, { sourceDirectory: process.cwd() });
  } catch (error) {
    throw new OSVReportFileProcessingError(
      "The OSV report failed validation or processing.",
      error,
    );
  }

  try {
    await nodeWriteFile(outputPath, `${JSON.stringify(findings, null, 2)}\n`, "utf8");
  } catch (error) {
    throw new OSVReportFileProcessingError(
      "Could not write normalized OSV findings.",
      error,
    );
  }
  return findings;
}

async function main(args) {
  if (args.length !== 2 || args.some((argument) => argument.length === 0)) {
    process.stderr.write(
      "Expected raw report and normalized output paths.\n",
    );
    process.exitCode = 1;
    return;
  }

  try {
    await processOSVReportFile(args[0], args[1]);
  } catch (error) {
    const message =
      error instanceof OSVReportFileProcessingError
        ? error.message
        : "OSV report processing failed.";
    process.stderr.write(`${message}\n`);
    process.exitCode = 1;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main(process.argv.slice(2));
}
