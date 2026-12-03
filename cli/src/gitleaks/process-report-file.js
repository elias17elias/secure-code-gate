import { writeFile as nodeWriteFile, readFile as nodeReadFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { processGitleaksReport } from "./process-report.js";

export class GitleaksReportFileProcessingError extends Error {
  constructor(message) {
    super(message);
    this.name = "GitleaksReportFileProcessingError";
  }
}

export async function processGitleaksReportFile(reportPath, outputPath) {
  let reportContent;
  try {
    reportContent = await nodeReadFile(reportPath, "utf8");
  } catch {
    throw new GitleaksReportFileProcessingError("Could not read the Gitleaks report.");
  }

  let report;
  try {
    report = JSON.parse(reportContent);
  } catch {
    throw new GitleaksReportFileProcessingError("The Gitleaks report is not valid JSON.");
  }

  let findings;
  try {
    findings = processGitleaksReport(report);
  } catch {
    throw new GitleaksReportFileProcessingError(
      "The Gitleaks report failed validation or processing.",
    );
  }

  try {
    await nodeWriteFile(outputPath, `${JSON.stringify(findings, null, 2)}\n`, "utf8");
  } catch {
    throw new GitleaksReportFileProcessingError(
      "Could not write normalized Gitleaks findings.",
    );
  }

  return findings;
}

async function main(args) {
  if (args.length !== 2 || args.some((argument) => argument.length === 0)) {
    process.stderr.write("Expected raw report and normalized output paths.\n");
    process.exitCode = 1;
    return;
  }

  try {
    await processGitleaksReportFile(args[0], args[1]);
  } catch (error) {
    const message =
      error instanceof GitleaksReportFileProcessingError
        ? error.message
        : "Gitleaks report processing failed.";
    process.stderr.write(`${message}\n`);
    process.exitCode = 1;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main(process.argv.slice(2));
}
