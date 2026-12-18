import { Command } from "commander";

import { GitleaksReportValidationError } from "./gitleaks/process-report.js";
import { GitleaksScanError, runGitleaksScan } from "./gitleaks/scan.js";
import { SemgrepReportValidationError } from "./semgrep/process-report.js";
import { SemgrepScanError, runSemgrepScan } from "./semgrep/scan.js";
import { OSVReportValidationError } from "./osv/process-report.js";
import { OSVScanError, runOSVScan } from "./osv/scan.js";
import { HadolintReportValidationError } from "./hadolint/process-report.js";
import { HadolintScanError, runHadolintScan } from "./hadolint/scan.js";

export function createProgram({
  scanDependencies,
  semgrepScanDependencies,
  osvScanDependencies,
  hadolintScanDependencies,
  gitleaksScan = runGitleaksScan,
  semgrepScan = runSemgrepScan,
  osvScan = runOSVScan,
  hadolintScan = runHadolintScan,
  stdout = process.stdout,
  stderr = process.stderr,
  setExitCode = (code) => {
    process.exitCode = code;
  },
} = {}) {
  const program = new Command();

  program
    .name("secure-code-gate")
    .helpOption("-h, --help", "Show this help message")
    .exitOverride()
    .configureOutput({
      writeOut: (message) => stdout.write(message),
      writeErr: (message) => stderr.write(message),
    });

  program
    .command("scan")
    .description(
      "Scan a directory for security issues with Gitleaks, Semgrep, OSV-Scanner, and Hadolint",
    )
    .option("--source <path>", "Directory to scan (defaults to the current directory)")
    .action(async ({ source }) => {
      try {
        const scanResults = await Promise.allSettled([
          Promise.resolve().then(() => gitleaksScan(source, scanDependencies)),
          Promise.resolve().then(() => semgrepScan(source, semgrepScanDependencies)),
          Promise.resolve().then(() => osvScan(source, osvScanDependencies)),
          Promise.resolve().then(() => hadolintScan(source, hadolintScanDependencies)),
        ]);
        const failedScan = scanResults.find(
          (result) => result.status === "rejected",
        );
        if (failedScan) {
          throw failedScan.reason;
        }

        const [gitleaksResult, semgrepResult, osvResult, hadolintResult] = scanResults;
        const gitleaksFindings = gitleaksResult.value;
        const semgrepFindings = semgrepResult.value;
        const osvFindings = osvResult.value;
        const hadolintFindings = hadolintResult.value.findings;
        const allFindings = [
          ...gitleaksFindings,
          ...semgrepFindings,
          ...osvFindings,
          ...hadolintFindings,
        ];
        const SEVERITY_ORDER = {
          critical: 0,
          high: 1,
          medium: 2,
          low: 3,
          info: 4,
          unknown: 5,
        };

        const sortedFindings = [...allFindings].sort((a, b) => {
          const severityA = SEVERITY_ORDER[a.severity] ?? 5;
          const severityB = SEVERITY_ORDER[b.severity] ?? 5;

          return severityA - severityB;
        });
        stdout.write(`${JSON.stringify(sortedFindings, null, 2)}\n`);
        setExitCode(allFindings.length === 0 ? 0 : 2);
      } catch (error) {
        const scannerErrors = [
          GitleaksScanError,
          GitleaksReportValidationError,
          SemgrepScanError,
          SemgrepReportValidationError,
          OSVScanError,
          OSVReportValidationError,
          HadolintScanError,
          HadolintReportValidationError,
        ];
        const message = scannerErrors.some(
          (ErrorType) => error instanceof ErrorType,
        )
          ? error.message
          : "Security scan failed.";
        stderr.write(`${message}\n`);
        setExitCode(1);
      }
    });

  return program;
}
