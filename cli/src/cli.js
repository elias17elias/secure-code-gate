import { Command } from "commander";

import { GitleaksReportValidationError } from "./gitleaks/process-report.js";
import { GitleaksScanError, runGitleaksScan } from "./gitleaks/scan.js";

export function createProgram({
  scanDependencies,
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
    .description("Scan a directory for secrets with Gitleaks")
    .option("--source <path>", "Directory to scan (defaults to the current directory)")
    .action(async ({ source }) => {
      try {
        const findings = await runGitleaksScan(source, scanDependencies);
        stdout.write(`${JSON.stringify(findings, null, 2)}\n`);
        setExitCode(findings.length === 0 ? 0 : 2);
      } catch (error) {
        const message =
          error instanceof GitleaksScanError ||
          error instanceof GitleaksReportValidationError
            ? error.message
            : "Gitleaks scan failed.";
        stderr.write(`${message}\n`);
        setExitCode(1);
      }
    });

  return program;
}
