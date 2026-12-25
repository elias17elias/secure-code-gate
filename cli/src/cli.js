import { lstat, mkdir, realpath, rm, writeFile } from "node:fs/promises";
import { isAbsolute, join, relative, resolve, sep } from "node:path";

import { Command } from "commander";

import { applyExceptions, ExceptionConfigError } from "./exceptions/apply-exceptions.js";
import { loadGateConfig } from "./gate/config.js";
import { GitleaksReportValidationError } from "./gitleaks/process-report.js";
import { GitleaksScanError, runGitleaksScan } from "./gitleaks/scan.js";
import { SemgrepReportValidationError } from "./semgrep/process-report.js";
import { SemgrepScanError, runSemgrepScan } from "./semgrep/scan.js";
import { OSVReportValidationError } from "./osv/process-report.js";
import { OSVScanError, runOSVScan } from "./osv/scan.js";
import { HadolintReportValidationError } from "./hadolint/process-report.js";
import { HadolintScanError, runHadolintScan } from "./hadolint/scan.js";
import { evaluatePolicy, PolicyConfigError } from "./policy/policy.js";

const REPORT_DIRECTORY = ".security-gate-report";
const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4, unknown: 5 };
const SAFE_ERRORS = [
  GitleaksScanError, GitleaksReportValidationError,
  SemgrepScanError, SemgrepReportValidationError,
  OSVScanError, OSVReportValidationError,
  HadolintScanError, HadolintReportValidationError,
  ExceptionConfigError, PolicyConfigError,
];

const safeMessage = (error) =>
  SAFE_ERRORS.some((Type) => error instanceof Type) ? error.message : "Security scan failed.";

/** Exceptions match repository-relative paths, but some scanners report absolute ones. */
function toRepoPath(file, root) {
  if (!isAbsolute(file)) return file;
  const path = relative(root, file);
  return path.startsWith("..") ? file : path.split(sep).join("/");
}

/** Removes the previous report so it is neither scanned nor mistaken for this run's. */
async function prepareReport(root) {
  const directory = join(root, REPORT_DIRECTORY);
  await mkdir(directory, { recursive: true });
  if (!(await lstat(directory)).isDirectory()) {
    throw new Error("The report path is not a directory.");
  }
  const findings = join(directory, "findings.json");
  const suppressed = join(directory, "suppressed.json");
  await rm(findings, { force: true });
  await rm(suppressed, { force: true });
  return { findings, suppressed };
}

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
        const root = await realpath(resolve(source ?? "."));
        // Configuration errors stop the run before any scanner starts.
        const config = await loadGateConfig(root);
        const reportFiles = await prepareReport(root);

        const scanners = [
          ["gitleaks", async () => ({ findings: await gitleaksScan(root, scanDependencies) })],
          ["semgrep", async () => ({ findings: await semgrepScan(root, semgrepScanDependencies) })],
          ["osv-scanner", async () => ({ findings: await osvScan(root, osvScanDependencies) })],
          ["hadolint", async () => {
            const result = await hadolintScan(root, hadolintScanDependencies);
            return { findings: result.findings, notApplicable: !result.foundDockerfiles };
          }],
        ];
        const results = await Promise.allSettled(scanners.map(([, scan]) => scan()));

        const findings = results
          .flatMap((result) => result.value?.findings ?? [])
          .map((finding) => ({ ...finding, file: toRepoPath(finding.file, root) }));
        const { active, suppressed, expired } = applyExceptions(findings, config.exceptions);
        active.sort((a, b) =>
          (SEVERITY_ORDER[a.severity] ?? 5) - (SEVERITY_ORDER[b.severity] ?? 5));

        const statuses = {};
        results.forEach((result, index) => {
          const name = scanners[index][0];
          const total = active.filter((finding) => finding.tool === name).length;
          let status = total > 0 ? "findings" : "clean";
          if (result.status === "rejected") {
            status = "error";
            stderr.write(`${name}: ${safeMessage(result.reason)}\n`);
          } else if (result.value.notApplicable) {
            status = "not_applicable";
          }
          statuses[name] = status;
          const shown = status === "error" ? "-" : total;
          stdout.write(`${name.padEnd(13)}${status.padEnd(16)}${shown}\n`);
        });
        for (const id of expired) {
          stderr.write(`Exception ${id} has expired and no longer applies.\n`);
        }

        await writeFile(reportFiles.findings, `${JSON.stringify(active, null, 2)}\n`, { flag: "wx" });
        await writeFile(reportFiles.suppressed, `${JSON.stringify(suppressed, null, 2)}\n`, { flag: "wx" });

        const { decision } = evaluatePolicy({
          findings: active, statuses, thresholds: config.thresholds,
        });
        stdout.write(`\nPolicy decision: ${decision}\n`);
        stdout.write(`Findings: ${join(REPORT_DIRECTORY, "findings.json")}\n`);
        if (suppressed.length > 0) {
          stdout.write(
            `Suppressed by exceptions: ${suppressed.length} (${join(REPORT_DIRECTORY, "suppressed.json")})\n`,
          );
        }

        const failed = Object.values(statuses).includes("error");
        setExitCode(failed ? 2 : decision === "BLOCK" ? 1 : 0);
      } catch (error) {
        stderr.write(`${safeMessage(error)}\n`);
        setExitCode(2);
      }
    });

  return program;
}
