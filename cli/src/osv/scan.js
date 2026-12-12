import { execFile as nodeExecFile } from "node:child_process";
import {
  mkdtemp as nodeMkdtemp,
  readFile as nodeReadFile,
  realpath as nodeRealpath,
  rm as nodeRm,
  stat as nodeStat,
} from "node:fs/promises";
import { tmpdir as nodeTmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { promisify } from "node:util";

import { processOSVReport } from "./process-report.js";

const execFile = promisify(nodeExecFile);

export class OSVScanError extends Error {
  constructor(message) {
    super(message);
    this.name = "OSVScanError";
  }
}

const defaultDependencies = {
  execFile,
  mkdtemp: nodeMkdtemp,
  readFile: nodeReadFile,
  realpath: nodeRealpath,
  rm: nodeRm,
  stat: nodeStat,
  tmpdir: nodeTmpdir,
  cwd: () => process.cwd(),
};

function isWithinDirectory(directory, candidate) {
  const pathFromDirectory = relative(directory, candidate);
  return (
    pathFromDirectory === "" ||
    (pathFromDirectory !== ".." &&
      !pathFromDirectory.startsWith(`..${sep}`) &&
      !isAbsolute(pathFromDirectory))
  );
}

async function resolveSource(source, dependencies) {
  if (typeof source !== "string" || source.length === 0) {
    throw new OSVScanError("Source path must be a non-empty path.");
  }

  try {
    const sourcePath = resolve(dependencies.cwd(), source);
    const sourceStat = await dependencies.stat(sourcePath);
    if (!sourceStat.isDirectory()) {
      throw new OSVScanError("Source path must be a directory.");
    }
    return await dependencies.realpath(sourcePath);
  } catch (error) {
    if (error instanceof OSVScanError) {
      throw error;
    }
    throw new OSVScanError("Source path does not exist or cannot be accessed.");
  }
}

async function resolveTemporaryBase(sourcePath, dependencies) {
  let temporaryBase;
  try {
    temporaryBase = await dependencies.realpath(dependencies.tmpdir());
    if (isWithinDirectory(sourcePath, temporaryBase)) {
      const sourceParent = dirname(sourcePath);
      if (sourceParent === sourcePath) {
        throw new OSVScanError(
          "Cannot create a temporary report directory outside the source.",
        );
      }
      temporaryBase = await dependencies.realpath(sourceParent);
    }
  } catch (error) {
    if (error instanceof OSVScanError) {
      throw error;
    }
    throw new OSVScanError("Could not locate a temporary report directory.");
  }

  if (isWithinDirectory(sourcePath, temporaryBase)) {
    throw new OSVScanError(
      "Cannot create a temporary report directory outside the source.",
    );
  }
  return temporaryBase;
}

async function runScanner(sourcePath, reportPath, dependencies) {
  try {
    await dependencies.execFile(
      "osv-scanner",
      [
        "scan",
        "source",
        "-r",
        "--format",
        "json",
        "--verbosity",
        "error",
        "--output-file",
        reportPath,
        sourcePath,
      ],
      {
        encoding: "utf8",
        shell: false,
        windowsHide: true,
        maxBuffer: 10 * 1024 * 1024,
      },
    );
    return 0;
  } catch (error) {
    if (error?.code === "ENOENT") {
      throw new OSVScanError(
        "OSV-Scanner is unavailable. Install it and ensure it is on PATH.",
      );
    }
    if (error?.code === 1) {
      return 1;
    }
    if (error?.code === 128) {
      return 128;
    }
    if (Number.isInteger(error?.code)) {
      throw new OSVScanError(
        `OSV-Scanner scan failed with exit code ${error.code}.`,
      );
    }
    throw new OSVScanError("OSV-Scanner could not complete the scan.");
  }
}

async function readAndProcessReport(reportPath, sourcePath, dependencies) {
  let reportContent;
  try {
    reportContent = await dependencies.readFile(reportPath, "utf8");
  } catch (error) {
    if (error?.code === "ENOENT") {
      throw new OSVScanError("OSV-Scanner did not create a report.");
    }
    throw new OSVScanError("OSV-Scanner report could not be read.");
  }

  if (typeof reportContent !== "string" || reportContent.trim().length === 0) {
    throw new OSVScanError("OSV-Scanner report is empty.");
  }

  let parsedReport;
  try {
    parsedReport = JSON.parse(reportContent);
  } catch {
    throw new OSVScanError("OSV-Scanner report contains invalid JSON.");
  }

  return processOSVReport(parsedReport, { sourceDirectory: sourcePath });
}

export async function runOSVScan(source, overrides = {}) {
  const dependencies = { ...defaultDependencies, ...overrides };
  const sourcePath = await resolveSource(
    source === undefined ? dependencies.cwd() : source,
    dependencies,
  );
  const temporaryBase = await resolveTemporaryBase(sourcePath, dependencies);

  let temporaryDirectory;
  try {
    temporaryDirectory = await dependencies.mkdtemp(
      join(temporaryBase, "secure-code-gate-osv-"),
    );
  } catch {
    throw new OSVScanError("Could not create a temporary report directory.");
  }

  let scanFailed = false;
  try {
    const reportPath = join(temporaryDirectory, "report.json");
    const exitCode = await runScanner(sourcePath, reportPath, dependencies);
    if (exitCode === 128) {
      return [];
    }
    const findings = await readAndProcessReport(reportPath, sourcePath, dependencies);
    if ((exitCode === 0 && findings.length > 0) || (exitCode === 1 && findings.length === 0)) {
      throw new OSVScanError(
        "OSV-Scanner exit code does not match the report findings.",
      );
    }
    return findings;
  } catch (error) {
    scanFailed = true;
    throw error;
  } finally {
    try {
      await dependencies.rm(temporaryDirectory, { recursive: true, force: true });
    } catch {
      if (!scanFailed) {
        throw new OSVScanError("Could not clean up temporary scan files.");
      }
    }
  }
}
