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

import { processGitleaksReport } from "./process-report.js";

const execFile = promisify(nodeExecFile);

export class GitleaksScanError extends Error {
  constructor(message) {
    super(message);
    this.name = "GitleaksScanError";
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
    throw new GitleaksScanError("Source path must be a non-empty path.");
  }

  let sourcePath;
  try {
    sourcePath = resolve(dependencies.cwd(), source);
    const sourceStat = await dependencies.stat(sourcePath);
    if (!sourceStat.isDirectory()) {
      throw new GitleaksScanError("Source path must be a directory.");
    }
    return await dependencies.realpath(sourcePath);
  } catch (error) {
    if (error instanceof GitleaksScanError) {
      throw error;
    }
    throw new GitleaksScanError("Source path does not exist or cannot be accessed.");
  }
}

async function resolveTemporaryBase(sourcePath, dependencies) {
  let temporaryBase;
  try {
    temporaryBase = await dependencies.realpath(dependencies.tmpdir());
    if (isWithinDirectory(sourcePath, temporaryBase)) {
      const sourceParent = dirname(sourcePath);
      if (sourceParent === sourcePath) {
        throw new GitleaksScanError(
          "Cannot create a temporary report directory outside the source.",
        );
      }
      temporaryBase = await dependencies.realpath(sourceParent);
    }
  } catch (error) {
    if (error instanceof GitleaksScanError) {
      throw error;
    }
    throw new GitleaksScanError("Could not locate a temporary report directory.");
  }

  if (isWithinDirectory(sourcePath, temporaryBase)) {
    throw new GitleaksScanError(
      "Cannot create a temporary report directory outside the source.",
    );
  }

  return temporaryBase;
}

async function runScanner(sourcePath, reportPath, dependencies) {
  try {
    await dependencies.execFile(
      "gitleaks",
      [
        "dir",
        sourcePath,
        "--exit-code",
        "2",
        "--redact=100",
        "--report-format",
        "json",
        "--report-path",
        reportPath,
        "--no-banner",
      ],
      { encoding: "utf8", shell: false, windowsHide: true },
    );
  } catch (error) {
    if (error?.code === 2) {
      return;
    }
    if (error?.code === "ENOENT") {
      throw new GitleaksScanError(
        "Gitleaks is unavailable. Install it and ensure it is on PATH.",
      );
    }
    if (Number.isInteger(error?.code)) {
      throw new GitleaksScanError(`Gitleaks scan failed with exit code ${error.code}.`);
    }
    throw new GitleaksScanError("Gitleaks could not complete the scan.");
  }
}

async function readAndProcessReport(reportPath, dependencies) {
  let reportContent;
  try {
    reportContent = await dependencies.readFile(reportPath, "utf8");
  } catch (error) {
    if (error?.code === "ENOENT") {
      throw new GitleaksScanError("Gitleaks did not create a report.");
    }
    throw new GitleaksScanError("Gitleaks report could not be read.");
  }

  if (reportContent.trim().length === 0) {
    throw new GitleaksScanError("Gitleaks report is empty.");
  }

  let parsedReport;
  try {
    parsedReport = JSON.parse(reportContent);
  } catch {
    throw new GitleaksScanError("Gitleaks report contains invalid JSON.");
  }

  return processGitleaksReport(parsedReport);
}

export async function runGitleaksScan(source, overrides = {}) {
  const dependencies = { ...defaultDependencies, ...overrides };
  const sourcePath = await resolveSource(
    source === undefined ? dependencies.cwd() : source,
    dependencies,
  );
  const temporaryBase = await resolveTemporaryBase(sourcePath, dependencies);

  let temporaryDirectory;
  try {
    temporaryDirectory = await dependencies.mkdtemp(
      join(temporaryBase, "secure-code-gate-gitleaks-"),
    );
  } catch {
    throw new GitleaksScanError("Could not create a temporary report directory.");
  }

  let scanFailed = false;
  try {
    const reportPath = join(temporaryDirectory, "report.json");
    await runScanner(sourcePath, reportPath, dependencies);
    return await readAndProcessReport(reportPath, dependencies);
  } catch (error) {
    scanFailed = true;
    throw error;
  } finally {
    try {
      await dependencies.rm(temporaryDirectory, { recursive: true, force: true });
    } catch {
      if (!scanFailed) {
        throw new GitleaksScanError("Could not clean up temporary scan files.");
      }
    }
  }
}
