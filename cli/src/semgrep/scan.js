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
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { processSemgrepReport } from "./process-report.js";

const execFile = promisify(nodeExecFile);
const DEFAULT_RULES_DIRECTORY = fileURLToPath(
  new URL("../../../rules", import.meta.url),
);

export class SemgrepScanError extends Error {
  constructor(message) {
    super(message);
    this.name = "SemgrepScanError";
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
  rulesDirectory: DEFAULT_RULES_DIRECTORY,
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

async function resolveDirectory(path, expectation, dependencies) {
  if (typeof path !== "string" || path.length === 0) {
    throw new SemgrepScanError(`${expectation} path must be a non-empty path.`);
  }

  try {
    const absolutePath = resolve(dependencies.cwd(), path);
    const pathStat = await dependencies.stat(absolutePath);
    if (!pathStat.isDirectory()) {
      throw new SemgrepScanError(`${expectation} path must be a directory.`);
    }
    return await dependencies.realpath(absolutePath);
  } catch (error) {
    if (error instanceof SemgrepScanError) {
      throw error;
    }
    throw new SemgrepScanError(`${expectation} path does not exist or cannot be accessed.`);
  }
}

async function resolveTemporaryBase(sourcePath, dependencies) {
  let temporaryBase;
  try {
    temporaryBase = await dependencies.realpath(dependencies.tmpdir());
    if (isWithinDirectory(sourcePath, temporaryBase)) {
      const sourceParent = dirname(sourcePath);
      if (sourceParent === sourcePath) {
        throw new SemgrepScanError(
          "Cannot create a temporary report directory outside the source.",
        );
      }
      temporaryBase = await dependencies.realpath(sourceParent);
    }
  } catch (error) {
    if (error instanceof SemgrepScanError) {
      throw error;
    }
    throw new SemgrepScanError("Could not locate a temporary report directory.");
  }

  if (isWithinDirectory(sourcePath, temporaryBase)) {
    throw new SemgrepScanError(
      "Cannot create a temporary report directory outside the source.",
    );
  }

  return temporaryBase;
}

/** Names the files Semgrep could not analyze, as the CI job does. */
async function unparsedFiles(sourcePath, reportPath, dependencies) {
  try {
    const { errors = [] } = JSON.parse(await dependencies.readFile(reportPath, "utf8"));
    const files = errors
      .map((error) => error.path ?? error.type?.[1]?.[0]?.path)
      .filter((path) => typeof path === "string")
      .map((path) => (isAbsolute(path) ? relative(sourcePath, path) : path))
      // File names come from the scanned project, so strip control characters.
      .map((path) => path.replace(/[^\w ./@-]/g, "").slice(0, 200));
    return [...new Set(files)].slice(0, 20);
  } catch {
    return [];
  }
}

async function runScanner(sourcePath, rulesDirectory, reportPath, dependencies) {
  try {
    await dependencies.execFile(
      "semgrep",
      [
        "scan",
        "--config",
        rulesDirectory,
        "--no-rewrite-rule-ids",
        "--strict",
        "--disable-nosem",
        "--json",
        "--output",
        reportPath,
        "--metrics=off",
        sourcePath,
      ],
      {
        encoding: "utf8",
        shell: false,
        windowsHide: true,
        maxBuffer: 10 * 1024 * 1024,
      },
    );
  } catch (error) {
    if (error?.code === "ENOENT") {
      throw new SemgrepScanError(
        "Semgrep is unavailable. Install it and ensure it is on PATH.",
      );
    }
    if (Number.isInteger(error?.code)) {
      const files = await unparsedFiles(sourcePath, reportPath, dependencies);
      const detail = files.length ? ` Could not fully analyze: ${files.join(", ")}` : "";
      throw new SemgrepScanError(
        `Semgrep scan failed with exit code ${error.code}.${detail}`,
      );
    }
    throw new SemgrepScanError("Semgrep could not complete the scan.");
  }
}

async function readAndProcessReport(reportPath, dependencies) {
  let reportContent;
  try {
    reportContent = await dependencies.readFile(reportPath, "utf8");
  } catch (error) {
    if (error?.code === "ENOENT") {
      throw new SemgrepScanError("Semgrep did not create a report.");
    }
    throw new SemgrepScanError("Semgrep report could not be read.");
  }

  if (typeof reportContent !== "string" || reportContent.trim().length === 0) {
    throw new SemgrepScanError("Semgrep report is empty.");
  }

  let parsedReport;
  try {
    parsedReport = JSON.parse(reportContent);
  } catch {
    throw new SemgrepScanError("Semgrep report contains invalid JSON.");
  }

  return processSemgrepReport(parsedReport);
}

export async function runSemgrepScan(source, overrides = {}) {
  const dependencies = { ...defaultDependencies, ...overrides };
  const sourcePath = await resolveDirectory(
    source === undefined ? dependencies.cwd() : source,
    "Source",
    dependencies,
  );
  const rulesDirectory = await resolveDirectory(
    dependencies.rulesDirectory,
    "Semgrep rules",
    dependencies,
  );
  const temporaryBase = await resolveTemporaryBase(sourcePath, dependencies);

  let temporaryDirectory;
  try {
    temporaryDirectory = await dependencies.mkdtemp(
      join(temporaryBase, "secure-code-gate-semgrep-"),
    );
  } catch {
    throw new SemgrepScanError("Could not create a temporary report directory.");
  }

  let scanFailed = false;
  try {
    const reportPath = join(temporaryDirectory, "report.json");
    await runScanner(sourcePath, rulesDirectory, reportPath, dependencies);
    return await readAndProcessReport(reportPath, dependencies);
  } catch (error) {
    scanFailed = true;
    throw error;
  } finally {
    try {
      await dependencies.rm(temporaryDirectory, { recursive: true, force: true });
    } catch {
      if (!scanFailed) {
        throw new SemgrepScanError("Could not clean up temporary scan files.");
      }
    }
  }
}
