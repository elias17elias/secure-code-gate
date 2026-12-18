import { execFile as nodeExecFile } from "node:child_process";
import {
  readdir as nodeReaddir,
  realpath as nodeRealpath,
  stat as nodeStat,
} from "node:fs/promises";
import { join, resolve } from "node:path";
import { promisify } from "node:util";

import { processHadolintReport } from "./process-report.js";

const execFile = promisify(nodeExecFile);
const EXCLUDED_DIRECTORIES = new Set([
  ".git",
  "node_modules",
  ".venv",
  "vendor",
]);

export class HadolintScanError extends Error {
  constructor(message) {
    super(message);
    this.name = "HadolintScanError";
  }
}

const defaultDependencies = {
  cwd: () => process.cwd(),
  execFile,
  realpath: nodeRealpath,
  readdir: nodeReaddir,
  stat: nodeStat,
};

async function resolveSource(source, dependencies) {
  if (typeof source !== "string" || source.length === 0) {
    throw new HadolintScanError("Source path must be a non-empty path.");
  }

  try {
    const sourcePath = resolve(dependencies.cwd(), source);
    const sourceStat = await dependencies.stat(sourcePath);
    if (!sourceStat.isDirectory()) {
      throw new HadolintScanError("Source path must be a directory.");
    }
    return await dependencies.realpath(sourcePath);
  } catch (error) {
    if (error instanceof HadolintScanError) {
      throw error;
    }
    throw new HadolintScanError(
      "Source path does not exist or cannot be accessed.",
    );
  }
}

function isDockerfile(name) {
  const lowerName = name.toLowerCase();
  return (
    lowerName === "dockerfile" ||
    lowerName.startsWith("dockerfile.") ||
    lowerName.endsWith(".dockerfile")
  );
}

async function discoverDockerfiles(sourcePath, dependencies) {
  const dockerfiles = [];

  async function visit(directory) {
    let entries;
    try {
      entries = await dependencies.readdir(directory, {
        withFileTypes: true,
      });
    } catch {
      throw new HadolintScanError(
        "Could not discover Dockerfiles in the source directory.",
      );
    }

    entries.sort((left, right) =>
      left.name < right.name ? -1 : left.name > right.name ? 1 : 0,
    );
    for (const entry of entries) {
      const entryPath = join(directory, entry.name);
      if (entry.isDirectory()) {
        if (!EXCLUDED_DIRECTORIES.has(entry.name.toLowerCase())) {
          await visit(entryPath);
        }
      } else if (entry.isFile() && isDockerfile(entry.name)) {
        dockerfiles.push(entryPath);
      }
    }
  }

  await visit(sourcePath);
  dockerfiles.sort((left, right) =>
    left < right ? -1 : left > right ? 1 : 0,
  );
  return dockerfiles;
}

async function scanFile(filePath, sourcePath, dependencies) {
  let result;
  try {
    result = await dependencies.execFile(
      "hadolint",
      ["--disable-ignore-pragma", "--no-fail", "--no-color", "-f", "json", filePath],
      {
        encoding: "utf8",
        shell: false,
        windowsHide: true,
        maxBuffer: 10 * 1024 * 1024,
      },
    );
  } catch (error) {
    if (error?.code === "ENOENT") {
      throw new HadolintScanError(
        "Hadolint is unavailable. Install it and ensure it is on PATH.",
      );
    }
    if (Number.isInteger(error?.code)) {
      throw new HadolintScanError(
        `Hadolint scan failed with exit code ${error.code}.`,
      );
    }
    throw new HadolintScanError("Hadolint could not complete the scan.");
  }

  const reportContent = result?.stdout;
  if (typeof reportContent !== "string" || reportContent.trim().length === 0) {
    throw new HadolintScanError("Hadolint report is empty.");
  }

  let report;
  try {
    report = JSON.parse(reportContent);
  } catch {
    throw new HadolintScanError("Hadolint report contains invalid JSON.");
  }

  return processHadolintReport(report, { sourceDirectory: sourcePath });
}

export async function runHadolintScan(source, overrides = {}) {
  const dependencies = { ...defaultDependencies, ...overrides };
  const sourcePath = await resolveSource(
    source === undefined ? dependencies.cwd() : source,
    dependencies,
  );
  const dockerfiles = await discoverDockerfiles(sourcePath, dependencies);
  const findings = [];

  for (const filePath of dockerfiles) {
    findings.push(...(await scanFile(filePath, sourcePath, dependencies)));
  }
  return {foundDockerfiles: dockerfiles.length > 0, findings};
}
