import {
  isAbsolute,
  relative,
  resolve,
  sep,
  win32,
} from "node:path";

const SEVERITY_MAP = {
  error: "high",
  warning: "medium",
  info: "low",
  style: "info",
};

export class HadolintReportValidationError extends Error {
  constructor(path, expectation) {
    super(`Invalid Hadolint report at ${path}: expected ${expectation}.`);
    this.name = "HadolintReportValidationError";
  }
}

function invalid(path, expectation) {
  throw new HadolintReportValidationError(path, expectation);
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requiredString(finding, key, path) {
  const value = finding[key];
  if (typeof value !== "string" || value.trim().length === 0) {
    invalid(`${path}.${key}`, "a non-empty string");
  }
  return value;
}

function normalizeFilePath(file, sourceDirectory, path) {
  const root = resolve(sourceDirectory);
  const normalizedSeparators = file.replace(/[\\/]/g, sep);

  if (win32.isAbsolute(file) && !isAbsolute(normalizedSeparators)) {
    invalid(path, "a file path within the scanned source directory");
  }

  const target = isAbsolute(normalizedSeparators)
    ? resolve(normalizedSeparators)
    : resolve(root, normalizedSeparators);
  const pathFromRoot = relative(root, target);

  if (
    pathFromRoot.length === 0 ||
    pathFromRoot === ".." ||
    pathFromRoot.startsWith(`..${sep}`) ||
    isAbsolute(pathFromRoot)
  ) {
    invalid(path, "a file path within the scanned source directory");
  }

  return pathFromRoot.split(sep).join("/");
}

function validateFinding(finding, index, sourceDirectory) {
  const path = `findings[${index}]`;
  if (!isObject(finding)) {
    invalid(path, "an object");
  }

  const code = requiredString(finding, "code", path);
  const level = requiredString(finding, "level", path);
  const severity = SEVERITY_MAP[level];
  if (!Object.hasOwn(SEVERITY_MAP, level)) {
    invalid(`${path}.level`, "error, warning, info, or style");
  }
  const message = requiredString(finding, "message", path);
  const file = normalizeFilePath(
    requiredString(finding, "file", path),
    sourceDirectory,
    `${path}.file`,
  );
  for (const field of ["line", "column"]) {
    if (!Number.isInteger(finding[field]) || finding[field] < 1) {
      invalid(`${path}.${field}`, "a positive integer");
    }
  }

  return {
    tool: "hadolint",
    ruleId: code,
    severity,
    originalSeverity: level,
    title: code,
    message,
    file,
    line: finding.line,
    metadata: { column: finding.column },
  };
}

export function processHadolintReport(report, options = {}) {
  if (!Array.isArray(report)) {
    invalid("report", "an array");
  }
  if (!isObject(options)) {
    invalid("options", "an object");
  }
  const sourceDirectory = options.sourceDirectory ?? process.cwd();
  if (typeof sourceDirectory !== "string" || sourceDirectory.length === 0) {
    invalid("options.sourceDirectory", "a non-empty directory path");
  }

  return Array.from(report, (finding, index) =>
    validateFinding(finding, index, sourceDirectory),
  );
}
