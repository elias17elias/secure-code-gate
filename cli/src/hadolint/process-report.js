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
    fix: suggestFix(code),
    file,
    line: finding.line,
    metadata: { column: finding.column },
  };
}

const RULE_FIXES = {
  DL3002: "Make the last USER a non-root user.",
  DL3006: "Tag the base image with an explicit version.",
  DL3007: "Use a specific image tag instead of latest.",
  DL3008: "Pin apt package versions.",
  DL3009: "Delete the apt lists in the same RUN instruction.",
  DL3013: "Pin pip package versions.",
  DL3015: "Add --no-install-recommends to apt-get install.",
  DL3018: "Pin apk package versions.",
  DL3020: "Use COPY instead of ADD for local files.",
  DL3025: "Write CMD and ENTRYPOINT in JSON array form.",
  DL3042: "Add --no-cache-dir to pip install.",
  DL3059: "Combine consecutive RUN instructions.",
  DL4006: "Set SHELL with -o pipefail before a RUN that uses a pipe.",
};

/** Short advice for common rules, plus the rule's documentation page. */
function suggestFix(code) {
  const advice = Object.hasOwn(RULE_FIXES, code) ? `${RULE_FIXES[code]} ` : "";
  if (/^DL\d+$/.test(code)) return `${advice}See https://github.com/hadolint/hadolint/wiki/${code}`;
  if (/^SC\d+$/.test(code)) return `${advice}See https://www.shellcheck.net/wiki/${code}`;
  return advice.trim() || null;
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
