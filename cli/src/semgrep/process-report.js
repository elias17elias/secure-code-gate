const SEVERITY_MAP = {
  ERROR: "high",
  WARNING: "medium",
  INFO: "low",
};

const CWE_PATTERN = /\bCWE-\d+\b/g;

export class SemgrepReportValidationError extends Error {
  constructor(path, expectation) {
    super(`Invalid Semgrep report at ${path}: expected ${expectation}.`);
    this.name = "SemgrepReportValidationError";
  }
}

function invalid(path, expectation) {
  throw new SemgrepReportValidationError(path, expectation);
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requiredString(object, key, path) {
  if (!Object.hasOwn(object, key)) {
    invalid(`${path}.${key}`, "a required non-empty string");
  }

  const value = object[key];
  if (typeof value !== "string" || value.trim().length === 0) {
    invalid(`${path}.${key}`, "a required non-empty string");
  }
  return value;
}

function requiredLine(location, path) {
  if (!isObject(location)) {
    invalid(path, "a location object");
  }

  const line = location.line;
  if (!Number.isInteger(line) || line < 1) {
    invalid(`${path}.line`, "an integer greater than or equal to 1");
  }
  return line;
}

function normalizeCwe(value, path) {
  if (value === undefined) {
    return [];
  }

  const cweValues = Array.isArray(value) ? value : [value];
  if (cweValues.some((item) => typeof item !== "string")) {
    invalid(path, "a string or an array of strings");
  }

  return [...new Set(cweValues.flatMap((item) => item.match(CWE_PATTERN) ?? []))];
}

function validateFinding(finding, index) {
  const path = `results[${index}]`;
  if (!isObject(finding)) {
    invalid(path, "an object");
  }

  const ruleId = requiredString(finding, "check_id", path);
  const file = requiredString(finding, "path", path);
  const startLine = requiredLine(finding.start, `${path}.start`);

  if (!isObject(finding.extra)) {
    invalid(`${path}.extra`, "an object");
  }

  const message = requiredString(finding.extra, "message", `${path}.extra`);
  const originalSeverity = requiredString(
    finding.extra,
    "severity",
    `${path}.extra`,
  );
  const severity = SEVERITY_MAP[originalSeverity];
  if (!severity) {
    invalid(`${path}.extra.severity`, "ERROR, WARNING, or INFO");
  }

  const scannerMetadata = finding.extra.metadata;
  if (scannerMetadata !== undefined && !isObject(scannerMetadata)) {
    invalid(`${path}.extra.metadata`, "an object when present");
  }

  const metadata = {};
  if (finding.end !== undefined) {
    const endLine = requiredLine(finding.end, `${path}.end`);
    if (endLine < startLine) {
      invalid(`${path}.end.line`, "a value greater than or equal to start.line");
    }
    metadata.endLine = endLine;
  }

  const fingerprint = finding.extra.fingerprint;
  if (fingerprint !== undefined) {
    if (typeof fingerprint !== "string" || fingerprint.length === 0) {
      invalid(`${path}.extra.fingerprint`, "a non-empty string when present");
    }
    metadata.fingerprint = fingerprint;
  }

  const cwe = normalizeCwe(scannerMetadata?.cwe, `${path}.extra.metadata.cwe`);
  if (cwe.length > 0) {
    metadata.cwe = cwe;
  }

  const confidence = scannerMetadata?.confidence;
  if (confidence !== undefined) {
    if (typeof confidence !== "string" || confidence.length === 0) {
      invalid(
        `${path}.extra.metadata.confidence`,
        "a non-empty string when present",
      );
    }
    metadata.confidence = confidence;
  }

  const shortDescription =
    scannerMetadata?.short_description ?? scannerMetadata?.["short-description"];
  if (
    shortDescription !== undefined &&
    (typeof shortDescription !== "string" || shortDescription.trim().length === 0)
  ) {
    invalid(
      `${path}.extra.metadata.shortDescription`,
      "a non-empty string when present",
    );
  }
  const title =
    shortDescription ?? message.split(/\r?\n/, 1)[0].trim();

  return {
    tool: "semgrep",
    ruleId,
    severity,
    originalSeverity,
    title,
    message,
    fix: typeof scannerMetadata?.remediation === "string" ? scannerMetadata.remediation : null,
    file,
    line: startLine,
    metadata,
  };
}

export function processSemgrepReport(report) {
  if (!isObject(report)) {
    invalid("report", "an object");
  }
  if (!Array.isArray(report.results)) {
    invalid("report.results", "an array");
  }
  if (!Array.isArray(report.errors)) {
    invalid("report.errors", "an array");
  }
  if (report.errors.length > 0) {
    invalid("report.errors", "an empty array");
  }

  return Array.from(report.results, validateFinding);
}
