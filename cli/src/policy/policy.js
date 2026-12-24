import { readTrustedFile } from "../exceptions/apply-exceptions.js";

export const DEFAULT_THRESHOLDS = Object.freeze({
  critical: 0, high: 0, medium: 5, low: 10, unknown: 0, info: 20,
});

const ACCEPTED_STATUSES = new Set(["clean", "findings", "not_applicable"]);

export class PolicyConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = "PolicyConfigError";
  }
}

const isObject = (value) =>
  value !== null && typeof value === "object" && !Array.isArray(value);

/** Returns the defaults with the user's values on top. Anything unexpected fails. */
export function validatePolicy(doc) {
  if (doc === null || doc === undefined) return { ...DEFAULT_THRESHOLDS };
  if (!isObject(doc) || Object.keys(doc).some((key) => key !== "thresholds")) {
    throw new PolicyConfigError('The policy may only contain "thresholds".');
  }
  const user = doc.thresholds ?? {};
  if (!isObject(user)) throw new PolicyConfigError('"thresholds" must be a mapping.');

  for (const [severity, maximum] of Object.entries(user)) {
    if (!Object.hasOwn(DEFAULT_THRESHOLDS, severity)) {
      throw new PolicyConfigError(`Unknown severity in the policy: ${severity}`);
    }
    if (!Number.isInteger(maximum) || maximum < 0) {
      throw new PolicyConfigError(`Threshold "${severity}" must be a whole number, 0 or more.`);
    }
  }
  return { ...DEFAULT_THRESHOLDS, ...user };
}

/**
 * A missing file means the defaults. A .json file needs no dependency, so CI
 * can convert the YAML with yq and skip installing packages.
 */
export async function loadPolicy(path) {
  const text = await readTrustedFile(path, "Policy");
  if (text === null) return { ...DEFAULT_THRESHOLDS };
  const parse = path.endsWith(".json") ? JSON.parse : (await import("yaml")).parse;
  let doc;
  try {
    doc = parse(text);
  } catch {
    throw new PolicyConfigError("The policy file could not be parsed.");
  }
  return validatePolicy(doc);
}

/**
 * statuses: { scannerName: status }. extraViolations is for checks that only
 * one caller can make, such as CI's OSV comparison validation.
 */
export function evaluatePolicy({
  findings, statuses, thresholds = DEFAULT_THRESHOLDS, extraViolations = [],
}) {
  const count = (severity) => findings.filter((f) => f.severity === severity).length;
  const violations = [];

  for (const [severity, maximum] of Object.entries(thresholds)) {
    const actual = count(severity);
    if (actual > maximum) {
      violations.push({
        code: "severity_threshold_exceeded", severity, actual, maximum,
        message: `${severity} findings: ${actual} exceeds the allowed maximum of ${maximum}`,
      });
    }
  }
  for (const [scanner, status] of Object.entries(statuses)) {
    if (!ACCEPTED_STATUSES.has(status)) {
      violations.push({
        code: "scanner_status_invalid", scanner, status,
        message: `${scanner} has an unacceptable status: ${status}`,
      });
    }
  }
  violations.push(...extraViolations);

  const warnings = [];
  const medium = count("medium");
  if (violations.length === 0 && medium > 0) {
    warnings.push({
      code: "severity_warning", severity: "medium", actual: medium,
      maximum: thresholds.medium,
      message: `medium findings: ${medium} (the policy blocks at more than ${thresholds.medium})`,
    });
  }

  const decision = violations.length ? "BLOCK" : warnings.length ? "WARN" : "PASS";
  return { decision, thresholds, violations, warnings };
}
