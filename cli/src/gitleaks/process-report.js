const REQUIRED_FIELDS = [
  "RuleID",
  "Description",
  "File",
  "StartLine",
  "EndLine",
  "Commit",
  "Date",
  "Fingerprint",
  "Tags",
  "Secret",
];

const COMMIT_PATTERN = /^[0-9a-f]{40,64}$/;

export class GitleaksReportValidationError extends Error {
  constructor(path, expectation) {
    super(`Invalid Gitleaks report at ${path}: expected ${expectation}.`);
    this.name = "GitleaksReportValidationError";
  }
}

function invalid(path, expectation) {
  throw new GitleaksReportValidationError(path, expectation);
}

function hasOwnField(finding, field, index) {
  if (!Object.hasOwn(finding, field)) {
    invalid(`findings[${index}].${field}`, "a required field");
  }

  return finding[field];
}

function validateFinding(finding, index) {
  const path = `findings[${index}]`;

  if (finding === null || typeof finding !== "object" || Array.isArray(finding)) {
    invalid(path, "an object");
  }

  const values = Object.fromEntries(
    REQUIRED_FIELDS.map((field) => [field, hasOwnField(finding, field, index)]),
  );

  if (typeof values.RuleID !== "string" || values.RuleID.length === 0) {
    invalid(`${path}.RuleID`, "a non-empty string");
  }
  if (typeof values.Description !== "string") {
    invalid(`${path}.Description`, "a string");
  }
  if (typeof values.File !== "string" || values.File.length === 0) {
    invalid(`${path}.File`, "a non-empty string");
  }
  for (const field of ["StartLine", "EndLine"]) {
    if (!Number.isInteger(values[field]) || values[field] < 1) {
      invalid(`${path}.${field}`, "an integer greater than or equal to 1");
    }
  }
  if (values.EndLine < values.StartLine) {
    invalid(`${path}.EndLine`, "a value greater than or equal to StartLine");
  }
  if (
    typeof values.Commit !== "string" ||
    (values.Commit !== "" && COMMIT_PATTERN.exec(values.Commit)?.[0] !== values.Commit)
  ) {
    invalid(
      `${path}.Commit`,
      "an empty string or a 40-64 character lowercase hexadecimal string",
    );
  }
  if (typeof values.Date !== "string") {
    invalid(`${path}.Date`, "a string");
  }
  if (typeof values.Fingerprint !== "string" || values.Fingerprint.length === 0) {
    invalid(`${path}.Fingerprint`, "a non-empty string");
  }
  if (
    values.Tags !== null &&
    (!Array.isArray(values.Tags) ||
      Array.from(values.Tags).some((tag) => typeof tag !== "string"))
  ) {
    invalid(`${path}.Tags`, "null or an array of strings");
  }
  if (values.Secret !== null && values.Secret !== "REDACTED") {
    invalid(`${path}.Secret`, 'null or the string "REDACTED"');
  }

  return {
    rule_id: values.RuleID,
    description: values.Description,
    file: values.File,
    start_line: values.StartLine,
    end_line: values.EndLine,
    commit: values.Commit,
    date: values.Date,
    fingerprint: values.Fingerprint,
    tags: values.Tags === null ? [] : [...values.Tags],
  };
}

export function processGitleaksReport(report) {
  if (!Array.isArray(report)) {
    invalid("report", "an array");
  }

  const sanitizedFindings = Array.from(report, validateFinding);

  return sanitizedFindings.map((finding) => ({
    tool: "gitleaks",
    ruleId: finding.rule_id,
    severity: "high",
    originalSeverity: null,
    title: finding.description,
    message: finding.description,
    fix: "Revoke and rotate the secret, remove it from the code, and load it from a secret store.",
    file: finding.file,
    line: finding.start_line,
    metadata: {
      endLine: finding.end_line,
      commit: finding.commit,
      date: finding.date,
      fingerprint: finding.fingerprint,
      tags: finding.tags,
    },
  }));
}
