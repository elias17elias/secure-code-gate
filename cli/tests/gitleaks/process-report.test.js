import assert from "node:assert/strict";
import test from "node:test";

import {
  GitleaksReportValidationError,
  processGitleaksReport,
} from "../../src/gitleaks/process-report.js";

const validFinding = () => ({
  RuleID: "generic-api-key",
  Description: "Generic API Key",
  File: "src/config.js",
  StartLine: 12,
  EndLine: 12,
  Commit: "0123456789abcdef0123456789abcdef01234567",
  Date: "2026-12-03T10:00:00Z",
  Fingerprint: "example-fingerprint",
  Tags: [],
  Secret: null,
});

const expectedFinding = {
  tool: "gitleaks",
  ruleId: "generic-api-key",
  severity: "high",
  originalSeverity: null,
  title: "Generic API Key",
  message: "Generic API Key",
  fix: "Revoke and rotate the secret, remove it from the code, and load it from a secret store.",
  file: "src/config.js",
  line: 12,
  metadata: {
    endLine: 12,
    commit: "0123456789abcdef0123456789abcdef01234567",
    date: "2026-12-03T10:00:00Z",
    fingerprint: "example-fingerprint",
    tags: [],
  },
};

function assertInvalid(report, expectedPath) {
  assert.throws(
    () => processGitleaksReport(report),
    (error) => {
      assert.ok(error instanceof GitleaksReportValidationError);
      if (expectedPath) {
        assert.ok(error.message.includes(expectedPath));
      }
      return true;
    },
  );
}

test("normalizes a valid finding to the common Finding schema", () => {
  assert.deepEqual(processGitleaksReport([validFinding()]), [expectedFinding]);
});

test("normalizes multiple findings and null tags", () => {
  const second = {
    ...validFinding(),
    RuleID: "second-rule",
    Description: "Second finding",
    Tags: null,
  };

  assert.deepEqual(processGitleaksReport([validFinding(), second]), [
    expectedFinding,
    {
      ...expectedFinding,
      ruleId: "second-rule",
      title: "Second finding",
      message: "Second finding",
      metadata: { ...expectedFinding.metadata, tags: [] },
    },
  ]);
});

test("accepts an empty report", () => {
  assert.deepEqual(processGitleaksReport([]), []);
});

test("accepts and preserves an empty Commit for directory-scan findings", () => {
  const finding = {
    ...validFinding(),
    Commit: "",
    Date: "",
  };

  const [normalized] = processGitleaksReport([finding]);

  assert.equal(normalized.metadata.commit, "");
  assert.equal(normalized.metadata.date, "");
  assert.equal(normalized.metadata.fingerprint, "example-fingerprint");
});

test("rejects reports that are not arrays", () => {
  assertInvalid({ finding: validFinding() }, "report");
  assertInvalid(null, "report");
});

test("rejects null, array, and primitive findings", () => {
  for (const finding of [null, [], "finding", 7, false]) {
    assertInvalid([finding], "findings[0]");
  }
  assertInvalid(new Array(1), "findings[0]");
});

test("rejects missing required fields", () => {
  for (const field of [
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
  ]) {
    const finding = validFinding();
    delete finding[field];
    assertInvalid([finding], `findings[0].${field}`);
  }
});

test("rejects invalid RuleID, Description, and File values", () => {
  for (const [field, value] of [
    ["RuleID", ""],
    ["Description", null],
    ["File", ""],
  ]) {
    assertInvalid([{ ...validFinding(), [field]: value }], `findings[0].${field}`);
  }
});

test("rejects invalid line numbers and ranges", () => {
  for (const [field, value] of [
    ["StartLine", "12"],
    ["EndLine", "12"],
    ["StartLine", 1.5],
    ["EndLine", 1.5],
    ["StartLine", 0],
    ["EndLine", 0],
    ["StartLine", -1],
    ["EndLine", -1],
  ]) {
    assertInvalid([{ ...validFinding(), [field]: value }], `findings[0].${field}`);
  }

  assertInvalid(
    [{ ...validFinding(), StartLine: 13, EndLine: 12 }],
    "findings[0].EndLine",
  );
});

test("rejects invalid commit, date, and fingerprint values", () => {
  for (const [field, value] of [
    ["Commit", "A".repeat(40)],
    ["Commit", "a".repeat(39)],
    ["Commit", "a".repeat(65)],
    ["Commit", `${"a".repeat(40)}\n`],
    ["Date", 123],
    ["Fingerprint", ""],
  ]) {
    assertInvalid([{ ...validFinding(), [field]: value }], `findings[0].${field}`);
  }
});

test("rejects invalid tags and Secret values", () => {
  for (const Tags of ["tag", [1], [null], new Array(1)]) {
    assertInvalid([{ ...validFinding(), Tags }], "findings[0].Tags");
  }

  for (const Secret of ["unredacted-secret-value", 1, false]) {
    assertInvalid([{ ...validFinding(), Secret }], "findings[0].Secret");
  }
});

test("allowlists normalized fields without mutating input", () => {
  const finding = {
    ...validFinding(),
    Secret: "REDACTED",
    Match: "sensitive-match-value",
    Line: "sensitive-line-value",
    Message: "sensitive-commit-message",
    UnknownField: "unknown-sensitive-value",
  };
  const report = [finding];
  const original = structuredClone(report);

  const result = processGitleaksReport(report);

  assert.deepEqual(report, original);
  assert.deepEqual(result, [expectedFinding]);
  const serialized = JSON.stringify(result);
  for (const value of [
    "sensitive-match-value",
    "sensitive-line-value",
    "sensitive-commit-message",
    "unknown-sensitive-value",
  ]) {
    assert.equal(serialized.includes(value), false);
  }
  for (const key of ["Secret", "Match", "Line", "Message", "UnknownField"]) {
    assert.equal(Object.hasOwn(result[0], key), false);
    assert.equal(Object.hasOwn(result[0].metadata, key), false);
  }
});

test("validation errors identify the field without exposing supplied secret data", () => {
  const secret = "do-not-disclose-this-secret";
  assert.throws(
    () => processGitleaksReport([{ ...validFinding(), Secret: secret }]),
    (error) => {
      assert.ok(error instanceof GitleaksReportValidationError);
      assert.ok(error.message.includes("findings[0].Secret"));
      assert.equal(error.message.includes(secret), false);
      return true;
    },
  );
});
