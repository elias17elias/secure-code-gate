import assert from "node:assert/strict";
import test from "node:test";

import {
  processSemgrepReport,
  SemgrepReportValidationError,
} from "../../src/semgrep/process-report.js";

const validFinding = (overrides = {}) => ({
  check_id: "javascript.express.ssrf",
  path: "src/example.js",
  start: { line: 12, col: 3, offset: 100 },
  end: { line: 13, col: 4, offset: 120 },
  extra: {
    message: "User-controlled URL reaches a network request.",
    severity: "ERROR",
    fingerprint: "finding-fingerprint",
    metadata: {
      cwe: ["CWE-918"],
      confidence: "HIGH",
      short_description: "Server-side request forgery",
    },
    lines: "sensitive source line",
  },
  ...overrides,
});

const expectedFinding = {
  tool: "semgrep",
  ruleId: "javascript.express.ssrf",
  severity: "high",
  originalSeverity: "ERROR",
  title: "Server-side request forgery",
  message: "User-controlled URL reaches a network request.",
  fix: null,
  file: "src/example.js",
  line: 12,
  metadata: {
    endLine: 13,
    fingerprint: "finding-fingerprint",
    cwe: ["CWE-918"],
    confidence: "HIGH",
  },
};

function assertInvalid(report, expectedPath) {
  assert.throws(
    () => processSemgrepReport(report),
    (error) => {
      assert.ok(error instanceof SemgrepReportValidationError);
      if (expectedPath) {
        assert.ok(error.message.includes(expectedPath));
      }
      return true;
    },
  );
}

test("normalizes a finding to the unified Finding schema", () => {
  assert.deepEqual(processSemgrepReport({ errors: [], results: [validFinding()] }), [
    expectedFinding,
  ]);
});

test("normalizes multiple findings and preserves only safe scanner metadata", () => {
  const second = validFinding({
    check_id: "second-rule",
    path: "src/other.js",
    extra: {
      message: "A second finding.",
      severity: "WARNING",
      metadata: {},
      lines: "DO_NOT_INCLUDE_SOURCE",
    },
  });

  const findings = processSemgrepReport({
    errors: [],
    results: [validFinding(), second],
  });

  assert.equal(findings.length, 2);
  assert.deepEqual(findings[1], {
    tool: "semgrep",
    ruleId: "second-rule",
    severity: "medium",
    originalSeverity: "WARNING",
    title: "A second finding.",
    message: "A second finding.",
    fix: null,
    file: "src/other.js",
    line: 12,
    metadata: { endLine: 13 },
  });
  assert.equal(JSON.stringify(findings).includes("DO_NOT_INCLUDE_SOURCE"), false);
});

test("accepts an empty report", () => {
  assert.deepEqual(processSemgrepReport({ errors: [], results: [] }), []);
});

test("maps each supported Semgrep severity", () => {
  for (const [originalSeverity, severity] of [
    ["ERROR", "high"],
    ["WARNING", "medium"],
    ["INFO", "low"],
  ]) {
    const [finding] = processSemgrepReport({
      errors: [],
      results: [
        validFinding({
          extra: {
            message: "Finding.",
            severity: originalSeverity,
            metadata: {},
          },
        }),
      ],
    });
    assert.equal(finding.originalSeverity, originalSeverity);
    assert.equal(finding.severity, severity);
  }
});

test("rejects malformed report structures and scanner-reported errors", () => {
  for (const report of [
    null,
    [],
    {},
    { errors: [], results: {} },
    { errors: "none", results: [] },
    { errors: [{ message: "scanner failed" }], results: [] },
  ]) {
    assertInvalid(report, "report");
  }
});

test("rejects malformed findings and missing required fields", () => {
  for (const finding of [
    null,
    [],
    "finding",
    { ...validFinding(), check_id: undefined },
    { ...validFinding(), path: "" },
    { ...validFinding(), start: { line: "12" } },
    { ...validFinding(), extra: null },
    {
      ...validFinding(),
      extra: { ...validFinding().extra, message: "" },
    },
    {
      ...validFinding(),
      extra: { ...validFinding().extra, severity: "CRITICAL" },
    },
    { ...validFinding(), end: { line: 11 } },
  ]) {
    assertInvalid({ errors: [], results: [finding] }, "results[0]");
  }
});

test("rejects malformed optional metadata rather than dropping it silently", () => {
  for (const metadata of [
    "not-an-object",
    { cwe: [918] },
    { confidence: 1 },
    { short_description: 12 },
  ]) {
    assertInvalid(
      {
        errors: [],
        results: [
          validFinding({
            extra: {
              message: "Finding.",
              severity: "ERROR",
              metadata,
            },
          }),
        ],
      },
      "results[0].extra.metadata",
    );
  }

  assertInvalid(
    {
      errors: [],
      results: [
        validFinding({
          extra: {
            message: "Finding.",
            severity: "ERROR",
            metadata: {},
            fingerprint: "",
          },
        }),
      ],
    },
    "results[0].extra.fingerprint",
  );
});

test("extracts CWE identifiers and fingerprint without exposing raw source lines", () => {
  const [finding] = processSemgrepReport({
    errors: [],
    results: [
      validFinding({
        extra: {
          message: "Safe description",
          severity: "ERROR",
          fingerprint: "stable-fingerprint",
          metadata: {
            cwe: "CWE-918: Server-Side Request Forgery",
            confidence: "MEDIUM",
          },
          lines: "SENSITIVE_SOURCE_MARKER",
        },
      }),
    ],
  });

  assert.deepEqual(finding.metadata, {
    endLine: 13,
    fingerprint: "stable-fingerprint",
    cwe: ["CWE-918"],
    confidence: "MEDIUM",
  });
  assert.equal(JSON.stringify(finding).includes("SENSITIVE_SOURCE_MARKER"), false);
});

test("handles optional end location and metadata", () => {
  const [finding] = processSemgrepReport({
    errors: [],
    results: [
      {
        check_id: "rule",
        path: "src/file.js",
        start: { line: 2 },
        extra: {
          message: "Description\nAdditional details.",
          severity: "INFO",
        },
      },
    ],
  });

  assert.equal(finding.title, "Description");
  assert.deepEqual(finding.metadata, {});
});

test("copies the rule's remediation text into fix", () => {
  const finding = validFinding();
  finding.extra.metadata = { remediation: "Allow-list destination hosts." };

  const [result] = processSemgrepReport({ errors: [], results: [finding] });

  assert.equal(result.fix, "Allow-list destination hosts.");
});
