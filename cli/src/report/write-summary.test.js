import assert from "node:assert/strict";
import test from "node:test";

import { clean, renderSummary } from "./write-summary.js";

const baseStatus = (overrides = {}) => ({
  metadata: { commit: "6c7a241aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", event: "pull_request" },
  scanners: {
    gitleaks: { version: "8.30.1", status: "clean", findings: 0 },
    semgrep: { version: "1.188.0", status: "clean", findings: 0 },
    "osv-scanner": { version: "2.7.1", status: "clean", findings: 0, new_findings: 0 },
    hadolint: { version: "2.15.1", status: "clean", findings: 0 },
  },
  summary: { by_severity: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0, info: 0 } },
  policy: {
    decision: "PASS",
    thresholds: { critical: 0, high: 0, medium: 5, low: 10, unknown: 0, info: 20 },
    violations: [],
  },
  ...overrides,
});

test("a passing run says PASSED and reports no findings", () => {
  const text = renderSummary({ status: baseStatus() });
  assert.match(text, /PASSED/);
  assert.match(text, /No active findings\./);
  assert.doesNotMatch(text, /### Why/);
});

test("a threshold violation says BLOCKED because of findings", () => {
  const status = baseStatus({
    policy: {
      decision: "BLOCK",
      thresholds: { high: 0 },
      violations: [{ code: "severity_threshold_exceeded", message: "high findings: 1 exceeds the allowed maximum of 0" }],
    },
    summary: { by_severity: { high: 1 } },
  });
  const text = renderSummary({ status });
  assert.match(text, /BLOCKED/);
  assert.match(text, /findings exceed the policy limits/);
  assert.doesNotMatch(text, /scanner did not complete/);
  assert.match(text, /\| high \| 1 \| 0 \| over the limit \|/);
});

test("a scanner error is reported separately from findings", () => {
  const status = baseStatus({
    policy: { decision: "BLOCK", thresholds: {}, violations: [{ code: "scanner_status_invalid", message: "semgrep has an unacceptable status: error" }] },
  });
  status.scanners.semgrep = { version: "1.188.0", status: "error", error_type: "scan_failed", findings: null };
  const text = renderSummary({ status });
  assert.match(text, /a scanner did not complete correctly/);
  assert.match(text, /error \(scan_failed\)/);
});

test("a missing or invalid status gives a blocked fallback", () => {
  assert.match(renderSummary({ status: null }), /no report/);
  assert.match(renderSummary({ status: baseStatus({ policy: {} }) }), /no decision/);
});

test("scanned text cannot break tables or create links", () => {
  const findings = [{ tool: "semgrep", ruleId: "r", severity: "high", file: "a|b`[x](http://e.io).js", line: 3, message: "<img src=x>\nnext" }];
  const text = renderSummary({ status: baseStatus(), findings });
  const row = text.split("\n").find((l) => l.includes("| semgrep |"));
  assert.ok(row);
  assert.equal(row.split("|").length, 8); // 6 cells plus the outer edges
  assert.doesNotMatch(row, /\[x\]|<img|\n/);
});

test("tables have no blank line between header and rows", () => {
  const findings = [{ tool: "semgrep", ruleId: "r", severity: "low", file: "a.js", line: 1, message: "m" }];
  const text = renderSummary({ status: baseStatus(), findings });
  assert.match(text, /\| --- \| --- \| --- \| --- \| --- \|\n\| low \|/);
});

test("findings are sorted by severity and capped at 50 rows", () => {
  const findings = Array.from({ length: 60 }, (_, i) => ({ tool: "semgrep", ruleId: `r${i}`, severity: i === 59 ? "critical" : "low", file: "a.js", line: i + 1, message: "m" }));
  const text = renderSummary({ status: baseStatus(), findings });
  assert.ok(text.indexOf("| critical | semgrep |") < text.indexOf("| low | semgrep |"));
  assert.match(text, /10 more not shown/);
  assert.equal(text.split("\n").filter((l) => l.includes("| semgrep |")).length, 50);
});

test("suppressed findings show their reason, owner and expiry", () => {
  const suppressed = [{ tool: "gitleaks", ruleId: "test-api-token", file: "README.md", line: 165, exception: { id: "EX-001", reason: "Demo token", owner: "elias", expires: "2027-03-01" } }];
  const text = renderSummary({ status: baseStatus(), suppressed });
  assert.match(text, /Suppressed by exceptions \(1\)/);
  assert.match(text, /\| EX-001 \| gitleaks \| `test-api-token` \| `README.md:165` \| Demo token \| elias \| 2027-03-01 \|/);
});

test("clean() strips control characters and truncates", () => {
  assert.equal(clean("a\u0000b\nc"), "a b c");
  assert.equal(clean("x".repeat(200), 10).length, 10);
  assert.equal(clean(null), "");
});

test("a warning decision says PASSED WITH WARNINGS and lists the warnings", () => {
  const status = baseStatus({
    policy: {
      decision: "WARN",
      thresholds: { medium: 4 },
      violations: [],
      warnings: [{ code: "severity_warning", severity: "medium", message: "medium findings: 3 (the policy blocks at more than 4)" }],
    },
    summary: { by_severity: { medium: 3 } },
  });
  const text = renderSummary({ status });
  assert.match(text, /PASSED WITH WARNINGS/);
  assert.match(text, /### Warnings/);
  assert.match(text, /medium findings: 3/);
  assert.match(text, /\| medium \| 3 \| 4 \| warning \|/);
  assert.doesNotMatch(text, /BLOCKED/);
});

test("a blocked run does not show a warnings section", () => {
  const status = baseStatus({
    policy: { decision: "BLOCK", thresholds: { high: 0 }, violations: [{ code: "severity_threshold_exceeded", message: "high findings: 1 exceeds the allowed maximum of 0" }], warnings: [] },
  });
  assert.doesNotMatch(renderSummary({ status }), /### Warnings/);
});