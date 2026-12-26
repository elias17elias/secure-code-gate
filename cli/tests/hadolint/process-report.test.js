import assert from "node:assert/strict";
import test from "node:test";

import {
  processHadolintReport,
  HadolintReportValidationError,
} from "../../src/hadolint/process-report.js";

const finding = (overrides = {}) => ({
  code: "DL3006",
  level: "warning",
  message: "Always tag the version of an image explicitly.",
  file: "containers/Dockerfile",
  line: 4,
  column: 1,
  ...overrides,
});

test("normalizes a Hadolint finding to the unified Finding schema", () => {
  assert.deepEqual(
    processHadolintReport([finding()], {
      sourceDirectory: "/workspace/project",
    }),
    [
      {
        tool: "hadolint",
        ruleId: "DL3006",
        severity: "medium",
        originalSeverity: "warning",
        title: "DL3006",
        message: "Always tag the version of an image explicitly.",
        fix: "Tag the base image with an explicit version. See https://github.com/hadolint/hadolint/wiki/DL3006",
        file: "containers/Dockerfile",
        line: 4,
        metadata: { column: 1 },
      },
    ],
  );
});

test("maps each supported Hadolint severity and preserves its original level", () => {
  for (const [level, severity] of [
    ["error", "high"],
    ["warning", "medium"],
    ["info", "low"],
    ["style", "info"],
  ]) {
    const [normalized] = processHadolintReport([finding({ level })]);
    assert.equal(normalized.severity, severity);
    assert.equal(normalized.originalSeverity, level);
  }
});

test("accepts an empty Hadolint report", () => {
  assert.deepEqual(processHadolintReport([]), []);
});

test("rejects malformed reports and findings", () => {
  for (const report of [null, {}, "[]", [null], [[]]]) {
    assert.throws(() => processHadolintReport(report), HadolintReportValidationError);
  }

  for (const malformed of [
    { code: "" },
    { code: 12 },
    { level: "" },
    { level: "ERROR" },
    { level: "constructor" },
    { level: "__proto__" },
    { message: " " },
    { file: "" },
    { line: 0 },
    { line: 1.5 },
    { line: "1" },
    { column: 0 },
    { column: 1.5 },
    { column: "1" },
  ]) {
    assert.throws(
      () => processHadolintReport([finding(malformed)]),
      HadolintReportValidationError,
    );
  }
});

test("rejects absolute and relative file paths outside the source directory", () => {
  for (const file of [
    "/workspace/outside/Dockerfile",
    "../outside/Dockerfile",
    "nested/../../outside/Dockerfile",
    String.raw`..\outside\Dockerfile`,
  ]) {
    assert.throws(
      () =>
        processHadolintReport([finding({ file })], {
          sourceDirectory: "/workspace/project",
        }),
      (error) =>
        error instanceof HadolintReportValidationError &&
        error.message.includes("findings[0].file"),
    );
  }
});

test("normalizes Windows separators to forward slashes", () => {
  const [normalized] = processHadolintReport([
    finding({ file: String.raw`containers\api\Dockerfile` }),
  ]);
  assert.equal(normalized.file, "containers/api/Dockerfile");
});

test("resolves absolute report paths to source-relative file paths", () => {
  const [normalized] = processHadolintReport(
    [finding({ file: "/workspace/project/containers/Dockerfile" })],
    { sourceDirectory: "/workspace/project" },
  );
  assert.equal(normalized.file, "containers/Dockerfile");
});
