import assert from "node:assert/strict";
import test from "node:test";

import { createProgram } from "../../src/cli.js";
import { GitleaksScanError } from "../../src/gitleaks/scan.js";
import { SemgrepScanError } from "../../src/semgrep/scan.js";

const gitleaksFinding = {
  tool: "gitleaks",
  ruleId: "generic-api-key",
  severity: "high",
  originalSeverity: null,
  title: "Generic API Key",
  message: "Generic API Key",
  file: "src/config.js",
  line: 12,
  metadata: { endLine: 12, fingerprint: "gitleaks-fingerprint" },
};

const semgrepFinding = {
  tool: "semgrep",
  ruleId: "javascript.express.ssrf",
  severity: "high",
  originalSeverity: "ERROR",
  title: "Server-side request forgery",
  message: "Tainted URL reaches a request.",
  file: "src/app.js",
  line: 18,
  metadata: {
    endLine: 18,
    fingerprint: "semgrep-fingerprint",
    cwe: ["CWE-918"],
  },
};

async function runCli({
  gitleaksScan = async () => [],
  semgrepScan = async () => [],
  source = "./source",
} = {}) {
  let output = "";
  let errorOutput = "";
  let exitCode;
  const program = createProgram({
    gitleaksScan,
    semgrepScan,
    stdout: { write: (text) => (output += text) },
    stderr: { write: (text) => (errorOutput += text) },
    setExitCode: (code) => {
      exitCode = code;
    },
  });

  await program.parseAsync(["scan", "--source", source], { from: "user" });
  return {
    output,
    errorOutput,
    exitCode,
    findings: output ? JSON.parse(output) : undefined,
  };
}

test("returns an empty array and exit code 0 when both scanners are clean", async () => {
  const calls = [];
  const result = await runCli({
    gitleaksScan: async (source) => {
      calls.push(["gitleaks", source]);
      return [];
    },
    semgrepScan: async (source) => {
      calls.push(["semgrep", source]);
      return [];
    },
  });

  assert.deepEqual(result.findings, []);
  assert.equal(result.exitCode, 0);
  assert.deepEqual(calls, [
    ["gitleaks", "./source"],
    ["semgrep", "./source"],
  ]);
});

test("starts both scans before waiting for either result", async () => {
  let semgrepStarted = false;
  const result = await runCli({
    gitleaksScan: async () => {
      await Promise.resolve();
      assert.equal(semgrepStarted, true);
      return [gitleaksFinding];
    },
    semgrepScan: async () => {
      semgrepStarted = true;
      return [semgrepFinding];
    },
  });

  assert.deepEqual(result.findings, [gitleaksFinding, semgrepFinding]);
  assert.equal(result.exitCode, 2);
});

test("returns exit code 2 for Gitleaks-only findings", async () => {
  const result = await runCli({ gitleaksScan: async () => [gitleaksFinding] });

  assert.deepEqual(result.findings, [gitleaksFinding]);
  assert.equal(result.findings[0].tool, "gitleaks");
  assert.equal(result.exitCode, 2);
});

test("returns exit code 2 for Semgrep-only findings", async () => {
  const result = await runCli({ semgrepScan: async () => [semgrepFinding] });

  assert.deepEqual(result.findings, [semgrepFinding]);
  assert.equal(result.findings[0].tool, "semgrep");
  assert.equal(result.exitCode, 2);
});

test("concatenates normalized findings in scanner order without reshaping them", async () => {
  const result = await runCli({
    gitleaksScan: async () => [gitleaksFinding],
    semgrepScan: async () => [semgrepFinding],
  });

  assert.deepEqual(result.findings, [gitleaksFinding, semgrepFinding]);
  assert.equal(result.exitCode, 2);
  for (const finding of result.findings) {
    assert.deepEqual(Object.keys(finding), [
      "tool",
      "ruleId",
      "severity",
      "originalSeverity",
      "title",
      "message",
      "file",
      "line",
      "metadata",
    ]);
  }
});

test("waits for both scans and emits no partial findings when Gitleaks fails", async () => {
  let semgrepCalled = false;
  const result = await runCli({
    gitleaksScan: async () => {
      await Promise.resolve();
      throw new GitleaksScanError("Gitleaks failed safely.");
    },
    semgrepScan: async () => {
      semgrepCalled = true;
      await Promise.resolve();
      return [semgrepFinding];
    },
  });

  assert.equal(result.output, "");
  assert.equal(result.exitCode, 1);
  assert.match(result.errorOutput, /Gitleaks failed safely/);
  assert.equal(semgrepCalled, true);
});

test("fails and emits no partial findings when Semgrep fails", async () => {
  const result = await runCli({
    gitleaksScan: async () => [gitleaksFinding],
    semgrepScan: async () => {
      throw new SemgrepScanError("Semgrep failed safely.");
    },
  });

  assert.equal(result.output, "");
  assert.equal(result.exitCode, 1);
  assert.match(result.errorOutput, /Semgrep failed safely/);
});

test("returns an error without partial findings when both scanners fail", async () => {
  const calls = [];
  const result = await runCli({
    gitleaksScan: async () => {
      calls.push("gitleaks");
      throw new GitleaksScanError("Gitleaks failed safely.");
    },
    semgrepScan: async () => {
      calls.push("semgrep");
      throw new SemgrepScanError("Semgrep failed safely.");
    },
  });

  assert.deepEqual(calls, ["gitleaks", "semgrep"]);
  assert.equal(result.output, "");
  assert.equal(result.findings, undefined);
  assert.equal(result.exitCode, 1);
  assert.match(result.errorOutput, /Gitleaks failed safely/);
});

test("hides unexpected scanner exception details", async () => {
  const result = await runCli({
    semgrepScan: async () => {
      throw new Error("DO_NOT_PRINT_SENSITIVE_ERROR");
    },
  });

  assert.equal(result.output, "");
  assert.equal(result.exitCode, 1);
  assert.equal(result.errorOutput.includes("DO_NOT_PRINT_SENSITIVE_ERROR"), false);
  assert.match(result.errorOutput, /Security scan failed/);
});
