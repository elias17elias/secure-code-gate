import assert from "node:assert/strict";
import test from "node:test";

import { createProgram } from "../../src/cli.js";
import { GitleaksScanError } from "../../src/gitleaks/scan.js";
import { SemgrepScanError } from "../../src/semgrep/scan.js";
import { OSVScanError } from "../../src/osv/scan.js";
import { HadolintScanError } from "../../src/hadolint/scan.js";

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

const osvFinding = {
  tool: "osv-scanner",
  ruleId: "GHSA-c3h9-896r-86jm",
  severity: "high",
  originalSeverity: "HIGH",
  title: "github.com/gogo/protobuf@1.3.1",
  message:
    "An issue was discovered in GoGo Protobuf before 1.3.2. " +
    "plugin/unmarshal/unmarshal.go lacks certain index validation, " +
    'aka the "skippy peanut butter" issue.',
  file: "go.mod",
  line: null,
  metadata: {
    ecosystem: "Go",
    packageName: "github.com/gogo/protobuf",
    packageVersion: "1.3.1",
  },
};

const hadolintFinding = {
  tool: "hadolint",
  ruleId: "DL3006",
  severity: "medium",
  originalSeverity: "warning",
  title: "DL3006",
  message: "Always tag the version of an image explicitly.",
  file: "containers/Dockerfile",
  line: 4,
  metadata: { column: 1 },
};

async function runCli({
  gitleaksScan = async () => [],
  semgrepScan = async () => [],
  osvScan = async () => [],
  hadolintScan = async () => ({
    foundDockerfiles: false,
    findings: [],
  }),
  source = "./source",
} = {}) {
  let output = "";
  let errorOutput = "";
  let exitCode;
  const program = createProgram({
    gitleaksScan,
    semgrepScan,
    osvScan,
    hadolintScan,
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

test("returns an empty array and exit code 0 when all scanners are clean", async () => {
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
    osvScan: async (source) => {
      calls.push(["osv", source]);
      return [];
    },
    hadolintScan: async (source) => {
      calls.push(["hadolint", source]);
      return { foundDockerfiles: true, findings: [] };
    },
  });

  assert.deepEqual(result.findings, []);
  assert.equal(result.exitCode, 0);
  assert.deepEqual(calls, [
    ["gitleaks", "./source"],
    ["semgrep", "./source"],
    ["osv", "./source"],
    ["hadolint", "./source"],
  ]);
});

test("starts all scans before waiting for any result", async () => {
  let semgrepStarted = false;
  let osvStarted = false;
  let hadolintStarted = false;
  const result = await runCli({
    gitleaksScan: async () => {
      await Promise.resolve();
      assert.equal(semgrepStarted, true);
      assert.equal(osvStarted, true);
      return [gitleaksFinding];
    },
    semgrepScan: async () => {
      semgrepStarted = true;
      return [semgrepFinding];
    },
    osvScan: async () => {
      osvStarted = true;
      return [osvFinding];
    },
    hadolintScan: async () => {
      hadolintStarted = true;
      return { foundDockerfiles: true, findings: [hadolintFinding] };
    },
  });

  assert.deepEqual(result.findings, [
    gitleaksFinding,
    semgrepFinding,
    osvFinding,
    hadolintFinding,
  ]);
  assert.equal(result.exitCode, 2);
  assert.equal(hadolintStarted, true);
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

test("returns exit code 2 for OSV-only findings with a null line", async () => {
  const result = await runCli({ osvScan: async () => [osvFinding] });

  assert.deepEqual(result.findings, [osvFinding]);
  assert.equal(result.findings[0].line, null);
  assert.equal(result.exitCode, 2);
});

test("returns exit code 2 for Hadolint-only findings", async () => {
  const result = await runCli({ hadolintScan: async () => ({ foundDockerfiles: true, findings: [hadolintFinding] }) });

  assert.deepEqual(result.findings, [hadolintFinding]);
  assert.equal(result.exitCode, 2);
});

test("concatenates findings in scanner order without reshaping", async () => {
  const result = await runCli({
    gitleaksScan: async () => [gitleaksFinding],
    semgrepScan: async () => [semgrepFinding],
    osvScan: async () => [osvFinding],
    hadolintScan: async () => ({ foundDockerfiles: true, findings: [hadolintFinding] }),
  });

  assert.deepEqual(result.findings, [
    gitleaksFinding,
    semgrepFinding,
    osvFinding,
    hadolintFinding,
  ]);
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

test("waits for all scans and emits no partial findings when Gitleaks fails", async () => {
  let semgrepCalled = false;
  let osvCalled = false;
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
    osvScan: async () => {
      osvCalled = true;
      return [osvFinding];
    },
  });

  assert.equal(result.output, "");
  assert.equal(result.exitCode, 1);
  assert.match(result.errorOutput, /Gitleaks failed safely/);
  assert.equal(semgrepCalled, true);
  assert.equal(osvCalled, true);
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

test("fails and emits no partial findings when OSV-Scanner fails", async () => {
  const result = await runCli({
    gitleaksScan: async () => [gitleaksFinding],
    semgrepScan: async () => [semgrepFinding],
    osvScan: async () => {
      throw new OSVScanError("OSV-Scanner failed safely.");
    },
  });

  assert.equal(result.output, "");
  assert.equal(result.exitCode, 1);
  assert.match(result.errorOutput, /OSV-Scanner failed safely/);
});

test("fails and emits no partial findings when Hadolint fails", async () => {
  const result = await runCli({
    gitleaksScan: async () => [gitleaksFinding],
    hadolintScan: async () => {
      throw new HadolintScanError("Hadolint failed safely.");
    },
  });

  assert.equal(result.output, "");
  assert.equal(result.exitCode, 1);
  assert.match(result.errorOutput, /Hadolint failed safely/);
});

test("returns an error without partial findings when all scanners fail", async () => {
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
    osvScan: async () => {
      calls.push("osv");
      throw new OSVScanError("OSV-Scanner failed safely.");
    },
  });

  assert.deepEqual(calls, ["gitleaks", "semgrep", "osv"]);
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
