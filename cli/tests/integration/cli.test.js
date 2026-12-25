import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { createProgram } from "../../src/cli.js";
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

async function runCli({ config = {}, ...scans } = {}) {
  const source = await mkdtemp(join(tmpdir(), "gate-cli-"));
  let output = "";
  let errorOutput = "";
  let exitCode;
  try {
    await mkdir(join(source, ".security-gate"));
    for (const [name, text] of Object.entries(config)) {
      await writeFile(join(source, ".security-gate", name), text);
    }
    const program = createProgram({
      gitleaksScan: async () => [],
      semgrepScan: async () => [],
      osvScan: async () => [],
      hadolintScan: async () => ({ foundDockerfiles: false, findings: [] }),
      ...scans,
      stdout: { write: (text) => (output += text) },
      stderr: { write: (text) => (errorOutput += text) },
      setExitCode: (code) => { exitCode = code; },
    });
    await program.parseAsync(["scan", "--source", source], { from: "user" });
    const readReport = (name) =>
      readFile(join(source, ".security-gate-report", name), "utf8")
        .then(JSON.parse, () => undefined);
    const findings = await readReport("findings.json");
    const suppressed = await readReport("suppressed.json");
    return { output, errorOutput, exitCode, findings, suppressed };
  } finally {
    await rm(source, { recursive: true, force: true });
  }
}

const semgrep = async (root) => [{ ...semgrepFinding, file: join(root, "src/app.js") }];

test("passes a clean source", async () => {
  const result = await runCli();
  assert.match(result.output, /gitleaks +clean +0/);
  assert.match(result.output, /hadolint +not_applicable +0/);
  assert.match(result.output, /Policy decision: PASS/);
  assert.equal(result.exitCode, 0);
  assert.deepEqual(result.findings, []);
});

test("blocks a high finding and writes it with a relative path", async () => {
  const result = await runCli({ semgrepScan: semgrep });
  assert.match(result.output, /semgrep +findings +1/);
  assert.match(result.output, /Policy decision: BLOCK/);
  assert.equal(result.exitCode, 1);
  assert.equal(result.findings[0].file, "src/app.js");
});

test("warns on a medium finding", async () => {
  const result = await runCli({
    hadolintScan: async () => ({ foundDockerfiles: true, findings: [hadolintFinding] }),
  });
  assert.match(result.output, /Policy decision: WARN/);
  assert.equal(result.exitCode, 0);
});

test("applies policy.yml over the defaults", async () => {
  const result = await runCli({
    semgrepScan: semgrep,
    config: { "policy.yml": "thresholds:\n  high: 1\n" },
  });
  assert.match(result.output, /Policy decision: PASS/);
});

test("applies an exception to an absolute scanner path", async () => {
  const expires = new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10);
  const exception = {
    id: "EX-1", tool: "semgrep", rule: semgrepFinding.ruleId, file: "src/app.js",
    reason: "Accepted risk for this test case", owner: "me", expires,
  };
  const result = await runCli({
    semgrepScan: semgrep,
    config: { "exceptions.json": JSON.stringify({ exceptions: [exception] }) },
  });
  assert.match(result.output, /semgrep +clean +0/);
  assert.deepEqual(result.findings, []);
  assert.equal(result.suppressed.length, 1);
  assert.equal(result.suppressed[0].exception.id, "EX-1");
  assert.equal(result.suppressed[0].file, "src/app.js");
});

test("an invalid policy stops the run", async () => {
  const result = await runCli({ config: { "policy.yml": "thresholds:\n  high: -1\n" } });
  assert.equal(result.exitCode, 2);
  assert.equal(result.output, "");
});

test("a failed scanner blocks and keeps the other results", async () => {
  const result = await runCli({
    gitleaksScan: async () => [gitleaksFinding],
    semgrepScan: async () => { throw new SemgrepScanError("Semgrep failed safely."); },
  });
  assert.match(result.output, /semgrep +error +-/);
  assert.match(result.output, /Policy decision: BLOCK/);
  assert.match(result.errorOutput, /Semgrep failed safely/);
  assert.equal(result.exitCode, 2);
  assert.equal(result.findings.length, 1);
});

test("hides unexpected scanner exception details", async () => {
  const result = await runCli({
    osvScan: async () => { throw new Error("DO_NOT_PRINT_SENSITIVE_ERROR"); },
  });
  assert.doesNotMatch(result.errorOutput, /DO_NOT_PRINT/);
  assert.equal(result.exitCode, 2);
});
