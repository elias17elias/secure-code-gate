import assert from "node:assert/strict";
import test from "node:test";
import { cp, mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";

import {
  runSemgrepScan,
  SemgrepScanError,
} from "../../src/semgrep/scan.js";

const fixtureDirectory = fileURLToPath(
  new URL("../fixtures/semgrep/config/", import.meta.url),
);

const expectedFindings = new Map([
  [
    "config.github-actions.unpinned-actions",
    ".github/workflows/unpinned.yml",
  ],
  [
    "config.github-actions.unsafe-expression-interpolation",
    ".github/workflows/unsafe-expression.yml",
  ],
  [
    "config.docker-compose.docker-socket-exposure",
    "docker/compose.yaml",
  ],
]);

test("Semgrep reports the configuration security fixtures", async (t) => {
  const sourceDirectory = await mkdtemp(
    join(tmpdir(), "secure-code-gate-semgrep-config-"),
  );
  try {
    await cp(fixtureDirectory, sourceDirectory, { recursive: true });

    let findings;
    try {
      findings = await runSemgrepScan(sourceDirectory);
    } catch (error) {
      if (
        error instanceof SemgrepScanError &&
        error.message === "Semgrep is unavailable. Install it and ensure it is on PATH."
      ) {
        t.skip(error.message);
        return;
      }
      throw error;
    }

    assert.deepEqual(
      findings.map(({ ruleId }) => ruleId).sort(),
      [...expectedFindings.keys()].sort(),
    );

    for (const [ruleId, fixturePath] of expectedFindings) {
      const finding = findings.find((result) => result.ruleId === ruleId);
      assert.ok(finding, `Expected finding for ${ruleId}`);
      assert.equal(finding.tool, "semgrep");
      assert.equal(finding.severity, "high");
      assert.equal(finding.originalSeverity, "ERROR");
      assert.equal(finding.file, join(sourceDirectory, fixturePath));
      assert.ok(Number.isInteger(finding.line) && finding.line > 0);
    }
  } finally {
    await rm(sourceDirectory, { recursive: true, force: true });
  }
});
