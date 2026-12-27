import assert from "node:assert/strict";
import { execFile as nodeExecFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import test from "node:test";

import {
  compareOSVFindings,
  OSVFindingComparisonError,
} from "../../src/osv/compare-findings.js";

const execFile = promisify(nodeExecFile);
const comparatorPath = fileURLToPath(
  new URL("../../src/osv/compare-findings.js", import.meta.url),
);

function finding({
  ruleId = "GHSA-AAAA-BBBB-CCCC",
  aliases = ["CVE-2024-12345"],
  ecosystem = "npm",
  packageName = "example-package",
  packageUrl = "pkg:npm/example-package@1.0.0",
  packageVersion = "1.0.0",
  metadata = {},
} = {}) {
  return {
    tool: "osv-scanner",
    ruleId,
    severity: "high",
    title: `example-package@${packageVersion}`,
    message: "Advisory message",
    file: "package-lock.json",
    line: null,
    metadata: {
      ecosystem,
      packageName,
      packageVersion,
      ...(packageUrl === undefined ? {} : { packageUrl }),
      ...(aliases === undefined ? {} : { aliases }),
      ...metadata,
    },
  };
}

test("classifies identical findings as existing", () => {
  const prFinding = finding();
  const result = compareOSVFindings([prFinding], [structuredClone(prFinding)]);

  assert.deepEqual(result, {
    newFindings: [],
    existingFindings: [prFinding],
  });
});

test("classifies PR-only findings as new", () => {
  const prFinding = finding();
  const result = compareOSVFindings([prFinding], []);

  assert.deepEqual(result, {
    newFindings: [prFinding],
    existingFindings: [],
  });
});

test("classifies multiple findings independently", () => {
  const existing = finding();
  const added = finding({ ruleId: "CVE-2025-67890", aliases: [] });
  const result = compareOSVFindings(
    [existing, added],
    [structuredClone(existing)],
  );

  assert.deepEqual(result, {
    newFindings: [added],
    existingFindings: [existing],
  });
});

test("matches equivalent advisories through aliases", () => {
  const prFinding = finding({
    ruleId: "go-2024-9999",
    aliases: ["cve-2024-12345"],
  });
  const baseFinding = finding({
    ruleId: "CVE-2024-12345",
    aliases: ["GO-2024-9999"],
  });

  assert.deepEqual(compareOSVFindings([prFinding], [baseFinding]), {
    newFindings: [],
    existingFindings: [prFinding],
  });
});

test("does not match different package names", () => {
  const prFinding = finding();
  const baseFinding = finding({ packageName: "another-package" });

  assert.deepEqual(compareOSVFindings([prFinding], [baseFinding]), {
    newFindings: [prFinding],
    existingFindings: [],
  });
});

test("does not match different ecosystems", () => {
  const prFinding = finding();
  const baseFinding = finding({ ecosystem: "PyPI" });

  assert.deepEqual(compareOSVFindings([prFinding], [baseFinding]), {
    newFindings: [prFinding],
    existingFindings: [],
  });
});

test("treats a different vulnerable version as new", () => {
  const prFinding = finding({
    packageVersion: "2.0.0",
    packageUrl: "pkg:npm/example-package@2.0.0",
  });
  const baseFinding = finding({
    packageVersion: "1.0.0",
    packageUrl: "pkg:npm/example-package@1.0.0",
  });

  assert.deepEqual(compareOSVFindings([prFinding], [baseFinding]), {
    newFindings: [prFinding],
    existingFindings: [],
  });
});

test("uses a conflicting package URL to distinguish package identity", () => {
  const prFinding = finding();
  const baseFinding = finding({
    packageUrl: "pkg:npm/another-package@1.0.0",
  });

  assert.deepEqual(compareOSVFindings([prFinding], [baseFinding]), {
    newFindings: [prFinding],
    existingFindings: [],
  });
});

test("matches when any of multiple advisory identifiers overlap", () => {
  const prFinding = finding({
    ruleId: "GHSA-AAAA-BBBB-CCCC",
    aliases: ["CVE-2024-12345", "GO-2024-1111"],
  });
  const baseFinding = finding({
    ruleId: "CVE-2024-12345",
    aliases: ["OTHER-2024-2222"],
  });

  assert.deepEqual(compareOSVFindings([prFinding], [baseFinding]), {
    newFindings: [],
    existingFindings: [prFinding],
  });
});

test("accepts empty PR and base findings", () => {
  assert.deepEqual(compareOSVFindings([], []), {
    newFindings: [],
    existingFindings: [],
  });
});

test("rejects malformed findings and missing identity information", () => {
  for (const invalidFinding of [
    null,
    {},
    { ...finding(), ruleId: "" },
    { ...finding(), ruleId: "invalid advisory ID" },
    { ...finding(), metadata: null },
    { ...finding(), metadata: { ...finding().metadata, ecosystem: "" } },
    {
      ...finding(),
      metadata: { ...finding().metadata, packageName: undefined },
    },
    {
      ...finding(),
      metadata: { ...finding().metadata, aliases: "CVE-2024-12345" },
    },
    {
      ...finding(),
      metadata: { ...finding().metadata, packageUrl: "not-a-purl" },
    },
  ]) {
    assert.throws(
      () => compareOSVFindings([invalidFinding], []),
      OSVFindingComparisonError,
    );
  }
  assert.throws(() => compareOSVFindings({}, []), OSVFindingComparisonError);
  assert.throws(() => compareOSVFindings([], [null]), OSVFindingComparisonError);
});

test("preserves original finding objects and all metadata in outputs", () => {
  const prFinding = finding({
    metadata: {
      customField: { keep: true },
      affectedRanges: [{ versions: ["1.0.0"] }],
    },
  });
  const result = compareOSVFindings([prFinding], []);

  assert.equal(result.newFindings[0], prFinding);
  assert.deepEqual(result.newFindings[0], prFinding);
  assert.deepEqual(result.newFindings[0].metadata.customField, { keep: true });
  assert.deepEqual(result.newFindings[0].metadata.affectedRanges, [
    { versions: ["1.0.0"] },
  ]);
});

test("standalone comparator writes separated finding arrays", async () => {
  const directory = await mkdtemp(join(tmpdir(), "osv-findings-compare-"));
  try {
    const prFinding = finding();
    const prPath = join(directory, "pr.json");
    const basePath = join(directory, "base.json");
    const newPath = join(directory, "new.json");
    const existingPath = join(directory, "existing.json");
    await writeFile(prPath, JSON.stringify([prFinding]), "utf8");
    await writeFile(basePath, "[]", "utf8");

    await execFile(process.execPath, [
      comparatorPath,
      prPath,
      basePath,
      newPath,
      existingPath,
    ]);

    assert.deepEqual(JSON.parse(await readFile(newPath, "utf8")), [prFinding]);
    assert.deepEqual(JSON.parse(await readFile(existingPath, "utf8")), []);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
