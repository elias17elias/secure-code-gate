import assert from "node:assert/strict";
import {
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  realpath,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  HadolintScanError,
  runHadolintScan,
} from "../../src/hadolint/scan.js";
import { HadolintReportValidationError } from "../../src/hadolint/process-report.js";

async function createSource() {
  const base = await mkdtemp(join(tmpdir(), "hadolint-scan-test-"));
  const source = join(base, "source");
  await mkdir(source);
  const calls = [];
  const dependencies = {
    cwd: () => base,
    execFile: async (...args) => {
      calls.push(args);
      return { stdout: "[]\n", stderr: "" };
    },
    realpath,
    readdir,
    stat,
  };
  return {
    base,
    source,
    calls,
    dependencies,
    async addFile(path) {
      const filePath = join(source, path);
      await mkdir(join(filePath, ".."), { recursive: true });
      await writeFile(filePath, "FROM scratch\n");
      return filePath;
    },
    async cleanup() {
      await rm(base, { recursive: true, force: true });
    },
  };
}

test("recursively discovers supported Dockerfile names case-insensitively", async () => {
  const fixture = await createSource();
  try {
    for (const path of [
      "Dockerfile",
      "Dockerfile.dev",
      "api/worker.Dockerfile",
      "db/dockerfile",
      "db/DOCKERFILE.prod",
      "ignore/Dockerfilex",
      "ignore/app.dockerfile.txt",
    ]) {
      await fixture.addFile(path);
    }

    await runHadolintScan(fixture.source, fixture.dependencies);

    assert.deepEqual(
      fixture.calls.map((call) => call[1].at(-1)),
      [
        join(fixture.source, "Dockerfile"),
        join(fixture.source, "Dockerfile.dev"),
        join(fixture.source, "api/worker.Dockerfile"),
        join(fixture.source, "db/DOCKERFILE.prod"),
        join(fixture.source, "db/dockerfile"),
      ],
    );
  } finally {
    await fixture.cleanup();
  }
});

test("excludes only the agreed directories and does not exclude build outputs", async () => {
  const fixture = await createSource();
  try {
    for (const directory of [
      ".git",
      "node_modules",
      ".venv",
      "vendor",
      "build",
      "dist",
      "target",
    ]) {
      await fixture.addFile(`${directory}/Dockerfile`);
    }

    await runHadolintScan(fixture.source, fixture.dependencies);

    assert.deepEqual(
      fixture.calls.map((call) => call[1].at(-1)),
      ["build", "dist", "target"].map((directory) =>
        join(fixture.source, directory, "Dockerfile"),
      ),
    );
  } finally {
    await fixture.cleanup();
  }
});

test("does not follow symbolic links to files or directories", async () => {
  const fixture = await createSource();
  try {
    const actualFile = await fixture.addFile("actual/Dockerfile");
    const actualDirectory = join(fixture.source, "actual");
    await symlink(actualFile, join(fixture.source, "linked.Dockerfile"));
    await symlink(actualDirectory, join(fixture.source, "linked-directory"));

    await runHadolintScan(fixture.source, fixture.dependencies);

    assert.deepEqual(fixture.calls.map((call) => call[1].at(-1)), [actualFile]);
    assert.equal((await lstat(join(fixture.source, "linked.Dockerfile"))).isSymbolicLink(), true);
  } finally {
    await fixture.cleanup();
  }
});

test("returns no findings and does not invoke Hadolint when no Dockerfiles exist", async () => {
  const fixture = await createSource();
  try {
    await fixture.addFile("src/app.js");
    assert.deepEqual(
      await runHadolintScan(fixture.source, fixture.dependencies),
      {foundDockerfiles: false, findings: []},
    );
    assert.equal(fixture.calls.length, 0);
  } finally {
    await fixture.cleanup();
  }
});

test("aggregates normalized findings in deterministic file order", async () => {
  const fixture = await createSource();
  try {
    const zFile = await fixture.addFile("z/Dockerfile");
    const aFile = await fixture.addFile("a/Dockerfile");
    fixture.dependencies.execFile = async (...args) => {
      fixture.calls.push(args);
      const file = args[1].at(-1);
      const finding = {
        code: file === aFile ? "DL3006" : "DL3007",
        level: "error",
        message: `Issue in ${file}`,
        file,
        line: 1,
        column: 1,
      };
      return { stdout: JSON.stringify([finding]), stderr: "" };
    };

    const {findings} = await runHadolintScan(fixture.source, fixture.dependencies);

    assert.deepEqual(fixture.calls.map((call) => call[1].at(-1)), [aFile, zFile]);
    assert.deepEqual(findings.map(({ ruleId, file }) => [ruleId, file]), [
      ["DL3006", "a/Dockerfile"],
      ["DL3007", "z/Dockerfile"],
    ]);
    assert.deepEqual(fixture.calls[0][1].slice(0, 6), [
      "--disable-ignore-pragma",
      "--no-fail",
      "--no-color",
      "-f",
      "json",
      aFile,
    ]);
    assert.equal(fixture.calls[0][2].shell, false);
  } finally {
    await fixture.cleanup();
  }
});

test("reports a missing Hadolint executable", async () => {
  const fixture = await createSource();
  try {
    await fixture.addFile("Dockerfile");
    fixture.dependencies.execFile = async () => {
      throw Object.assign(new Error("execution details"), { code: "ENOENT" });
    };
    await assert.rejects(runHadolintScan(fixture.source, fixture.dependencies), (error) => {
      assert.ok(error instanceof HadolintScanError);
      assert.match(error.message, /Hadolint is unavailable/);
      assert.equal(error.message.includes("execution details"), false);
      return true;
    });
  } finally {
    await fixture.cleanup();
  }
});

test("rejects scanner failures and missing, empty, or malformed reports", async () => {
  for (const output of [
    { error: Object.assign(new Error("process failed"), { code: 2 }) },
    { stdout: "" },
    { stdout: "not json" },
    { stdout: "{}" },
    { stdout: JSON.stringify([{ code: "DL3006" }]) },
  ]) {
    const fixture = await createSource();
    try {
      await fixture.addFile("Dockerfile");
      fixture.dependencies.execFile = async () => {
        if (output.error) {
          throw output.error;
        }
        return output;
      };
      await assert.rejects(
        runHadolintScan(fixture.source, fixture.dependencies),
        (error) =>
          error instanceof HadolintScanError ||
          error instanceof HadolintReportValidationError,
      );
    } finally {
      await fixture.cleanup();
    }
  }
});

test("does not return earlier findings when a later file scan fails", async () => {
  const fixture = await createSource();
  try {
    await fixture.addFile("a/Dockerfile");
    await fixture.addFile("b/Dockerfile");
    fixture.dependencies.execFile = async (...args) => {
      fixture.calls.push(args);
      if (args[1].at(-1).endsWith(join("a", "Dockerfile"))) {
        return {
          stdout: JSON.stringify([
            {
              code: "DL3006",
              level: "warning",
              message: "Finding.",
              file: args[1].at(-1),
              line: 1,
              column: 1,
            },
          ]),
        };
      }
      throw Object.assign(new Error("execution details"), { code: 2 });
    };

    await assert.rejects(
      runHadolintScan(fixture.source, fixture.dependencies),
      (error) =>
        error instanceof HadolintScanError &&
        error.message.includes("scan failed with exit code 2"),
    );
    assert.equal(fixture.calls.length, 2);
  } finally {
    await fixture.cleanup();
  }
});

test("validates the source before discovery and reports discovery errors", async () => {
  const fixture = await createSource();
  try {
    const calls = [];
    fixture.dependencies.stat = async (path) => {
      calls.push(path);
      return { isDirectory: () => false };
    };
    await assert.rejects(
      runHadolintScan(fixture.source, fixture.dependencies),
      /Source path must be a directory/,
    );
    assert.deepEqual(calls, [fixture.source]);

    fixture.dependencies.stat = stat;
    fixture.dependencies.readdir = async () => {
      throw new Error("private filesystem error");
    };
    await assert.rejects(
      runHadolintScan(fixture.source, fixture.dependencies),
      (error) =>
        error instanceof HadolintScanError &&
        error.message.includes("Could not discover Dockerfiles") &&
        !error.message.includes("private filesystem error"),
    );
  } finally {
    await fixture.cleanup();
  }
});
