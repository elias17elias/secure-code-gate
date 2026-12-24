import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { compareSourceFindings, FindingComparisonError } from "../../src/compare/source-findings.js";
import { hadolintSnippet } from "../../src/hadolint/compare-findings.js";

const run = promisify(execFile);
const script = fileURLToPath(new URL("../../src/hadolint/compare-findings.js", import.meta.url));
let root;
let count = 0;

before(async () => { root = await mkdtemp(join(tmpdir(), "compare-")); });
after(async () => { await rm(root, { recursive: true, force: true }); });

const finding = (line, extra = {}) =>
  ({ tool: "hadolint", ruleId: "DL3007", file: "Dockerfile", line, ...extra });

async function checkout(files) {
  const dir = join(root, String(count += 1));
  await mkdir(dir);
  for (const [name, text] of Object.entries(files)) await writeFile(join(dir, name), text);
  return dir;
}

async function compare(baseText, baseFindings, headText, headFindings) {
  return compareSourceFindings({
    baseDir: await checkout({ "Dockerfile": baseText }),
    headDir: await checkout({ "Dockerfile": headText }),
    baseFindings,
    headFindings,
    snippet: hadolintSnippet,
  });
}

function assertSplit(result, newLines, existingLines) {
  assert.deepEqual(result.newFindings.map((f) => f.line), newLines);
  assert.deepEqual(result.existingFindings.map((f) => f.line), existingLines);
}

test("a finding shifted down is existing", async () => {
  assertSplit(await compare("FROM node:latest\n", [finding(1)], "# header\nFROM node:latest\n", [finding(2)]), [], [2]);
});

test("a finding absent from the base is new", async () => {
  assertSplit(await compare("FROM node:latest\n", [], "FROM node:latest\n", [finding(1)]), [1], []);
});

test("a different rule on the same code is new", async () => {
  const other = finding(1, { ruleId: "other" });
  assertSplit(await compare("FROM node:latest\n", [finding(1)], "FROM node:latest\n", [other]), [1], []);
});

test("one base finding absorbs only one identical head finding", async () => {
  assertSplit(await compare("FROM node:latest\n", [finding(1)], "FROM node:latest\nFROM node:latest\n", [finding(1), finding(2)]), [2], [1]);
});

test("a finding removed by the change is not reported", async () => {
  assertSplit(await compare("FROM node:latest\n", [finding(1)], "FROM node:latest\n", []), [], []);
});

test("an invalid line number is rejected", async () => {
  await assert.rejects(compare("FROM node:latest\n", [], "FROM node:latest\n", [finding(99)]), FindingComparisonError);
});

test("a path outside the checkout is rejected", async () => {
  await writeFile(join(root, "outside"), "secret\n");
  const escaped = finding(1, { file: "../outside" });
  await assert.rejects(compare("FROM node:latest\n", [], "FROM node:latest\n", [escaped]), FindingComparisonError);
});

test("a symlink leaving the checkout is rejected", async () => {
  await writeFile(join(root, "target"), "secret\n");
  const headDir = await checkout({});
  await symlink(join(root, "target"), join(headDir, "link"));
  await assert.rejects(compareSourceFindings({
    headDir, baseDir: headDir, baseFindings: [], snippet: hadolintSnippet,
    headFindings: [finding(1, { file: "link" })],
  }), FindingComparisonError);
});

test("the command line writes new and existing findings", async () => {
  const dir = await checkout({
    "Dockerfile": "FROM node:latest\n",
    "base.json": JSON.stringify([finding(1)]),
    "head.json": JSON.stringify([finding(1), finding(1, { ruleId: "other" })]),
  });
  await run(process.execPath,
    [script, "head.json", "base.json", ".", ".", "new.json", "existing.json"], { cwd: dir });
  const read = async (name) => JSON.parse(await readFile(join(dir, name), "utf8"));
  assert.deepEqual((await read("new.json")).map((f) => f.ruleId), ["other"]);
  assert.deepEqual((await read("existing.json")).map((f) => f.ruleId), ["DL3007"]);
});

test("the command line fails on invalid input", async () => {
  const dir = await checkout({ "bad.json": "not json" });
  await assert.rejects(run(process.execPath,
    [script, "bad.json", "bad.json", ".", ".", "new.json", "existing.json"], { cwd: dir }));
});

const RUN = "FROM node\nRUN apt-get update \\\n  && apt-get install curl\n";

test("a change on a continuation line is new", async () => {
  assertSplit(await compare(RUN, [finding(2)], RUN.replace("curl", "wget"), [finding(2)]), [2], []);
});

test("comments inside a continued instruction are ignored", async () => {
  const commented = RUN.replace("  &&", "  # note\n\n  &&");
  assertSplit(await compare(RUN, [finding(2)], commented, [finding(2)]), [], [2]);
});

test("a change to the next instruction does not affect a finding", async () => {
  assertSplit(await compare(RUN + "USER a\n", [finding(2)], RUN + "USER b\n", [finding(2)]), [], [2]);
});
