import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { compareSourceFindings, FindingComparisonError } from "../../src/compare/source-findings.js";
import { semgrepSnippet } from "../../src/semgrep/compare-findings.js";

const run = promisify(execFile);
const script = fileURLToPath(new URL("../../src/semgrep/compare-findings.js", import.meta.url));
let root;
let count = 0;

before(async () => { root = await mkdtemp(join(tmpdir(), "compare-")); });
after(async () => { await rm(root, { recursive: true, force: true }); });

const finding = (line, extra = {}) =>
  ({ tool: "semgrep", ruleId: "rule", file: "app.js", line, ...extra });

async function checkout(files) {
  const dir = join(root, String(count += 1));
  await mkdir(dir);
  for (const [name, text] of Object.entries(files)) await writeFile(join(dir, name), text);
  return dir;
}

async function compare(baseText, baseFindings, headText, headFindings) {
  return compareSourceFindings({
    baseDir: await checkout({ "app.js": baseText }),
    headDir: await checkout({ "app.js": headText }),
    baseFindings,
    headFindings,
    snippet: semgrepSnippet,
  });
}

function assertSplit(result, newLines, existingLines) {
  assert.deepEqual(result.newFindings.map((f) => f.line), newLines);
  assert.deepEqual(result.existingFindings.map((f) => f.line), existingLines);
}

test("a finding shifted down is existing", async () => {
  assertSplit(await compare("eval(x);\n", [finding(1)], "const a = 1;\neval(x);\n", [finding(2)]), [], [2]);
});

test("a finding absent from the base is new", async () => {
  assertSplit(await compare("eval(x);\n", [], "eval(x);\n", [finding(1)]), [1], []);
});

test("a different rule on the same code is new", async () => {
  const other = finding(1, { ruleId: "other" });
  assertSplit(await compare("eval(x);\n", [finding(1)], "eval(x);\n", [other]), [1], []);
});

test("one base finding absorbs only one identical head finding", async () => {
  assertSplit(await compare("eval(x);\n", [finding(1)], "eval(x);\neval(x);\n", [finding(1), finding(2)]), [2], [1]);
});

test("a finding removed by the change is not reported", async () => {
  assertSplit(await compare("eval(x);\n", [finding(1)], "eval(x);\n", []), [], []);
});

test("an invalid line number is rejected", async () => {
  await assert.rejects(compare("eval(x);\n", [], "eval(x);\n", [finding(99)]), FindingComparisonError);
});

test("a path outside the checkout is rejected", async () => {
  await writeFile(join(root, "outside"), "secret\n");
  const escaped = finding(1, { file: "../outside" });
  await assert.rejects(compare("eval(x);\n", [], "eval(x);\n", [escaped]), FindingComparisonError);
});

test("a symlink leaving the checkout is rejected", async () => {
  await writeFile(join(root, "target"), "secret\n");
  const headDir = await checkout({});
  await symlink(join(root, "target"), join(headDir, "link"));
  await assert.rejects(compareSourceFindings({
    headDir, baseDir: headDir, baseFindings: [], snippet: semgrepSnippet,
    headFindings: [finding(1, { file: "link" })],
  }), FindingComparisonError);
});

test("the command line writes new and existing findings", async () => {
  const dir = await checkout({
    "app.js": "eval(x);\n",
    "base.json": JSON.stringify([finding(1)]),
    "head.json": JSON.stringify([finding(1), finding(1, { ruleId: "other" })]),
  });
  await run(process.execPath,
    [script, "head.json", "base.json", ".", ".", "new.json", "existing.json"], { cwd: dir });
  const read = async (name) => JSON.parse(await readFile(join(dir, name), "utf8"));
  assert.deepEqual((await read("new.json")).map((f) => f.ruleId), ["other"]);
  assert.deepEqual((await read("existing.json")).map((f) => f.ruleId), ["rule"]);
});

test("the command line fails on invalid input", async () => {
  const dir = await checkout({ "bad.json": "not json" });
  await assert.rejects(run(process.execPath,
    [script, "bad.json", "bad.json", ".", ".", "new.json", "existing.json"], { cwd: dir }));
});

test("indentation changes do not make a finding new", async () => {
  assertSplit(await compare("eval(x);\n", [finding(1)], "    eval(x);\n", [finding(1)]), [], [1]);
});

test("an edited flagged line is new", async () => {
  assertSplit(await compare("eval(x);\n", [finding(1)], "eval(y);\n", [finding(1)]), [1], []);
});

test("a change on a later line of a multi-line finding is new", async () => {
  const multi = finding(1, { metadata: { endLine: 3 } });
  assertSplit(await compare("run(\n  a\n);\n", [multi], "run(\n  b\n);\n", [multi]), [1], []);
});
