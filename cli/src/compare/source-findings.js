import { createHash } from "node:crypto";
import { readFile, realpath, writeFile } from "node:fs/promises";
import { resolve, sep } from "node:path";

export class FindingComparisonError extends Error {
  constructor(message) {
    super(message);
    this.name = "FindingComparisonError";
  }
}

/** Reads a scanned file, refusing paths or symlinks that leave the checkout. */
function createReader(root) {
  const cache = new Map();
  return async (file) => {
    if (!cache.has(file)) {
      const base = await realpath(root);
      const path = await realpath(resolve(base, file));
      if (!path.startsWith(base + sep)) {
        throw new FindingComparisonError("A finding points outside its checkout.");
      }
      cache.set(file, (await readFile(path, "utf8")).split(/\r?\n/));
    }
    return cache.get(file);
  };
}

async function identity(finding, file, read, snippet) {
  const lines = await read(finding.file);
  if (!Number.isInteger(finding.line) || finding.line < 1 || finding.line > lines.length) {
    throw new FindingComparisonError("A finding has an invalid line number.");
  }
  const code = snippet(lines, finding)
    .map((line) => line.trim())
    .filter(Boolean)
    .join("\n");
  const hash = createHash("sha256").update(code).digest("hex");
  return JSON.stringify([finding.tool, finding.ruleId, file, hash]);
}


export async function compareSourceFindings({
  headFindings, baseFindings, headDir, baseDir, snippet = new Map(),
}) {
  if (!Array.isArray(headFindings) || !Array.isArray(baseFindings)) {
    throw new FindingComparisonError("Findings must be arrays.");
  }
  const readHead = createReader(headDir);
  const readBase = createReader(baseDir);

  const available = new Map();
  for (const finding of baseFindings) {
    const file = finding.file;
    const key = await identity(finding, file, readBase, snippet);
    available.set(key, (available.get(key) ?? 0) + 1);
  }

  const newFindings = [];
  const existingFindings = [];
  for (const finding of headFindings) {
    const key = await identity(finding, finding.file, readHead, snippet);
    const count = available.get(key) ?? 0;
    if (count > 0) {
      available.set(key, count - 1);
      existingFindings.push(finding);
    } else {
      newFindings.push(finding);
    }
  }
  return { newFindings, existingFindings };
}



export async function runComparator(args, snippet) {
  try {
    if (args.length < 6) {
      throw new FindingComparisonError(
        "Expected: head.json base.json headDir baseDir new.json existing.json .",
      );
    }
    const [headPath, basePath, headDir, baseDir, newPath, existingPath] = args;
    const readJson = async (path) => JSON.parse(await readFile(path, "utf8"));
    const result = await compareSourceFindings({
      headFindings: await readJson(headPath),
      baseFindings: await readJson(basePath),
      headDir,
      baseDir,
      snippet,
    });
    await writeFile(newPath, `${JSON.stringify(result.newFindings, null, 2)}\n`);
    await writeFile(existingPath, `${JSON.stringify(result.existingFindings, null, 2)}\n`);
  } catch (error) {
    const message = error instanceof FindingComparisonError
      ? error.message
      : "Findings comparison failed.";
    process.stderr.write(`${message}\n`);
    process.exitCode = 1;
  }
}
