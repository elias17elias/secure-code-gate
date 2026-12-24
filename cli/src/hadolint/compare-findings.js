import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { runComparator } from "../compare/source-findings.js";

/** The whole Dockerfile instruction, including its "\" continuation lines. */
export function hadolintSnippet(lines, finding) {
  const snippet = [];
  for (let i = finding.line - 1; i < lines.length; i += 1) {
    const line = lines[i].trim();
    // Docker ignores comments and blank lines inside a continued instruction.
    if (snippet.length && (line === "" || line.startsWith("#"))) continue;
    snippet.push(line);
    if (!line.endsWith("\\")) break;
  }
  return snippet;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await runComparator(process.argv.slice(2), hadolintSnippet);
}
