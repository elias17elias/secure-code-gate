import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { runComparator } from "../compare/source-findings.js";

/** The lines Semgrep flagged, from line to endLine. */
export function semgrepSnippet(lines, finding) {
  return lines.slice(finding.line - 1, finding.metadata?.endLine ?? finding.line);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await runComparator(process.argv.slice(2), semgrepSnippet);
}
