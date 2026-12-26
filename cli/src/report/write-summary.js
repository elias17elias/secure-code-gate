import { appendFileSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SEVERITIES = ["critical", "high", "medium", "low", "unknown", "info"];
const SCANNERS = [
  ["gitleaks", "Gitleaks (secrets)"],
  ["semgrep", "Semgrep (code and config)"],
  ["osv-scanner", "OSV-Scanner (dependencies)"],
  ["hadolint", "Hadolint (Dockerfiles)"],
];
const MAX_FINDING_ROWS = 50;
const MAX_SUPPRESSED_ROWS = 50;
const MAX_EXISTING_ROWS = 50;
const MAX_VIOLATIONS = 20;
const MAX_BYTES = 900_000; // GitHub limits one step summary to 1 MiB.

/** Text from the scanned repository must never break the table or create links. */
export function clean(value, max = 100) {
  const text = String(value ?? "")
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/[`|<>[\]]/g, "'")
    .replace(/\s+/g, " ")
    .trim();
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const rank = (severity) => {
  const i = SEVERITIES.indexOf(severity);
  return i === -1 ? SEVERITIES.length : i;
};

function location(item) {
  const file = clean(item?.file, 120);
  if (!file) return "-";
  return Number.isInteger(item?.line) && item.line > 0 ? `\`${file}:${item.line}\`` : `\`${file}\``;
}

function formatDuration(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return null;
  const s = Math.round(seconds);
  return s >= 60 ? `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s` : `${s}s`;
}

function scannerCount(entry) {
  if (!isObject(entry)) return "-";
  const count = Number.isInteger(entry.new_findings) ? entry.new_findings : entry.findings;
  return Number.isInteger(count) ? String(count) : "-";
}

function tableOrNote(header, rows, extra) {
  const lines = [header, ...rows];
  if (extra) lines.push("", extra);
  return lines;
}

export function renderSummary({ status, findings = [], suppressed = [], existing = [] }) {
  if (!isObject(status)) {
    return [
      "## ❌ Secure Code Gate: no report",
      "",
      "The gate stopped before it could produce a report. Check the failed step in this job's log.",
      "",
    ].join("\n");
  }

  const policy = isObject(status.policy) ? status.policy : {};
  const violations = Array.isArray(policy.violations) ? policy.violations : [];
  const warnings = Array.isArray(policy.warnings) ? policy.warnings : [];
  const warnedSeverities = new Set(warnings.map((w) => w?.severity));
  const decision = ["PASS", "WARN", "BLOCK"].includes(policy.decision) ? policy.decision : "UNKNOWN";
  const scannerErrors = violations.filter((v) => /^(scanner_status_invalid|osv_status_invalid)$/.test(v?.code));
  const thresholdHits = violations.filter((v) => v?.code === "severity_threshold_exceeded");

  const out = [];
  if (decision === "PASS") {
    out.push("## ✅ Secure Code Gate: PASSED", "", "All scanners completed and the findings are within the policy limits.");
  } else if (decision === "WARN") {
    out.push("## ⚠️ Secure Code Gate: PASSED WITH WARNINGS", "", "No policy limit was exceeded, but some findings should be reviewed before merging.");
  } else if (decision === "BLOCK") {
    const reasons = [];
    if (thresholdHits.length) reasons.push("findings exceed the policy limits");
    if (scannerErrors.length) reasons.push("a scanner did not complete correctly");
    out.push("## ❌ Secure Code Gate: BLOCKED", "", `Blocked because ${reasons.join(" and ") || "of the policy decision"}.`);
  } else {
    out.push("## ❌ Secure Code Gate: no decision", "", "The report has no valid policy decision, so the gate treats this run as blocked.");
  }

  if (violations.length) {
    out.push("", "### Why", "");
    for (const v of violations.slice(0, MAX_VIOLATIONS)) out.push(`- ${clean(v?.message ?? v?.code ?? "Policy violation", 200)}`);
    if (violations.length > MAX_VIOLATIONS) out.push(`- …and ${violations.length - MAX_VIOLATIONS} more`);
  }

  if (warnings.length) {
    out.push("", "### Warnings", "");
    for (const w of warnings.slice(0, MAX_VIOLATIONS)) out.push(`- ${clean(w?.message ?? w?.code ?? "Policy warning", 200)}`);
  }

  // Severity table
  const bySeverity = isObject(status.summary?.by_severity) ? status.summary.by_severity : {};
  const thresholds = isObject(policy.thresholds) ? policy.thresholds : {};
  out.push("", "### Findings by severity", "", "| Severity | Found | Allowed | Result |", "| --- | ---: | ---: | --- |");
  for (const severity of SEVERITIES) {
    const found = Number(bySeverity[severity] ?? 0);
    const allowed = Number.isFinite(thresholds[severity]) ? thresholds[severity] : null;
    const result = allowed === null ? "-" : found > allowed ? "over the limit" : warnedSeverities.has(severity) ? "warning" : "ok";
    out.push(`| ${severity} | ${found} | ${allowed ?? "-"} | ${result} |`);
  }

  // Scanner table
  const scanners = isObject(status.scanners) ? status.scanners : {};
  out.push("", "### Scanners", "", "| Scanner | Version | Status | Findings |", "| --- | --- | --- | ---: |");
  for (const [key, label] of SCANNERS) {
    const entry = scanners[key];
    const state = isObject(entry) ? clean(entry.status ?? "missing", 30) : "missing";
    const errorType = isObject(entry) && entry.error_type ? ` (${clean(entry.error_type, 40)})` : "";
    out.push(`| ${label} | ${isObject(entry) ? clean(entry.version ?? "-", 20) : "-"} | ${state}${errorType} | ${scannerCount(entry)} |`);
  }

  // Active findings
  const sorted = (Array.isArray(findings) ? findings : [])
    .filter(isObject)
    .sort((a, b) => rank(a.severity) - rank(b.severity) || String(a.file ?? "").localeCompare(String(b.file ?? "")) || (a.line ?? 0) - (b.line ?? 0));
  out.push("", `### Findings (${sorted.length})`, "");
  if (sorted.length === 0) {
    out.push("No active findings.");
  } else {
    const rows = sorted.slice(0, MAX_FINDING_ROWS).map(
      (f) => `| ${clean(f.severity, 12)} | ${clean(f.tool, 20)} | \`${clean(f.ruleId, 80)}\` | ${location(f)} | ${clean(f.title ?? f.message, 100)} | ${clean(f.fix ?? "-", 200)} |`,
    );
    const more = sorted.length > MAX_FINDING_ROWS ? `_${sorted.length - MAX_FINDING_ROWS} more not shown. See findings.json in the gate-aggregation artifact._` : "";
    out.push(...tableOrNote("| Severity | Tool | Rule | Location | Message | Fix |\n| --- | --- | --- | --- | --- | --- |", rows, more));
  }

  // Findings already present in the base commit: listed, but they never block.
  const known = (Array.isArray(existing) ? existing : [])
    .filter(isObject)
    .sort((a, b) => rank(a.severity) - rank(b.severity) || String(a.file ?? "").localeCompare(String(b.file ?? "")));
  if (known.length) {
    out.push("", "<details>", `<summary>Existing findings (${known.length}): already in the base, not blocking</summary>`, "");
    const rows = known.slice(0, MAX_EXISTING_ROWS).map(
      (f) => `| ${clean(f.severity, 12)} | ${clean(f.tool, 20)} | \`${clean(f.ruleId, 80)}\` | ${location(f)} | ${clean(f.title ?? f.message, 100)} | ${clean(f.fix ?? "-", 200)} |`,
    );
    const more = known.length > MAX_EXISTING_ROWS ? `_${known.length - MAX_EXISTING_ROWS} more not shown._` : "";
    out.push(...tableOrNote("| Severity | Tool | Rule | Location | Message | Fix |\n| --- | --- | --- | --- | --- | --- |", rows, more));
    out.push("", "</details>");
  }

  // Suppressed findings
  const accepted = (Array.isArray(suppressed) ? suppressed : []).filter(isObject);
  if (accepted.length) {
    out.push("", `### Suppressed by exceptions (${accepted.length})`, "");
    const rows = accepted.slice(0, MAX_SUPPRESSED_ROWS).map((f) => {
      const ex = isObject(f.exception) ? f.exception : {};
      return `| ${clean(ex.id, 30)} | ${clean(f.tool, 20)} | \`${clean(f.ruleId, 80)}\` | ${location(f)} | ${clean(ex.reason, 120)} | ${clean(ex.owner, 30)} | ${clean(ex.expires, 12)} |`;
    });
    const more = accepted.length > MAX_SUPPRESSED_ROWS ? `_${accepted.length - MAX_SUPPRESSED_ROWS} more not shown._` : "";
    out.push(...tableOrNote("| Exception | Tool | Rule | Location | Reason | Owner | Expires |\n| --- | --- | --- | --- | --- | --- | --- |", rows, more));
  }

  // Footer
  const meta = isObject(status.metadata) ? status.metadata : {};
  const footer = [];
  if (meta.commit) footer.push(`commit \`${clean(meta.commit, 40).slice(0, 7)}\``);
  if (meta.base_commit) footer.push(`base \`${clean(meta.base_commit, 40).slice(0, 7)}\``);
  if (meta.event) footer.push(`event ${clean(meta.event, 30)}`);
  const duration = formatDuration(status.timing?.duration_seconds);
  if (duration) footer.push(`scan time ${duration}`);
  if (meta.generated_at) footer.push(`generated ${clean(meta.generated_at, 30)}`);
  if (footer.length) out.push("", "---", footer.join(" · "));

  let text = `${out.join("\n")}\n`;
  if (Buffer.byteLength(text) > MAX_BYTES) text = `${text.slice(0, MAX_BYTES - 200)}\n\n_Summary truncated._\n`;
  return text;
}

function readJson(path, fallback) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return fallback;
  }
}

function main([statusPath, findingsPath, suppressedPath, ...existingPaths]) {
  const status = statusPath ? readJson(statusPath, null) : null;
  const findings = findingsPath ? readJson(findingsPath, []) : [];
  const suppressed = suppressedPath ? readJson(suppressedPath, []) : [];
  // A scanner that failed or was skipped may have no existing-findings file.
  const existing = existingPaths.flatMap((path) => readJson(path, []));
  const markdown = renderSummary({ status, findings, suppressed, existing });
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, markdown);
  else process.stdout.write(markdown);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch {
    console.log("::warning::Could not write the gate summary.");
  }
}