import fs from "node:fs";

const {
  GITHUB_TOKEN,
  REPOSITORY,
  PR_NUMBER,
  COMMIT_SHA,
  FINDINGS_FILE,
} = process.env;

if (!GITHUB_TOKEN || !REPOSITORY || !PR_NUMBER || !COMMIT_SHA || !FINDINGS_FILE) {
  throw new Error("Missing required environment variables for posting PR comments.");
}

if (!fs.existsSync(FINDINGS_FILE)) {
  console.log("Aggregated findings.json not found; skipping inline PR comments.");
  process.exit(0);
}

const raw = JSON.parse(fs.readFileSync(FINDINGS_FILE, "utf8"));
if (!Array.isArray(raw)) {
  throw new Error("Aggregated findings.json must contain an array.");
}

// Ignore findings that do not have a valid file path or positive integer line number.
const targets = raw.filter((item) => {
  const file = typeof item?.file === "string" ? item.file.trim() : "";
  const line = Number(item?.line);
  return file.length > 0 && Number.isInteger(line) && line > 0;
});

if (targets.length === 0) {
  console.log("No findings with a valid file and line number to comment on.");
  process.exit(0);
}

const [owner, repo] = REPOSITORY.split("/");
if (!owner || !repo) {
  throw new Error(`Invalid repository format: ${REPOSITORY}`);
}

const headers = {
  Authorization: `Bearer ${GITHUB_TOKEN}`,
  Accept: "application/vnd.github+json",
  "Content-Type": "application/json",
  "X-GitHub-Api-Version": "2022-11-28",
};

// Fetch existing PR review comments to avoid duplicates on re-runs.
const existingRes = await fetch(
  `https://api.github.com/repos/${owner}/${repo}/pulls/${PR_NUMBER}/comments?per_page=100`,
  { headers }
);
const existingComments = existingRes.ok ? await existingRes.json() : [];
const existingKeys = new Set(
  Array.isArray(existingComments)
    ? existingComments.map((c) => `${c.path}:${c.line}:${c.body.split("\n")[0]}`)
    : []
);

for (const item of targets) {
  const path = item.file.replace(/^\.\//, "");
  const line = Number(item.line);
  const severity = String(item.severity ?? "unknown").toUpperCase();
  const tool = item.tool ? ` (${item.tool})` : "";
  const rule = item.rule_id ?? item.ruleId ?? item.check_id ?? "";
  const header = `**[${severity}]${tool}${rule ? ` \`${rule}\`` : ""}**`;
  const details = item.message ?? item.description ?? "Security finding reported.";
  const fixText = item.fix ?? item.remediation;
  const fix = fixText ? `\n\n**Suggested fix:** ${fixText}` : "";
  const body = `${header}\n${details}${fix}`;

  const dedupKey = `${path}:${line}:${header}`;
  if (existingKeys.has(dedupKey)) {
    continue;
  }

  const res = await fetch(
    `https://api.github.com/repos/${owner}/${repo}/pulls/${PR_NUMBER}/comments`,
    {
      method: "POST",
      headers,
      body: JSON.stringify({
        body,
        commit_id: COMMIT_SHA,
        path,
        line,
        side: "RIGHT",
      }),
    }
  );

  if (!res.ok) {
    const errText = await res.text();
    console.warn(`Skipped inline comment on ${path}:${line} (HTTP ${res.status}): ${errText}`);
  } else {
    existingKeys.add(dedupKey);
  }
}