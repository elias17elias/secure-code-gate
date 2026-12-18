
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const {
    GITHUB_TOKEN,
    REPOSITORY,
    PR_NUMBER,
    COMMIT_SHA,
    FINDINGS_FILE,
} = process.env;

const API_VERSION = "2022-11-28";
const COMMENT_MARKER = "secure-code-gate:finding:";
const MAX_COMMENT_MESSAGE_LENGTH = 12000;
const MAX_POSTED_COMMENTS = 30;

function fail(message) {
    throw new Error(message);
}

function validateEnvironment() {
    if (
        !GITHUB_TOKEN ||
        !REPOSITORY ||
        !PR_NUMBER ||
        !COMMIT_SHA ||
        !FINDINGS_FILE
    ) {
        fail("Missing required environment variables.");

    }

    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(REPOSITORY)) {
        fail(`Invalid repository format: ${REPOSITORY}`);

    }

    if (!/^\d+$/.test(PR_NUMBER) || Number(PR_NUMBER) < 1) {
        fail(`Invalid PR number: ${PR_NUMBER}`);

    }

    if (!/^[0-9a-f]{40}$/i.test(COMMIT_SHA)) {
        fail("Invalid PR head commit SHA.");

    }
}

const [OWNER, REPO] = (REPOSITORY ?? "").split("/");
const API_BASE = `https://api.github.com/repos/${OWNER}/${REPO}`;

const headers = {
    Authorization: `Bearer ${GITHUB_TOKEN}`,
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
    "X-GitHub-Api-Version": API_VERSION,
};

async function request(url, options = {}) {
    const response = await fetch(url, {
        ...options,
        headers: {
            ...headers,
            ...options.headers,
        },
    });

    if (!response.ok) {
        const details = await response.text();

        fail(
            `GitHub API request failed: ${response.status} ${response.statusText}\n` +
            `${url}\n${details}`
        );
    }

    if (response.status === 204) {
        return null;
    }

    return response.json();
}

/**
 * Fetch every page returned by a GitHub REST API endpoint.
 * Failing to retrieve any page is treated as an error.
 */
async function fetchAllPages(initialUrl) {
    const results = [];
    let url = initialUrl;

    while (url) {
        const response = await fetch(url, { headers });

        if (!response.ok) {
            const details = await response.text();

            fail(
                `Could not retrieve all paginated results: ` +
                `${response.status} ${response.statusText}\n${details}`
            );
        }

        const page = await response.json();

        if (!Array.isArray(page)) {
            fail(`Expected an array from GitHub API: ${url}`);
        }

        results.push(...page);

        const linkHeader = response.headers.get("link");
        const nextLink = linkHeader?.match(/<([^>]+)>;\s*rel="next"/);

        url = nextLink ? nextLink[1] : null;
    }

    return results;
}

function normalizeFilePath(value) {
    if (typeof value !== "string" || value.trim() === "") {
        return null;
    }

    let file = value.trim().replaceAll("\\", "/");

    if (
        file.startsWith("/") ||
        /^[A-Za-z]:\//.test(file) ||
        /[\x00-\x1f\x7f]/.test(file)
    ) {
        return null;
    }

    file = file.replace(/^\.\//, "");

    const normalized = path.posix.normalize(file);

    if (
        normalized === "." ||
        normalized === ".." ||
        normalized.startsWith("../")
    ) {
        return null;
    }

    return normalized;
}

function getFindingLine(item) {
    const line = Number(item?.line);

    if (!Number.isSafeInteger(line) || line < 1) {
        return null;
    }

    return line;
}

function getFindingFingerprint(item, file, line) {
    const identity = [
        item?.tool ?? "",
        item?.ruleId ?? item?.rule_id ?? item?.check_id ?? "",
        file,
        line,
        item?.message ?? item?.title ?? "",
    ].join("\0");

    return crypto
        .createHash("sha256")
        .update(identity)
        .digest("hex");
}

function getFindingDetails(item) {
    const severity = String(item?.severity ?? "unknown").toUpperCase();
    const tool = item?.tool ? ` (${item.tool})` : "";
    const rule = item?.ruleId ?? item?.rule_id ?? item?.check_id ?? "";
    const title = item?.title ?? item?.message ?? "Security finding";
    const message = item?.message ?? item?.description ?? "";


    function hadolintFix(ruleId) {
        if (/^DL\d+$/.test(ruleId)) return `See https://github.com/hadolint/hadolint/wiki/${ruleId}`;
        if (/^SC\d+$/.test(ruleId)) return `See https://www.shellcheck.net/wiki/${ruleId}`;
        return null;
    }
    function gitleaksFix() {
        return "Remove the secret from the code, rotate it immediately, and load it from a secret store or environment variable."
    }
    const fixText = item?.tool === "hadolint" ? hadolintFix(rule) : item?.tool === "gitleaks" ? gitleaksFix() : null;

    const details = [
        `**[${severity}]${tool}${rule ? ` \`${rule}\`` : ""}**`,
        "",
        `**${title}**`,
    ];

    if (message && message !== title) {
        details.push(message);
    }

    if (fixText) {
        details.push("", `**Suggested fix:** ${fixText}`);
    }

    let body = details.join("\n").trim();

    if (body.length > MAX_COMMENT_MESSAGE_LENGTH) {
        body =
            body.slice(0, MAX_COMMENT_MESSAGE_LENGTH) +
            "\n\n_(Comment truncated.)_";
    }

    return body;
}

/**
 * Parse a unified diff patch and collect valid RIGHT-side line numbers.
 *
 * Context lines and added lines exist in the new version of the file.
 * Deleted lines do not have a RIGHT-side line number.
 */
function getRightSideDiffLines(patch) {
    const lines = new Set();

    if (typeof patch !== "string" || patch.length === 0) {
        return lines;
    }

    let newLine = null;

    for (const line of patch.split("\n")) {
        if (line.startsWith("@@")) {
            const match = line.match(
                /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/
            );

            newLine = match ? Number(match[1]) : null;
            continue;
        }

        if (newLine === null) {
            continue;
        }

        if (line.startsWith("+")) {
            lines.add(newLine);
            newLine++;
            continue;
        }

        if (line.startsWith("-")) {
            continue;
        }

        if (line.startsWith(" ")) {
            lines.add(newLine);
            newLine++;
        }
    }

    return lines;
}

async function getPullRequestFiles() {
    const url =
        `${API_BASE}/pulls/${PR_NUMBER}/files?per_page=100&page=1`;

    return fetchAllPages(url);
}

async function getExistingReviewComments() {
    const url =
        `${API_BASE}/pulls/${PR_NUMBER}/comments?per_page=100&page=1`;

    return fetchAllPages(url);
}

function getExistingFingerprints(comments) {
    const fingerprints = new Set();

    for (const comment of comments) {
        if (typeof comment.body !== "string") {
            continue;
        }

        const match = comment.body.match(
            new RegExp("<!-- secure-code-gate:finding:([a-f0-9]{64}) -->")
        );

        if (match) {
            fingerprints.add(match[1]);
        }
    }

    return fingerprints;
}

async function postInlineComment({
    file,
    line,
    fingerprint,
    body,
}) {
    const markedBody =
        `${body}\n\n<!-- ${COMMENT_MARKER}${fingerprint} -->`;

    return request(`${API_BASE}/pulls/${PR_NUMBER}/comments`, {
        method: "POST",
        body: JSON.stringify({
            body: markedBody,
            commit_id: COMMIT_SHA,
            path: file,
            line,
            side: "RIGHT",
        }),
    });
}

function appendSummary(skipped) {
    const summaryPath = process.env.GITHUB_STEP_SUMMARY;
    if (!summaryPath || skipped.length === 0) return;

    const clean = (v) => String(v ?? "").replace(/[\r\n`|<>]/g, " ").slice(0, 120);
    const rows = skipped.slice(0, 50).map(({ item, reason }) =>
        `| ${clean(item?.severity)} | ${clean(item?.tool)} | \`${clean(item?.ruleId)}\` | ` +
        `\`${clean(item?.file)}${item?.line ? ":" + clean(item.line) : ""}\` | ${reason} |`
    );

    const lines = [
        "### Findings without an inline comment",
        "",
        "| Severity | Tool | Rule | Location | Reason |",
        "| --- | --- | --- | --- | --- |",
        ...rows,
    ];
    if (skipped.length > 50) lines.push("", `_${skipped.length - 50} more not shown._`);

    try {
        fs.appendFileSync(summaryPath, lines.join("\n") + "\n");
    } catch {
        console.log("::warning::Could not write the job summary.");
    }
}

async function main() {
    validateEnvironment();

    if (!fs.existsSync(FINDINGS_FILE)) {
        console.log("findings.json is missing. Skipping PR comments.");
        return;
    }

    let findings;

    try {
        findings = JSON.parse(
            fs.readFileSync(FINDINGS_FILE, "utf8")
        );
    } catch (error) {
        fail(`Could not parse findings.json: ${error.message}`);
    }

    if (!Array.isArray(findings)) {
        fail("findings.json must contain a JSON array.");
    }

    const targets = [];
    const skipped = [];
    for (const item of findings) {
        const file = normalizeFilePath(item?.file);
        const line = getFindingLine(item);

        if (!file || !line) {
            skipped.push({ item, reason: "no line number" });
            continue;
        }

        const fingerprint = getFindingFingerprint(item, file, line);

        targets.push({
            item,
            file,
            line,
            fingerprint,
            body: getFindingDetails(item),
        });
    }

    if (targets.length === 0) {
        console.log("No findings with valid file paths and line numbers.");
        appendSummary(skipped);
        return;
    }

    console.log(`Findings eligible for PR comment checks: ${targets.length}`);

    // Retrieve both datasets before posting anything.
    // An API failure here must not be interpreted as an empty result.
    const [files, existingComments] = await Promise.all([
        getPullRequestFiles(),
        getExistingReviewComments(),
    ]);

    const diffLinesByFile = new Map();

    for (const file of files) {
        if (typeof file.filename !== "string") {
            continue;
        }

        diffLinesByFile.set(
            file.filename,
            getRightSideDiffLines(file.patch)
        );
    }

    const existingFingerprints =
        getExistingFingerprints(existingComments);

    const stats = {
        eligible: targets.length,
        posted: 0,
        duplicates: 0,
        outsideDiff: 0,
        invalidFiles: 0,
        failed: 0,
        skippedLimit: 0,
    };

    // Avoid posting the same finding twice within a single execution.
    const processed = new Set();

    for (const target of targets) {
        const {
            file,
            line,
            fingerprint,
            body,
        } = target;

        if (processed.has(fingerprint)) {
            stats.duplicates++;
            continue;
        }

        processed.add(fingerprint);

        if (existingFingerprints.has(fingerprint)) {
            stats.duplicates++;
            continue;
        }

        if (!diffLinesByFile.has(file)) {
            stats.invalidFiles++;
            skipped.push({ item: target.item, reason: "file not in PR" });
            console.log(`Skipping file not present in PR: ${file}`);
            continue;
        }

        const validLines = diffLinesByFile.get(file);

        // GitHub may omit patches for binary files or very large diffs.
        // In that case we cannot safely establish a valid comment position.
        if (!validLines || !validLines.has(line)) {
            stats.outsideDiff++;
            skipped.push({ item: target.item, reason: "line not in PR diff" });
            console.log(
                `Skipping finding outside available PR diff: ${file}:${line}`
            );
            continue;
        }
        if (stats.posted >= MAX_POSTED_COMMENTS) {
            stats.skippedLimit++;
            skipped.push({ item: target.item, reason: "comment limit reached" });
            continue;
        }
        try {
            await postInlineComment({
                file,
                line,
                fingerprint,
                body,
            });

            existingFingerprints.add(fingerprint);
            stats.posted++;
            await new Promise((resolve) => setTimeout(resolve, 300));

            console.log(`Posted inline comment: ${file}:${line}`);
        } catch (error) {
            stats.failed++;

            console.log(
                `::warning::Could not post comment on ${file}:${line}: ` +
                error.message.split("\n")[0]
            );
        }
    }

    console.log("\nPR inline comment summary:");
    console.log(JSON.stringify(stats, null, 2));
    if (stats.skippedLimit > 0) {
        console.log(
            `::warning::${stats.skippedLimit} finding(s) were not commented on ` +
            `(limit: ${MAX_POSTED_COMMENTS}). See the gate report for all findings.`
        );
    }
    appendSummary(skipped);

    if (stats.failed > 0) {
        console.log(
            `::warning::${stats.failed} inline PR comment(s) could not be posted. ` +
            "This does not affect the gate verdict."
        );
    }
}

main().catch((error) => {
    console.log(`::warning::PR comments skipped: ${error.message.split("\n")[0]}`);
});
