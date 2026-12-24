
import { lstat, readFile, writeFile } from "node:fs/promises";
import { parse, posix, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const TOOLS = new Set(["gitleaks", "semgrep", "osv-scanner", "hadolint"]);
const MAX_DAYS = 180;
const DAY_MS = 86_400_000;
const DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
const GLOB_PATTERN = /[*?[\]]/;

export class ExceptionConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = "ExceptionConfigError";
  }
}

const isoDay = (date) => date.toISOString().slice(0, 10);

/**
 * Normalize repository-relative paths without allowing traversal or globbing.
 * Returns null for paths that cannot safely identify one exact repository file.
 */
function normalizeRepoPath(value) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    /[\0\x00-\x1f\x7f]/.test(value)
  ) {
    return null;
  }

  const slashed = value.replaceAll("\\", "/");
  if (slashed.startsWith("/") || GLOB_PATTERN.test(slashed)) return null;

  const segments = slashed.split("/");
  if (segments.includes("..")) return null;

  const normalized = posix.normalize(slashed);
  if (
    normalized === "." ||
    normalized === ".." ||
    normalized.startsWith("../")
  ) {
    return null;
  }

  return normalized;
}

/**
 * Read the consumer's exception file only if every path component is non-symlink
 * and the final object is a regular file. A missing file/directory means no
 * exceptions; symlinks and other unexpected filesystem objects fail closed.
 */
export async function readTrustedFile(filePath, label = "Exceptions") {
  const absolute = resolve(filePath);
  const root = parse(absolute).root;
  const components = absolute.slice(root.length).split(sep).filter(Boolean);
  let current = root;

  for (let i = 0; i < components.length; i += 1) {
    current = resolve(current, components[i]);

    let stat;
    try {
      stat = await lstat(current);
    } catch (error) {
      if (error?.code === "ENOENT") return null;
      throw error;
    }

    if (stat.isSymbolicLink()) {
      throw new ExceptionConfigError(
        `${label} path contains a symbolic link: ${current}`,
      );
    }

    const isLast = i === components.length - 1;

    if (isLast ? !stat.isFile() : !stat.isDirectory()) {
      throw new ExceptionConfigError(
        isLast
          ? `${label} path must point to a regular file.`
          : `${label} path component is not a directory: ${current}`,
      );
    }
  }

  return readFile(absolute, "utf8");
}

export function validateExceptions(doc, now = new Date()) {
  if (
    doc === null ||
    typeof doc !== "object" ||
    Array.isArray(doc) ||
    !Array.isArray(doc.exceptions)
  ) {
    throw new ExceptionConfigError(
      'The file must be an object with an "exceptions" array.',
    );
  }

  const today = isoDay(now);
  const limit = isoDay(new Date(now.getTime() + MAX_DAYS * DAY_MS));
  const seen = new Set();

  return doc.exceptions.map((entry, i) => {
    const at = `exceptions[${i}]`;
    const bad = (why) => {
      throw new ExceptionConfigError(`${at}: ${why}`);
    };

    if (
      entry === null ||
      typeof entry !== "object" ||
      Array.isArray(entry)
    ) {
      bad("must be an object");
    }

    for (const key of [
      "id",
      "tool",
      "rule",
      "file",
      "reason",
      "owner",
      "expires",
    ]) {
      if (
        typeof entry[key] !== "string" ||
        entry[key].trim() === ""
      ) {
        bad(`"${key}" is required`);
      }
    }

    const id = entry.id.trim();

    if (seen.has(id)) bad(`duplicate id "${id}"`);
    seen.add(id);

    if (!TOOLS.has(entry.tool)) {
      bad(`"tool" must be one of ${[...TOOLS].join(", ")}`);
    }

    if (entry.reason.trim().length < 15) {
      bad('"reason" must explain the decision (at least 15 characters)');
    }

    if (
      !DATE_PATTERN.test(entry.expires) ||
      isoDay(new Date(`${entry.expires}T00:00:00Z`)) !== entry.expires
    ) {
      bad('"expires" must be a real date in YYYY-MM-DD format');
    }

    if (entry.expires > limit) {
      bad(`"expires" is more than ${MAX_DAYS} days away`);
    }

    const file = normalizeRepoPath(entry.file);

    if (!file) {
      bad(
        '"file" must be one exact safe repository-relative path (no wildcards or traversal)',
      );
    }

    if (entry.tool === "osv-scanner") {
      if (
        typeof entry.package !== "string" ||
        entry.package.trim() === ""
      ) {
        bad('OSV exceptions must include a non-empty "package" name');
      }

      for (const key of ["ecosystem", "packageVersion"]) {
        if (
          entry[key] !== undefined &&
          (typeof entry[key] !== "string" ||
            entry[key].trim() === "")
        ) {
          bad(`"${key}" must be a non-empty string when provided`);
        }
      }
    } else if (
      entry.package !== undefined &&
      (typeof entry.package !== "string" ||
        entry.package.trim() === "")
    ) {
      bad('"package" must be a non-empty string when provided');
    }

    return {
      ...entry,
      id,
      file,
      ...(entry.package === undefined
        ? {}
        : { package: entry.package.trim() }),
      expired: entry.expires < today,
    };
  });
}

function matches(exception, finding) {
  if (!finding || typeof finding !== "object") return false;

  if (
    finding.tool !== exception.tool ||
    normalizeRepoPath(finding.file) !== exception.file
  ) {
    return false;
  }

  const aliases = finding.metadata?.aliases;
  const ids = [
    finding.ruleId,
    ...(Array.isArray(aliases) ? aliases : []),
  ];

  if (!ids.includes(exception.rule)) return false;

  if (exception.tool === "osv-scanner") {
    const metadata = finding.metadata ?? {};

    if (metadata.packageName !== exception.package) return false;

    if (
      exception.ecosystem !== undefined &&
      metadata.ecosystem !== exception.ecosystem
    ) {
      return false;
    }

    if (
      exception.packageVersion !== undefined &&
      metadata.packageVersion !== exception.packageVersion
    ) {
      return false;
    }
  } else if (
    exception.package !== undefined &&
    finding.metadata?.packageName !== exception.package
  ) {
    return false;
  }

  return true;
}

export function applyExceptions(findings, exceptions) {
  const active = [];
  const suppressed = [];
  const usedIds = new Set();

  for (const finding of findings) {
    const hit = exceptions.find(
      (exception) => !exception.expired && matches(exception, finding),
    );

    if (hit) {
      usedIds.add(hit.id);

      suppressed.push({
        ...finding,
        exception: {
          id: hit.id,
          reason: hit.reason,
          owner: hit.owner,
          expires: hit.expires,
        },
      });
    } else {
      active.push(finding);
    }
  }

  const expired = exceptions
    .filter((exception) => exception.expired)
    .map((exception) => exception.id);

  const unused = exceptions
    .filter(
      (exception) => !exception.expired && !usedIds.has(exception.id),
    )
    .map((exception) => exception.id);

  return { active, suppressed, expired, unused };
}

async function main([
  exceptionsPath,
  findingsPath,
  activeOut,
  suppressedOut,
]) {
  if (
    ![
      exceptionsPath,
      findingsPath,
      activeOut,
      suppressedOut,
    ].every(Boolean)
  ) {
    throw new ExceptionConfigError(
      "Expected: exceptions file, findings input, active-findings output, suppressed output.",
    );
  }

  const findings = JSON.parse(await readFile(findingsPath, "utf8"));

  if (!Array.isArray(findings)) {
    throw new ExceptionConfigError("Findings must be an array.");
  }

  let exceptions = [];
  const exceptionText = await readTrustedFile(exceptionsPath);

  if (exceptionText !== null) {
    exceptions = validateExceptions(JSON.parse(exceptionText));
  }

  const result = applyExceptions(findings, exceptions);

  await writeFile(
    activeOut,
    `${JSON.stringify(result.active, null, 2)}\n`,
  );

  await writeFile(
    suppressedOut,
    `${JSON.stringify(result.suppressed, null, 2)}\n`,
  );

  const safeLog = (value) =>
    String(value).replace(/[^\x20-\x7e]/g, " ").slice(0, 150);

  for (const finding of result.suppressed) {
    console.log(
      `Suppressed ${safeLog(finding.exception.id)}: ${safeLog(finding.tool)} ${safeLog(finding.ruleId)} ${safeLog(finding.file)} (owner ${safeLog(finding.exception.owner)}, expires ${finding.exception.expires}) - ${safeLog(finding.exception.reason)}`,
    );
  }

  for (const id of result.expired) {
    console.log(
      `::warning::Exception ${safeLog(id)} has expired and no longer suppresses anything.`,
    );
  }

  for (const id of result.unused) {
    console.log(
      `::warning::Exception ${safeLog(id)} matched no finding; consider removing it.`,
    );
  }
}

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  main(process.argv.slice(2)).catch((error) => {
    const message =
      error instanceof ExceptionConfigError
        ? error.message
        : "Applying exceptions failed.";

    console.log(`::error::${message.replace(/[\r\n]/g, " ")}`);
    process.exitCode = 1;
  });
}

