import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export class OSVFindingComparisonError extends Error {
  constructor(message) {
    super(message);
    this.name = "OSVFindingComparisonError";
  }
}

const ADVISORY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requiredIdentityString(value, path) {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new OSVFindingComparisonError(
      `Invalid normalized OSV finding identity at ${path}.`,
    );
  }
  return value.trim();
}

function parsePackageUrl(value, path) {
  if (value === undefined) {
    return undefined;
  }
  const packageUrl = requiredIdentityString(value, path);
  const match = /^pkg:([A-Za-z0-9.+-]+)\/(.+)$/i.exec(packageUrl);
  if (!match) {
    throw new OSVFindingComparisonError(
      `Invalid normalized OSV finding identity at ${path}.`,
    );
  }

  const [packagePath] = match[2].split(/[?#]/, 1);
  const pathSegments = packagePath.split("/");
  const lastSegment = pathSegments.at(-1);
  const versionSeparator = lastSegment.lastIndexOf("@");
  if (versionSeparator !== -1) {
    if (versionSeparator === 0 || versionSeparator === lastSegment.length - 1) {
      throw new OSVFindingComparisonError(
        `Invalid normalized OSV finding identity at ${path}.`,
      );
    }
    pathSegments[pathSegments.length - 1] = lastSegment.slice(0, versionSeparator);
  }

  let decodedSegments;
  try {
    decodedSegments = pathSegments.map((segment) => decodeURIComponent(segment));
  } catch {
    throw new OSVFindingComparisonError(
      `Invalid normalized OSV finding identity at ${path}.`,
    );
  }
  if (
    decodedSegments.some(
      (segment) => segment.length === 0 || segment === "." || segment === "..",
    )
  ) {
    throw new OSVFindingComparisonError(
      `Invalid normalized OSV finding identity at ${path}.`,
    );
  }

  return `${match[1].toLowerCase()}/${decodedSegments.join("/")}`;
}

function normalizeFinding(finding, side, index) {
  const path = `${side}[${index}]`;
  if (!isObject(finding)) {
    throw new OSVFindingComparisonError(
      `Invalid normalized OSV finding at ${path}.`,
    );
  }
  if (!isObject(finding.metadata)) {
    throw new OSVFindingComparisonError(
      `Invalid normalized OSV finding identity at ${path}.metadata.`,
    );
  }

  const ruleId = requiredIdentityString(finding.ruleId, `${path}.ruleId`);
  const ecosystem = requiredIdentityString(
    finding.metadata.ecosystem,
    `${path}.metadata.ecosystem`,
  );
  const packageName = requiredIdentityString(
    finding.metadata.packageName,
    `${path}.metadata.packageName`,
  );
  const packageVersion = requiredIdentityString(
    finding.metadata.packageVersion,
    `${path}.metadata.packageVersion`,
  );
  const aliases = finding.metadata.aliases;
  if (
    !ADVISORY_ID_PATTERN.test(ruleId) ||
    (aliases !== undefined &&
      (!Array.isArray(aliases) ||
        aliases.some(
          (alias) =>
            typeof alias !== "string" ||
            alias.trim().length === 0 ||
            !ADVISORY_ID_PATTERN.test(alias.trim()),
        )))
  ) {
    throw new OSVFindingComparisonError(
      `Invalid normalized OSV finding identity at ${path}.metadata.aliases.`,
    );
  }

  const advisoryIds = new Set(
    [ruleId, ...(aliases ?? [])].map((identifier) =>
      identifier.trim().toUpperCase(),
    ),
  );
  const packageUrl = parsePackageUrl(
    finding.metadata.packageUrl,
    `${path}.metadata.packageUrl`,
  );

  return {
    finding,
    packageIdentity: `${ecosystem.toLowerCase()}\0${packageName}\0${packageVersion}`,
    packageUrl,
    advisoryIds,
  };
}

function normalizeFindings(findings, side) {
  if (!Array.isArray(findings)) {
    throw new OSVFindingComparisonError(
      `Invalid normalized OSV ${side} findings: expected an array.`,
    );
  }
  return findings.map((finding, index) => normalizeFinding(finding, side, index));
}

function findingsMatch(prFinding, baseFinding) {
  if (prFinding.packageIdentity !== baseFinding.packageIdentity) {
    return false;
  }
  if (
    prFinding.packageUrl !== undefined &&
    baseFinding.packageUrl !== undefined &&
    prFinding.packageUrl !== baseFinding.packageUrl
  ) {
    return false;
  }
  return [...prFinding.advisoryIds].some((identifier) =>
    baseFinding.advisoryIds.has(identifier),
  );
}

export function compareOSVFindings(prFindings, baseFindings) {
  const normalizedPrFindings = normalizeFindings(prFindings, "PR");
  const normalizedBaseFindings = normalizeFindings(baseFindings, "base");
  const newFindings = [];
  const existingFindings = [];

  for (const prFinding of normalizedPrFindings) {
    if (normalizedBaseFindings.some((baseFinding) =>
      findingsMatch(prFinding, baseFinding),
    )) {
      existingFindings.push(prFinding.finding);
    } else {
      newFindings.push(prFinding.finding);
    }
  }

  return { newFindings, existingFindings };
}

async function readFindings(path, side) {
  let content;
  try {
    content = await readFile(path, "utf8");
  } catch {
    throw new OSVFindingComparisonError(
      `Could not read normalized OSV ${side} findings.`,
    );
  }
  try {
    return JSON.parse(content);
  } catch {
    throw new OSVFindingComparisonError(
      `Normalized OSV ${side} findings are not valid JSON.`,
    );
  }
}

async function main(args) {
  if (args.length !== 4 || args.some((argument) => argument.length === 0)) {
    process.stderr.write(
      "Expected PR findings, base findings, new findings, and existing findings paths.\n",
    );
    process.exitCode = 1;
    return;
  }

  try {
    const [prFindings, baseFindings] = await Promise.all([
      readFindings(args[0], "PR"),
      readFindings(args[1], "base"),
    ]);
    const { newFindings, existingFindings } = compareOSVFindings(
      prFindings,
      baseFindings,
    );
    await Promise.all([
      writeFile(args[2], `${JSON.stringify(newFindings, null, 2)}\n`, "utf8"),
      writeFile(
        args[3],
        `${JSON.stringify(existingFindings, null, 2)}\n`,
        "utf8",
      ),
    ]);
  } catch (error) {
    process.stderr.write(
      `${error instanceof OSVFindingComparisonError ? error.message : "OSV findings comparison failed."}\n`,
    );
    process.exitCode = 1;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main(process.argv.slice(2));
}
