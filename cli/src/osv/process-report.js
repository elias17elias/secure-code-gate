import { isAbsolute, relative, resolve, sep } from "node:path";

const SEVERITY_MAP = {
  CRITICAL: "critical",
  HIGH: "high",
  MODERATE: "medium",
  LOW: "low",
};

const ADVISORY_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;
const RANGE_EVENT_FIELDS = ["introduced", "fixed", "last_affected", "limit"];
const SOURCE_TYPES = new Set(["lockfile", "sbom", "git", "docker"]);

export class OSVReportValidationError extends Error {
  constructor(path, expectation) {
    super(`Invalid OSV report at ${path}: expected ${expectation}.`);
    this.name = "OSVReportValidationError";
  }
}

function invalid(path, expectation) {
  throw new OSVReportValidationError(path, expectation);
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requiredString(object, key, path) {
  const value = object[key];
  if (typeof value !== "string" || value.trim().length === 0) {
    invalid(`${path}.${key}`, "a non-empty string");
  }
  return value;
}

function requiredHttpUrl(object, key, path) {
  const value = requiredString(object, key, path);
  let url;
  try {
    url = new URL(value);
  } catch {
    invalid(`${path}.${key}`, "an absolute HTTP or HTTPS URL");
  }
  if (
    value.trim() !== value ||
    !["http:", "https:"].includes(url.protocol) ||
    url.hostname.length === 0
  ) {
    invalid(`${path}.${key}`, "an absolute HTTP or HTTPS URL");
  }
  return value;
}

function isValidAdvisoryId(value) {
  return ADVISORY_ID_PATTERN.test(value) && value.trim() === value;
}

function optionalString(object, key, path) {
  const value = object[key];
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== "string" || value.trim().length === 0) {
    invalid(`${path}.${key}`, "a non-empty string when present");
  }
  return value;
}

function optionalStringArray(object, key, path) {
  const value = object[key];
  if (value === undefined || value === null) {
    return undefined;
  }
  if (
    !Array.isArray(value) ||
    value.some((item) => typeof item !== "string" || item.trim().length === 0)
  ) {
    invalid(`${path}.${key}`, "an array of non-empty strings when present");
  }
  return [...value];
}

function normalizeFilePath(sourcePath, sourceDirectory) {
  const root = resolve(sourceDirectory);
  const target = isAbsolute(sourcePath)
    ? resolve(sourcePath)
    : resolve(root, sourcePath);
  const pathFromRoot = relative(root, target);

  if (
    pathFromRoot.length === 0 ||
    pathFromRoot === ".." ||
    pathFromRoot.startsWith(`..${sep}`) ||
    isAbsolute(pathFromRoot)
  ) {
    invalid("results[].source.path", "a file path within the scanned source directory");
  }

  return pathFromRoot.split(sep).join("/");
}

/** The versions that fix the package, taken from the advisory's ranges. */
function suggestFix(packageName, affectedRanges) {
  const versions = affectedRanges
    .filter((entry) => entry.package.name === packageName)
    .flatMap((entry) => entry.ranges)
    .filter((range) => range.type !== "GIT") // Git ranges list commits, not versions.
    .flatMap((range) => range.events)
    .map((event) => event.fixed)
    .filter(Boolean);
  const fixed = [...new Set(versions)].slice(0, 4);
  return fixed.length
    ? `Upgrade ${packageName} to a fixed version: ${fixed.join(", ")}.`
    : "No fixed version is listed; check the advisory.";
}

function validateSource(source, index, sourceDirectory) {
  const path = `results[${index}].source`;
  if (!isObject(source)) {
    invalid(path, "an object");
  }

  const sourcePath = requiredString(source, "path", path);
  const sourceType = requiredString(source, "type", path);
  if (!SOURCE_TYPES.has(sourceType)) {
    invalid(`${path}.type`, "lockfile, sbom, git, or docker");
  }
  return normalizeFilePath(sourcePath, sourceDirectory);
}

function validatePackageIdentity(packageInfo, path) {
  if (!isObject(packageInfo)) {
    invalid(path, "an object");
  }

  return {
    name: requiredString(packageInfo, "name", path),
    version: requiredString(packageInfo, "version", path),
    ecosystem: requiredString(packageInfo, "ecosystem", path),
    purl: optionalString(packageInfo, "purl", path),
  };
}

function validateAffectedPackage(packageInfo, path) {
  if (!isObject(packageInfo)) {
    invalid(path, "an object");
  }
  const affectedPackage = {
    name: requiredString(packageInfo, "name", path),
    ecosystem: requiredString(packageInfo, "ecosystem", path),
  };
  const purl = optionalString(packageInfo, "purl", path);
  if (purl !== undefined) {
    affectedPackage.purl = purl;
  }
  return affectedPackage;
}

function validateRangeEvent(event, path) {
  if (!isObject(event)) {
    invalid(path, "an event object");
  }

  const fields = Object.keys(event);
  if (fields.length !== 1 || !RANGE_EVENT_FIELDS.includes(fields[0])) {
    invalid(path, "exactly one introduced, fixed, last_affected, or limit field");
  }
  const [field] = fields;
  return { [field]: requiredString(event, field, path) };
}

function validateAffectedRanges(affected, path) {
  if (!Array.isArray(affected)) {
    invalid(path, "an array");
  }

  return Array.from(affected, (entry, affectedIndex) => {
    const affectedPath = `${path}[${affectedIndex}]`;
    if (!isObject(entry)) {
      invalid(affectedPath, "an object");
    }
    const packageInfo = validateAffectedPackage(
      entry.package,
      `${affectedPath}.package`,
    );
    const versions = optionalStringArray(
      entry,
      "versions",
      affectedPath,
    );
    if (entry.ranges !== undefined && !Array.isArray(entry.ranges)) {
      invalid(`${affectedPath}.ranges`, "an array when present");
    }

    const ranges = Array.from(entry.ranges ?? [], (range, rangeIndex) => {
      const rangePath = `${affectedPath}.ranges[${rangeIndex}]`;
      if (!isObject(range)) {
        invalid(rangePath, "a range object");
      }
      const type = requiredString(range, "type", rangePath);
      if (!Array.isArray(range.events) || range.events.length === 0) {
        invalid(`${rangePath}.events`, "a non-empty array");
      }

      const normalizedRange = {
        type,
        events: Array.from(range.events, (event, eventIndex) =>
          validateRangeEvent(event, `${rangePath}.events[${eventIndex}]`),
        ),
      };
      if (range.repo !== undefined) {
        normalizedRange.repo = requiredString(range, "repo", rangePath);
      }
      return normalizedRange;
    });

    return {
      package: packageInfo,
      ranges,
      ...(versions === undefined ? {} : { versions }),
    };
  });
}

function validateReferences(references, path) {
  if (references === undefined) {
    return undefined;
  }
  if (!Array.isArray(references)) {
    invalid(path, "an array when present");
  }

  return Array.from(references, (reference, index) => {
    const referencePath = `${path}[${index}]`;
    if (!isObject(reference)) {
      invalid(referencePath, "an object");
    }
    const normalizedReference = {
      url: requiredHttpUrl(reference, "url", referencePath),
    };
    if (reference.type !== undefined) {
      normalizedReference.type = requiredString(reference, "type", referencePath);
    }
    if (reference.id !== undefined) {
      normalizedReference.id = requiredString(reference, "id", referencePath);
    }
    return normalizedReference;
  });
}

function validateGroups(groups, path) {
  if (groups === undefined) {
    return [];
  }
  if (!Array.isArray(groups)) {
    invalid(path, "an array when present");
  }

  return Array.from(groups, (group, index) => {
    const groupPath = `${path}[${index}]`;
    if (!isObject(group)) {
      invalid(groupPath, "an object");
    }

    const ids = optionalStringArray(group, "ids", groupPath);
    if (!ids || ids.length === 0) {
      invalid(`${groupPath}.ids`, "a non-empty array of identifiers");
    }
    const aliases = optionalStringArray(group, "aliases", groupPath) ?? [];
    if (
      group.max_severity !== undefined &&
      typeof group.max_severity !== "string"
    ) {
      invalid(`${groupPath}.max_severity`, "a string when present");
    }

    return {
      ids,
      aliases,
      maxSeverity: group.max_severity,
    };
  });
}

function getCvssScore(vulnerability, groups) {
  const identifiers = new Set([
    vulnerability.id,
    ...(vulnerability.aliases ?? []),
  ]);
  const matches = groups.filter((group) =>
    [...group.ids, ...group.aliases].some((id) => identifiers.has(id)),
  );
  if (matches.length !== 1) {
    return undefined;
  }

  const score = Number(matches[0].maxSeverity);
  if (
    matches[0].maxSeverity === undefined ||
    matches[0].maxSeverity.trim().length === 0 ||
    !Number.isFinite(score) ||
    score < 0 ||
    score > 10
  ) {
    return undefined;
  }
  return score;
}

function validateVulnerability(
  vulnerability,
  index,
  packageInfo,
  groups,
  file,
  path,
) {
  const vulnerabilityPath = `${path}.vulnerabilities[${index}]`;
  if (!isObject(vulnerability)) {
    invalid(vulnerabilityPath, "an object");
  }

  const id = requiredString(vulnerability, "id", vulnerabilityPath);
  if (!isValidAdvisoryId(id)) {
    invalid(`${vulnerabilityPath}.id`, "a valid advisory identifier");
  }
  const aliases = optionalStringArray(vulnerability, "aliases", vulnerabilityPath);
  if (aliases?.some((alias) => !isValidAdvisoryId(alias))) {
    invalid(
      `${vulnerabilityPath}.aliases`,
      "an array of valid advisory identifiers when present",
    );
  }
  const originalSeverity = vulnerability.database_specific?.severity;
  if (
    vulnerability.database_specific !== undefined &&
    !isObject(vulnerability.database_specific)
  ) {
    invalid(
      `${vulnerabilityPath}.database_specific`,
      "an object when present",
    );
  }
  if (
    originalSeverity !== undefined &&
    originalSeverity !== null &&
    typeof originalSeverity !== "string"
  ) {
    invalid(
      `${vulnerabilityPath}.database_specific.severity`,
      "a string when present",
    );
  }
  if (
    typeof originalSeverity === "string" &&
    originalSeverity.trim().length === 0
  ) {
    invalid(
      `${vulnerabilityPath}.database_specific.severity`,
      "a non-empty string when present",
    );
  }
  const databaseSpecific = vulnerability.database_specific;
  const cwe = optionalStringArray(
    databaseSpecific ?? {},
    "cwe_ids",
    `${vulnerabilityPath}.database_specific`,
  );
  const affectedRanges = validateAffectedRanges(
    vulnerability.affected,
    `${vulnerabilityPath}.affected`,
  );
  const references = validateReferences(
    vulnerability.references ?? vulnerability.advisories,
    `${vulnerabilityPath}.references`,
  );

  for (const field of ["summary", "details", "detail", "description"]) {
    if (
      vulnerability[field] !== undefined &&
      vulnerability[field] !== null &&
      typeof vulnerability[field] !== "string"
    ) {
      invalid(`${vulnerabilityPath}.${field}`, "a string when present");
    }
  }

  const message = [
    vulnerability.details,
    vulnerability.detail,
    vulnerability.summary,
    vulnerability.description,
  ].find((value) => typeof value === "string" && value.trim().length > 0);

  const metadata = {
    ecosystem: packageInfo.ecosystem,
    packageName: packageInfo.name,
    packageVersion: packageInfo.version,
  };
  if (packageInfo.purl !== undefined) {
    metadata.packageUrl = packageInfo.purl;
  }
  if (aliases !== undefined) {
    metadata.aliases = aliases;
  }
  const cvssScore = getCvssScore({ id, aliases: aliases ?? [] }, groups);
  if (cvssScore !== undefined) {
    metadata.cvssScore = cvssScore;
  }
  if (cwe !== undefined) {
    metadata.cwe = cwe;
  }
  metadata.affectedRanges = affectedRanges;
  if (references !== undefined) {
    metadata.references = references;
  }

  return {
    tool: "osv-scanner",
    ruleId: id,
    severity: SEVERITY_MAP[originalSeverity] ?? "unknown",
    originalSeverity: originalSeverity ?? null,
    title: `${packageInfo.name}@${packageInfo.version}`,
    message:
      message ??
      `No advisory description is available for ${id} affecting ` +
        `${packageInfo.name}@${packageInfo.version}.`,
    fix: suggestFix(packageInfo.name, affectedRanges),
    file,
    line: null,
    metadata,
  };
}

function validateResult(result, index, sourceDirectory) {
  const path = `results[${index}]`;
  if (!isObject(result)) {
    invalid(path, "an object");
  }
  const file = validateSource(result.source, index, sourceDirectory);
  if (!Array.isArray(result.packages)) {
    invalid(`${path}.packages`, "an array");
  }

  return Array.from(result.packages, (packageResult, packageIndex) => {
    const packagePath = `${path}.packages[${packageIndex}]`;
    if (!isObject(packageResult)) {
      invalid(packagePath, "an object");
    }
    const packageInfo = validatePackageIdentity(
      packageResult.package,
      `${packagePath}.package`,
    );
    if (
      packageResult.vulnerabilities !== undefined &&
      !Array.isArray(packageResult.vulnerabilities)
    ) {
      invalid(`${packagePath}.vulnerabilities`, "an array");
    }
    const groups = validateGroups(
      packageResult.groups,
      `${packagePath}.groups`,
    );

    return Array.from(packageResult.vulnerabilities ?? [], (vulnerability, index) => {
      const finding = validateVulnerability(
        vulnerability,
        index,
        packageInfo,
        groups,
        file,
        packagePath,
      );
      return finding;
    });
  }).flat();
}

export function processOSVReport(report, options = {}) {
  if (!isObject(report)) {
    invalid("report", "an object");
  }
  if (!Array.isArray(report.results)) {
    invalid("report.results", "an array");
  }
  if (!isObject(options)) {
    invalid("options", "an object");
  }
  const sourceDirectory = options.sourceDirectory ?? process.cwd();
  if (typeof sourceDirectory !== "string" || sourceDirectory.length === 0) {
    invalid("options.sourceDirectory", "a non-empty directory path");
  }

  return Array.from(report.results, (result, index) =>
    validateResult(result, index, sourceDirectory),
  ).flat();
}
