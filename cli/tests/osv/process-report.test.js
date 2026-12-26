import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import {
  OSVReportValidationError,
  processOSVReport,
} from "../../src/osv/process-report.js";

const reportFixture = JSON.parse(
  readFileSync(new URL("./fixtures/osv-report.json", import.meta.url), "utf8"),
);

function assertInvalid(report, expectedPath, options) {
  assert.throws(
    () => processOSVReport(report, options),
    (error) => {
      assert.ok(error instanceof OSVReportValidationError);
      if (expectedPath) {
        assert.ok(error.message.includes(expectedPath));
      }
      return true;
    },
  );
}

test("accepts an empty valid report", () => {
  assert.deepEqual(processOSVReport({ results: [] }), []);
});

test("accepts results with no packages or vulnerabilities", () => {
  assert.deepEqual(
    processOSVReport({
      results: [
        {
          source: { path: "go.mod", type: "lockfile" },
          packages: [],
        },
        {
          source: { path: "empty.lock", type: "lockfile" },
          packages: [
            {
              package: {
                name: "example",
                version: "1.0.0",
                ecosystem: "npm",
              },
            },
          ],
        },
      ],
    }),
    [],
  );
});

test("normalizes a package vulnerability and preserves relevant metadata", () => {
  const [finding] = processOSVReport(reportFixture, {
    sourceDirectory: "/workspace/project",
  });

  assert.match(finding.fix, /^Upgrade github\.com\/gogo\/protobuf to a fixed version: 1\.3\.2/);
  assert.deepEqual(finding, {
    tool: "osv-scanner",
    ruleId: "GHSA-c3h9-896r-86jm",
    severity: "high",
    originalSeverity: "HIGH",
    title: "github.com/gogo/protobuf@1.3.1",
    message:
      "An issue was discovered in GoGo Protobuf before 1.3.2. " +
      "plugin/unmarshal/unmarshal.go lacks certain index validation, " +
      'aka the "skippy peanut butter" issue.',
    fix: finding.fix, // checked above
    file: "go.mod",
    line: null,
    metadata: {
      ecosystem: "Go",
      packageName: "github.com/gogo/protobuf",
      packageVersion: "1.3.1",
      packageUrl: "pkg:golang/github.com/gogo/protobuf@1.3.1",
      aliases: [
        "BIT-consul-2021-3121",
        "BIT-protobuf-2021-3121",
        "CVE-2021-3121",
        "GO-2021-0053",
      ],
      cvssScore: 8.6,
      cwe: ["CWE-129", "CWE-20"],
      affectedRanges: [
        {
          package: {
            ecosystem: "Go",
            name: "github.com/gogo/protobuf",
            purl: "pkg:golang/github.com/gogo/protobuf",
          },
          ranges: [
            {
              type: "SEMVER",
              events: [{ introduced: "0" }, { fixed: "1.3.2" }],
            },
          ],
        },
      ],
      references: [
        {
          type: "ADVISORY",
          url: "https://nvd.nist.gov/vuln/detail/CVE-2021-3121",
        },
        {
          type: "WEB",
          url: "https://github.com/gogo/protobuf/compare/v1.3.1...v1.3.2",
        },
      ],
    },
  });
});

test("emits one finding for every vulnerability, package, and result source", () => {
  const report = structuredClone(reportFixture);
  const firstPackage = report.results[0].packages[0];
  firstPackage.vulnerabilities.push({
    id: "GO-2021-0053",
    aliases: ["GHSA-c3h9-896r-86jm"],
    affected: [],
  });
  report.results[0].packages.push({
    package: {
      name: "other-package",
      version: "2.0.0",
      ecosystem: "npm",
    },
    vulnerabilities: [{ id: "CVE-2024-12345", affected: [] }],
    groups: [],
  });
  report.results.push({
    source: { path: "/workspace/project/nested/Cargo.lock", type: "lockfile" },
    packages: [
      {
        package: {
          name: "regex",
          version: "1.5.1",
          ecosystem: "crates.io",
        },
        vulnerabilities: [{ id: "RUSTSEC-2022-0013", affected: [] }],
      },
    ],
  });

  const findings = processOSVReport(report, {
    sourceDirectory: "/workspace/project",
  });

  assert.deepEqual(
    findings.map(({ ruleId, file }) => [ruleId, file]),
    [
      ["GHSA-c3h9-896r-86jm", "go.mod"],
      ["GO-2021-0053", "go.mod"],
      ["CVE-2024-12345", "go.mod"],
      ["RUSTSEC-2022-0013", "nested/Cargo.lock"],
    ],
  );
});

test("rejects source paths outside the scanned directory", () => {
  for (const path of [
    "/workspace/outside/package-lock.json",
    "../outside/package-lock.json",
  ]) {
    const report = structuredClone(reportFixture);
    report.results[0].source.path = path;
    assertInvalid(report, "results[].source.path", {
      sourceDirectory: "/workspace/project",
    });
  }
});

test("maps supported categorical severities and retains unknown originals", () => {
  for (const [originalSeverity, severity] of [
    ["CRITICAL", "critical"],
    ["HIGH", "high"],
    ["MODERATE", "medium"],
    ["LOW", "low"],
    ["UNRECOGNIZED", "unknown"],
  ]) {
    const report = structuredClone(reportFixture);
    report.results[0].packages[0].vulnerabilities[0].database_specific.severity =
      originalSeverity;
    const [finding] = processOSVReport(report, {
      sourceDirectory: "/workspace/project",
    });
    assert.equal(finding.originalSeverity, originalSeverity);
    assert.equal(finding.severity, severity);
  }
});

test("uses unknown severity when the advisory has no categorical severity", () => {
  const report = structuredClone(reportFixture);
  delete report.results[0].packages[0].vulnerabilities[0].database_specific.severity;

  const [finding] = processOSVReport(report, {
    sourceDirectory: "/workspace/project",
  });
  assert.equal(finding.severity, "unknown");
  assert.equal(finding.originalSeverity, null);
});

test("matches CVSS groups using advisory IDs and aliases only", () => {
  const report = structuredClone(reportFixture);
  const vulnerability = report.results[0].packages[0].vulnerabilities[0];
  vulnerability.id = "GO-2021-0053";
  vulnerability.aliases = ["CVE-2021-3121"];
  report.results[0].packages[0].groups[0].ids = ["GHSA-c3h9-896r-86jm"];
  report.results[0].packages[0].groups[0].aliases = ["GO-2021-0053"];

  const [finding] = processOSVReport(report, {
    sourceDirectory: "/workspace/project",
  });
  assert.equal(finding.metadata.cvssScore, 8.6);
});

test("omits CVSS for unmatched or ambiguous groups", () => {
  const unmatched = structuredClone(reportFixture);
  unmatched.results[0].packages[0].groups[0].ids = ["OTHER-2024-1"];
  unmatched.results[0].packages[0].groups[0].aliases = [];
  let [finding] = processOSVReport(unmatched, {
    sourceDirectory: "/workspace/project",
  });
  assert.equal(Object.hasOwn(finding.metadata, "cvssScore"), false);

  const ambiguous = structuredClone(reportFixture);
  ambiguous.results[0].packages[0].groups.push({
    ids: ["CVE-2021-3121"],
    aliases: [],
    max_severity: "9.0",
  });
  [finding] = processOSVReport(ambiguous, {
    sourceDirectory: "/workspace/project",
  });
  assert.equal(Object.hasOwn(finding.metadata, "cvssScore"), false);
});

test("treats an empty group severity as unavailable rather than invalid", () => {
  const report = structuredClone(reportFixture);
  report.results[0].packages[0].groups[0].max_severity = "";

  const [finding] = processOSVReport(report, {
    sourceDirectory: "/workspace/project",
  });
  assert.equal(Object.hasOwn(finding.metadata, "cvssScore"), false);
});

test("keeps fixed events within their corresponding affected ranges", () => {
  const report = structuredClone(reportFixture);
  report.results[0].packages[0].vulnerabilities[0].affected[0].ranges.push({
    type: "GIT",
    repo: "https://github.com/gogo/protobuf",
    events: [{ introduced: "1.0.0" }, { fixed: "1.3.2" }],
  });
  const [finding] = processOSVReport(report, {
    sourceDirectory: "/workspace/project",
  });

  const ranges = finding.metadata.affectedRanges[0].ranges;
  assert.deepEqual(ranges[0].events, [{ introduced: "0" }, { fixed: "1.3.2" }]);
  assert.deepEqual(ranges[1].events, [
    { introduced: "1.0.0" },
    { fixed: "1.3.2" },
  ]);
  assert.equal(ranges[1].repo, "https://github.com/gogo/protobuf");
});

test("preserves explicit versions and PURLs independently for each affected entry", () => {
  const report = structuredClone(reportFixture);
  const affected = report.results[0].packages[0].vulnerabilities[0].affected;
  affected[0].versions = ["1.0.0", "1.1.0"];
  affected.push({
    package: {
      name: "another-package",
      ecosystem: "npm",
      purl: "pkg:npm/another-package",
    },
    versions: ["2.0.0", "2.1.0"],
    ranges: [
      {
        type: "SEMVER",
        events: [{ introduced: "2.0.0" }, { fixed: "2.2.0" }],
      },
    ],
  });

  const [finding] = processOSVReport(report, {
    sourceDirectory: "/workspace/project",
  });

  assert.deepEqual(finding.metadata.affectedRanges, [
    {
      package: {
        name: "github.com/gogo/protobuf",
        ecosystem: "Go",
        purl: "pkg:golang/github.com/gogo/protobuf",
      },
      ranges: [
        {
          type: "SEMVER",
          events: [{ introduced: "0" }, { fixed: "1.3.2" }],
        },
      ],
      versions: ["1.0.0", "1.1.0"],
    },
    {
      package: {
        name: "another-package",
        ecosystem: "npm",
        purl: "pkg:npm/another-package",
      },
      ranges: [
        {
          type: "SEMVER",
          events: [{ introduced: "2.0.0" }, { fixed: "2.2.0" }],
        },
      ],
      versions: ["2.0.0", "2.1.0"],
    },
  ]);
});

test("preserves affected ranges without fixed-version events and optional metadata", () => {
  const report = structuredClone(reportFixture);
  const vulnerability = report.results[0].packages[0].vulnerabilities[0];
  vulnerability.affected[0].ranges[0].events = [{ introduced: "0" }];
  delete vulnerability.database_specific.cwe_ids;
  delete vulnerability.references;

  const [finding] = processOSVReport(report, {
    sourceDirectory: "/workspace/project",
  });
  assert.deepEqual(finding.metadata.affectedRanges[0].ranges[0].events, [
    { introduced: "0" },
  ]);
  assert.equal(Object.hasOwn(finding.metadata, "cwe"), false);
  assert.equal(Object.hasOwn(finding.metadata, "references"), false);
});

test("rejects range events with multiple or unknown fields", () => {
  for (const event of [
    { introduced: "1.0.0", fixed: "2.0.0" },
    { released: "1.0.0" },
  ]) {
    const report = structuredClone(reportFixture);
    report.results[0].packages[0].vulnerabilities[0].affected[0].ranges[0].events[0] =
      event;
    assertInvalid(
      report,
      "vulnerabilities[0].affected[0].ranges[0].events[0]",
      { sourceDirectory: "/workspace/project" },
    );
  }
});

test("rejects references that are not absolute HTTP(S) URLs", () => {
  for (const url of ["not a URL", "//example.com/advisory", "ftp://example.com/advisory"]) {
    const report = structuredClone(reportFixture);
    report.results[0].packages[0].vulnerabilities[0].references[0].url = url;
    assertInvalid(
      report,
      "vulnerabilities[0].references[0].url",
      { sourceDirectory: "/workspace/project" },
    );
  }
});

test("rejects aliases that are not valid advisory identifiers", () => {
  const report = structuredClone(reportFixture);
  report.results[0].packages[0].vulnerabilities[0].aliases.push("invalid alias");

  assertInvalid(
    report,
    "vulnerabilities[0].aliases",
    { sourceDirectory: "/workspace/project" },
  );
});

test("requires affected to be an array but accepts an empty array", () => {
  const missingAffected = structuredClone(reportFixture);
  delete missingAffected.results[0].packages[0].vulnerabilities[0].affected;
  assertInvalid(
    missingAffected,
    "vulnerabilities[0].affected",
    { sourceDirectory: "/workspace/project" },
  );

  const invalidAffected = structuredClone(reportFixture);
  invalidAffected.results[0].packages[0].vulnerabilities[0].affected = {};
  assertInvalid(
    invalidAffected,
    "vulnerabilities[0].affected",
    { sourceDirectory: "/workspace/project" },
  );

  const emptyAffected = structuredClone(reportFixture);
  emptyAffected.results[0].packages[0].vulnerabilities[0].affected = [];
  const [finding] = processOSVReport(emptyAffected, {
    sourceDirectory: "/workspace/project",
  });
  assert.deepEqual(finding.metadata.affectedRanges, []);
});

test("accepts affected entries without ranges or explicit versions", () => {
  const report = structuredClone(reportFixture);
  report.results[0].packages[0].vulnerabilities[0].affected = [
    {
      package: {
        name: "example",
        ecosystem: "npm",
      },
    },
  ];

  const [finding] = processOSVReport(report, {
    sourceDirectory: "/workspace/project",
  });
  assert.deepEqual(finding.metadata.affectedRanges, [
    {
      package: {
        name: "example",
        ecosystem: "npm",
      },
      ranges: [],
    },
  ]);
});

test("uses a deterministic message when advisory descriptions are absent", () => {
  const report = structuredClone(reportFixture);
  const vulnerability = report.results[0].packages[0].vulnerabilities[0];
  delete vulnerability.details;
  delete vulnerability.summary;

  const [finding] = processOSVReport(report, {
    sourceDirectory: "/workspace/project",
  });
  assert.equal(
    finding.message,
    "No advisory description is available for GHSA-c3h9-896r-86jm affecting " +
      "github.com/gogo/protobuf@1.3.1.",
  );
});

test("rejects malformed report structures and missing required fields", () => {
  for (const report of [
    null,
    [],
    {},
    { results: {} },
    { results: [null] },
    { results: [{ packages: [] }] },
    { results: [{ source: { path: "", type: "lockfile" }, packages: [] }] },
    {
      results: [
        {
          source: { path: "go.mod", type: "not-a-source-type" },
          packages: [],
        },
      ],
    },
    {
      results: [
        {
          source: { path: "package-lock.json", type: "lockfile" },
          packages: {},
        },
      ],
    },
  ]) {
    assertInvalid(report);
  }

  const malformedPackage = structuredClone(reportFixture);
  delete malformedPackage.results[0].packages[0].package.version;
  assertInvalid(malformedPackage, "package.version", {
    sourceDirectory: "/workspace/project",
  });

  for (const vulnerability of [
    null,
    {},
    { id: "" },
    { id: "invalid advisory ID" },
    { id: "GHSA-valid-id", affected: {} },
    {
      id: "GHSA-valid-id",
      affected: [
        {
          package: { name: "name", version: "1", ecosystem: "npm" },
          ranges: [{ type: "ECOSYSTEM", events: [{}] }],
        },
      ],
    },
  ]) {
    const report = structuredClone(reportFixture);
    report.results[0].packages[0].vulnerabilities = [vulnerability];
    assertInvalid(report, "vulnerabilities[0]", {
      sourceDirectory: "/workspace/project",
    });
  }
});
