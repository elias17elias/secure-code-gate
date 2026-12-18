
import test from "node:test";
import assert from "node:assert/strict";
import {
    mkdtemp,
    mkdir,
    readFile,
    rm,
    symlink,
    writeFile,
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
    validateExceptions,
    applyExceptions,
} from "../../src/exceptions/apply-exceptions.js";

const SCRIPT = fileURLToPath(
    new URL("../../src/exceptions/apply-exceptions.js", import.meta.url),
);

const NOW = new Date("2026-12-18T12:00:00.000Z");

function validException(overrides = {}) {
    return {
        id: "EX-001",
        tool: "semgrep",
        rule: "javascript.express.sql-injection",
        file: "src/routes/users.js",
        reason: "This finding is a verified false positive.",
        owner: "security-team",
        expires: "2027-01-18",
        ...overrides,
    };
}

function validDocument(entries = [validException()]) {
    return { exceptions: entries };
}

function finding(overrides = {}) {
    return {
        tool: "semgrep",
        ruleId: "javascript.express.sql-injection",
        severity: "high",
        title: "SQL injection",
        message: "Possible SQL injection",
        file: "src/routes/users.js",
        line: 12,
        metadata: {},
        ...overrides,
    };
}

async function makeTempDir() {
    return mkdtemp(path.join(os.tmpdir(), "secure-code-gate-test-"));
}

async function writeJson(filePath, value) {
    await writeFile(filePath, `${JSON.stringify(value, null, 2)}\n`);
}

function runCli(args) {
    return spawnSync(process.execPath, [SCRIPT, ...args], {
        encoding: "utf8",
    });
}

async function readJson(filePath) {
    return JSON.parse(await readFile(filePath, "utf8"));
}

// -----------------------------------------------------------------------------
// validateExceptions
// -----------------------------------------------------------------------------

test("1. accepts a valid exception document", () => {
    const result = validateExceptions(validDocument(), NOW);

    assert.equal(result.length, 1);
    assert.equal(result[0].id, "EX-001");
    assert.equal(result[0].expired, false);
});

test("2. rejects null as the document", () => {
    assert.throws(
        () => validateExceptions(null, NOW),
        /object with an "exceptions" array/,
    );
});

test("3. rejects a document without an exceptions array", () => {
    assert.throws(
        () => validateExceptions({}, NOW),
        /exceptions.*array/,
    );
});

test("4. rejects a non-array exceptions property", () => {
    assert.throws(
        () => validateExceptions({ exceptions: {} }, NOW),
        /exceptions.*array/,
    );
});

test("5. rejects a null exception entry", () => {
    assert.throws(
        () => validateExceptions(validDocument([null]), NOW),
        /must be an object/,
    );
});

test("6. rejects an array as an exception entry", () => {
    assert.throws(
        () => validateExceptions(validDocument([[]]), NOW),
        /must be an object/,
    );
});

test("7. rejects an exception with a missing required field", () => {
    const entry = validException();
    delete entry.owner;

    assert.throws(
        () => validateExceptions(validDocument([entry]), NOW),
        /"owner" is required/,
    );
});

test("8. rejects empty required fields", () => {
    assert.throws(
        () => validateExceptions(
            validDocument([validException({ reason: "   " })]),
            NOW,
        ),
        /"reason" is required/,
    );
});

test("9. rejects duplicate exception IDs", () => {
    const entries = [
        validException(),
        validException({ id: "EX-001", file: "src/other.js" }),
    ];

    assert.throws(
        () => validateExceptions(validDocument(entries), NOW),
        /duplicate id/,
    );
});

test("10. rejects an unsupported scanner tool", () => {
    assert.throws(
        () => validateExceptions(
            validDocument([validException({ tool: "unknown-tool" })]),
            NOW,
        ),
        /tool.*one of/,
    );
});

test("11. rejects a reason shorter than 15 characters", () => {
    assert.throws(
        () => validateExceptions(
            validDocument([validException({ reason: "too short" })]),
            NOW,
        ),
        /at least 15 characters/,
    );
});

test("12. rejects an invalid date format", () => {
    assert.throws(
        () => validateExceptions(
            validDocument([validException({ expires: "18-01-2027" })]),
            NOW,
        ),
        /real date/,
    );
});

test("13. rejects an impossible calendar date", () => {
    assert.throws(
        () => validateExceptions(
            validDocument([validException({ expires: "2027-02-30" })]),
            NOW,
        ),
        /real date/,
    );
});

test("14. rejects an expiry date more than 180 days away", () => {
    assert.throws(
        () => validateExceptions(
            validDocument([validException({ expires: "2027-07-01" })]),
            NOW,
        ),
        /more than 180 days/,
    );
});

test("15. marks an already expired exception as expired", () => {
    const result = validateExceptions(
        validDocument([validException({ expires: "2026-12-17" })]),
        NOW,
    );

    assert.equal(result[0].expired, true);
});

test("16. accepts an exact relative file path and normalizes backslashes", () => {
    const result = validateExceptions(
        validDocument([validException({ file: "src\\routes\\users.js" })]),
        NOW,
    );

    assert.equal(result[0].file, "src/routes/users.js");
});

test("17. rejects an absolute file path", () => {
    assert.throws(
        () => validateExceptions(
            validDocument([validException({ file: "/etc/passwd" })]),
            NOW,
        ),
        /exact safe repository-relative path/,
    );
});

test("18. rejects parent-directory traversal", () => {
    assert.throws(
        () => validateExceptions(
            validDocument([validException({ file: "src/../../secret.js" })]),
            NOW,
        ),
        /exact safe repository-relative path/,
    );
});

test("19. rejects wildcard paths", () => {
    assert.throws(
        () => validateExceptions(
            validDocument([validException({ file: "src/**/*.js" })]),
            NOW,
        ),
        /exact safe repository-relative path/,
    );
});

test("20. requires a package name for OSV exceptions", () => {
    assert.throws(
        () => validateExceptions(
            validDocument([
                validException({
                    tool: "osv-scanner",
                    rule: "GHSA-1234",
                }),
            ]),
            NOW,
        ),
        /package/,
    );
});

test("21. rejects a non-string package value", () => {
    assert.throws(
        () => validateExceptions(
            validDocument([validException({ package: 123 })]),
            NOW,
        ),
        /package.*string/,
    );
});

// -----------------------------------------------------------------------------
// applyExceptions matching
// -----------------------------------------------------------------------------

test("22. suppresses a finding matching tool, rule, and file", () => {
    const exceptions = validateExceptions(validDocument(), NOW);
    const result = applyExceptions([finding()], exceptions);

    assert.equal(result.active.length, 0);
    assert.equal(result.suppressed.length, 1);
});

test("23. keeps a finding active when its tool does not match", () => {
    const exceptions = validateExceptions(validDocument(), NOW);
    const result = applyExceptions(
        [finding({ tool: "gitleaks" })],
        exceptions,
    );

    assert.equal(result.active.length, 1);
    assert.equal(result.suppressed.length, 0);
});

test("24. keeps a finding active when its rule does not match", () => {
    const exceptions = validateExceptions(validDocument(), NOW);
    const result = applyExceptions(
        [finding({ ruleId: "different.rule" })],
        exceptions,
    );

    assert.equal(result.active.length, 1);
});

test("25. keeps a finding active when its file does not match", () => {
    const exceptions = validateExceptions(validDocument(), NOW);
    const result = applyExceptions(
        [finding({ file: "src/routes/admin.js" })],
        exceptions,
    );

    assert.equal(result.active.length, 1);
});

test("26. matches an OSV finding by package name", () => {
    const exception = validException({
        tool: "osv-scanner",
        rule: "GHSA-1234",
        package: "example-package",
    });

    const osvFinding = finding({
        tool: "osv-scanner",
        ruleId: "GHSA-1234",
        metadata: { packageName: "example-package" },
    });

    const result = applyExceptions(
        [osvFinding],
        validateExceptions(validDocument([exception]), NOW),
    );

    assert.equal(result.suppressed.length, 1);
});

test("27. does not suppress an OSV finding for a different package", () => {
    const exception = validException({
        tool: "osv-scanner",
        rule: "GHSA-1234",
        package: "example-package",
    });

    const osvFinding = finding({
        tool: "osv-scanner",
        ruleId: "GHSA-1234",
        metadata: { packageName: "another-package" },
    });

    const result = applyExceptions(
        [osvFinding],
        validateExceptions(validDocument([exception]), NOW),
    );

    assert.equal(result.active.length, 1);
    assert.equal(result.suppressed.length, 0);
});

test("28. matches a rule through an OSV alias", () => {
    const exception = validException({
        tool: "osv-scanner",
        rule: "CVE-2026-12345",
        package: "example-package",
    });

    const osvFinding = finding({
        tool: "osv-scanner",
        ruleId: "GHSA-1234",
        metadata: {
            packageName: "example-package",
            aliases: ["CVE-2026-12345"],
        },
    });

    const result = applyExceptions(
        [osvFinding],
        validateExceptions(validDocument([exception]), NOW),
    );

    assert.equal(result.suppressed.length, 1);
});

test("29. does not use an expired exception to suppress a finding", () => {
    const exception = validException({ expires: "2026-12-17" });
    const result = applyExceptions(
        [finding()],
        validateExceptions(validDocument([exception]), NOW),
    );

    assert.equal(result.active.length, 1);
    assert.equal(result.suppressed.length, 0);
    assert.deepEqual(result.expired, ["EX-001"]);
});

test("30. reports an unused exception", () => {
    const exceptions = validateExceptions(validDocument(), NOW);
    const result = applyExceptions(
        [finding({ file: "src/unrelated.js" })],
        exceptions,
    );

    assert.deepEqual(result.unused, ["EX-001"]);
});

// -----------------------------------------------------------------------------
// CLI integration
// -----------------------------------------------------------------------------

test("31. writes active and suppressed findings to separate files without modifying the original", async (t) => {
    const dir = await makeTempDir();
    t.after(() => rm(dir, { recursive: true, force: true }));

    const exceptionsPath = path.join(dir, "exceptions.json");
    const findingsPath = path.join(dir, "findings.json");
    const activePath = path.join(dir, "active-findings.json");
    const suppressedPath = path.join(dir, "suppressed.json");

    const findings = [
        finding(),
        finding({
            ruleId: "another.rule",
            file: "src/routes/other.js",
        }),
    ];

    await writeJson(exceptionsPath, validDocument());
    await writeJson(findingsPath, findings);

    const result = runCli([
        exceptionsPath,
        findingsPath,
        activePath,
        suppressedPath,
    ]);

    assert.equal(result.status, 0, result.stdout + result.stderr);

    // The original aggregation report must remain unchanged.
    assert.deepEqual(await readJson(findingsPath), findings);

    assert.equal((await readJson(activePath)).length, 1);
    assert.equal((await readJson(suppressedPath)).length, 1);
});

test("32. fails closed when the exceptions file is a symlink", async (t) => {
    const dir = await makeTempDir();
    t.after(() => rm(dir, { recursive: true, force: true }));

    const realDir = path.join(dir, "real");
    const consumerDir = path.join(dir, "consumer");

    await mkdir(realDir);
    await mkdir(consumerDir);

    const realFile = path.join(realDir, "exceptions.json");
    const linkedFile = path.join(consumerDir, "exceptions.json");

    const findingsPath = path.join(dir, "findings.json");
    const activePath = path.join(dir, "active-findings.json");
    const suppressedPath = path.join(dir, "suppressed.json");

    await writeJson(realFile, validDocument());
    await writeJson(findingsPath, [finding()]);
    await symlink(realFile, linkedFile);

    const result = runCli([
        linkedFile,
        findingsPath,
        activePath,
        suppressedPath,
    ]);

    assert.notEqual(result.status, 0);
    assert.match(result.stdout + result.stderr, /symlink|symbolic/i);
});