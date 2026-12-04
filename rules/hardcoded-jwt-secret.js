import { sign } from "jsonwebtoken";
const jwt = require("jsonwebtoken");

// ruleid: javascript.jwt.hardcoded-secret
const commonJsSignedWithLiteral = jwt.sign(
  { role: "admin" },
  "commonjs-hardcoded-secret"
);

{
  const { sign } = require("jsonwebtoken");

  // ruleid: javascript.jwt.hardcoded-secret
  const commonJsDestructuredSign = sign(
    { role: "admin" },
    "commonjs-destructured-hardcoded-secret"
  );

  // ok: javascript.jwt.hardcoded-secret
  const commonJsDestructuredRuntimeSecret = sign(
    { role: "admin" },
    process.env.JWT_SECRET
  );
}

// ruleid: javascript.jwt.hardcoded-secret
const signedWithDoubleQuotedSecret = sign({ role: "admin" }, "s3cr3t-double-quoted");

// ruleid: javascript.jwt.hardcoded-secret
const signedWithSingleQuotedSecret = sign({ role: "admin" }, 's3cr3t-single-quoted');

// ruleid: javascript.jwt.hardcoded-secret
const signedWithTemplateLiteral = sign({ role: "admin" }, `s3cr3t-template-literal`);

// ruleid: javascript.jwt.hardcoded-secret
const signedWithOrFallback = sign(
  { role: "admin" },
  process.env.JWT_SECRET || "fallback-secret"
);

// ruleid: javascript.jwt.hardcoded-secret
const signedWithNullishFallback = sign(
  { role: "admin" },
  process.env.JWT_SECRET ?? "fallback-secret"
);

// ruleid: javascript.jwt.hardcoded-secret
const signedWithOptions = sign(
  { role: "admin" },
  "s3cr3t-with-options",
  { expiresIn: "1h" }
);

const jwtSecret = "configured-in-source";
// ok: javascript.jwt.hardcoded-secret
const signedWithLocalConstant = sign({ role: "admin" }, jwtSecret);

// ok: javascript.jwt.hardcoded-secret
const signedFromEnvironment = sign(
  { role: "admin" },
  process.env.JWT_SECRET
);

// ok: javascript.jwt.hardcoded-secret
const signedWithStaticEnvTemplate = sign(
  { role: "admin" },
  `${process.env.JWT_SECRET}`
);

// ok: javascript.jwt.hardcoded-secret
const signedWithMixedEnvTemplate = sign(
  { role: "admin" },
  `prefix-${process.env.JWT_SECRET}`
);

// ok: javascript.jwt.hardcoded-secret
function signWithRuntimeSecret(payload, secret) {
  return sign(payload, secret);
}

// ok: javascript.jwt.hardcoded-secret
const signedWithConfigSecret = sign(
  { role: "admin" },
  config.authentication.jwtSecret
);

// ok: javascript.jwt.hardcoded-secret
const signedWithOrFunctionFallback = sign(
  { role: "admin" },
  process.env.JWT_SECRET || getSecret()
);

// ok: javascript.jwt.hardcoded-secret
const signedWithNullishFunctionFallback = sign(
  { role: "admin" },
  process.env.JWT_SECRET ?? getSecret()
);
