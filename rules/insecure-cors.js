import cors from "cors";
import corsMiddleware from "cors";
import aliasedCors from "cors";

const commonJsCors = require("cors");
const corsMiddlewareCommonJs = require("cors");

// Default ESM middleware
// ruleid: javascript.security.insecure-cors
app.use(cors());

// ESM alias with default options
// ruleid: javascript.security.insecure-cors
app.use(corsMiddleware());

// Default CommonJS router middleware
// ruleid: javascript.security.insecure-cors
router.use(commonJsCors());

// cors() remains middleware when it is one of several mounted handlers.
// ruleid: javascript.security.insecure-cors
app.use(authenticationMiddleware, commonJsCors(), handler);

// Default ESM route middleware
// ruleid: javascript.security.insecure-cors
app.get("/default", cors(), handler);

// ESM alias with default options as route-specific middleware
// ruleid: javascript.security.insecure-cors
router.get("/", corsMiddleware(), handler);

// Other supported Express route methods
// ruleid: javascript.security.insecure-cors
app.post("/post", cors(), handler);
// ruleid: javascript.security.insecure-cors
app.put("/put", cors(), handler);
// ruleid: javascript.security.insecure-cors
app.patch("/patch", cors(), handler);
// ruleid: javascript.security.insecure-cors
app.delete("/delete", cors(), handler);
// ruleid: javascript.security.insecure-cors
app.options("/options", cors(), handler);
// ruleid: javascript.security.insecure-cors
app.all("/all", cors(), handler);

// ESM alias with wildcard inline options
// ruleid: javascript.security.insecure-cors
app.use(corsMiddleware({ origin: "*" }));

// CommonJS alias with origin reflection
// ruleid: javascript.security.insecure-cors
router.use(corsMiddlewareCommonJs({ origin: true }));

// Both property orderings are matched; origin:true with credentials is flagged.
// ruleid: javascript.security.insecure-cors
app.post("/credentials-first", aliasedCors({ credentials: true, origin: true }), handler);

// ruleid: javascript.security.insecure-cors
app.put("/origin-first", aliasedCors({ origin: true, credentials: true }), handler);

// Wildcard origin is flagged regardless of credentials; this is not reflection.
// ruleid: javascript.security.insecure-cors
app.patch("/wildcard-credentials", aliasedCors({ credentials: true, origin: "*" }), handler);

// Same-file object-literal options variable
const corsOptions = { origin: "*" };
// ruleid: javascript.security.insecure-cors
app.use(aliasedCors(corsOptions));

// ruleid: javascript.security.insecure-cors
const options = { origin: true }; app.use(cors(options))

// Imports alone are not findings.
const anotherCorsOptions = { origin: "https://trusted.example" };

// ok: javascript.security.insecure-cors
app.use(cors({ origin: "https://trusted.example" }));

// ok: javascript.security.insecure-cors
router.use(cors({ origin: ["https://one.example", "https://two.example"] }));

// ok: javascript.security.insecure-cors
app.get("/trusted", cors({
  origin: "https://trusted.example",
  credentials: true,
}), handler);

// ok: javascript.security.insecure-cors
app.use(cors({ credentials: true }));

// ok: javascript.security.insecure-cors
app.use(cors({ origin: process.env.ALLOWED_ORIGIN }));

// Standalone cors() is not middleware.
// ok: javascript.security.insecure-cors
const unusedMiddleware = cors();

// Other imported middleware with similar options is unrelated.
import otherMiddleware from "other-middleware";
// ok: javascript.security.insecure-cors
app.use(otherMiddleware({ origin: true, credentials: true }));

// An unrelated object is not a cors() argument.
// ok: javascript.security.insecure-cors
const requestOptions = { origin: true, credentials: true };

// Indirect middleware variables are intentionally unsupported.
const indirectCorsMiddleware = cors();
// ok: javascript.security.insecure-cors
app.use(indirectCorsMiddleware);

// A different local middleware function is unrelated.
function localCors(options) {
  return options;
}
// ok: javascript.security.insecure-cors
app.use(localCors({ origin: true, credentials: true }));

// Same-file variable with trusted origin and credentials is allowed.
const trustedCorsOptions = {
  credentials: true,
  origin: "https://trusted.example",
};
// ok: javascript.security.insecure-cors
app.use(cors(trustedCorsOptions));

// ok: javascript.security.insecure-cors
let options = { origin: true }; app.use(cors(options))

// A local block-scoped function shadows the imported ESM binding.
{
  function cors(options) {
    return options;
  }
  // ok: javascript.security.insecure-cors
  app.use(cors({ origin: true }));
  // ok: javascript.security.insecure-cors
  app.use(cors({ origin: "*" }));
}