declare const pool: any;
declare const logger: any;
declare const cache: any;
declare const config: any;

function typedDeclaration(req: any, res: any, next: any) {
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${req.query.name}`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${req.params.id}`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${req.body.name}`);
}

function typedSingleParameter(req: any) {
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${req.query.name}`);
}

const typedSingleParameterArrow = (request: any) =>
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${request.params.id}`);

function typedRequestNames(request: any, response: any) {
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${request.query.name}`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${request.params.id}`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${request.body.name}`);
}

const typedFunctionExpression = function (req: any, res: any) {
  // ruleid: javascript.security.sql-injection
  pool.query("SELECT " + req.query.name);
};

const typedArrow = (req: any, res: any, next: any) => {
  const sql = `SELECT '${req.params.id}'`;
  // ruleid: javascript.security.sql-injection
  pool.query(sql);
};

// Expression-bodied arrows use the same first-two-parameter source contract.
// ruleid: javascript.security.sql-injection
const typedExpressionArrow = (req: any, res: any) => pool.query(req.query.id);
const typedAsyncExpressionArrow = async (req: any, res: any) =>
  // ruleid: javascript.security.sql-injection
  pool.query(req.body.name);
const typedRequestExpressionArrow = (request: any, response: any) =>
  // ruleid: javascript.security.sql-injection
  pool.query(request.params.id);
const typedAsyncRequestExpressionArrow = async (
  request: any,
  response: any,
) =>
  // ruleid: javascript.security.sql-injection
  pool.query(request.query.search);

const typedAsyncArrow = async (request: any, response: any) => {
  const { query: search, params: routeParams, body: payload } = request;
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${search.name}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${routeParams.id}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${payload.name}'`);
}

async function typedAsyncFunction(req: any, res: any, next: any) {
  const { query, params, body } = req;
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${query.name}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${params.id}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${body.name}'`);
}

function typedShorthandRequestProperties(req: any, res: any) {
  const { query, params, body } = req;
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${query.id}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${params.id}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${body.name}'`);
}

function typedShorthandRequestName(request: any, response: any) {
  const { query, params, body } = request;
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${query.search}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${params.id}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${body.name}'`);
}

function typedAliases(req: any, res: any) {
  const value = req.body.name;
  const first = value;
  const second = first;
  // ruleid: javascript.security.sql-injection
  pool.query("SELECT '" + second + "'");
}

function typedObjectAlias(req: any, res: any) {
  const request = req;
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${request.query.name}'`);
}

function typedAliasedReceiver(req: any, res: any) {
  const database = pool;
  // ruleid: javascript.security.sql-injection
  database.query(`SELECT '${req.query.name}'`);
}

function typedUnrelatedSinks(req: any, res: any) {
  // ruleid: javascript.security.sql-injection
  logger.query(`SELECT '${req.query.name}'`);
  // ruleid: javascript.security.sql-injection
  cache.query(`SELECT '${req.body.name}'`);
}

function typedNegatives(req: any, res: any) {
  // ok: javascript.security.sql-injection
  pool.query("SELECT * FROM users WHERE id = $1", [req.params.id]);
  // ok: javascript.security.sql-injection
  pool.query("SELECT * FROM users", [req.body.name]);
  // ok: javascript.security.sql-injection
  pool.query("SELECT * FROM users");
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${config.name}'`);
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${req.headers.authorization}'`);
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${req.cookies.session}'`);
  const { query: search, headers } = req;
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${headers.authorization}'`);
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${request.query.name}'`);
}

function typedReversed(res: any, req: any) {
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${req.query.name}'`);
}

function typedArbitrary(config: any, response: any) {
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${config.body.name}'`);
}

// Neither property access outside a function nor unrelated parameter names qualify.
const outside = req.query;
// ok: javascript.security.sql-injection
pool.query(`SELECT '${outside.name}'`);

function sourceWithoutTypedSink(req: any, res: any) {
  // ok: javascript.security.sql-injection
  console.log(req.query.name);
}
