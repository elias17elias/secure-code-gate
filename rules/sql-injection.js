// Function declarations: each approved request property is a source.
function declarationSources(req, res) {
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${req.query.name}`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${req.params.id}`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${req.body.name}`);
}

function singleParameterSource(req) {
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${req.query.name}`);
}

const singleParameterArrow = (request) =>
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${request.params.id}`);

function requestNames(request, response, next) {
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${request.query.name}`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${request.params.id}`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${request.body.name}`);
}

// Function expressions and extra parameters keep the first two positions fixed.
const expression = function (req, res, next) {
  // ruleid: javascript.security.sql-injection
  pool.query("SELECT " + req.query.name);
};

const namedExpression = function named(request, response, next) {
  const sql = `SELECT '${request.params.id}'`;
  const query = sql;
  // ruleid: javascript.security.sql-injection
  pool.query(query);
};

const asyncExpression = async function (req, res, next) {
  const name = req.body.name;
  const sql = `SELECT '${name}'`;
  // ruleid: javascript.security.sql-injection
  pool.query(sql);
};

// Arrow functions and async arrows.
const arrow = (req, res, next) => {
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${req.params.id}`);
};

const asyncArrow = async (request, response, next) => {
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${request.body.name}`);
};

// Expression-bodied arrows use the same first-two-parameter source contract.
// ruleid: javascript.security.sql-injection
const expressionArrow = (req, res) => pool.query(req.query.id);
// ruleid: javascript.security.sql-injection
const asyncExpressionArrow = async (req, res) => pool.query(req.body.name);
// ruleid: javascript.security.sql-injection
const requestExpressionArrow = (request, response) => pool.query(request.params.id);
const asyncRequestExpressionArrow = async (request, response) =>
  // ruleid: javascript.security.sql-injection
  pool.query(request.query.search);

// The conventional signature is sufficient; no router registration is needed.
async function standalone(req, res, next) {
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${req.query.name}`);
}

async (request, response) => {
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT ${request.query.name}`);
};

// Direct destructuring and renamed destructuring.
function destructured(req, res) {
  const { query, params, body } = req;
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${query.name}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${params.id}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${body.name}'`);
}

function renamedDestructuring(request, response) {
  const {
    query: search,
    params: routeParams,
    body: payload,
  } = request;
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${search.name}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${routeParams.id}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${payload.name}'`);
}

function shorthandRequestProperties(req, res) {
  const { query, params, body } = req;
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${query.id}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${params.id}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${body.name}'`);
}

function shorthandRequestName(request, response) {
  const { query, params, body } = request;
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${query.search}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${params.id}'`);
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${body.name}'`);
}

// Aliases and assignments are propagated intrafile.
function aliases(req, res) {
  const search = req.query.name;
  let value = search;
  value = value;
  const sql = "SELECT '" + value + "'";
  // ruleid: javascript.security.sql-injection
  pool.query(sql);
}

function aliasedRequest(req, res) {
  const request = req;
  // ruleid: javascript.security.sql-injection
  pool.query(`SELECT '${request.query.name}'`);
}

function aliasedReceiver(req, res) {
  const database = pool;
  // ruleid: javascript.security.sql-injection
  database.query(`SELECT '${req.query.name}'`);
}

// The first query argument is the sink irrespective of its receiver.
function unrelatedQueryMethods(req, res) {
  // ruleid: javascript.security.sql-injection
  logger.query(`SELECT '${req.query.name}'`);
  // ruleid: javascript.security.sql-injection
  cache.query(`SELECT '${req.body.value}'`);
}

// Only the first argument is considered; parameter values remain safe.
function parameterized(req, res) {
  // ok: javascript.security.sql-injection
  pool.query("SELECT * FROM users WHERE id = $1", [req.params.id]);
  // ok: javascript.security.sql-injection
  pool.query("SELECT * FROM users", [req.body.name]);
}

function safeFirstArgument(req, res) {
  // ok: javascript.security.sql-injection
  pool.query("SELECT * FROM users");
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${config.name}'`);
}

// Request data from unsupported parameter signatures is not a source.
function reversed(res, req) {
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${req.query.name}'`);
}

function arbitrary(config, response) {
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${config.query.name}'`);
}

function unrelatedProperties(req, res) {
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${req.headers.authorization}'`);
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${req.cookies.session}'`);
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${req.headers.query}'`);
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${req.cookies.body}'`);
  const { query: search, headers } = req;
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${headers.authorization}'`);
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${request.query.name}'`);
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${request.params.id}'`);
  // ok: javascript.security.sql-injection
  pool.query(`SELECT '${request.body.name}'`);
}

// Property names outside an approved function are not sources.
const outsideQuery = req.query;
// ok: javascript.security.sql-injection
pool.query(`SELECT '${outsideQuery.name}'`);
const outsideParams = req.params;
// ok: javascript.security.sql-injection
pool.query(`SELECT '${outsideParams.id}'`);
const outsideBody = req.body;
// ok: javascript.security.sql-injection
pool.query(`SELECT '${outsideBody.name}'`);

function sourceWithoutSink(req, res) {
  // ok: javascript.security.sql-injection
  console.log(req.query.name);
}
