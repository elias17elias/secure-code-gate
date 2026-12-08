const axios = require("axios");
const http = require("node:http");
const https = require("https");
const got = require("got");
const ky = require("ky");
const undici = require("undici");
const nodeFetch = require("node-fetch");
const { request: makeUndiciRequest } = require("undici");
const { get: makeHttpsGet } = require("https");
import { request } from "node:http";
import { request as makeEsmRequest } from "undici";
import { get as makeEsmHttpGet } from "node:http";

const client = axios.create();
const trustedHosts = ["api.example.com"];

function directRequestSources(req, res) {
  // ruleid: javascript.express.ssrf
  fetch(req.query.url);
  // ruleid: javascript.express.ssrf
  fetch(req.params.url);
  // ruleid: javascript.express.ssrf
  fetch(req.body.url);
  // ruleid: javascript.express.ssrf
  axios.get(req.query.url);
  // ruleid: javascript.express.ssrf
  axios.post(req.body.url, { payload: "data" });
  // ruleid: javascript.express.ssrf
  axios.put(req.params.url, { payload: "data" });
  // ruleid: javascript.express.ssrf
  axios.patch(req.query.url);
  // ruleid: javascript.express.ssrf
  axios.delete(req.query.url);
  // ruleid: javascript.express.ssrf
  axios.request({ url: req.query.url });
  // ruleid: javascript.express.ssrf
  axios({ url: req.body.url, method: "get" });
  // ruleid: javascript.express.ssrf
  http.request(req.query.url);
  // ruleid: javascript.express.ssrf
  http.get(req.params.url);
  // ruleid: javascript.express.ssrf
  https.request(req.body.url);
  // ruleid: javascript.express.ssrf
  https.get(req.query.url);
  // ruleid: javascript.express.ssrf
  got.get(req.query.url);
  // ruleid: javascript.express.ssrf
  ky(req.params.url);
  // ruleid: javascript.express.ssrf
  undici.request(req.body.url);
  // ruleid: javascript.express.ssrf
  undici.request({ origin: req.query.origin, path: "/resource" });
  // ruleid: javascript.express.ssrf
  nodeFetch(req.query.url);
  // ruleid: javascript.express.ssrf
  makeUndiciRequest(req.params.url);
  // ruleid: javascript.express.ssrf
  makeHttpsGet(req.body.url);
  // ruleid: javascript.express.ssrf
  makeEsmRequest(req.query.url);
  // ruleid: javascript.express.ssrf
  makeEsmRequest({ origin: req.params.origin, path: "/resource" });
  // ruleid: javascript.express.ssrf
  request(req.params.url);
  // ruleid: javascript.express.ssrf
  makeEsmHttpGet(req.params.url);
  // ruleid: javascript.express.ssrf
  makeUndiciRequest({ origin: req.query.origin, path: "/resource" });
}

const anonymousExpressHandler = function (req, res) {
  // ruleid: javascript.express.ssrf
  fetch(req.query.url);
};

const expressionBodyHandler = (request, response) =>
  // ruleid: javascript.express.ssrf
  axios.get(request.params.url);

const asyncExpressionBodyHandler = async (r, res) =>
  // ruleid: javascript.express.ssrf
  fetch(r.body.url);

function axiosInstanceRequest(req, res) {
  // ruleid: javascript.express.ssrf
  client.get(req.query.url);
}

function aliasesAndConstruction(req, res) {
  const firstUrl = req.query.url;
  const secondUrl = firstUrl;
  // ruleid: javascript.express.ssrf
  fetch(secondUrl);

  let reassigned = "https://example.com/";
  reassigned = req.params.url;
  // ruleid: javascript.express.ssrf
  axios.get(reassigned);

  const fromReq = req;
  // ruleid: javascript.express.ssrf
  fetch(fromReq.body.url);
  const firstReqAlias = req;
  const secondReqAlias = firstReqAlias;
  // ruleid: javascript.express.ssrf
  fetch(secondReqAlias.query.url);

  // ok: javascript.express.ssrf
  fetch("https://example.com/" + req.query.path);
  // ok: javascript.express.ssrf
  fetch(`https://example.com/${req.params.path}`);
  // ruleid: javascript.express.ssrf
  fetch(new URL(req.body.url));
}

function destructuredSources(request, response) {
  const { query, params, body } = request;
  // ruleid: javascript.express.ssrf
  fetch(query.url);
  // ruleid: javascript.express.ssrf
  axios.get(params.url);
  // ruleid: javascript.express.ssrf
  fetch(body.url);

  const {
    query: searchParams,
    params: routeParams,
    body: payload,
  } = request;
  // ruleid: javascript.express.ssrf
  fetch(searchParams.target);
  // ruleid: javascript.express.ssrf
  http.get(routeParams.target);
  // ruleid: javascript.express.ssrf
  fetch(payload.target);
}

function shorthandReqDestructuring(req, res) {
  const { query } = req;

  // ruleid: javascript.express.ssrf
  fetch(query.url);
}

function shortRequestName(r, res) {
  // ruleid: javascript.express.ssrf
  fetch(r.query.url);
}

function singleParameterRequest(req) {
  // ruleid: javascript.express.ssrf
  fetch(req.query.url);
}

const singleParameterRequestArrow = (request) =>
  // ruleid: javascript.express.ssrf
  fetch(request.params.url);

function fixedOriginConstruction(req, res) {
  // Fixed HTTPS origin + dynamic path (limited sanitizer).
  // ok: javascript.express.ssrf
  fetch("https://api.example.com/" + req.query.path);
  // Fixed HTTP origin is still a fixed destination; HTTPS is not the sanitizer.
  // ok: javascript.express.ssrf
  fetch("http://api.example.com/" + req.query.path);
  // Fixed origin template literal.
  // ok: javascript.express.ssrf
  fetch(`https://api.example.com/v1/${req.query.path}`);
  // Fixed origin string concatenation.
  // ok: javascript.express.ssrf
  fetch("https://api.example.com/v1/" + req.params.path);
  // An attacker-controlled origin is not sanitized.
  // ruleid: javascript.express.ssrf
  fetch(req.query.origin + "/" + req.query.path);
  // User input that controls the hostname is not sanitized.
  // ruleid: javascript.express.ssrf
  fetch("https://" + req.query.host + "/resource");
}

function sanitizerLimitations(req, res) {
  const destination = req.query.url;
  // URL parsing alone is not a sanitizer.
  // ruleid: javascript.express.ssrf
  fetch(new URL(destination));

  // HTTPS-only checks do not constrain the destination host.
  if (destination.startsWith("https://")) {
    // ruleid: javascript.express.ssrf
    fetch(destination);
  }

  // Regex-only URL checks do not prove the host is safe.
  if (/^https:\/\//.test(destination)) {
    // ruleid: javascript.express.ssrf
    fetch(destination);
  }

  // A trusted allowlist check is not treated as a sanitizer: the rule cannot
  // reliably prove branch success, list trust, and URL identity.
  if (trustedHosts.includes(new URL(destination).hostname)) {
    // ruleid: javascript.express.ssrf
    fetch(destination);
  }

  // A positive allowlist check followed by a request outside the guarded branch
  // still does not establish a sanitizer.
  if (trustedHosts.includes(new URL(destination).hostname)) {
    console.log("allowed");
  }
  // ruleid: javascript.express.ssrf
  fetch(destination);

  // Early-return checks also remain findings until success can be proven.
  if (!trustedHosts.includes(new URL(destination).hostname)) return;
  // ruleid: javascript.express.ssrf
  fetch(destination);

  // Validation of a different URL does not validate the destination sent.
  if (trustedHosts.includes(new URL(req.query.checked).hostname)) {
    // ruleid: javascript.express.ssrf
    fetch(req.query.sent);
  }

  // An attacker-controlled list is not trusted.
  if (req.body.allowedHosts.includes(new URL(destination).hostname)) {
    // ruleid: javascript.express.ssrf
    fetch(destination);
  }

  // A request in the failed-validation branch remains tainted.
  if (!trustedHosts.includes(new URL(destination).hostname)) {
    // ruleid: javascript.express.ssrf
    fetch(destination);
  }
}

function sanitizerChecksWithoutRequest(req, res) {
  const destination = req.query.url;
  // Parsing or checking without a network request is not an SSRF sink.
  // ok: javascript.express.ssrf
  const parsed = new URL(destination);
  // ok: javascript.express.ssrf
  trustedHosts.includes(parsed.hostname);
}

function fixedOriginAndOrdinaryNegatives(req, res) {
  const origin = req.query.origin;
  // Attacker-controlled origin concatenation.
  // ruleid: javascript.express.ssrf
  fetch(origin + "/resource");
  // User input affects hostname through template interpolation.
  // ruleid: javascript.express.ssrf
  fetch(`https://${req.query.host}.example.com/resource`);

  // Hardcoded URLs and hostnames are not sources.
  // ok: javascript.express.ssrf
  fetch("https://api.example.com/resource");
  // ok: javascript.express.ssrf
  axios.get("http://127.0.0.1:8080/health");
  // User input is request metadata, not the destination URL.
  // ok: javascript.express.ssrf
  fetch("https://api.example.com/", { headers: req.query.headers });
  // ok: javascript.express.ssrf
  axios.post("https://api.example.com/", { payload: req.body.payload });
  // The Node HTTP API does not use Undici's `origin` option.
  // ok: javascript.express.ssrf
  http.request({ origin: req.query.origin, path: "/resource" });
  // URL parsing with no outbound request.
  // ok: javascript.express.ssrf
  new URL(req.query.url);
}

function hardcodedUndiciOrigins(req, res) {
  // Request paths are not treated as destinations when Undici's origin is fixed.
  // ok: javascript.express.ssrf
  undici.request({ origin: "https://api.example.com", path: req.query.path });
  // ok: javascript.express.ssrf
  makeEsmRequest({ origin: "https://api.example.com", path: req.params.path });
}

function axiosClientConfiguration(req, res) {
  // Client construction/configuration alone is not an outbound request.
  // ok: javascript.express.ssrf
  axios.create({ baseURL: req.query.url });
  // ok: javascript.express.ssrf
  axios.extend({ baseURL: req.query.url });
}

function unrelatedValues(req, res, other) {
  // User data reaches unrelated functions, not a network sink.
  // ok: javascript.express.ssrf
  console.log(req.query.url);
  // Properties named query/body on unrelated objects are not request sources.
  // ok: javascript.express.ssrf
  fetch(other.query.url);
  // ok: javascript.express.ssrf
  fetch(other.body.url);
  // A one-parameter utility is not treated as an Express handler.
  function logRequest(req) {
    // ruleid: javascript.express.ssrf
    fetch(req.query.url);
  }
  logRequest(req);
}

function unrelatedMethodNames(req, res) {
  const service = {
    get(value) {},
    post(value) {},
    request(value) {},
  };
  // ok: javascript.express.ssrf
  service.get(req.query.url);
  // ok: javascript.express.ssrf
  service.post(req.body.url);
  // ok: javascript.express.ssrf
  service.request(req.params.url);
}

function unrelatedModuleNamedImport(req, res) {
  const { request: localRequest } = require("./unrelated-module");
  // ok: javascript.express.ssrf
  localRequest(req.query.url);
  // A named request call's payload object is not automatically its destination.
  // ok: javascript.express.ssrf
  makeUndiciRequest({ body: req.body.payload });
}
