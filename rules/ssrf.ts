const axios = require("axios");
const http = require("node:http");
const https = require("https");
const got = require("got");
const ky = require("ky");
const undici = require("undici");
const nodeFetch = require("node-fetch");
const { request: makeUndiciRequest } = require("undici");
const { get: makeHttpsGet } = require("https");
import { request as makeEsmRequest } from "undici";
import { request } from "node:http";
import { get as makeEsmHttpGet } from "node:http";
declare const trustedHosts: string[];

const client = axios.create();

function typedRequestSinks(req: any, res: any) {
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
  axios.put(req.params.url);
  // ruleid: javascript.express.ssrf
  axios.patch(req.query.url);
  // ruleid: javascript.express.ssrf
  axios.delete(req.query.url);
  // ruleid: javascript.express.ssrf
  axios.request({ url: req.query.url });
  // ruleid: javascript.express.ssrf
  axios({ url: req.body.url });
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

const typedAnonymousHandler = function (req: any, res: any) {
  // ruleid: javascript.express.ssrf
  fetch(req.query.url);
};

const typedExpressionHandler = (request: any, response: any) =>
  // ruleid: javascript.express.ssrf
  axios.get(request.params.url);

const typedAsyncExpressionHandler = async (r: any, res: any) =>
  // ruleid: javascript.express.ssrf
  fetch(r.body.url);

function typedAxiosInstanceRequest(req: any, res: any) {
  // ruleid: javascript.express.ssrf
  client.get(req.query.url);
}

function typedAliases(req: any, res: any) {
  const firstUrl = req.query.url;
  const secondUrl = firstUrl;
  // ruleid: javascript.express.ssrf
  fetch(secondUrl);

  let reassigned = "https://example.com/";
  reassigned = req.params.url;
  // ruleid: javascript.express.ssrf
  axios.get(reassigned);

  const reqAlias = req;
  // ruleid: javascript.express.ssrf
  fetch(reqAlias.body.url);
  const first = req;
  const second = first;
  // ruleid: javascript.express.ssrf
  fetch(second.query.url);

  // ok: javascript.express.ssrf
  fetch("https://example.com/" + req.query.path);
  // ok: javascript.express.ssrf
  fetch(`https://example.com/${req.params.path}`);
  // ruleid: javascript.express.ssrf
  fetch(new URL(req.body.url));
}

function typedDestructuring(request: any, response: any) {
  const { query, params, body } = request;
  // ruleid: javascript.express.ssrf
  fetch(query.url);
  // ruleid: javascript.express.ssrf
  axios.get(params.url);
  // ruleid: javascript.express.ssrf
  fetch(body.url);

  const { query: searchParams, params: routeParams, body: payload } = request;
  // ruleid: javascript.express.ssrf
  fetch(searchParams.target);
  // ruleid: javascript.express.ssrf
  http.get(routeParams.target);
  // ruleid: javascript.express.ssrf
  fetch(payload.target);
}

function typedShortRequestName(r: any, res: any) {
  // ruleid: javascript.express.ssrf
  fetch(r.query.url);
}

function typedSingleParameterRequest(req: any) {
  // ruleid: javascript.express.ssrf
  fetch(req.query.url);
}

const typedSingleParameterRequestArrow = (request: any) =>
  // ruleid: javascript.express.ssrf
  fetch(request.params.url);

function typedFixedOrigin(req: any, res: any) {
  // Fixed HTTPS origin + dynamic path.
  // ok: javascript.express.ssrf
  fetch("https://api.example.com/" + req.query.path);
  // Fixed HTTP origin.
  // ok: javascript.express.ssrf
  fetch("http://api.example.com/" + req.query.path);
  // Fixed-origin template literal.
  // ok: javascript.express.ssrf
  fetch(`https://api.example.com/v1/${req.query.path}`);
  // Fixed-origin concatenation.
  // ok: javascript.express.ssrf
  fetch("https://api.example.com/v1/" + req.params.path);
  // ruleid: javascript.express.ssrf
  fetch(req.query.origin + "/" + req.query.path);
  // ruleid: javascript.express.ssrf
  fetch("https://" + req.query.host + "/resource");
  // ruleid: javascript.express.ssrf
  fetch(`https://${req.query.host}.example.com/resource`);
}

function typedSanitizerLimits(req: any, res: any) {
  const destination = req.query.url;
  // URL parsing is not host validation.
  // ruleid: javascript.express.ssrf
  fetch(new URL(destination));
  if (destination.startsWith("https://")) {
    // ruleid: javascript.express.ssrf
    fetch(destination);
  }
  if (/^https:\/\//.test(destination)) {
    // ruleid: javascript.express.ssrf
    fetch(destination);
  }
  if (trustedHosts.includes(new URL(destination).hostname)) {
    // ruleid: javascript.express.ssrf
    fetch(destination);
  }
  if (trustedHosts.includes(new URL(destination).hostname)) {
    console.log("allowed");
  }
  // ruleid: javascript.express.ssrf
  fetch(destination);
  if (!trustedHosts.includes(new URL(destination).hostname)) return;
  // ruleid: javascript.express.ssrf
  fetch(destination);
  if (trustedHosts.includes(new URL(req.query.checked).hostname)) {
    // ruleid: javascript.express.ssrf
    fetch(req.query.sent);
  }
  if (req.body.allowedHosts.includes(new URL(destination).hostname)) {
    // ruleid: javascript.express.ssrf
    fetch(destination);
  }
  if (!trustedHosts.includes(new URL(destination).hostname)) {
    // ruleid: javascript.express.ssrf
    fetch(destination);
  }
}

function typedNoRequestAndHarmlessCalls(req: any, res: any, other: any) {
  const destination = req.query.url;
  // ok: javascript.express.ssrf
  const parsed = new URL(destination);
  // ok: javascript.express.ssrf
  trustedHosts.includes(parsed.hostname);

  // ok: javascript.express.ssrf
  fetch("https://api.example.com/resource");
  // ok: javascript.express.ssrf
  axios.get("http://127.0.0.1:8080/health");
  // ok: javascript.express.ssrf
  fetch("https://api.example.com/", { headers: req.query.headers });
  // ok: javascript.express.ssrf
  axios.post("https://api.example.com/", { payload: req.body.payload });
  // ok: javascript.express.ssrf
  http.request({ origin: req.query.origin, path: "/resource" });
  // ok: javascript.express.ssrf
  new URL(req.query.url);
  // ok: javascript.express.ssrf
  axios.create({ baseURL: req.query.url });
  // ok: javascript.express.ssrf
  axios.extend({ baseURL: req.query.url });
  // ok: javascript.express.ssrf
  console.log(req.query.url);
  // ok: javascript.express.ssrf
  fetch(other.query.url);
  // ok: javascript.express.ssrf
  fetch(other.body.url);
}

function typedHardcodedUndiciOrigins(req: any, res: any) {
  // ok: javascript.express.ssrf
  undici.request({ origin: "https://api.example.com", path: req.query.path });
  // ok: javascript.express.ssrf
  makeEsmRequest({ origin: "https://api.example.com", path: req.params.path });
}

function typedUnrelatedMethods(req: any, res: any) {
  const service = {
    get(value: string) {},
    post(value: string) {},
    request(value: string) {},
  };
  // ok: javascript.express.ssrf
  service.get(req.query.url);
  // ok: javascript.express.ssrf
  service.post(req.body.url);
  // ok: javascript.express.ssrf
  service.request(req.params.url);
}

function typedUnrelatedModule(req: any, res: any) {
  const { request: localRequest } = require("./unrelated-module");
  // ok: javascript.express.ssrf
  localRequest(req.query.url);
  // ok: javascript.express.ssrf
  makeUndiciRequest({ body: req.body.payload });
}

function typedSingleArgumentUtility(req: any) {
  // ruleid: javascript.express.ssrf
  fetch(req.query.url);
}
