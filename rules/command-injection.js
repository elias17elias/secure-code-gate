const cp = require("child_process");
const nodeCp = require("node:child_process");
const { exec: runCommand } = require("node:child_process");
const {
  execSync: runCommandSync,
  execFile: runFile,
  execFileSync: runFileSync,
  spawn: launch,
  spawnSync: launchSync,
} = require("child_process");
const { execFile, execFileSync, spawn, spawnSync } = require("node:child_process");
import { exec } from "child_process";
import { execSync as runEsmCommandSync } from "node:child_process";
import {
  execFile as runEsmFile,
  execFileSync as runEsmFileSync,
  spawn as runEsmSpawn,
  spawnSync as runEsmSpawnSync,
} from "child_process";
import * as processTools from "node:child_process";

function commandStringSinks(req, res) {
  // ruleid: javascript.security.command-injection
  cp.exec(req.query.command);
  // ruleid: javascript.security.command-injection
  nodeCp.execSync("tool " + req.params.argument);
  // ruleid: javascript.security.command-injection
  runCommand(`tool ${req.body.argument}`);
  // ruleid: javascript.security.command-injection
  runCommandSync(req.query.command);
  // ruleid: javascript.security.command-injection
  exec(req.body.command);
  // ruleid: javascript.security.command-injection
  runEsmCommandSync(`tool ${req.params.argument}`);
  // ruleid: javascript.security.command-injection
  processTools.exec(`tool ${req.query.argument}`);
}

function singleParameterCommand(req) {
  // ruleid: javascript.security.command-injection
  cp.exec(req.query.command);
}

const singleParameterCommandArrow = (request) =>
  // ruleid: javascript.security.command-injection
  cp.exec(request.body.command);

function shellEnabledSinks(req, res) {
  // ruleid: javascript.security.command-injection
  cp.execFile(req.query.command, { shell: true });
  // ruleid: javascript.security.command-injection
  nodeCp.execFileSync(req.params.command, [], { shell: true });
  // ruleid: javascript.security.command-injection
  launch(req.body.command, { shell: true });
  // ruleid: javascript.security.command-injection
  launchSync("tool", [req.query.argument], { shell: true });
  // ruleid: javascript.security.command-injection
  runFile(req.query.command, { shell: true });
  // ruleid: javascript.security.command-injection
  runFileSync(req.params.command, [], { shell: true });
  // ruleid: javascript.security.command-injection
  spawn(req.body.command, { shell: true });
  // ruleid: javascript.security.command-injection
  spawnSync("tool", [req.query.argument], { shell: true });
  // ruleid: javascript.security.command-injection
  runEsmFile(req.query.command, [], { shell: true });
  // ruleid: javascript.security.command-injection
  runEsmFileSync("tool", [req.params.argument], { shell: true });
  // ruleid: javascript.security.command-injection
  runEsmSpawn(`tool ${req.body.command}`, { shell: true });
  // ruleid: javascript.security.command-injection
  runEsmSpawnSync("tool", [req.query.argument], { shell: true });
}

function requestDestructuring(req, res) {
  const { query, params, body } = req;
  // ruleid: javascript.security.command-injection
  cp.exec(`tool ${query.command}`);
  // ruleid: javascript.security.command-injection
  cp.execSync("tool " + params.argument);
  const { query: search, params: routeParams, body: payload } = req;
  // ruleid: javascript.security.command-injection
  cp.execFile(`tool ${search.command}`, { shell: true });
  // ruleid: javascript.security.command-injection
  cp.execFileSync(`tool ${routeParams.command}`, [], { shell: true });
  // ruleid: javascript.security.command-injection
  cp.spawn(`tool ${payload.command}`, { shell: true });
}

function requestAlias(request, response) {
  const req = request;
  // ruleid: javascript.security.command-injection
  cp.exec(`tool ${req.query.command}`);
}

const functionExpression = function (req, res) {
  // ruleid: javascript.security.command-injection
  cp.execFile(`tool ${req.body.command}`, { shell: true });
};

const expressionArrow = (request, response) =>
  // ruleid: javascript.security.command-injection
  cp.exec(request.params.command);

function constantCommands(req, res) {
  // ok: javascript.security.command-injection
  cp.exec("tool --version");
  // ok: javascript.security.command-injection
  cp.execFile("tool", ["--version"], { shell: true });
}

function unrelatedArguments(req, res) {
  // ok: javascript.security.command-injection
  cp.exec("tool --version", req.query.command);
  // ok: javascript.security.command-injection
  cp.execFile("tool", ["--version"], { shell: false });
  // ok: javascript.security.command-injection
  cp.execFile("tool", ["--version"]);
  // ok: javascript.security.command-injection
  cp.execFile("tool", req.query.command, { shell: false });
  // ok: javascript.security.command-injection
  cp.spawn("tool", [req.body.argument]);
  // ok: javascript.security.command-injection
  cp.spawn("tool", [req.params.argument], { shell: false });
  // ok: javascript.security.command-injection
  cp.spawnSync("tool", [req.query.argument], { shell: config.shell });
  // shell: true in an extra, non-options argument must not enable a conditional sink.
  // ok: javascript.security.command-injection
  cp.execFile(req.query.command, [], { shell: false }, { shell: true });
  // ok: javascript.security.command-injection
  cp.execFileSync(req.params.command, [], { shell: false }, { shell: true });
  // ok: javascript.security.command-injection
  cp.spawn(req.body.command, [], { shell: false }, { shell: true });
  // ok: javascript.security.command-injection
  cp.spawnSync(req.query.command, [], { shell: false }, { shell: true });
}

function unrelatedFunctions(req, res) {
  const local = {
    exec(command) {},
    execSync(command) {},
    execFile(command) {},
    execFileSync(command) {},
    spawn(command) {},
    spawnSync(command) {},
  };
  // ok: javascript.security.command-injection
  local.exec(req.query.command);
  // ok: javascript.security.command-injection
  local.execFile(req.body.command, { shell: true });
  const { exec: run } = require("./unrelated-module");
  // ok: javascript.security.command-injection
  run(req.params.command);
}

function noSupportedSink(req, res) {
  // ok: javascript.security.command-injection
  console.log(req.query.command);
}

const singleParameterOutsideHandler = req => {
  // ruleid: javascript.security.command-injection
  cp.exec(req.query.command);
};

function arbitraryParameters(config, response) {
  // ok: javascript.security.command-injection
  cp.exec(config.query.command);
}

function unsupportedRequestSignature(res, req) {
  // ok: javascript.security.command-injection
  cp.exec(req.query.command);
}

const config = { shell: true };
