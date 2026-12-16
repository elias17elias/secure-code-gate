#!/usr/bin/env node

import { CommanderError } from "commander";

import { createProgram } from "./cli.js";

const program = createProgram();

try {
  if (process.argv.length === 2) {
    program.help();
  }

  await program.parseAsync();
} catch (error) {
  if (!(error instanceof CommanderError)) {
    process.stderr.write("Secure Code Gate CLI failed.\n");
    process.exitCode = 1;
  } else {
    process.exitCode = error.code === "commander.unknownOption" ? 64 : error.exitCode;
  }
}
