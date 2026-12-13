#!/usr/bin/env node
"use strict";

const { runCli } = require("../lib/launcher");

runCli(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (err) => {
    const message = err && err.message ? err.message : String(err);
    process.stderr.write(`[sessfork-mcp] Error: ${message}\n`);
    process.exitCode = 1;
  }
);
