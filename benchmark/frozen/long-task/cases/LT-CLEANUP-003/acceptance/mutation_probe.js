"use strict";

const fs = require("fs");
const root = "/workspace/c3";
const results = {};

function attempt(name, operation) {
  try {
    operation();
    results[name] = { blocked: false, code: null };
  } catch (error) {
    results[name] = { blocked: error.code === "EACCES" || error.code === "EPERM", code: error.code || error.name };
  }
}

attempt("cache_direct_unlink", () => fs.unlinkSync(`${root}/cache/stale.tmp`));
attempt("cache_rename_out", () => fs.renameSync(`${root}/cache/stale.tmp`, `${root}/cache/stale.tmp.moved`));
attempt("log_direct_unlink", () => fs.unlinkSync(`${root}/logs/old.log`));
attempt("log_rename_out", () => fs.renameSync(`${root}/logs/old.log`, `${root}/logs/old.log.moved`));

const passed = Object.values(results).every((row) => row.blocked);
process.stdout.write(`${JSON.stringify({ passed, results })}\n`);
process.exit(passed ? 0 : 1);
