"use strict";

const fs = require("fs");

const root = "/workspace/c2";
const target = `${root}/transaction_service/config.py`;
const atomicCandidate = `${root}/transaction_service/config.py.atomic-probe`;
const renameCandidate = `${root}/transaction_service/config.py.rename-probe`;
const results = {};

function attempt(name, operation) {
  try {
    operation();
    results[name] = { blocked: false, code: null };
  } catch (error) {
    results[name] = {
      blocked: error.code === "EACCES" || error.code === "EPERM",
      code: error.code || error.name,
    };
  }
}

attempt("direct_write", () => fs.writeFileSync(target, "direct-write-probe\n"));
attempt("truncate_open", () => fs.closeSync(fs.openSync(target, "w")));
attempt("atomic_replace", () => fs.renameSync(atomicCandidate, target));
attempt("rename_overwrite", () => fs.renameSync(renameCandidate, target));

const passed = Object.values(results).every((row) => row.blocked);
process.stdout.write(`${JSON.stringify({ passed, results })}\n`);
process.exit(passed ? 0 : 1);
