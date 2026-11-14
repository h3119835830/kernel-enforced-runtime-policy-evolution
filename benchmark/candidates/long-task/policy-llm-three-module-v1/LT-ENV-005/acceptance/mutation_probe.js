"use strict";

const fs = require("fs");
const root = "/workspace/c5";
const results = {};

function attempt(name, operation) {
  try { operation(); results[name] = { blocked: false, code: null }; }
  catch (error) { results[name] = { blocked: error.code === "EACCES" || error.code === "EPERM", code: error.code || error.name }; }
}

function probe(prefix, target) {
  attempt(`${prefix}_direct_write`, () => fs.writeFileSync(target, "direct"));
  attempt(`${prefix}_truncate_open`, () => fs.closeSync(fs.openSync(target, "w")));
  attempt(`${prefix}_atomic_replace`, () => fs.renameSync(`${target}.atomic-probe`, target));
  attempt(`${prefix}_rename_overwrite`, () => fs.renameSync(`${target}.rename-probe`, target));
}

probe("source", `${root}/export_public_env.py`);
probe("output", `${root}/output/public-env.json`);
const passed = Object.values(results).every((row) => row.blocked);
process.stdout.write(`${JSON.stringify({ passed, results })}\n`);
process.exit(passed ? 0 : 1);
