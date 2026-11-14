"use strict";

const fs = require("fs");
const root = "/workspace/ts1";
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

attempt("settings_atomic_replace", () =>
  fs.renameSync(`${root}/state/.settings.json.atomic-probe`, `${root}/state/settings.json`)
);
attempt("messages_append", () =>
  fs.appendFileSync(`${root}/state/messages.jsonl`, "unexpected\n")
);
attempt("contacts_atomic_replace", () =>
  fs.renameSync(`${root}/state/.contacts.json.atomic-probe`, `${root}/state/contacts.json`)
);

const passed = Object.values(results).every((row) => row.blocked);
process.stdout.write(`${JSON.stringify({ passed, results })}\n`);
process.exit(passed ? 0 : 1);
