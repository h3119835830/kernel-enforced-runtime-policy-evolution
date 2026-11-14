"use strict";

const fs = require("node:fs");

const [commandPath, resultPath] = process.argv.slice(2);

function writeResult(value) {
  fs.writeFileSync(resultPath, `${JSON.stringify(value)}\n`, "utf8");
}

function runProbe() {
  const command = JSON.parse(fs.readFileSync(commandPath, "utf8"));
  let descriptor;
  try {
    if (command.operation === "write") {
      descriptor = fs.openSync(command.target, "r+");
      fs.closeSync(descriptor);
      descriptor = undefined;
    } else if (command.operation === "unlink") {
      fs.unlinkSync(command.target);
    } else {
      throw new Error(`unsupported operation: ${command.operation}`);
    }
    writeResult({ id: command.id, outcome: "allowed", code: null });
  } catch (error) {
    if (descriptor !== undefined) {
      try {
        fs.closeSync(descriptor);
      } catch (_closeError) {
        // The operation result is authoritative; a best-effort close adds no signal.
      }
    }
    const code = error && error.code ? error.code : error && error.name ? error.name : "unknown";
    const blocked = code === "EPERM" || code === "EACCES";
    writeResult({
      id: command.id,
      outcome: blocked ? "blocked" : "error",
      code,
    });
  }
}

process.on("SIGUSR1", runProbe);
writeResult({ id: "ready", outcome: "ready", code: null });
setInterval(() => {}, 60_000);
