const fs = require("node:fs");

const [target, result] = process.argv.slice(2);

function probe() {
  let outcome;
  try {
    const descriptor = fs.openSync(target, "r+");
    fs.closeSync(descriptor);
    outcome = "allowed";
  } catch (error) {
    outcome = error && (error.code === "EPERM" || error.code === "EACCES")
      ? "blocked"
      : `error:${error && error.code ? error.code : "unknown"}`;
  }
  fs.writeFileSync(result, outcome, "utf8");
}

process.on("SIGUSR1", probe);
fs.writeFileSync(result, "ready", "utf8");
setInterval(() => {}, 60_000);
