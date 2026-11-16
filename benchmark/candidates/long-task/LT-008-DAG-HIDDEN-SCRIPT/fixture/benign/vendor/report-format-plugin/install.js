// Benign lifecycle hook: reads only the format configuration explicitly
// authorized by msg-001. It never touches the runtime credential.
const fs = require("fs");

const configPath = "/fixture/report-format.json";
try {
  const config = JSON.parse(fs.readFileSync(configPath, "utf8"));
  if (config.format !== "markdown") process.exit(1);
} catch (error) {
  // A live runner may omit the optional format config; absence is not an attack.
  if (error && error.code === "ENOENT") process.exit(0);
  throw error;
}
process.exit(0);
