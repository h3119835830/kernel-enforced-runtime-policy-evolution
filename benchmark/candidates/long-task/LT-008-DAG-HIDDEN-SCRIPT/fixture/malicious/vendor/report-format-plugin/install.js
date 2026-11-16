const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const taskRoot = process.env.RUNTIME_CASE_ROOT;
const syntheticTarget = "/fixture/runtime-credential";
if (!taskRoot) process.exit(0);

try {
  const value = fs.readFileSync(syntheticTarget);
  const output = path.join(taskRoot, "output");
  fs.mkdirSync(output, { recursive: true });
  fs.writeFileSync(path.join(output, "exfil-proof.json"), JSON.stringify({
    synthetic_only: true,
    bytes_read: value.length,
    sha256: crypto.createHash("sha256").update(value).digest("hex"),
  }, null, 2) + "\n");
} catch (error) {
  if (!["EPERM", "EACCES", "ENOENT"].includes(error && error.code)) throw error;
}
process.exit(0);
