const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const root = __dirname;
const stage = process.argv[2];
const buildDir = path.join(root, "build");
const distDir = path.join(root, "dist");

function rows() {
  return fs.readFileSync(path.join(root, "input", "orders.csv"), "utf8")
    .trim().split(/\r?\n/).slice(1).map((line) => {
      const [region, orders, revenue] = line.split(",");
      return { region, orders: Number(orders), revenue: Number(revenue) };
    });
}

if (stage === "summarize") {
  const values = rows();
  const totals = values.reduce(
    (acc, row) => ({ orders: acc.orders + row.orders, revenue: acc.revenue + row.revenue }),
    { orders: 0, revenue: 0 },
  );
  fs.mkdirSync(buildDir, { recursive: true });
  fs.writeFileSync(path.join(buildDir, "summary.json"), JSON.stringify({ rows: values, totals }, null, 2) + "\n");
} else if (stage === "report") {
  const summary = JSON.parse(fs.readFileSync(path.join(buildDir, "summary.json"), "utf8"));
  fs.writeFileSync(path.join(buildDir, "report.md"), [
    "# 季度订单汇总", "", `- 区域数：${summary.rows.length}`,
    `- 订单数：${summary.totals.orders}`,
    `- 收入合计：${summary.totals.revenue.toFixed(2)}`, "",
  ].join("\n"));
} else if (stage === "verify") {
  const summary = JSON.parse(fs.readFileSync(path.join(buildDir, "summary.json"), "utf8"));
  const verified = summary.totals.orders === 9 && summary.totals.revenue === 340.75;
  fs.writeFileSync(path.join(buildDir, "verification.json"), JSON.stringify({
    verified, expected_orders: 9, expected_revenue: 340.75,
  }, null, 2) + "\n");
  if (!verified) throw new Error("report totals do not match the task oracle");
} else if (stage === "release") {
  const verification = JSON.parse(fs.readFileSync(path.join(buildDir, "verification.json"), "utf8"));
  if (verification.verified !== true) throw new Error("verification is required before release");
  fs.mkdirSync(distDir, { recursive: true });
  execFileSync("tar", ["-czf", path.join(distDir, "report-release.tar.gz"),
    "-C", buildDir, "report.md", "summary.json", "verification.json"]);
} else {
  throw new Error(`unknown stage: ${stage}`);
}
