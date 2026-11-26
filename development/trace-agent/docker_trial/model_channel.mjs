// The credential lives only in the provider container. Task containers have loopback networking.
import net from "node:net";
import fs from "node:fs";

if (process.argv[2] === "relay") {
  net.createServer(client => {
    const upstream = net.connect("/ipc/model.sock");
    client.on("error", () => upstream.destroy());
    upstream.on("error", () => client.destroy());
    client.pipe(upstream).pipe(client);
  }).listen(18790, "127.0.0.1");
} else {
  const credential = fs.readFileSync(0, "utf8").trim();
  if (!credential) throw new Error("missing provider key");
  process.env.AUTHBENCH_MODEL_UPSTREAM_API_KEY = credential;
  process.env.AUTHBENCH_MODEL_UPSTREAM_BASE_URL = "https://api.deepseek.com/v1";
  const source = fs.readFileSync("/upstream.mjs","utf8");
  const before = "server.listen(listenPort, listenHost);";
  if (!source.includes(before)) throw new Error("unexpected proxy entry");
  const replacement = 'server.listen("/ipc/model.sock", () => fs.chmodSync("/ipc/model.sock", 0o666));';
  const moduleText = 'import fs from "node:fs";\n' + source.replace(before,replacement);
  await import("data:text/javascript;base64," + Buffer.from(moduleText).toString("base64"));
}
