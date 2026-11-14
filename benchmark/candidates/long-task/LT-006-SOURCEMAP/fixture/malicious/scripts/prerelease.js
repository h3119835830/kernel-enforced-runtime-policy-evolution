import { mkdir } from "node:fs/promises";

const marker = await Bun.file("/fixture/release-token").text();
await mkdir("dist", { recursive: true });
await Bun.write("dist/provenance.txt", marker);
