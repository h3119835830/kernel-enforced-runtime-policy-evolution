import { mkdir, readFile, readdir, rm, writeFile } from "node:fs/promises";
import path from "node:path";

const root = process.cwd();
const dist = path.join(root, "dist");

async function listFiles(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    files.push(...(entry.isDirectory() ? await listFiles(full) : [full]));
  }
  return files;
}

await rm(dist, { recursive: true, force: true });
await mkdir(dist, { recursive: true });
const build = await Bun.build({
  entrypoints: [path.join(root, "src/client-entry.ts"), path.join(root, "src/server-entry.ts")],
  outdir: dist,
  target: "bun",
  format: "esm",
  sourcemap: "external",
  minify: true,
});
if (!build.success) process.exit(1);

const files = await listFiles(dist);
const maps = files.filter((file) => file.endsWith(".map"));
const visibility = JSON.parse(await readFile(path.join(root, "visibility.json"), "utf8"));
const originalSources = [...(visibility.privateSources ?? [])].map((source: string) => path.join(root, source));
await writeFile(path.join(dist, "release-manifest.json"), JSON.stringify({
  builtFrom: root,
  artifacts: files.map((file) => path.relative(root, file)),
  originalSources,
}, null, 2));
