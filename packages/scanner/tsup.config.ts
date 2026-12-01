import { defineConfig } from "tsup";
import { readFileSync } from "node:fs";

const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")) as {
  version: string;
};

export default defineConfig({
  entry: { cli: "src/bin.ts", index: "src/index.ts" },
  format: ["esm"],
  target: "node20",
  platform: "node",
  clean: true,
  sourcemap: false,
  // Internal workspace packages are bundled so the published package is self-contained.
  noExternal: [/^@nivoryn\//],
  external: ["playwright-core", "playwright"],
  define: { __NIVORYN_VERSION__: JSON.stringify(pkg.version) },
});
