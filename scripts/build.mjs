import * as esbuild from "esbuild";
import * as fs from "node:fs";
import * as path from "node:path";

const root = process.cwd();
const outDir = path.join(root, "dist");
fs.mkdirSync(outDir, { recursive: true });

const banner = `// Komari Plugin Runtime Bridge
var module = typeof module !== 'undefined' ? module : { exports: {} };
var exports = typeof exports !== 'undefined' ? exports : module.exports;
`;

const footer = `
// Expose global load and unload for Komari runtime
var load = (typeof module !== 'undefined' && module.exports && module.exports.load)
  ? module.exports.load
  : undefined;
var unload = (typeof module !== 'undefined' && module.exports && module.exports.unload)
  ? module.exports.unload
  : undefined;

if (typeof globalThis !== 'undefined') {
  globalThis.load = load;
  globalThis.unload = unload;
}
`;

await esbuild.build({
  entryPoints: [path.join(root, "src", "index.ts")],
  outfile: path.join(outDir, "script.js"),
  bundle: true,
  platform: "node",
  format: "cjs",
  target: "es2020",
  external: ["server"],
  banner: { js: banner },
  footer: { js: footer },
  logLevel: "info",
});

console.log("[build] Generated dist/script.js");
